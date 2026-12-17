import Combine
import Darwin
import SwiftUI

struct AutoMountOptions {
    var password = ""
    var pim = ""
    var prf = ""
    var keyfiles: [KeyfileReference] = []
    var backup = false
    var readWrite: Bool
    var protectHidden = false
    var hidden = HiddenProtection()
    var noFilesystem = false
    var startingSlot: Int?
    var cachePassword: Bool?
    var updateTimestamps = false
    var allowsSharedContainer = false
    var exploreAfterMount = false
    private(set) var profileOptions: MountProfileOptions?
    private(set) var hasLaunchPim = false

    mutating func applyMountPreset(_ preset: MountPreset) {
        if preset.usesProfile { readWrite = !preset.readOnly }
        else if preset.readOnly { readWrite = false }
        if let suppliedPassword = preset.password { password = suppliedPassword }
        if let multiplier = preset.pim {
            pim = String(multiplier)
            hasLaunchPim = true
        }
        if let slot = preset.slot { startingSlot = slot }
        if preset.backupHeader { backup = true }
        if preset.noFilesystem { noFilesystem = true }
        if let protection = preset.protectHidden { protectHidden = protection }
        if preset.usesProfile { hidden = HiddenProtection() }
        hidden = hidden.applyingMountPreset(preset.protection)
        updateTimestamps = preset.updateTimestamps
        allowsSharedContainer = preset.allowsSharedContainer
        exploreAfterMount = preset.exploreAfterMount
        if preset.usesProfile || profileOptions != nil { cachePassword = preset.cachePasswordOverride }
        profileOptions = preset.profileOptions
    }

    func canUnlock(usingCache: Bool) -> Bool {
        (usingCache || !password.isEmpty || !keyfiles.isEmpty) &&
        (!readWrite || !protectHidden || !hidden.password.isEmpty || !hidden.keyfiles.isEmpty)
    }

    mutating func clearCredentials(preparingRetry: Bool = false) {
        password = ""
        if !preparingRetry || !hasLaunchPim {
            pim = ""
            hasLaunchPim = false
        }
        keyfiles = []
        hidden = HiddenProtection()
        if !preparingRetry || profileOptions == nil { cachePassword = nil }
    }
}

private struct ActiveMount: Decodable {
    let source: String
    let sourceDeviceID: UInt64?
    let slot: Int

    enum CodingKeys: String, CodingKey { case source, slot, sourceDeviceID = "source_device_id" }

    func matches(_ disk: ExternalDiskChoice) -> Bool {
        if let sourceDeviceID { return sourceDeviceID == disk.id }
        return source == disk.deviceURL.path || source == "/dev/r" + disk.deviceURL.lastPathComponent
    }
}

@MainActor
final class AutoMountDevices: ObservableObject {
    typealias Register = @MainActor (ExternalDiskChoice, MountSession) -> Void
    @Published private(set) var scanning = false
    @Published private(set) var status = ""
    @Published private(set) var failures = [String]()
    @Published private(set) var launchRequest: DeviceScanRequest?
    @Published private var favoriteFollowUp: (@MainActor () -> Void)?
    private let helper: URL?
    private let sharedTokenSessions: MountTokenSessions?
    private let preferences: MountPreferences
    private let inventory: @Sendable () throws -> [ExternalDiskChoice]
    private let containingMountPoint: (String) throws -> String?
    private let prepare: @Sendable (ExternalDiskChoice) throws -> URL
    private let makeSession: @MainActor () -> MountSession
    private var scan: Task<Void, Never>?
    private var current: MountSession?
    private var observation: AnyCancellable?
    static let slots = 1...64

    var awaitingFavorites: Bool { favoriteFollowUp != nil }

    init(helper: URL? = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"),
         tokenSessions: MountTokenSessions? = nil,
         preferences: MountPreferences = .shared,
         inventory: @escaping @Sendable () throws -> [ExternalDiskChoice] = ExternalDiskInventory.batchCandidates,
         containingMountPoint: @escaping (String) throws -> String? = { path in
             var info = statfs()
             guard statfs(path, &info) == 0 else {
                 let error = errno
                 if error == ENOENT { return nil }
                 throw NSError(domain: NSPOSIXErrorDomain, code: Int(error))
             }
             return withUnsafeBytes(of: &info.f_mntonname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
         },
         prepare: @escaping @Sendable (ExternalDiskChoice) throws -> URL = { disk in
             let bsd = try disk.validatedDeviceURL()
             let url = URL(fileURLWithPath: "/dev/r" + bsd.lastPathComponent)
             ExternalDiskPicker.requestDiskPrivacyConsent(url)
             return url
         }, makeSession: @escaping @MainActor () -> MountSession = { MountSession() }) {
        self.helper = helper
        sharedTokenSessions = tokenSessions
        self.preferences = preferences
        self.inventory = inventory
        self.containingMountPoint = containingMountPoint
        self.prepare = prepare
        self.makeSession = makeSession
    }

    func queueLaunchRequest(_ request: DeviceScanRequest) {
        if request.preset.hasMountOptions || launchRequest == nil {
            launchRequest = request.preservingProtectedAccess(from: launchRequest)
        }
    }

    func takeLaunchRequest() -> DeviceScanRequest? {
        guard !scanning, let request = launchRequest else { return nil }
        launchRequest = nil
        return request
    }

    func queueFavoriteBatch(_ action: @escaping @MainActor () -> Void) {
        favoriteFollowUp = action
    }

    func continueToFavorites() {
        guard !scanning, let followUp = favoriteFollowUp else { return }
        favoriteFollowUp = nil
        followUp()
    }

    func closeScanPrompt() {
        guard let scan else {
            continueToFavorites()
            return
        }
        cancel()
        guard awaitingFavorites else { return }
        Task {
            await scan.value
            continueToFavorites()
        }
    }

    @discardableResult
    func start(_ options: AutoMountOptions, promptPIN: @escaping VolumeKeyfiles.MountPIN = VolumeKeyfiles.promptMountPIN,
               didMountVolumes: @escaping () -> Void = {},
               register: @escaping Register) -> Bool {
        guard !scanning, options.canUnlock(usingCache: preferences.hasCachedPasswords) else { return false }
        failures = []
        guard options.pim.isEmpty || UInt32(options.pim) != nil else {
            status = "Enter a whole number for the PIM, or leave it blank."
            return false
        }
        guard let helper else {
            status = "The CrabCrypt app is missing its mount helper."
            return false
        }
        status = "Looking for disks…"
        scanning = true
        scan = Task {
            let mounted = await run(options, helper: helper, promptPIN: promptPIN, register: register)
            scanning = false
            scan = nil
            if mounted {
                didMountVolumes()
                continueToFavorites()
            }
        }
        return true
    }

    func cancel() {
        scan?.cancel()
        if let current, current.phase == .unlocking || current.phase == .attaching {
            current.unmount()
        }
    }

    func cancelAndWait() async {
        let pending = scan
        cancel()
        await pending?.value
    }

    private func run(_ options: AutoMountOptions, helper: URL, promptPIN: @escaping VolumeKeyfiles.MountPIN, register: Register) async -> Bool {
        var mounted = 0
        var attempted = 0
        var slot = options.startingSlot ?? Self.slots.lowerBound
        let tokenSessions = sharedTokenSessions ?? MountTokenSessions()
        defer {
            if sharedTokenSessions == nil {
                tokenSessions.closeSessions()
            } else if mounted > 0 && (options.profileOptions?.closeTokenSessions ?? preferences.closeTokenSessionsAfterMount) {
                tokenSessions.expireSessionsAfterMount()
            }
        }
        do {
            try Task.checkCancellation()
            let initial = try await activeMounts(helper)
            if let requested = options.startingSlot {
                if try initial.contains(where: { $0.slot == requested }) || !mountPointIsAvailable(for: requested) {
                    throw WorkerRequestError("Mount slot \(requested) is already in use.")
                }
            } else {
                guard let first = try firstAvailableSlot(startingAt: slot, active: initial) else {
                    throw WorkerRequestError("All mount slots are in use.")
                }
                slot = first
            }
            try Task.checkCancellation()
            let candidates = try await Task.detached(operation: inventory).value
            try Task.checkCancellation()
            for disk in candidates {
                // Other windows and CLI workers share the same mount slots.
                let active = try await activeMounts(helper)
                try Task.checkCancellation()
                if active.contains(where: { $0.matches(disk) }) { continue }
                guard let next = try firstAvailableSlot(startingAt: slot, active: active) else {
                    throw WorkerRequestError("No mount slots remain in the selected range.")
                }
                slot = next
                status = "Trying \(disk.name) (\(disk.deviceURL.lastPathComponent))…"
                attempted += 1
                let url: URL
                do {
                    url = try await Task.detached { [prepare] in try prepare(disk) }.value
                } catch {
                    failures.append("\(disk.deviceURL.lastPathComponent) — \(error.localizedDescription)")
                    continue
                }
                try Task.checkCancellation()
                let session = try await mount(disk, url: url, helper: helper, options: options, slot: slot,
                                              tokenSessions: tokenSessions, tokenPIN: promptPIN, register: register)
                if session.tokenPINCancelled { throw CancellationError() }
                if session.slotUnavailable { throw WorkerRequestError("No mount slots remain in the selected range.") }
                if session.phase == .mounted {
                    mounted += 1
                    if let mountedSlot = session.volume?.slot { slot = mountedSlot + 1 }
                } else if !session.credentialError, let message = session.message {
                    let diagnostic = [message, session.detail].compactMap { $0 }.joined(separator: "\n")
                    failures.append("\(disk.deviceURL.lastPathComponent) — \(diagnostic)")
                }
                try Task.checkCancellation()
            }
            try Task.checkCancellation()
            if mounted > 0 {
                status = Self.count(mounted)
            } else if candidates.isEmpty {
                status = "No devices found."
            } else if attempted == 0 {
                status = "The available volumes are already mounted."
            } else {
                status = "No volumes mounted. Check the credentials and unlock options."
            }
            return mounted > 0
        } catch is CancellationError {
            status = "Scan cancelled. " + Self.count(mounted)
        } catch {
            status = error.localizedDescription
            if mounted > 0 { status += " " + Self.count(mounted) }
        }
        return false
    }

    private func activeMounts(_ helper: URL) async throws -> [ActiveMount] {
        let data = try await WorkerRequest(arguments: ["list"], input: Data()).execute(with: helper)
        return try JSONDecoder().decode([ActiveMount].self, from: data)
    }

    private func firstAvailableSlot(startingAt minimum: Int, active: [ActiveMount]) throws -> Int? {
        let occupied = Set(active.map(\.slot))
        return try Self.slots.first { slot in
            guard slot >= minimum, !occupied.contains(slot) else { return false }
            return try mountPointIsAvailable(for: slot)
        }
    }

    private func mountPointIsAvailable(for slot: Int) throws -> Bool {
        let path = "/Volumes/veracrypt\(slot)"
        return try containingMountPoint(path) != path
    }

    private func mount(_ disk: ExternalDiskChoice, url: URL, helper: URL, options: AutoMountOptions, slot: Int,
                       tokenSessions: MountTokenSessions,
                       tokenPIN: @escaping VolumeKeyfiles.MountPIN, register: Register) async throws -> MountSession {
        let session = makeSession()
        session.mount(helper: helper, path: url.path, password: options.password, pim: options.pim,
                      backup: options.backup, prf: options.prf.isEmpty ? nil : options.prf,
                      keyfiles: options.keyfiles, readWrite: options.readWrite, deviceID: disk.id,
                      hiddenProtection: options.readWrite && options.protectHidden ? options.hidden : nil,
                      noFilesystem: options.noFilesystem, startingSlot: slot, probeBeforeWrite: options.readWrite,
                      updateTimestamps: options.updateTimestamps, allowReadOnlyFallback: true,
                      allowSharedContainer: options.allowsSharedContainer,
                      cachePassword: options.cachePassword, profileOptions: options.profileOptions,
                      tokenSessions: tokenSessions, closeTokenSessionsOnMount: false,
                      tokenPIN: tokenPIN, exploreAfterMount: { [explore = options.exploreAfterMount] in explore })
        guard session.phase != .idle else {
            throw WorkerRequestError(session.message ?? "CrabCrypt couldn’t start the mount helper.")
        }
        current = session
        register(disk, session)
        if Task.isCancelled { cancel() }
        await withCheckedContinuation { continuation in
            observation = session.$phase.first { $0 == .mounted || $0 == .idle }
                .sink { _ in continuation.resume() }
        }
        observation = nil
        current = nil
        return session
    }

    private static func count(_ mounted: Int) -> String {
        mounted == 1 ? "1 volume mounted." : "\(mounted) volumes mounted."
    }
}

struct AutoMountDevicesView: View {
    @ObservedObject var model: AutoMountDevices
    @ObservedObject private var preferences = MountPreferences.shared
    @ObservedObject private var credentialDefaults = MountCredentialDefaults.shared
    let register: AutoMountDevices.Register
    @State private var options = AutoMountOptions(readWrite: MountPreferences.shared.readWriteByDefault)
    @State private var showCredentials = false
    @State private var showHiddenCredentials = false
    @State private var showOptions = false
    @State private var keyfileOverride: [KeyfileReference]?
    @State private var prfOverride: String?
    @State private var protectionPreset = HiddenMountPreset()

    private var mountOptions: AutoMountOptions {
        var current = options
        current.keyfiles = keyfileOverride ?? credentialDefaults.activeKeyfiles
        current.prf = prfOverride ?? credentialDefaults.prf
        return current
    }

    private func submitScan() {
        guard model.start(mountOptions, didMountVolumes: {
            if options.profileOptions != nil { resetScanOptions() }
            else {
                options.exploreAfterMount = false
                options.allowsSharedContainer = false
            }
        }, register: register) else { return }
        showCredentials = false
        showHiddenCredentials = false
        options.clearCredentials(preparingRetry: true)
        protectionPreset.discardPassword()
        resetHiddenDefaults()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Try one set of credentials on connected disks and partitions.")
            VStack(alignment: .leading, spacing: 10) {
                CredentialField(mountOptions.keyfiles.isEmpty && preferences.hasCachedPasswords
                                ? "Leave blank to try cached passwords" : "Volume password",
                                text: $options.password, isVisible: showCredentials, onSubmit: submitScan)
                    .accessibilityLabel("Volume password")
                Toggle("Show password and PIM", isOn: $showCredentials)
                Picker("Access", selection: $options.readWrite) {
                    Text("Read & Write").tag(true)
                    Text("Read Only").tag(false)
                }.pickerStyle(.segmented)
                if options.readWrite {
                    HiddenProtectionFields(enabled: $options.protectHidden, credentials: $options.hidden,
                                           showCredentials: $showHiddenCredentials, onSubmit: submitScan)
                }
                DisclosureGroup("Unlock options", isExpanded: $showOptions) {
                    Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                        GridRow {
                            Text("Custom PIM")
                            CredentialField("Leave blank for default", text: $options.pim, isVisible: showCredentials,
                                            onSubmit: submitScan)
                                .accessibilityLabel("Custom PIM")
                        }
                        GridRow {
                            let selectedKeyfiles = Binding(get: { mountOptions.keyfiles }, set: { keyfileOverride = $0 })
                            Text("Keyfiles").keyfileDropDestination(for: selectedKeyfiles)
                            KeyfilePicker(keyfiles: selectedKeyfiles)
                        }
                        GridRow {
                            Text("Key derivation")
                            Picker("Key derivation", selection: Binding(get: { mountOptions.prf }, set: { prfOverride = $0 })) {
                                Text("Automatic").tag("")
                                KeyDerivationOptions()
                            }.labelsHidden()
                        }
                        GridRow {
                            Text("Starting slot")
                            Picker("Starting slot", selection: $options.startingSlot) {
                                Text("Automatic").tag(nil as Int?)
                                ForEach(AutoMountDevices.slots, id: \.self) { Text(String($0)).tag(Optional($0)) }
                            }.labelsHidden()
                        }
                        Toggle("Use embedded backup header", isOn: $options.backup)
                        Toggle("Cache these credentials in memory", isOn: Binding(
                            get: { options.cachePassword ?? preferences.cachePasswords }, set: { options.cachePassword = $0 }
                        ))
                        Toggle("Mount without a filesystem", isOn: $options.noFilesystem)
                    }.padding(.top, 6)
                }
            }.disabled(model.scanning)
            if !model.status.isEmpty {
                Text(model.status).font(.callout).textSelection(.enabled)
            }
            if !model.failures.isEmpty {
                DisclosureGroup("Device errors (\(model.failures.count))") {
                    ScrollView {
                        Text(model.failures.joined(separator: "\n")).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }.frame(maxHeight: 90)
                }
            }
            HStack {
                if model.scanning { ProgressView().controlSize(.small) }
                Spacer()
                if model.scanning {
                    Button("Cancel Scan") {
                        model.cancel()
                        if options.profileOptions != nil { resetScanOptions() }
                    }.keyboardShortcut(.cancelAction)
                } else {
                    if model.awaitingFavorites {
                        Button("Continue to Favorites", action: model.continueToFavorites)
                    }
                    Button("Scan and Mount", action: submitScan)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!mountOptions.canUnlock(usingCache: preferences.hasCachedPasswords))
                }
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(20)
        .frame(width: 460)
        .onAppear {
            options.readWrite = preferences.readWriteByDefault
            resetHiddenDefaults()
            applyLaunchPresets()
        }
        .onChange(of: model.launchRequest) { _, _ in applyLaunchPresets() }
        .onChange(of: model.scanning) { _, _ in applyLaunchPresets() }
        .onChange(of: options.protectHidden) { _, _ in resetHiddenDefaults() }
        .onChange(of: options.readWrite) { _, _ in
            showHiddenCredentials = false
            resetHiddenDefaults()
        }
        .onDisappear {
            model.closeScanPrompt()
            showCredentials = false
            showHiddenCredentials = false
            if options.profileOptions != nil { resetScanOptions() }
            else {
                options.clearCredentials()
                keyfileOverride = nil
                prfOverride = nil
                protectionPreset = HiddenMountPreset()
                options.updateTimestamps = false
                options.allowsSharedContainer = false
                options.exploreAfterMount = false
            }
        }
    }

    private func applyLaunchPresets() {
        guard let preset = model.takeLaunchRequest()?.preset else { return }
        if preset.usesProfile || options.profileOptions != nil { resetScanOptions() }
        if preset.protection.hasOverrides {
            var requested = preset.protection
            requested.preserveCredentials(from: protectionPreset)
            protectionPreset = requested
        }
        options.applyMountPreset(preset)
        if let files = preset.keyfileReferences { keyfileOverride = files }
        if let prf = preset.prfOverride { prfOverride = prf }
        if preset.hasUnlockOptions { showOptions = true }
    }

    private func resetScanOptions() {
        options = AutoMountOptions(readWrite: preferences.readWriteByDefault)
        keyfileOverride = nil
        prfOverride = nil
        protectionPreset = HiddenMountPreset()
    }

    private func resetHiddenDefaults() {
        let defaults = options.profileOptions == nil ? credentialDefaults.hiddenProtection : HiddenProtection()
        options.hidden = options.readWrite && options.protectHidden
            ? defaults.applyingMountPreset(protectionPreset) : HiddenProtection()
    }
}
