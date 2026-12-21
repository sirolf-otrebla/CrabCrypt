import Combine
import Darwin
import Foundation

struct MountedVolumeReference: Identifiable, Equatable {
    let slot: Int
    let id: String
}

struct MountedVolume: Decodable, Sendable {
    let id = UUID()
    let device: String
    let mountPoint: String
    let readOnly: Bool
    let readOnlyFallback: Bool
    let filesystemID: UInt64?
    let filesystemReadOnly: Bool?
    let hiddenProtected: Bool
    let recoveredBackupHeader: Bool
    let canReleaseParent: Bool
    let slot: Int?
    let sessionID: String?
    let source: String?

    var reference: MountedVolumeReference? {
        guard let slot, let sessionID else { return nil }
        return MountedVolumeReference(slot: slot, id: sessionID)
    }

    var allowsFilesystemWrites: Bool {
        !mountPoint.isEmpty && !readOnly && filesystemReadOnly != true
    }

    enum CodingKeys: String, CodingKey {
        case device
        case mountPoint = "mount_point"
        case readOnly = "read_only"
        case readOnlyFallback = "read_only_fallback"
        case filesystemID = "filesystem_id"
        case filesystemReadOnly = "filesystem_read_only"
        case hiddenProtected = "hidden_protected"
        case recoveredBackupHeader = "recovered_backup_header"
        case canReleaseParent = "can_release_parent"
        case sessionID = "session_id"
        case slot, source
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        device = try fields.decode(String.self, forKey: .device)
        mountPoint = try fields.decode(String.self, forKey: .mountPoint)
        readOnly = try fields.decodeIfPresent(Bool.self, forKey: .readOnly) ?? true
        readOnlyFallback = try fields.decodeIfPresent(Bool.self, forKey: .readOnlyFallback) ?? false
        filesystemID = try fields.decodeIfPresent(UInt64.self, forKey: .filesystemID)
        filesystemReadOnly = try fields.decodeIfPresent(Bool.self, forKey: .filesystemReadOnly)
        hiddenProtected = try fields.decodeIfPresent(Bool.self, forKey: .hiddenProtected) ?? false
        recoveredBackupHeader = try fields.decodeIfPresent(Bool.self, forKey: .recoveredBackupHeader) ?? false
        canReleaseParent = try fields.decodeIfPresent(Bool.self, forKey: .canReleaseParent) ?? false
        slot = try fields.decodeIfPresent(Int.self, forKey: .slot)
        sessionID = try fields.decodeIfPresent(String.self, forKey: .sessionID)
        source = try fields.decodeIfPresent(String.self, forKey: .source)
    }
}

private enum WorkerError: String, Decodable {
    case credentials, permission, filesystem, busy, input, volume, other, token
    case hostIO = "host_io"
    case diskAuthorization = "disk_authorization"
    case diskRestricted = "disk_restricted"
    case notFound = "not_found"
    case slotUnavailable = "slot_unavailable"
    case ejectFailed = "eject_failed"
    case ejectedWithError = "ejected_with_error"
    case hiddenCredentials = "hidden_credentials"
    case emvCard = "emv_card"

    func message(_ diagnostic: String, readWrite: Bool) -> String {
        switch self {
        case .credentials: String(localized: "Couldn’t unlock this volume. Check the password and any custom unlock options, then try again.")
        case .hiddenCredentials: String(localized: "Couldn’t protect the hidden volume. Check its password, PIM, keyfiles, and key derivation, then unlock again.")
        case .token: String(localized: "CrabCrypt couldn’t use the selected security token. Check the token and its PIN.")
        case .emvCard: String(localized: "CrabCrypt couldn’t read the EMV card. Check the card and reader, then try again.")
        case .hostIO: String(localized: "CrabCrypt couldn’t access the encrypted volume. Check that the file or disk is still available.")
        case .diskAuthorization: String(localized: "macOS didn’t grant access to this disk. Try again and approve the macOS prompt with a Mac administrator account.")
        case .diskRestricted: String(localized: "macOS blocked access to this disk. Check CrabCrypt’s removable storage access in System Settings under General › Storage or Privacy & Security › Files & Folders.")
        case .permission:
            readWrite
                ? String(localized: "CrabCrypt needs write access to the volume and read access to its keyfiles. Check their permissions or choose Read Only.")
                : String(localized: "CrabCrypt needs read access to the volume and its keyfiles. Check their permissions and try again.")
        case .filesystem: String(localized: "The volume unlocked, but macOS couldn’t mount its filesystem. Check the filesystem format and the details below.")
        case .busy: String(localized: "The volume is in use. Close files on the volume, then try ejecting it again.")
        case .ejectFailed: String(localized: "The volume is still mounted. Check the details and try ejecting it again.")
        case .ejectedWithError:
            readWrite
                ? String(localized: "The volume was ejected with an error. Some recent changes may not have been saved.")
                : String(localized: "The read-only volume was ejected with an error.")
        case .notFound: String(localized: "A file or device is missing. Check the volume and keyfile paths, then try again.")
        case .input, .slotUnavailable: diagnostic
        case .volume: String(localized: "Check the selected volume and its header. You can try the embedded backup header in Unlock options.")
        case .other: String(localized: "CrabCrypt couldn’t complete the operation. Check the details and try again.")
        }
    }
}

private struct HeaderUnlockFailures {
    let path: String
    let deviceID: UInt64?
    private var outer = 0
    private var hidden = 0
    private static let earlierFailures = 2

    init(path: String, deviceID: UInt64?) {
        self.path = path
        self.deviceID = deviceID
    }

    mutating func record(_ kind: WorkerError) {
        switch kind {
        case .credentials: outer = min(outer + 1, Self.earlierFailures)
        case .hiddenCredentials: hidden = min(hidden + 1, Self.earlierFailures)
        default: break
        }
    }

    func recovery(protectingHidden: Bool, includeOuter: Bool = true) -> String? {
        switch (includeOuter && outer == Self.earlierFailures, protectingHidden && hidden == Self.earlierFailures) {
        case (true, true): "both"
        case (true, false): "outer"
        case (false, true): "hidden"
        case (false, false): nil
        }
    }
}

private enum WorkerEvent: Decodable {
    case unlocking, attaching, mounted(MountedVolume), hiddenProtectionTriggered
    case error(WorkerError, String, dismountReplyDelivered: Bool, publicDetached: Bool)
    case parentReleasePrepared(ready: Bool)
    case publicDiskDetached, sourceDisconnected
    case tokenPIN(slot: UInt64, retry: Bool)
    case tokenKeyfile(String)

    private enum Keys: String, CodingKey {
        case event, kind, detail, ready, slot, retry, keyfile
        case dismountReplyDelivered = "dismount_reply_delivered"
        case publicDetached = "public_detached"
    }
    private enum Name: String, Decodable {
        case unlocking, attaching, mounted, error
        case hiddenProtectionTriggered = "hidden_protection_triggered"
        case parentReleasePrepared = "parent_release_prepared"
        case sourceDisconnected = "source_disconnected"
        case publicDiskDetached = "public_disk_detached"
        case tokenPIN = "token_pin"
        case tokenKeyfile = "token_keyfile"
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: Keys.self)
        switch try fields.decode(Name.self, forKey: .event) {
        case .unlocking: self = .unlocking
        case .attaching: self = .attaching
        case .mounted: self = .mounted(try MountedVolume(from: decoder))
        case .hiddenProtectionTriggered: self = .hiddenProtectionTriggered
        case .sourceDisconnected: self = .sourceDisconnected
        case .publicDiskDetached: self = .publicDiskDetached
        case .parentReleasePrepared:
            self = .parentReleasePrepared(ready: try fields.decode(Bool.self, forKey: .ready))
        case .tokenPIN:
            self = .tokenPIN(slot: try fields.decode(UInt64.self, forKey: .slot),
                             retry: try fields.decode(Bool.self, forKey: .retry))
        case .tokenKeyfile:
            self = .tokenKeyfile(try fields.decode(String.self, forKey: .keyfile))
        case .error:
            self = .error(try fields.decode(WorkerError.self, forKey: .kind),
                          try fields.decode(String.self, forKey: .detail),
                          dismountReplyDelivered: try fields.decodeIfPresent(Bool.self, forKey: .dismountReplyDelivered) ?? false,
                          publicDetached: try fields.decodeIfPresent(Bool.self, forKey: .publicDetached) ?? false)
        }
    }
}

@MainActor
final class MountSession: ObservableObject {
    enum Phase {
        case idle, unlocking, attaching, mounted, cancelling, unmounting
    }

    static var pausedForSleep = false
    static var pausedForLock = false
    static var mountsPaused: Bool { pausedForSleep || pausedForLock }
    @Published private(set) var phase = Phase.idle
    @Published private(set) var volume: MountedVolume?
    @Published private(set) var publicDiskDetached = false
    @Published private(set) var sourceDisconnected = false
    var volumeAvailable: Bool { !publicDiskDetached && !sourceDisconnected }
    private(set) var tokenPINCancelled = false
    private var tokenPINDialog: VolumeKeyfiles.MountPINDialog?
    private var cancelTokenRequest: (() -> Void)?
    private(set) var requestedFolder: URL?
    private(set) var requestedSystemScope = false
    @Published private(set) var addingFiles = false
    @Published private(set) var importReport: FileImportReport?
    private var importVolumeID: UUID?
    @Published private(set) var message: String?
    @Published private(set) var detail: String?
    @Published private(set) var hiddenProtectionTriggered = false
    @Published private(set) var ejectWarning: String?
    private(set) var credentialError = false
    private var mountCredentialError = false
    @Published private var mountCommand: MountCommandReply?
    private(set) var slotUnavailable = false
    private var worker: Process?
    private var keyfilePreparation: Task<Void, Never>?
    private var eventSocket: FileHandle?
    private var retryWithDefaultKeyfiles: ((MountCacheExchange) -> Bool)?
    private var headerFailures: HeaderUnlockFailures?
    private var countHeaderFailures = false
    private var onMounted: (() -> Void)?
    private(set) var terminalEjectFailure: (report: String, dismountReplyDelivered: Bool)?
    var terminalEjectError: Bool { terminalEjectFailure != nil }
    private var quitReply: ((Bool) -> Void)?
    private var preparingRelease = false
    private var interactiveEject: UUID?
    typealias InteractiveEject = @MainActor (Int, String) async throws -> Void
    typealias FinderCompletion = @MainActor @Sendable (Error?) -> Void
    typealias FinderOpen = @MainActor (URL, @escaping FinderCompletion) -> Void
    private let openInFinder: FinderOpen
    private let preferences: MountPreferences
    private var finderRequest: UUID?

    var hasMountCommand: Bool { mountCommand != nil }

    func acceptMountCommand(_ request: MountCommandReply) -> Bool {
        guard phase == .idle, mountCommand == nil else {
            request.completeMount(phase == .mounted ? .alreadyMounted : .failed)
            return false
        }
        guard request.confirmCaller() else { return false }
        mountCommand = request
        return true
    }

    func confirmMountCaller() -> Bool {
        guard mountCommand?.confirmCaller() == false else { return true }
        mountCommand = nil
        return false
    }

    func cancelMountCommand() {
        guard mountCommand != nil else { return }
        switch phase {
        case .unlocking, .attaching: unmount()
        case .cancelling: break
        default: completeMountCommand(.cancelled)
        }
    }

    @discardableResult
    func completeMountCommand(_ outcome: MountCommandReply.Outcome) -> Bool {
        let reply = mountCommand
        mountCommand = nil
        return reply?.completeMount(outcome) ?? true
    }

    init(preferences: MountPreferences? = nil,
         openInFinder: @escaping FinderOpen = MountSession.openFolder) {
        self.preferences = preferences ?? .shared
        self.openInFinder = openInFinder
    }

    static func openFolder(_ folder: URL, completion: @escaping FinderCompletion) {
        Task {
            do {
                try await openFinderWindow(at: folder)
                completion(nil)
            } catch {
                completion(error)
            }
        }
    }

    private static func openFinderWindow(at folder: URL) async throws {
        guard let script = Bundle.main.url(forResource: "OpenFinderWindow", withExtension: "applescript") else {
            throw WorkerRequestError("The CrabCrypt app is missing its Finder script.")
        }
        let process = Process()
        let diagnostics = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = [script.path, folder.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = diagnostics
        let exit = try WorkerExitStatus.launch(process)
        let detail = await Task.detached { diagnostics.fileHandleForReading.readDataToEndOfFile() }.value
        var status = exit.makeAsyncIterator()
        guard await status.next() == 0 else {
            throw WorkerRequestError(String(decoding: detail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    func mount(helper: URL, path: String, password: String, pim: String, backup: Bool,
               prf: String?, keyfiles: [KeyfileReference], readWrite: Bool = false, deviceID: UInt64? = nil,
               hiddenProtection: HiddenProtection? = nil, slot: Int? = nil, mountPoint: URL? = nil,
               noFilesystem: Bool = false, systemScope: Bool = false, startingSlot: Int? = nil, probeBeforeWrite: Bool = false,
               mountFolderPolicy: MountFolderPolicy? = nil, updateTimestamps: Bool = false,
               allowReadOnlyFallback: Bool = false, allowSharedContainer: Bool = false,
               cachePassword: Bool? = nil, keyfilesAreDefault: Bool = false,
               recoverBackupHeader: Bool = false, profileOptions: MountProfileOptions? = nil,
               tokenSessions: MountTokenSessions? = nil, closeTokenSessionsOnMount: Bool = true,
               tokenPIN: @escaping VolumeKeyfiles.MountPIN = VolumeKeyfiles.promptMountPIN,
               exploreAfterMount: @escaping () -> Bool = { false }, onMounted: (() -> Void)? = nil) {
        guard phase == .idle else { return }
        guard !Self.mountsPaused else {
            completeMountCommand(.cancelled)
            showError(Self.pausedForLock
                      ? "CrabCrypt paused mounting while the screen was locked. Try again after unlocking."
                      : "CrabCrypt is preparing for sleep. Try again after your Mac wakes.")
            return
        }
        tokenPINCancelled = false
        if VolumePasswordLimit.legacy && password.utf8.count > VolumePasswordLimit.bytes {
            showError("Use a password of \(VolumePasswordLimit.bytes) UTF-8 bytes or fewer.")
            return
        }
        let store = cachePassword ?? preferences.cachePasswords
        if headerFailures?.path != path || headerFailures?.deviceID != deviceID {
            headerFailures = HeaderUnlockFailures(path: path, deviceID: deviceID)
        }
        let recover = recoverBackupHeader && !backup && !systemScope
        let failed = recover ? headerFailures : nil
        let mounted = { [weak self] in
            guard let self else { return }
            let shouldExplore = exploreAfterMount()
            if shouldExplore, hasMountCommand, let volume, !volume.mountPoint.isEmpty {
                guard confirmMountCaller() else { unmount(); return }
                onMounted?()
                openMountedFolder { [weak self, id = volume.id] opened in
                    guard let self, self.volume?.id == id else { return }
                    if !completeMountCommand(opened ? .mounted : .finderFailed) { unmount() }
                }
                return
            }
            guard completeMountCommand(.mounted) else { unmount(); return }
            onMounted?()
            if shouldExplore || (profileOptions == nil && preferences.openFinderAfterMount) { showInFinder() }
        }
        func launch(_ files: [KeyfileReference], after previous: MountCacheExchange? = nil, includeOuter: Bool = true) -> Bool {
            let started = launchMount(helper: helper, path: path, password: password, pim: pim, backup: backup,
                        prf: prf, keyfiles: files, readWrite: readWrite, deviceID: deviceID,
                        hiddenProtection: hiddenProtection, slot: slot, mountPoint: mountPoint,
                        noFilesystem: noFilesystem, systemScope: systemScope, startingSlot: startingSlot,
                        probeBeforeWrite: probeBeforeWrite, mountFolderPolicy: mountFolderPolicy,
                        updateTimestamps: profileOptions?.updateTimestamps ?? (updateTimestamps || !preferences.preserveContainerTimestamps),
                        profileOptions: profileOptions,
                        allowReadOnlyFallback: allowReadOnlyFallback, allowSharedContainer: allowSharedContainer,
                        recovery: failed?.recovery(protectingHidden: hiddenProtection != nil, includeOuter: includeOuter),
                        store: store, after: previous, tokenSessions: tokenSessions,
                        closeTokenSessionsOnMount: closeTokenSessionsOnMount, tokenPIN: tokenPIN)
            if !started { completeMountCommand(.failed) }
            return started
        }
        func launchPreparedMount(_ files: [KeyfileReference]) {
            if keyfilesAreDefault && password.isEmpty && !files.isEmpty && preferences.hasCachedPasswords {
                if launch([], includeOuter: false), phase == .unlocking {
                    self.onMounted = mounted
                    countHeaderFailures = recover
                    if message == nil { retryWithDefaultKeyfiles = { launch(files, after: $0) } }
                }
            } else if launch(files, includeOuter: !password.isEmpty || !files.isEmpty), phase == .unlocking {
                self.onMounted = mounted
                countHeaderFailures = recover
            }
            if worker == nil && phase != .idle { phase = .idle }
        }
        guard profileOptions != nil, keyfiles.contains(where: { $0.pendingTokenKeyfile != nil }) else {
            launchPreparedMount(keyfiles)
            return
        }
        clearError()
        phase = .unlocking
        keyfilePreparation = Task {
            do {
                let resolved = try await VolumeKeyfiles.resolveProfileKeyfiles(keyfiles, helper: helper)
                try Task.checkCancellation()
                keyfilePreparation = nil
                guard confirmMountCaller() else { phase = .idle; return }
                launchPreparedMount(resolved)
            } catch {
                keyfilePreparation = nil
                if Task.isCancelled || error is CancellationError {
                    completeMountCommand(.cancelled)
                } else {
                    showError(WorkerError.token.message(error.localizedDescription, readWrite: readWrite), detail: error.localizedDescription)
                    completeMountCommand(.failed)
                }
                phase = .idle
                finishQuit(true)
            }
        }
    }

    private func launchMount(helper: URL, path: String, password: String, pim: String, backup: Bool,
                             prf: String?, keyfiles: [KeyfileReference], readWrite: Bool, deviceID: UInt64?,
                             hiddenProtection: HiddenProtection?, slot: Int?, mountPoint: URL?,
                             noFilesystem: Bool, systemScope: Bool, startingSlot: Int?, probeBeforeWrite: Bool,
                             mountFolderPolicy: MountFolderPolicy?, updateTimestamps: Bool, profileOptions: MountProfileOptions?,
                             allowReadOnlyFallback: Bool, allowSharedContainer: Bool,
                             recovery: String?, store: Bool, after previous: MountCacheExchange?,
                             tokenSessions: MountTokenSessions?, closeTokenSessionsOnMount: Bool,
                             tokenPIN: @escaping VolumeKeyfiles.MountPIN) -> Bool {
        let process = Process()
        let errors = Pipe()
        process.executableURL = helper
        var arguments = ["mount", path, "--app-events", "--password-stdin", "--parent-pid",
                         String(ProcessInfo.processInfo.processIdentifier), "--app-eject-events"]
        if let slot { arguments += ["--slot", String(slot)] }
        if let startingSlot { arguments += ["--slot-at-least", String(startingSlot)] }
        requestedFolder = noFilesystem ? nil : mountPoint
        requestedSystemScope = systemScope
        if let requestedFolder {
            arguments += ["--mount-point", requestedFolder.path]
            if let mountFolderPolicy { arguments.append("--text-mount-point-policy=\(mountFolderPolicy.rawValue)") }
        }
        if noFilesystem { arguments.append("--no-filesystem") }
        if systemScope { arguments.append("--system-scope") }
        if readWrite { arguments.append("--read-write") }
        if readWrite && allowReadOnlyFallback { arguments.append("--allow-read-only-fallback") }
        if allowSharedContainer { arguments.append("--allow-shared-container") }
        if readWrite && probeBeforeWrite { arguments.append("--probe-before-write") }
        if updateTimestamps { arguments.append("--update-timestamps") }
        if let deviceID { arguments += ["--device-id", String(deviceID)] }
        var credentials = Data()
        defer { credentials.resetBytes(in: credentials.indices) }
        if let hiddenProtection {
            guard readWrite else {
                showError("Choose Read & Write to mount the outer volume with hidden volume protection.")
                return false
            }
            do {
                credentials = try hiddenProtection.credentialFrame(outerPassword: password, outerPIM: pim)
            } catch {
                showError(error.localizedDescription)
                return false
            }
            arguments += ["--protect-hidden", "--credentials-framed"]
            if !hiddenProtection.prf.isEmpty { arguments += ["--hidden-prf", hiddenProtection.prf] }
            for keyfile in hiddenProtection.keyfiles { arguments += ["--hidden-keyfile", keyfile.argument] }
        } else {
            if !pim.isEmpty {
                arguments.append("--pim-stdin")
                credentials.append(contentsOf: pim.utf8)
                credentials.append(0x0A)
            }
            credentials.append(contentsOf: password.utf8)
        }
        if backup { arguments.append("--backup") }
        if let recovery { arguments += ["--app-recover-header", recovery] }
        if let prf { arguments += ["--prf", prf] }
        for keyfile in keyfiles { arguments += ["--keyfile", keyfile.argument] }
        let exchange: MountCacheExchange?
        let tokenAuthorization: VolumeKeyfiles.TokenAuthorization?
        do {
            tokenAuthorization = try VolumeKeyfiles.authorizeKeyfiles(keyfiles + (hiddenProtection?.keyfiles ?? []),
                                                                    preferences: preferences, emvEnabled: profileOptions?.emvEnabled)
            exchange = try preferences.passwordCache.begin(store: store,
                                                           emptyCredentials: password.isEmpty && keyfiles.isEmpty,
                                                           after: previous)
            if exchange != nil { arguments.append("--app-password-cache") }
            if let tokenAuthorization {
                arguments += tokenSessions == nil ? tokenAuthorization.mountArguments : ["--text-token-keyfile-events"]
            }
            process.arguments = try WorkerArguments.preservingTokenLabels(
                preferences.workerArguments(arguments, hardwareAcceleration: profileOptions?.useHardwareAcceleration))
        } catch {
            showError(error.localizedDescription)
            return false
        }
        let writer: FileHandle
        if let exchange {
            process.standardInput = exchange.child
            writer = exchange.parent
        } else {
            let input = Pipe()
            process.standardInput = input
            writer = input.fileHandleForWriting
        }
        process.standardError = errors
        clearError()
        clearImport()
        terminalEjectFailure = nil
        hiddenProtectionTriggered = false
        ejectWarning = nil
        let exited: AsyncStream<Int32>
        let output: FileHandle
        do {
            // The helper emits JSON on stdout. The private socket also carries PIN replies and quit decisions.
            let child: FileHandle
            (output, child) = try makeWorkerSocketPair()
            process.standardOutput = child
            guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            exited = try WorkerExitStatus.launch(process)
            try? child.close()
            try? exchange?.child.close()
        } catch {
            showError("CrabCrypt couldn’t start the mount helper.", detail: error.localizedDescription)
            return false
        }
        worker = process
        eventSocket = output
        let dialog = tokenAuthorization.map { _ in VolumeKeyfiles.MountPINDialog() }
        tokenPINDialog = dialog
        phase = .unlocking
        Task { await monitor(process, exited: exited, output: output, errors: errors, source: path, readWrite: readWrite,
                             exchange: exchange, tokenAuthorization: tokenAuthorization, tokenSessions: tokenSessions,
                             closeTokenSessionsOnMount: closeTokenSessionsOnMount, profileOptions: profileOptions,
                             tokenPIN: tokenPIN, dialog: dialog) }
        do {
            if let exchange { try preferences.passwordCache.sendCandidates(to: exchange) }
            try writer.write(contentsOf: credentials)
            if let exchange { try exchange.finishWriting() } else { try writer.close() }
        } catch {
            try? writer.close()
            showError("CrabCrypt couldn’t send the password to the mount helper.", detail: error.localizedDescription)
        }
        return true
    }

    func addFiles(_ files: [URL], to mounted: MountedVolume) async {
        guard let first = files.first, importVolumeID == mounted.id, !addingFiles else { return }
        guard phase == .mounted, volumeAvailable, volume?.id == mounted.id,
              mounted.allowsFilesystemWrites, !hiddenProtectionTriggered,
              let id = mounted.filesystemID else {
            importReport = FileImportReport(failure: "Couldn’t add “\(first.lastPathComponent)”. The volume is no longer available for writing.")
            return
        }
        addingFiles = true
        importReport = nil
        let result = await Task.detached {
            VolumeFileImporter.add(files, to: mounted.mountPoint, filesystemID: id)
        }.value
        if importVolumeID == mounted.id {
            addingFiles = false
            importReport = result
        }
    }

    func clearImport() {
        addingFiles = false
        importReport = nil
        importVolumeID = nil
    }

    func showInFinder() {
        openMountedFolder()
    }

    private func openMountedFolder(onResult: (@MainActor @Sendable (Bool) -> Void)? = nil) {
        guard phase == .mounted, volumeAvailable, let volume, !volume.mountPoint.isEmpty else {
            onResult?(false)
            return
        }
        clearError()
        let request = UUID()
        finderRequest = request
        let verifiedRoot: Int32?
        do {
            verifiedRoot = try volume.filesystemID.map { try MountedFolder.openVerified(volume.mountPoint, filesystemID: $0) }
        } catch {
            finderRequest = nil
            showError("This volume is no longer mounted for use in Finder.", detail: error.localizedDescription)
            onResult?(false)
            return
        }
        openInFinder(URL(fileURLWithPath: volume.mountPoint, isDirectory: true)) { [weak self] error in
            defer { if let verifiedRoot { close(verifiedRoot) } }
            onResult?(error == nil && self?.phase == .mounted && self?.volume?.id == volume.id)
            guard let self, finderRequest == request else { return }
            finderRequest = nil
            if let error {
                showError("The volume is mounted. Try opening it in Finder again.", detail: error.localizedDescription)
            }
        }
    }

    func eject(using request: InteractiveEject) async {
        guard phase == .mounted, let volume else { return }
        guard let slot = volume.slot, let sessionID = volume.sessionID else { unmount(); return }
        completeMountCommand(.cancelled)
        interactiveEject = volume.id
        phase = .unmounting
        finderRequest = nil
        clearError()
        do {
            try await request(slot, sessionID)
        } catch {
            if interactiveEject == volume.id { interactiveEject = nil }
            guard self.volume?.id == volume.id, !terminalEjectError else { return }
            phase = .mounted
            if !(error is CancellationError) {
                showError(incompleteEjectMessage ?? "CrabCrypt couldn’t eject this volume.",
                          detail: error.localizedDescription)
            }
            if !preparingRelease { finishQuit(false) }
        }
    }

    func unmount() {
        if let keyfilePreparation {
            phase = .cancelling
            keyfilePreparation.cancel()
            resetHeaderRecovery()
            return
        }
        guard let worker else { return }
        switch phase {
        case .unlocking, .attaching:
            phase = .cancelling
            resetHeaderRecovery()
        case .mounted where worker.isRunning:
            completeMountCommand(.cancelled)
            phase = .unmounting
        default: return
        }
        retryWithDefaultKeyfiles = nil
        onMounted = nil
        finderRequest = nil
        clearError()
        tokenPINDialog?.dismissPIN()
        cancelTokenRequest?()
        if worker.isRunning {
            if phase == .unmounting {
                // Signal the helper alone so its DiskImages command can finish.
                kill(worker.processIdentifier, SIGTERM)
            } else {
                worker.terminate()
            }
        }
    }

    func quitAfterUnmount(_ reply: @escaping (Bool) -> Void) {
        guard phase != .idle else { reply(true); return }
        quitReply = reply
        unmount()
    }

    func prepareToLeaveMounted(_ decision: MountQuitDecision, reply: @escaping (Bool) -> Void) {
        guard volume?.canReleaseParent == true, let eventSocket else {
            showError("This mount helper can’t leave the volume mounted after quit. Eject the volume to quit.")
            reply(false)
            return
        }
        quitReply = reply
        preparingRelease = true
        do {
            try decision.send(to: eventSocket)
        } catch let error as POSIXError where error.code == .EPIPE || error.code == .ECONNRESET {
            // The monitor completes the quit request when this worker exits.
        } catch {
            showError("CrabCrypt couldn’t leave this volume mounted after quit.", detail: error.localizedDescription)
            finishQuit(false)
        }
    }

    func clearError() {
        credentialError = false
        mountCredentialError = false
        slotUnavailable = false
        detail = nil
        message = nil
    }

    func dismissEjectWarning() { ejectWarning = nil }

    func resetHeaderRecovery() {
        headerFailures = nil
        countHeaderFailures = false
    }

    func showError(_ summary: String, detail: String? = nil) {
        credentialError = false
        mountCredentialError = false
        slotUnavailable = false
        self.detail = detail
        message = summary
    }

    private var incompleteEjectMessage: String? {
        if sourceDisconnected { return "The drive disconnected. Close any open files so CrabCrypt can finish ejecting the volume." }
        if publicDiskDetached { return "macOS detached the unlocked volume. CrabCrypt couldn’t finish closing the encrypted source." }
        return nil
    }

    private func receive(_ event: WorkerEvent, source: String, readWrite: Bool, cachedOuterCredential: Bool = false) {
        switch event {
        case .tokenPIN, .tokenKeyfile:
            break
        case .unlocking:
            break
        case .attaching:
            retryWithDefaultKeyfiles = nil
            resetHeaderRecovery()
            if phase == .unlocking { phase = .attaching }
        case .hiddenProtectionTriggered:
            hiddenProtectionTriggered = true
        case .sourceDisconnected:
            sourceDisconnected = true
            finderRequest = nil
            showError("The drive disconnected. CrabCrypt is ejecting the volume.")
            if phase == .mounted {
                completeMountCommand(.cancelled)
                phase = .unmounting
            }
        case .publicDiskDetached:
            publicDiskDetached = true
            finderRequest = nil
            if phase == .mounted {
                completeMountCommand(.cancelled)
                clearError()
                phase = .unmounting
            }
        case .parentReleasePrepared(let ready):
            if preparingRelease {
                if !ready { showError("The mount helper couldn’t prepare to leave this volume mounted.") }
                finishQuit(ready)
            }
        case .mounted(let info):
            retryWithDefaultKeyfiles = nil
            resetHeaderRecovery()
            guard volume == nil else { return }
            importReport = nil
            importVolumeID = info.id
            volume = info
            if phase == .unlocking || phase == .attaching {
                phase = .mounted
                let completion = onMounted
                onMounted = nil
                if let completion { completion() }
                else { completeMountCommand(.mounted) }
            }
        case let .error(kind, diagnostic, dismountReplyDelivered, publicDetached):
            retryWithDefaultKeyfiles = nil
            if phase == .unlocking && countHeaderFailures && !(kind == .credentials && cachedOuterCredential) {
                headerFailures?.record(kind)
            }
            if kind == .ejectedWithError {
                let slot = volume?.slot.map { "Slot \($0): " } ?? ""
                let writable = volume.map { !$0.readOnly } ?? readWrite
                let summary: String
                if sourceDisconnected {
                    summary = "The drive disconnected. Reconnect it and unlock the volume again."
                        + (writable ? " Some recent changes may not have been saved." : "")
                } else {
                    summary = kind.message(diagnostic, readWrite: writable)
                }
                let report = "\(volume?.source ?? source)\n\(slot)\(sourceDisconnected ? summary : diagnostic)"
                terminalEjectFailure = (report, dismountReplyDelivered && interactiveEject == nil)
                showError(summary, detail: diagnostic)
            } else if kind == .busy && volume == nil {
                if phase != .cancelling {
                    showError("Another process is using the encrypted source. Close it or eject its other mount, then try again.", detail: diagnostic)
                }
            } else if kind == .busy || kind == .ejectFailed {
                if phase == .cancelling { completeMountCommand(.cancelFailed) }
                if publicDetached {
                    publicDiskDetached = true
                    finderRequest = nil
                }
                if let interactiveEject, interactiveEject == volume?.id { return }
                phase = .mounted
                showError(incompleteEjectMessage ?? kind.message(diagnostic, readWrite: readWrite),
                          detail: diagnostic)
                if !preparingRelease { finishQuit(false) }
            } else if phase != .cancelling {
                showError(kind.message(diagnostic, readWrite: readWrite),
                          detail: kind == .input || kind == .slotUnavailable ? nil : diagnostic)
                credentialError = kind == .credentials
                mountCredentialError = credentialError || kind == .hiddenCredentials
                slotUnavailable = kind == .slotUnavailable
            }
        }
    }

    private func monitor(_ process: Process, exited: AsyncStream<Int32>, output: FileHandle, errors: Pipe, source: String, readWrite: Bool,
                         exchange: MountCacheExchange?, tokenAuthorization: VolumeKeyfiles.TokenAuthorization?,
                         tokenSessions: MountTokenSessions?, closeTokenSessionsOnMount: Bool, profileOptions: MountProfileOptions?,
                         tokenPIN: VolumeKeyfiles.MountPIN, dialog: VolumeKeyfiles.MountPINDialog?) async {
        defer { try? exchange?.parent.close() }
        // Drain stderr alongside the event stream. A helper launch or argument error can print here.
        async let diagnostics = Task.detached {
            let bytes = errors.fileHandleForReading.readDataToEndOfFile()
            return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }.value
        let decoder = JSONDecoder()
        let workerExit = Task {
            var statuses = exited.makeAsyncIterator()
            let result = await statuses.next()
            dialog?.dismissPIN()
            cancelTokenRequest?()
            return result
        }
        var cacheMiss = false
        for await line in output.workerLines {
            do {
                let event = try decoder.decode(WorkerEvent.self, from: Data(line.utf8))
                if case let .tokenPIN(slot, retry) = event {
                    if phase == .unlocking && process.isRunning {
                        guard let token = tokenAuthorization?.selectedSlot(slot), let dialog else {
                            throw WorkerRequestError("The mount helper requested a PIN for an unselected token.")
                        }
                        do {
                            let request = VolumeKeyfiles.MountPINRequest(slot: token, retry: retry, dialog: dialog)
                            let pin = try await tokenPIN(request)
                            if phase == .unlocking { try MountTokenFrame.sendPIN(pin, to: output) }
                        } catch {
                            handleTokenFailure(error, process: process, readWrite: readWrite)
                        }
                    }
                } else if case let .tokenKeyfile(uri) = event {
                    if phase == .unlocking && process.isRunning {
                        guard let selection = tokenAuthorization?.selectedKeyfile(uri), let tokenSessions, let dialog,
                              let helper = process.executableURL else {
                            throw WorkerRequestError("The mount helper requested an unselected token keyfile.")
                        }
                        do {
                            try await forwardTokenKeyfile(selection, helper: helper, sessions: tokenSessions, to: output,
                                                          dialog: dialog, tokenPIN: tokenPIN)
                        } catch {
                            handleTokenFailure(error, process: process, readWrite: readWrite)
                        }
                    }
                } else if case .error(.credentials, _, _, _) = event, phase == .unlocking,
                   exchange?.reuse == true, retryWithDefaultKeyfiles != nil {
                    cacheMiss = true
                } else if case .mounted = event, volume == nil {
                    if (phase == .unlocking || phase == .attaching), closeTokenSessionsOnMount,
                       profileOptions?.closeTokenSessions ?? preferences.closeTokenSessionsAfterMount {
                        tokenSessions?.expireSessionsAfterMount()
                    }
                    receive(event, source: source, readWrite: readWrite)
                    if let exchange {
                        if phase == .mounted {
                            do { try preferences.acceptMountedPassword(exchange) }
                            catch { showError("The volume mounted, but CrabCrypt couldn’t cache its password.", detail: error.localizedDescription) }
                        } else {
                            try? exchange.parent.close()
                        }
                    }
                } else {
                    receive(event, source: source, readWrite: readWrite, cachedOuterCredential: exchange?.reuse == true)
                }
            } catch {
                retryWithDefaultKeyfiles = nil
                showError("CrabCrypt couldn’t read the mount status.", detail: error.localizedDescription)
                if process.isRunning { process.terminate() }
            }
        }
        let diagnostic = await diagnostics
        let exitStatus = await workerExit.value
        if cacheMiss, phase == .unlocking, message == nil, let exchange, let retry = retryWithDefaultKeyfiles {
            retryWithDefaultKeyfiles = nil
            if retry(exchange) { return }
        }
        retryWithDefaultKeyfiles = nil
        countHeaderFailures = false
        onMounted = nil
        if phase == .cancelling { completeMountCommand(terminalEjectError ? .cancelFailed : .cancelled) }
        else if !mountCredentialError { completeMountCommand(.failed) }
        if !terminalEjectError && (phase == .cancelling || (volume != nil && exitStatus == 0)) {
            clearError()
        } else if message == nil && (volume == nil || exitStatus != 0) {
            showError("The mount helper stopped unexpectedly.",
                      detail: diagnostic.isEmpty ? exitStatus.map { "Exit status \($0)" } : diagnostic)
        }
        if hiddenProtectionTriggered, let volume {
            ejectWarning = HiddenProtection.warning(source: volume.source ?? source)
        }
        volume = nil
        publicDiskDetached = false
        sourceDisconnected = false
        interactiveEject = nil
        importReport = nil
        finderRequest = nil
        worker = nil
        eventSocket = nil
        tokenPINDialog = nil
        phase = .idle
        finishQuit(!terminalEjectError)
    }

    private func forwardTokenKeyfile(_ selection: TokenKeyfileSelection, helper: URL, sessions: MountTokenSessions,
                                     to output: FileHandle, dialog: VolumeKeyfiles.MountPINDialog,
                                     tokenPIN: VolumeKeyfiles.MountPIN) async throws {
        let keyfile = try await requestTokenKeyfile(selection, helper: helper, sessions: sessions, dialog: dialog, tokenPIN: tokenPIN)
        if phase == .unlocking { try await Task.detached { try keyfile.sendKeyfile(to: output) }.value }
    }

    private func requestTokenKeyfile(_ selection: TokenKeyfileSelection, helper: URL, sessions: MountTokenSessions,
                                     dialog: VolumeKeyfiles.MountPINDialog,
                                     tokenPIN: VolumeKeyfiles.MountPIN) async throws -> MountTokenFrame.Keyfile {
        let broker = try sessions.reserveBroker(for: selection, helper: helper, dialog: dialog)
        cancelTokenRequest = { sessions.discardBroker(broker) }
        defer {
            cancelTokenRequest = nil
            sessions.releaseBroker(broker)
        }
        do {
            return try await broker.readKeyfile(selection, dialog: dialog, tokenPIN: tokenPIN)
        } catch {
            sessions.discardBroker(broker)
            throw error
        }
    }

    private func handleTokenFailure(_ error: Error, process: Process, readWrite: Bool) {
        guard phase == .unlocking else { return }
        if (error as? CocoaError)?.code == .userCancelled || (error is CancellationError && process.isRunning) {
            tokenPINCancelled = true
            unmount()
        } else if !(error is CancellationError) {
            let diagnostic = error.localizedDescription
            showError(WorkerError.token.message(diagnostic, readWrite: readWrite), detail: diagnostic)
            retryWithDefaultKeyfiles = nil
            if process.isRunning { process.terminate() }
        }
    }

    private func finishQuit(_ canQuit: Bool) {
        let reply = quitReply
        quitReply = nil
        preparingRelease = false
        reply?(canQuit)
    }
}
