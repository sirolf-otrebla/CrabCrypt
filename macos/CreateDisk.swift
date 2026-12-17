import Foundation
import SwiftUI

enum CreationTarget: Equatable {
    case disk(ExternalDiskChoice), file(URL), replacement(URL, identity: String)

    static let minimumContainerBytes: UInt64 = 292 << 10
    static let minimumOuterVolumeBytes: UInt64 = 340 << 10
    static let maximumContainerBytes: UInt64 = 1 << 50

    static func container(atPath path: String) throws -> Self {
        try container(at: containerURL(atPath: path))
    }

    static func containerURL(atPath path: String) throws -> URL {
        let expanded = path.hasPrefix("~") ? (path as NSString).expandingTildeInPath : path
        guard expanded.hasPrefix("/"), !path.hasSuffix("/"), !path.utf8.contains(0) else {
            throw CreationError.invalidPath
        }
        return URL(fileURLWithFileSystemRepresentation: expanded, isDirectory: false, relativeTo: nil)
    }

    static func container(at url: URL) throws -> Self {
        var info = stat()
        if lstat(url.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) != S_IFLNK || stat(url.path, &info) == 0,
                  (info.st_mode & S_IFMT) == S_IFREG else { throw CreationError.notRegularFile }
            return .replacement(url, identity: "\(UInt64(bitPattern: Int64(info.st_dev))):\(info.st_ino)")
        }
        if errno == ENOENT { return .file(url) }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }

    var erasesExistingData: Bool {
        if case .file = self { return false }
        return true
    }

    var url: URL {
        switch self {
        case .disk(let disk): disk.deviceURL
        case .file(let url), .replacement(let url, _): url
        }
    }

    var availableContainerBytes: UInt64? {
        let currentSize: UInt64
        let capacityPath: String
        switch self {
        case .disk:
            return nil
        case .file(let url):
            currentSize = 0
            capacityPath = url.deletingLastPathComponent().path
        case .replacement(let url, _):
            var info = stat()
            guard stat(url.path, &info) == 0 else { return nil }
            currentSize = UInt64(info.st_size)
            capacityPath = url.path
        }
        var space = statvfs()
        guard statvfs(capacityPath, &space) == 0 else { return nil }
        let limit = Self.maximumContainerBytes
        let blockSize = UInt64(space.f_frsize)
        let free = min(UInt64(space.f_bavail), limit / blockSize) * blockSize
        return min(free + min(currentSize, limit), limit) / 512 * 512
    }
}

struct CreationOptions {
    var cipher = "AES"
    var prf = "sha512"
    var pim = ""
    var keyfiles: [KeyfileReference] = []
    var filesystem = "exfat"
    var volumeName = ""
    var clusterSize = 0
    var quick = false
    var largeFiles = false

    func resolvedFilesystem(size: UInt64?) -> String {
        guard filesystem == "auto", let size else { return filesystem }
        let headers: UInt64 = 256 << 10
        if largeFiles && size > headers + (4 << 30) { return "hfs+" }
        return size <= headers + UInt64(UInt32.max) * 512 ? "fat" : "hfs+"
    }

    var clusterPowers: ClosedRange<Int>? {
        switch filesystem {
        case "fat": 9...16
        case "exfat": 9...25
        default: nil
        }
    }

    static let ciphers = [
        "AES", "Serpent", "Twofish", "Camellia", "Kuznyechik", "AES-Twofish", "AES-Twofish-Serpent",
        "Camellia-Kuznyechik", "Camellia-Serpent", "Kuznyechik-AES", "Kuznyechik-Serpent-Camellia",
        "Kuznyechik-Twofish", "Serpent-AES", "Serpent-Twofish-AES", "Twofish-Serpent"
    ]
}

struct CreationFilesystemPicker: View {
    @Binding var selection: String
    var includeAutomatic = true
    var includeUnformatted = true

    var body: some View {
        Picker("Filesystem", selection: $selection) {
            if includeAutomatic { Text("Automatic (FAT or Mac OS Extended)").tag("auto") }
            Text("FAT").tag("fat")
            Text("exFAT").tag("exfat")
            Text("Mac OS Extended (HFS+)").tag("hfs+")
            Text("APFS").tag("apfs")
            if includeUnformatted { Text("No filesystem").tag("none") }
        }.labelsHidden()
    }
}

struct KeyDerivationOptions: View {
    var body: some View {
        ForEach(VolumeKeyDerivation.allCases, id: \.self) { algorithm in
            Text(algorithm.label).tag(algorithm.rawValue)
        }
    }
}

struct KeyfilePicker: View {
    @Binding var keyfiles: [KeyfileReference]

    @ObservedObject private var preferences = MountPreferences.shared
    @State private var choosingToken = false
    @State private var choosingEMV = false

    var body: some View {
        HStack {
            Menu("Add…") {
                Button("Choose Files or Folders…") {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = true
                    panel.allowsMultipleSelection = true
                    panel.prompt = String(localized: "Add Keyfiles")
                    if panel.runModal() == .OK { keyfiles += panel.urls.map(KeyfileReference.local) }
                }
                Button("Choose Token Keyfile…") { choosingToken = true }
                if preferences.emvKeyfilesEnabled {
                    Button("Choose EMV Card…") { choosingEMV = true }
                }
            }.fixedSize().accessibilityLabel("Add keyfiles")
            if !keyfiles.isEmpty {
                Menu {
                    ForEach(keyfiles.indices, id: \.self) { index in
                        Button("Remove \(keyfiles[index].name)") { keyfiles.remove(at: index) }
                    }
                    Divider()
                    Button("Clear All") { keyfiles = [] }
                } label: {
                    Text(keyfiles.count == 1 ? keyfiles[0].name : String(localized: "\(keyfiles.count) selected"))
                        .lineLimit(1).truncationMode(.middle)
                }.help(keyfiles.map(\.argument).joined(separator: "\n"))
            }
        }
        .sheet(isPresented: $choosingToken) {
            TokenKeyfilePicker { selection in
                keyfiles.append(.token(selection))
            }
        }
        .sheet(isPresented: $choosingEMV) {
            EMVKeyfilePicker { keyfile in
                keyfiles.append(.emv(keyfile))
            }
        }
        .onChange(of: preferences.emvKeyfilesEnabled) { _, enabled in
            if !enabled { choosingEMV = false }
        }
        .keyfileDropDestination(for: $keyfiles)
    }
}

extension View {
    func keyfileDropDestination(for keyfiles: Binding<[KeyfileReference]>, isEnabled: Bool = true) -> some View {
        modifier(KeyfileDropTarget(keyfiles: keyfiles, acceptsDrops: isEnabled))
    }
}

private struct KeyfileDropTarget: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled
    @Binding var keyfiles: [KeyfileReference]
    let acceptsDrops: Bool

    @ViewBuilder
    func body(content: Content) -> some View {
        if isEnabled && acceptsDrops {
            content.contentShape(Rectangle())
                .dropDestination(for: URL.self) { urls, _ in
                    let items = DroppedVolumeFiles.keyfiles(urls)
                    guard !items.isEmpty else { return false }
                    keyfiles += items.map(KeyfileReference.local)
                    return true
                }
        } else {
            content
        }
    }
}

@MainActor
final class NewContainerDestination: NSObject, NSOpenSavePanelDelegate {
    static func choose(title: String = String(localized: "Choose a new container file"),
                       suggestedName: String = String(localized: "Encrypted volume.hc")) -> URL? {
        let panel = NSSavePanel()
        let delegate = NewContainerDestination()
        panel.delegate = delegate
        panel.title = title
        panel.nameFieldStringValue = suggestedName
        panel.prompt = String(localized: "Choose")
        return withExtendedLifetime(delegate) { panel.runModal() == .OK ? panel.url : nil }
    }

    func panel(_ sender: Any, userEnteredFilename filename: String, confirmed: Bool) -> String? {
        if confirmed, let panel = sender as? NSSavePanel, let directory = panel.directoryURL,
           Self.exists(directory.appendingPathComponent(filename)) {
            panel.message = String(localized: "A file with this name already exists. Choose a new name.")
            return nil
        }
        return filename
    }

    func panel(_ sender: Any, validate url: URL) throws {
        if Self.exists(url) { throw CreationError.fileExists }
    }

    static func exists(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0
    }
}

private enum CreationError: LocalizedError {
    case missingHelper, fileExists, invalidPath, invalidSize, notRegularFile, fileChanged, missingDestination
    var errorDescription: String? {
        switch self {
        case .missingHelper: String(localized: "The CrabCrypt app is missing its volume creation helper.")
        case .fileExists: String(localized: "A file with this name already exists. Choose a new name.")
        case .invalidPath: String(localized: "Enter the full path, including the container filename.")
        case .invalidSize: String(localized: "Enter a valid container size.")
        case .notRegularFile: String(localized: "Choose a regular file. To encrypt a drive or partition, choose Create Encrypted Disk.")
        case .fileChanged: String(localized: "The selected container file changed. Choose it again.")
        case .missingDestination: String(localized: "macOS couldn’t select a container destination.")
        }
    }
}

struct ContainerDestinationView: View {
    @Binding var path: String
    @Binding var rememberRecentVolumes: Bool
    let onCancel: () -> Void
    let onContinue: (CreationTarget) -> Void
    @State private var error: String?
    @FocusState private var editingPath: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Save encrypted container")
                .font(.headline)
            HStack {
                TextField("Container path", text: $path, prompt: Text("~/Documents/Encrypted volume.hc"))
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Container path")
                    .focused($editingPath)
                ContainerBrowseButton(browse: browse).fixedSize()
            }
            Toggle("Remember recent volumes", isOn: $rememberRecentVolumes)
            if let error {
                Label(error, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel).keyboardShortcut(.cancelAction)
                Button("Continue", action: continueCreation)
                    .keyboardShortcut(.defaultAction)
                    .disabled(path.isEmpty)
            }
        }
        .onAppear { editingPath = true }
        .onChange(of: path) { _, _ in error = nil }
        .onChange(of: error) { _, message in
            guard let message else { return }
            NSAccessibility.post(element: NSApplication.shared, notification: .announcementRequested,
                                 userInfo: [.announcement: message, .priority: NSAccessibilityPriorityLevel.medium.rawValue])
        }
    }

    private func browse(in window: NSWindow) {
        let panel = Self.browsePanel(for: path, remembersRecentVolumes: rememberRecentVolumes)
        panel.beginSheetModal(for: window) { response in
            do {
                if let selected = try Self.pathFromPanel(response, selectedURL: panel.url) {
                    path = selected
                    error = nil
                }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    static func browsePanel(for path: String, remembersRecentVolumes: Bool) -> NSSavePanel {
        let panel = NSSavePanel()
        panel.title = String(localized: "Choose a container destination")
        let destination = try? CreationTarget.containerURL(atPath: path)
        panel.directoryURL = NSSavePanel.volumePickerDirectory(destination?.deletingLastPathComponent(),
                                                               remembersRecentVolumes: remembersRecentVolumes)
        panel.nameFieldStringValue = destination?.lastPathComponent ?? String(localized: "Encrypted volume.hc")
        panel.prompt = String(localized: "Choose")
        return panel
    }

    static func pathFromPanel(_ response: NSApplication.ModalResponse, selectedURL: @autoclosure () -> URL?) throws -> String? {
        if response == .cancel { return nil }
        guard response == .OK, let selectedURL = selectedURL() else { throw CreationError.missingDestination }
        return selectedURL.path
    }

    private func continueCreation() {
        do {
            onContinue(try .container(atPath: path))
        } catch {
            self.error = error.localizedDescription
            editingPath = true
        }
    }
}

struct ContainerBrowseButton: NSViewRepresentable {
    let browse: (NSWindow) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(browse: browse) }

    func makeNSView(context: Context) -> NSButton {
        NSButton(title: String(localized: "Browse…"), target: context.coordinator,
                 action: #selector(Coordinator.chooseContainerDestination(_:)))
    }

    func updateNSView(_ button: NSButton, context: Context) { context.coordinator.browse = browse }

    @MainActor
    final class Coordinator: NSObject {
        var browse: (NSWindow) -> Void

        init(browse: @escaping (NSWindow) -> Void) { self.browse = browse }

        @objc func chooseContainerDestination(_ sender: NSButton) {
            if let window = sender.window { browse(window) }
        }
    }
}

struct CreationProgress {
    enum Stage: String, Decodable {
        case preparing, writingData = "writing_data", flushingData = "flushing_data", writingHeaders = "writing_headers", finished

        var title: LocalizedStringKey {
            switch self {
            case .preparing: "Preparing volume…"
            case .writingData: "Writing volume data…"
            case .flushingData: "Flushing volume data…"
            case .writingHeaders: "Writing volume headers…"
            case .finished: "Finishing…"
            }
        }
    }

    let stage: Stage
    let written: UInt64
    let total: UInt64
    let elapsed: Duration
    let quick: Bool

    var fraction: Double? { total == 0 ? nil : Double(written) / Double(total) }

    var bytesPerSecond: Double? {
        guard !quick && stage == .writingData && written > 0 && written < total && elapsed > .zero else { return nil }
        return Double(written) / (elapsed / .seconds(1))
    }

    var timeRemaining: Duration? {
        guard let bytesPerSecond else { return nil }
        return .seconds(Double(total - written) / bytesPerSecond)
    }
}

struct CreationEvent: Decodable {
    enum Kind: String, Decodable { case progress, created, cancelled }
    let event: Kind
    let stage: CreationProgress.Stage?
    let written: UInt64?
    let total: UInt64?
    let diskChanged: Bool?
    let flushError: String?
    let cleanupError: String?
}

@MainActor
final class DiskCreationSession: ObservableObject {
    enum DestinationStep: Equatable {
        case chooseKind
        case container
    }

    enum Phase: Equatable {
        case ready, creating, cancelling, created, cancelled(diskChanged: Bool, cleanupError: String? = nil), failed

        var isWorking: Bool { self == .creating || self == .cancelling }
    }

    @Published private(set) var destinationStep: DestinationStep?
    @Published var containerPath = ""
    @Published private(set) var target: CreationTarget?
    @Published private(set) var phase = Phase.ready
    @Published private(set) var progress: CreationProgress?
    @Published private(set) var failure: String?
    private(set) var containerDraft = CreationDraft()
    private var worker: Process?
    private(set) var openedFromWizard = false

    var canCancel: Bool {
        guard phase == .creating, progress?.stage != .finished else { return false }
        if target?.erasesExistingData == true { return progress?.stage != .writingHeaders }
        return true
    }

    func startVolumeWizard() {
        openedFromWizard = true
        destinationStep = .chooseKind
    }

    func chooseContainerDestination() {
        containerPath = ""
        destinationStep = .container
    }

    func cancelContainerDestination() {
        containerPath = ""
        containerDraft = CreationDraft()
        destinationStep = openedFromWizard ? .chooseKind : nil
    }

    func returnToDestinationPicker(keeping draft: CreationDraft) {
        guard !phase.isWorking else { return }
        let returnToWizard = openedFromWizard
        let destination: URL? = switch target {
        case .file(let url), .replacement(let url, _): url
        default: nil
        }
        select(nil)
        if let destination {
            openedFromWizard = returnToWizard
            containerPath = destination.path
            containerDraft = draft
            destinationStep = .container
        } else if returnToWizard { startVolumeWizard() }
    }

    func cancel() {
        guard canCancel, let worker, worker.isRunning else { return }
        if kill(worker.processIdentifier, SIGINT) == 0 { phase = .cancelling }
    }

    func select(_ newTarget: CreationTarget?) {
        guard !phase.isWorking else { return }
        destinationStep = nil
        if newTarget == nil {
            containerPath = ""
            containerDraft = CreationDraft()
            openedFromWizard = false
        }
        progress = nil
        failure = nil
        phase = .ready
        target = newTarget
    }

    func create(helper: URL?, password: String, options: CreationOptions = .init(), size: UInt64? = nil,
                entropy: CreationEntropy? = nil,
                currentID: (String) -> UInt64? = ExternalDiskInventory.registryID,
                tokenPIN: VolumeKeyfiles.PIN = VolumeKeyfiles.promptPIN) {
        guard !phase.isWorking, phase != .created, let target else { return }
        do {
            guard let helper else { throw CreationError.missingHelper }
            var arguments: [String]
            switch target {
            case .disk(let disk):
                let device = try disk.validatedDeviceURL(currentID: currentID)
                arguments = ["create", device.path, "--device-id", String(disk.id), "--erase"]
            case .file(let url):
                guard !NewContainerDestination.exists(url) else { throw CreationError.fileExists }
                guard let size else { throw CreationError.invalidSize }
                arguments = ["create", url.path, "--size", String(size)]
            case .replacement(let url, let identity):
                guard try CreationTarget.container(at: url) == target else { throw CreationError.fileChanged }
                guard let size else { throw CreationError.invalidSize }
                arguments = ["create", url.path, "--size", String(size), "--replace-file-id", identity]
            }
            arguments += ["--password-stdin", "--app-events"]
            let filesystem: String
            switch target {
            case .disk(let disk): filesystem = options.resolvedFilesystem(size: disk.size)
            case .file, .replacement: filesystem = options.resolvedFilesystem(size: size)
            }
            if filesystem != "exfat" { arguments += ["--filesystem", filesystem] }
            if filesystem != "none", !options.volumeName.isEmpty { arguments.append("--volume-name=\(options.volumeName)") }
            if options.quick { arguments.append("--quick") }
            if options.clusterSize != 0 { arguments += ["--cluster-size", String(options.clusterSize)] }
            if options.cipher != "AES" { arguments += ["--cipher", options.cipher] }
            if options.prf != "sha512" { arguments += ["--prf", options.prf] }
            if !options.pim.isEmpty { arguments.append("--pim-stdin") }
            for file in options.keyfiles { arguments += ["--keyfile", file.argument] }
            let provider: [String]
            var bytes: Data
            (provider, bytes) = try VolumeKeyfiles.authorization(for: options.keyfiles, pin: tokenPIN)
            defer { bytes.resetBytes(in: bytes.indices) }
            arguments += provider
            if let contribution = try entropy?.prepareSubmission() {
                arguments += contribution.arguments
                contribution.append(to: &bytes)
            }
            let process = Process()
            let input = Pipe(), output = Pipe(), errors = Pipe()
            process.executableURL = helper
            process.arguments = try WorkerArguments.preservingTokenLabels(MountPreferences.shared.workerArguments(arguments))
            process.standardInput = input
            process.standardOutput = output
            process.standardError = errors
            guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            let exited = try WorkerExitStatus.launch(process)
            worker = process
            let started = ContinuousClock.now
            progress = nil
            failure = nil
            phase = .creating
            if !options.pim.isEmpty { bytes.append(contentsOf: options.pim.utf8); bytes.append(0x0A) }
            bytes.append(contentsOf: password.utf8)
            do {
                try input.fileHandleForWriting.write(contentsOf: bytes)
            } catch {
                failure = "CrabCrypt couldn’t send the volume password to its helper."
            }
            try? input.fileHandleForWriting.close()
            Task {
                await monitor(started: started, quick: options.quick, exited: exited, output: output, errors: errors)
                if phase == .created { entropy?.reset() }
            }
        } catch {
            failure = error.localizedDescription
            phase = .failed
        }
    }

    private func monitor(started: ContinuousClock.Instant, quick: Bool, exited: AsyncStream<Int32>, output: Pipe, errors: Pipe) async {
        async let diagnostics = Task.detached {
            String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }.value
        var created = false
        var cancellation: CreationEvent?
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        for await line in output.fileHandleForReading.workerLines {
            guard let event = try? decoder.decode(CreationEvent.self, from: Data(line.utf8)) else { continue }
            switch event.event {
            case .progress:
                if let stage = event.stage, let written = event.written, let total = event.total {
                    progress = CreationProgress(stage: stage, written: written, total: total,
                                                elapsed: started.duration(to: .now), quick: quick)
                }
            case .created: created = true
            case .cancelled: cancellation = event
            }
        }
        let diagnostic = await diagnostics
        var statuses = exited.makeAsyncIterator()
        let status = await statuses.next()
        var cancelledDiskChanged = cancellation?.diskChanged
        // The worker installs its SIGINT handler before touching the destination.
        if cancelledDiskChanged == nil, phase == .cancelling, status == SIGINT, worker?.terminationReason == .uncaughtSignal {
            cancelledDiskChanged = false
        }
        worker = nil
        if status == 0 && created {
            failure = nil
            phase = .created
        } else if status != 0, let cancelledDiskChanged {
            failure = cancellation?.flushError.map { "CrabCrypt couldn’t flush pending writes to storage. \($0)" }
            phase = .cancelled(diskChanged: cancelledDiskChanged, cleanupError: cancellation?.cleanupError)
        } else {
            failure = diagnostic.isEmpty
                ? failure ?? "CrabCrypt couldn’t confirm that the encrypted volume was created. Check the selected destination before trying again."
                : diagnostic
            phase = .failed
        }
    }
}

struct CreationDraft {
    var options = CreationOptions(filesystem: "auto")
    var sizeText = ""
    var sizeUnit = SizeUnit.mib
    var creatingOuterVolume = false

    enum SizeUnit: String, CaseIterable {
        case kib = "KiB", mib = "MiB", gib = "GiB", tib = "TiB"

        func bytes(_ text: String) -> UInt64? {
            guard let amount = UInt64(text) else { return nil }
            let scale: UInt64 = switch self { case .kib: 1 << 10; case .mib: 1 << 20; case .gib: 1 << 30; case .tib: 1 << 40 }
            let (bytes, overflow) = amount.multipliedReportingOverflow(by: scale)
            return overflow || bytes == 0 ? nil : bytes
        }
    }
}

struct CreateDiskView: View {
    let target: CreationTarget
    @ObservedObject var session: DiskCreationSession
    var openHiddenCreation: ((CreationTarget) -> Void)?
    let onDone: () -> Void
    let openOuterVolume: (CreationOptions, String) -> Void
    let onOpen: (CreationOptions) -> Void

    @State private var password = ""
    @State private var confirmation = ""
    @State private var showCredentials = false
    @State private var draft: CreationDraft
    @StateObject private var entropy = CreationEntropy()
    @State private var showOptions = false
    @State private var availableContainerBytes: UInt64?
    @State private var useMaximumSize = false
    @State private var confirmingErase = false
    @State private var confirmingCancel = false
    @State private var outerPassword: String?

    init(target: CreationTarget, session: DiskCreationSession, openHiddenCreation: ((CreationTarget) -> Void)? = nil,
         onDone: @escaping () -> Void, openOuterVolume: @escaping (CreationOptions, String) -> Void,
         onOpen: @escaping (CreationOptions) -> Void) {
        self.target = target
        self.session = session
        self.openHiddenCreation = openHiddenCreation
        self.onDone = onDone
        self.openOuterVolume = openOuterVolume
        self.onOpen = onOpen
        _draft = State(initialValue: session.containerDraft)
    }

    private static let skipAvailableSpaceCheck = CommandLine.arguments.dropFirst().prefix(while: { $0 != "--" })
        .contains("--no-size-check")

    private var disk: ExternalDiskChoice? {
        if case .disk(let selected) = target { return selected }
        return nil
    }

    private var requestedContainerSize: UInt64? {
        useMaximumSize ? availableContainerBytes : draft.sizeUnit.bytes(draft.sizeText)
    }

    private var options: CreationOptions { draft.options }

    private var canChooseLargeFiles: Bool {
        guard options.filesystem == "auto", let size = disk?.size ?? requestedContainerSize else { return false }
        let headers: UInt64 = 256 << 10
        return size > headers + (4 << 30) && size <= headers + UInt64(UInt32.max) * 512
    }

    private var selectedFilesystem: String {
        options.resolvedFilesystem(size: disk?.size ?? requestedContainerSize)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(heading).font(.title2.weight(.semibold))
            VStack(alignment: .leading, spacing: 3) {
                if let disk {
                    Label(disk.name, systemImage: disk.isPartition ? "square.split.2x1" : "externaldrive").font(.headline)
                    Text(disk.detail).foregroundStyle(.secondary)
                } else {
                    Label(target.url.lastPathComponent, systemImage: "doc").font(.headline)
                }
                Text(target.url.path).font(.caption.monospaced()).textSelection(.enabled)
            }
            switch session.phase {
            case .ready, .failed, .cancelled:
                Divider()
                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                    if disk == nil {
                        GridRow {
                            Text("Container size")
                            HStack {
                                TextField("Whole number", text: $draft.sizeText).accessibilityLabel("Container size")
                                Picker("Size unit", selection: $draft.sizeUnit) {
                                    ForEach(CreationDraft.SizeUnit.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                                }.labelsHidden().fixedSize()
                            }.disabled(useMaximumSize)
                        }
                        if let available = availableContainerBytes {
                            GridRow {
                                Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                                HStack {
                                    Toggle("Use Maximum", isOn: $useMaximumSize)
                                        .disabled(available < CreationTarget.minimumContainerBytes)
                                    Text("\(available.formatted()) bytes available").foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    GridRow {
                        Text("Filesystem")
                        CreationFilesystemPicker(selection: Binding(
                            get: { options.filesystem },
                            set: { draft.options.filesystem = $0; draft.options.clusterSize = 0 }
                        ), includeUnformatted: !draft.creatingOuterVolume)
                    }
                    if selectedFilesystem != "none" {
                        GridRow {
                            Text("Volume name")
                            TextField("CrabCrypt", text: $draft.options.volumeName).accessibilityLabel("Volume name")
                        }
                    }
                    GridRow {
                        Text("Volume type")
                        Toggle("Create a hidden volume inside this volume", isOn: Binding(
                            get: { draft.creatingOuterVolume }, set: { setHiddenVolumeCreation($0) }
                        ))
                    }
                    if canChooseLargeFiles {
                        GridRow { Text(""); Toggle("Store files of 4 GiB or larger", isOn: $draft.options.largeFiles) }
                    }
                    if selectedFilesystem == "fat" {
                        GridRow { Text(""); Text("FAT stores files smaller than 4 GiB.").font(.caption).foregroundStyle(.secondary) }
                    }
                    GridRow {
                        Text("Volume password")
                        CredentialField(options.keyfiles.isEmpty ? String(localized: "New password") : String(localized: "Optional with keyfiles"),
                                        text: $password, isVisible: showCredentials)
                            .accessibilityLabel("Volume password")
                    }
                    GridRow {
                        Text("Confirm password")
                        CredentialField(String(localized: "Repeat password"), text: $confirmation, isVisible: showCredentials)
                            .accessibilityLabel("Confirm password")
                    }
                    GridRow {
                        Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                        Toggle("Show password and PIM", isOn: $showCredentials)
                    }
                }.textFieldStyle(.roundedBorder)
                DisclosureGroup("Format and encryption options", isExpanded: $showOptions) {
                    Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                        if let powers = options.clusterPowers {
                            GridRow {
                                Text("Cluster size")
                                Picker("Cluster size", selection: $draft.options.clusterSize) {
                                    Text("Automatic").tag(0)
                                    ForEach(powers, id: \.self) { power in
                                        let bytes = 1 << power
                                        Text(bytes < 1024 ? "512 bytes" : bytes < 1 << 20 ? "\(bytes / 1024) KiB" : "\(bytes >> 20) MiB").tag(bytes)
                                    }
                                }.labelsHidden()
                            }
                        }
                        if !draft.creatingOuterVolume {
                            GridRow { Text("Formatting"); Toggle("Quick format", isOn: $draft.options.quick) }
                        }
                        if options.quick {
                            GridRow {
                                Text("")
                                Text(disk == nil
                                     ? String(localized: "Unused space can reveal how much of the container has been written. Use full format for a hidden volume host.")
                                     : String(localized: "Unused space can retain recoverable data from this disk. Use full format for a hidden volume host."))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        GridRow {
                            Text("Cipher")
                            Picker("Cipher", selection: $draft.options.cipher) {
                                ForEach(CreationOptions.ciphers, id: \.self) { Text($0).tag($0) }
                            }.labelsHidden()
                        }
                        GridRow {
                            Text("Key derivation")
                            Picker("Key derivation", selection: $draft.options.prf) { KeyDerivationOptions() }.labelsHidden()
                        }
                        GridRow {
                            Text("Custom PIM")
                            CredentialField(String(localized: "Leave blank for default"), text: $draft.options.pim, isVisible: showCredentials)
                                .accessibilityLabel("Custom PIM")
                        }
                        GridRow {
                            Text("Keyfiles").keyfileDropDestination(for: $draft.options.keyfiles)
                            KeyfilePicker(keyfiles: $draft.options.keyfiles)
                        }
                    }
                    .textFieldStyle(.roundedBorder)
                    .padding(.top, 8)
                }
                CreationEntropyControl(pool: entropy, defaultPRF: options.prf)
                if let problem = formProblem {
                    Text(problem).foregroundStyle(.red).font(.callout)
                }
                if let failure = session.failure {
                    Label(failure, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red).textSelection(.enabled)
                }
                if case .cancelled(let changed, let cleanupError) = session.phase {
                    if !target.erasesExistingData {
                        Text(cleanupError == nil ? "Creation cancelled. No container was saved."
                             : "Creation cancelled. CrabCrypt couldn’t confirm removal of the unfinished container.")
                    } else if changed {
                        Label("Creation cancelled after CrabCrypt wrote to the destination. Previously stored data may be unrecoverable.",
                              systemImage: "exclamationmark.triangle")
                    } else {
                        Text("Creation cancelled before CrabCrypt wrote to the destination.")
                    }
                    if let cleanupError {
                        Label(cleanupError, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red).textSelection(.enabled)
                    }
                }
                HStack {
                    Button("Back") { session.returnToDestinationPicker(keeping: draft) }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(target.erasesExistingData ? "Review Erase…" : "Create Container") {
                        if target.erasesExistingData { confirmingErase = true } else { create() }
                    }.keyboardShortcut(.defaultAction).disabled(!canCreate)
                }
            case .creating, .cancelling:
                if session.phase == .cancelling {
                    ProgressView("Cancelling creation…").controlSize(.small)
                } else if let progress = session.progress, let fraction = progress.fraction {
                    ProgressView(value: fraction) {
                        Text(progress.stage.title)
                    } currentValueLabel: { Text(fraction, format: .percent) }
                    if let speed = progress.bytesPerSecond, let remaining = progress.timeRemaining {
                        let time = remaining.formatted(.units(allowed: [.hours, .minutes, .seconds], width: .abbreviated, maximumUnitCount: 2))
                        Text("Average \(speed / 1_000_000, format: .number.precision(.significantDigits(1...3))) MB/s · \(time) remaining")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                } else {
                    ProgressView(session.progress?.stage.title ?? CreationProgress.Stage.preparing.title).controlSize(.small)
                }
                if disk != nil { Text("Keep the disk connected until creation finishes.").foregroundStyle(.secondary) }
                Button("Cancel Creation…") { confirmingCancel = true }
                    .keyboardShortcut(.cancelAction)
                    .disabled(!session.canCancel)
                    .alert("Cancel volume creation?", isPresented: Binding(
                        get: { confirmingCancel && session.canCancel }, set: { confirmingCancel = $0 }
                    )) {
                        Button("Continue Creating", role: .cancel) {}.keyboardShortcut(.defaultAction)
                        Button("Cancel Creation", role: .destructive) { session.cancel() }
                    } message: {
                        Text(target.erasesExistingData ? "Cancelling cannot restore data already overwritten."
                             : "CrabCrypt will discard the unfinished container.")
                    }
            case .created:
                if outerPassword != nil {
                    Text("Open the outer volume to add the files you want visible with its credentials.")
                    HStack {
                        Button("Done", action: onDone)
                        Spacer()
                        Button("Open Outer Volume…", action: openCreatedOuterVolume).keyboardShortcut(.defaultAction)
                    }
                } else {
                    Text(options.filesystem == "none"
                         ? "The encrypted volume is ready for use as a raw device."
                         : "Unlock the new volume to add and edit files.")
                    HStack {
                        Button("Done", action: onDone)
                        Spacer()
                        if let openHiddenCreation, !options.quick, ["fat", "exfat", "hfs+", "apfs"].contains(selectedFilesystem) {
                            Button("Create Hidden Volume…") { openHiddenCreation(target) }
                        }
                        Button("Unlock Volume…") { onOpen(options) }.keyboardShortcut(.defaultAction)
                    }
                }
            }
        }
        .task(id: target.url) { availableContainerBytes = target.availableContainerBytes }
        .onChange(of: session.phase) { _, phase in
            switch phase {
            case .failed, .cancelled: outerPassword = nil
            default: break
            }
        }
        .alert("Erase \(disk?.name ?? target.url.lastPathComponent)?", isPresented: $confirmingErase) {
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Erase and Create", role: .destructive, action: create)
        } message: {
            if let disk {
                Text("\(disk.detail)\n\(disk.deviceURL.path)\n\n\(eraseImpact(disk)) This cannot be undone.")
            } else {
                Text("\(target.url.path)\n\nCreating this volume permanently erases the selected file’s contents, including through any hard links. This cannot be undone.")
            }
        }
    }

    private func setHiddenVolumeCreation(_ enabled: Bool) {
        draft.creatingOuterVolume = enabled
        if enabled {
            draft.options.quick = false
            if options.filesystem == "none" { draft.options.filesystem = "auto" }
        }
    }

    private func openCreatedOuterVolume() {
        guard let outerPassword else { return }
        self.outerPassword = nil
        openOuterVolume(options, outerPassword)
    }

    private func create() {
        confirmingCancel = false
        showCredentials = false
        outerPassword = draft.creatingOuterVolume ? password : nil
        session.create(helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"), password: password,
                       options: options, size: requestedContainerSize, entropy: entropy)
        password = ""
        confirmation = ""
    }

    private var formProblem: String? {
        if draft.creatingOuterVolume, let size = disk?.size ?? requestedContainerSize,
           size < CreationTarget.minimumOuterVolumeBytes {
            return String(localized: "The outer volume needs to be at least 340 KiB.")
        }
        if disk == nil && (useMaximumSize || !draft.sizeText.isEmpty) {
            guard let bytes = requestedContainerSize else { return String(localized: "Enter a whole number for the container size.") }
            if !(CreationTarget.minimumContainerBytes...CreationTarget.maximumContainerBytes).contains(bytes) {
                return String(localized: "Choose a size between 292 KiB and 1 PiB.")
            }
            if !Self.skipAvailableSpaceCheck, let available = availableContainerBytes, available > 0, bytes > available {
                return String(localized: "This size exceeds the space available for a container.")
            }
        }
        if !options.pim.isEmpty {
            guard let pim = UInt32(options.pim), pim <= 2_147_468 else { return String(localized: "Enter a PIM from 0 to 2,147,468.") }
            let minimum: UInt32 = options.prf == "argon2id" ? 12 : 485
            if !password.isEmpty && password.utf8.count < 20 && pim > 0 && pim < minimum {
                return String(localized: "With this password, use the default PIM or enter a PIM of at least \(minimum).")
            }
        }
        return Self.passwordProblem(password, confirmation)
    }

    private var canCreate: Bool {
        (disk != nil || useMaximumSize || !draft.sizeText.isEmpty) && formProblem == nil
            && (!password.isEmpty || !options.keyfiles.isEmpty)
            && password.utf8.elementsEqual(confirmation.utf8)
    }

    private var heading: LocalizedStringKey {
        switch session.phase {
        case .ready, .failed, .cancelled: disk == nil ? "Create an encrypted container" : "Create an encrypted disk"
        case .creating, .cancelling: "Creating encrypted volume"
        case .created: "Encrypted volume created"
        }
    }

    private func eraseImpact(_ disk: ExternalDiskChoice) -> String {
        disk.isPartition
            ? String(localized: "Creating this volume permanently erases every file on the selected partition.")
            : String(localized: "Creating this volume permanently erases every partition and file on the entire disk.")
    }

    static func passwordProblem(_ password: String, _ confirmation: String) -> String? {
        let limit = VolumePasswordLimit.bytes
        if password.utf8.count > limit { return String(localized: "Use a password of \(limit) UTF-8 bytes or fewer.") }
        if !confirmation.isEmpty && !password.utf8.elementsEqual(confirmation.utf8) {
            return String(localized: "The passwords don’t match.")
        }
        return nil
    }
}
