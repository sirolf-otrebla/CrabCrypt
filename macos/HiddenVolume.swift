import AppKit
import SwiftUI

struct HiddenCapacity: Decodable, Equatable {
    let minSize: UInt64
    let maxSize: UInt64
    let sectorSize: UInt64

    enum CodingKeys: String, CodingKey {
        case minSize = "min_size", maxSize = "max_size", sectorSize = "sector_size"
    }

    func shouldWarnAboutOuterSpace(for size: UInt64) -> Bool {
        Double(size) / Double(maxSize) > 0.85
    }
}

enum HiddenSizeUnit: String, CaseIterable {
    case bytes = "bytes", kib = "KiB", mib = "MiB", gib = "GiB"

    var multiplier: UInt64 {
        switch self {
        case .bytes: 1
        case .kib: 1 << 10
        case .mib: 1 << 20
        case .gib: 1 << 30
        }
    }
}

struct HiddenVolumeForm {
    var outer = HeaderCredentials()
    var hidden = HeaderCredentials(prf: "sha512")
    var confirmation = ""
    var size = ""
    var unit = HiddenSizeUnit.mib
    var cipher = "AES"
    var filesystem = "auto"
    var volumeName = ""

    func reservedSize(within capacity: HiddenCapacity) throws -> UInt64 {
        guard let quantity = UInt64(size) else { throw HeaderToolError("Enter a whole number for the hidden volume size.") }
        let (bytes, overflow) = quantity.multipliedReportingOverflow(by: unit.multiplier)
        guard !overflow, bytes >= capacity.minSize, bytes <= capacity.maxSize else {
            throw HeaderToolError("Choose a size from \(capacity.minSize.formatted()) to \(capacity.maxSize.formatted()) bytes.")
        }
        guard capacity.sectorSize > 0, bytes.isMultiple(of: capacity.sectorSize) else {
            throw HeaderToolError("Choose a size in multiples of \(capacity.sectorSize.formatted()) bytes.")
        }
        return bytes
    }

    func request(for target: HeaderTarget, capacity: HiddenCapacity? = nil,
                 entropy: CreationEntropy? = nil,
                 currentID: (String) -> UInt64? = ExternalDiskInventory.registryID,
                 tokenPIN: @escaping VolumeKeyfiles.PIN = VolumeKeyfiles.promptPIN) throws -> HeaderToolRequest {
        let (path, identity) = try target.checkedArguments(currentID: currentID)
        let outerSecret = try outer.secret()
        var secrets = [outerSecret]
        var arguments = ["hidden", capacity == nil ? "capacity" : "create", path, "--credentials-stdin"] + identity + outer.options()
        if let capacity {
            let bytes = try reservedSize(within: capacity)
            let secret = try hidden.secret()
            guard hidden.password.utf8.elementsEqual(confirmation.utf8) else {
                throw HeaderToolError("Enter the same hidden password in both fields.")
            }
            let samePassword = hidden.password.utf8.elementsEqual(outer.password.utf8)
            let knownPRFs = [outer.prf, hidden.prf].filter { !$0.isEmpty }
            let samePIM = secret.pim == outerSecret.pim || knownPRFs.contains { prf in
                let defaultPIM: UInt32 = prf == "argon2id" ? 12 : 485
                return (secret.pim == 0 ? defaultPIM : secret.pim) == (outerSecret.pim == 0 ? defaultPIM : outerSecret.pim)
            }
            if samePassword && samePIM && Set(hidden.keyfiles) == Set(outer.keyfiles) {
                throw HeaderToolError("Choose a different password, PIM, or keyfiles for the hidden volume.")
            }
            secrets.append(secret)
            arguments += ["--size", String(bytes), "--filesystem", filesystem, "--cipher", cipher, "--yes", "--app-events"]
            if filesystem != "none", !volumeName.isEmpty { arguments.append("--volume-name=\(volumeName)") }
            arguments += hidden.options(prefix: "hidden-")
        }
        let usedKeyfiles = outer.keyfiles + (capacity == nil ? [] : hidden.keyfiles)
        return HeaderToolRequest(arguments: arguments, input: try JSONEncoder().encode(secrets)) {
            var (options, prefix) = try VolumeKeyfiles.authorization(for: usedKeyfiles, pin: tokenPIN)
            if let contribution = try entropy?.prepareSubmission() {
                options += contribution.arguments
                contribution.append(to: &prefix)
            }
            return (options, prefix)
        }
    }
}

struct NewHiddenOuterVolume {
    let target: HeaderTarget
    let credentials: HeaderCredentials
}

@MainActor
final class HiddenVolumeSession: ObservableObject {
    let entropy: CreationEntropy

    init(entropy: CreationEntropy? = nil) {
        self.entropy = entropy ?? CreationEntropy()
    }
    enum Phase: Equatable {
        case choose, checking, configure(HiddenCapacity), writing, cancelling, created
    }

    private enum CreationResult {
        case created, cancelled(CreationEvent)
    }

    struct Review {
        let target: HeaderTarget
        let bytes: UInt64
        let warnAboutOuterSpace: Bool
        fileprivate let request: HeaderToolRequest

        var confirmationMessage: String {
            let replacement = "\(target.label)\n\nReserve \(bytes.formatted()) bytes for the hidden volume. This permanently replaces any hidden volume already present."
            if warnAboutOuterSpace {
                return replacement + "\n\nThis leaves little space for adding files to the outer volume. Choose a smaller hidden volume to leave more room."
            }
            return replacement
        }
    }

    @Published private(set) var phase = Phase.choose
    @Published private(set) var target: HeaderTarget?
    @Published var form = HiddenVolumeForm()
    @Published var showCredentials = false
    @Published private(set) var error: String?
    @Published private(set) var cancellation: String?
    @Published private(set) var progress: CreationProgress?
    @Published private var worker: Process?
    private var scanID: UUID?
    private var result: CreationResult?

    var isWriting: Bool { phase == .writing || phase == .cancelling }
    var canCancel: Bool {
        phase == .writing && progress?.stage != .writingHeaders && progress?.stage != .finished && worker != nil
    }

    func cancelCreation() {
        guard canCancel, let worker, worker.isRunning else { return }
        if kill(worker.processIdentifier, SIGINT) == 0 { phase = .cancelling }
    }

    func selectOuter(_ url: URL) {
        guard !isWriting else { return }
        do { reset(to: try HeaderTarget.container(at: url)) }
        catch { reset(); self.error = error.localizedDescription }
    }

    func selectOuter(_ disk: ExternalDiskChoice) {
        guard !isWriting else { return }
        reset(to: .disk(disk))
    }

    func prepareNewOuter(_ outer: NewHiddenOuterVolume, helper: URL?) -> Bool {
        guard target == nil || phase == .created else { return false }
        reset(to: outer.target)
        form.outer = outer.credentials
        check(helper: helper)
        return true
    }

    func selectOuter(_ recent: FavoriteSource) {
        do {
            switch try recent.resolve() {
            case .file(let url): selectOuter(url)
            case .disk(let disk): selectOuter(disk)
            }
        } catch FavoritesError.diskChanged {
            error = "Choose a connected disk from the disk picker."
        } catch {
            self.error = error.localizedDescription
        }
    }

    func reset(to target: HeaderTarget? = nil) {
        guard !isWriting else { return }
        entropy.reset()
        self.target = target
        scanID = nil
        phase = .choose
        form = HiddenVolumeForm()
        showCredentials = false
        error = nil
        cancellation = nil
        progress = nil
    }

    func back() {
        guard case .configure = phase else { return }
        showCredentials = false
        phase = .choose
        error = nil
    }

    func check(helper: URL?) {
        guard phase == .choose, let target else { return }
        do {
            guard let helper else { throw HeaderToolError("The volume helper is missing from the CrabCrypt app.") }
            let request = try form.request(for: target)
            let id = UUID()
            scanID = id
            showCredentials = false
            phase = .checking
            error = nil
            cancellation = nil
            Task {
                do {
                    let output = try await request.execute(with: helper)
                    guard scanID == id else { return }
                    let capacity = try JSONDecoder().decode(HiddenCapacity.self, from: output)
                    guard capacity.maxSize >= capacity.minSize, capacity.sectorSize > 0 else {
                        throw HeaderToolError("The outer filesystem needs at least \(capacity.minSize.formatted()) contiguous free bytes at its end.")
                    }
                    phase = .configure(capacity)
                } catch {
                    guard scanID == id else { return }
                    self.error = error.localizedDescription
                    phase = .choose
                }
                scanID = nil
            }
        } catch { self.error = error.localizedDescription }
    }

    func review() -> Review? {
        guard let target, case .configure(let capacity) = phase else { return nil }
        do {
            let request = try form.request(for: target, capacity: capacity, entropy: entropy)
            let bytes = try form.reservedSize(within: capacity)
            error = nil
            return Review(target: target, bytes: bytes, warnAboutOuterSpace: capacity.shouldWarnAboutOuterSpace(for: bytes),
                          request: request)
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }

    func create(_ review: Review, helper: URL?) {
        guard case .configure = phase, target == review.target else { return }
        guard let helper else { error = "The volume helper is missing from the CrabCrypt app."; return }
        showCredentials = false
        phase = .writing
        error = nil
        progress = nil
        result = nil
        form = HiddenVolumeForm()
        Task {
            let started = ContinuousClock.now
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            let observer = WorkerRequest.StreamObserver(launched: { self.worker = $0 }, receiveLine: { line in
                if let event = try? decoder.decode(CreationEvent.self, from: Data(line.utf8)) {
                    self.receiveCreationEvent(event, started: started)
                }
            })
            defer { worker = nil; result = nil }
            do {
                _ = try await review.request.execute(with: helper, observer: observer)
                guard case .created = result else {
                    throw HeaderToolError("CrabCrypt couldn’t confirm that the hidden volume was created.")
                }
                entropy.reset()
                phase = .created
            } catch {
                finishFailedCreation(error)
                phase = .choose
            }
        }
    }

    private func receiveCreationEvent(_ event: CreationEvent, started: ContinuousClock.Instant) {
        switch event.event {
        case .progress:
            if let stage = event.stage, let written = event.written, let total = event.total {
                progress = CreationProgress(stage: stage, written: written, total: total,
                                            elapsed: started.duration(to: .now), quick: true)
            }
        case .created: result = .created
        case .cancelled: result = .cancelled(event)
        }
    }

    private func finishFailedCreation(_ failure: Error) {
        if case .cancelled(let event) = result, let diskChanged = event.diskChanged {
            cancellation = diskChanged ? "Hidden volume creation cancelled. A previous hidden volume may have been overwritten."
                : "Hidden volume creation cancelled before writing."
            error = event.flushError.map { "CrabCrypt couldn’t flush pending writes to storage. \($0)" }
        } else if phase == .cancelling, let worker, !worker.isRunning,
                  worker.terminationReason == .uncaughtSignal, worker.terminationStatus == SIGINT {
            cancellation = "Hidden volume creation cancelled before writing."
        } else {
            error = failure.localizedDescription
        }
    }
}

struct HiddenVolumeView: View {
    @ObservedObject var session: HiddenVolumeSession
    @ObservedObject var history: VolumeHistory
    @State private var diskPicker = false
    @State private var review: HiddenVolumeSession.Review?
    @State private var confirmingCancel = false

    private var helper: URL? { Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    switch session.phase {
                    case .choose, .checking:
                        Text("Choose the outer volume").font(.title2.bold())
                        Text("Use a fully formatted FAT, exFAT, Mac OS Extended or APFS outer volume. Quick format can leave recognizable unused space. Add any files you want visible in the outer volume, then unmount it.")
                        HStack {
                            Button("Choose File…") {
                                let panel = NSOpenPanel()
                                panel.prompt = "Choose Outer Volume"
                                panel.directoryURL = NSOpenPanel.volumePickerDirectory(remembersRecentVolumes: history.enabled)
                                if panel.runModal() == .OK, let url = panel.url { session.selectOuter(url) }
                            }
                            Button("Choose Disk…") { diskPicker = true }
                            if !history.entries.isEmpty { RecentVolumesMenu(history: history, select: session.selectOuter) }
                        }
                        Toggle("Remember recent volumes", isOn: $history.enabled)
                        targetLabel
                        HeaderCredentialFields(title: "Outer volume", credentials: $session.form.outer,
                                               showCredentials: $session.showCredentials)
                    case .configure(let capacity):
                        Text("Set up the hidden volume").font(.title2.bold())
                        targetLabel
                        sizeFields(capacity)
                        Divider()
                        HeaderCredentialFields(title: "Hidden volume", credentials: $session.form.hidden,
                                               showCredentials: $session.showCredentials, confirmation: $session.form.confirmation,
                                               allowsAutomaticPRF: false)
                        Grid(alignment: .leading) {
                            GridRow {
                                Text("Filesystem")
                                CreationFilesystemPicker(selection: $session.form.filesystem)
                            }
                            if session.form.filesystem != "none" {
                                GridRow {
                                    Text("Volume name")
                                    TextField("CrabCrypt", text: $session.form.volumeName).accessibilityLabel("Volume name")
                                }
                            }
                            GridRow {
                                Text("Encryption")
                                Picker("Encryption", selection: $session.form.cipher) {
                                    ForEach(CreationOptions.ciphers, id: \.self) { Text($0).tag($0) }
                                }.labelsHidden()
                            }
                        }
                        CreationEntropyControl(pool: session.entropy, defaultPRF: session.form.hidden.prf)
                    case .writing, .cancelling:
                        if session.phase == .cancelling {
                            ProgressView("Cancelling creation…")
                        } else if let progress = session.progress, let fraction = progress.fraction {
                            ProgressView(value: fraction) { Text(progress.stage.title) }
                                currentValueLabel: { Text(fraction, format: .percent) }
                        } else {
                            ProgressView(session.progress?.stage.title ?? "Preparing the hidden volume…")
                        }
                        targetLabel
                        Text("Keep the outer volume connected until creation finishes.")
                    case .created:
                        Label("Hidden volume created", systemImage: "checkmark.circle").font(.title2.bold())
                        targetLabel
                        Text("Use the hidden credentials when unlocking this volume in CrabCrypt. The outer credentials open the outer volume.")
                        Text("When writing to the outer volume, enable hidden volume protection and supply the hidden credentials to protect these files.")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(2)
            }
            .disabled(session.phase == .checking)
            if let cancellation = session.cancellation { Text(cancellation) }
            if let error = session.error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                if session.phase == .checking { ProgressView().controlSize(.small); Text("Checking available space…") }
                if case .configure = session.phase { Button("Back") { session.back() } }
                Spacer()
                switch session.phase {
                case .choose, .checking:
                    Button("Check Available Space") { session.check(helper: helper) }.keyboardShortcut(.defaultAction)
                        .disabled(session.target == nil || session.phase == .checking)
                case .configure:
                    Button("Review Creation…") { review = session.review() }.keyboardShortcut(.defaultAction)
                case .created:
                    Button("Done") { session.reset(); dismiss() }.keyboardShortcut(.defaultAction)
                case .writing, .cancelling:
                    Button("Cancel Creation…") { confirmingCancel = true }
                        .keyboardShortcut(.cancelAction).disabled(!session.canCancel)
                }
            }
        }
        .padding(20).frame(minWidth: 470, idealWidth: 530, minHeight: 430, idealHeight: 550)
        .sheet(isPresented: $diskPicker) {
            ExternalDiskPicker(onSelect: { session.selectOuter($0) }, title: "Choose an outer volume", showsAllDisks: true)
        }
        .alert("Create hidden volume?", isPresented: Binding(
            get: { review != nil }, set: { if !$0 { review = nil } }
        ), presenting: review) { draft in
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Create Hidden Volume", role: .destructive) {
                confirmingCancel = false
                session.create(draft, helper: helper)
            }
        } message: { draft in
            Text(draft.confirmationMessage)
        }
        .alert("Cancel hidden volume creation?", isPresented: Binding(
            get: { confirmingCancel && session.canCancel }, set: { confirmingCancel = $0 }
        )) {
            Button("Continue Creating", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Cancel Creation", role: .destructive) { session.cancelCreation() }
        } message: {
            Text("Cancelling cannot restore a previous hidden volume if its data was already overwritten.")
        }
        .onChange(of: session.phase) { _, phase in
            guard case .configure = phase, let target = session.target else { return }
            switch target {
            case .container(let url, _): history.record(.file(url))
            case .disk(let disk): history.record(.disk(disk))
            }
        }
        .onDisappear { if !session.isWriting { session.reset() } }
    }

    @Environment(\.dismiss) private var dismiss

    @ViewBuilder private var targetLabel: some View {
        if let target = session.target { Text(target.label).font(.callout).textSelection(.enabled) }
    }

    private func sizeFields(_ capacity: HiddenCapacity) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Available for the hidden volume: \(capacity.maxSize.formatted()) bytes")
            HStack {
                TextField("Size", text: $session.form.size).frame(width: 110)
                Picker("Size unit", selection: $session.form.unit) {
                    ForEach(HiddenSizeUnit.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.labelsHidden().fixedSize()
                Button("Use Maximum") { session.form.size = String(capacity.maxSize); session.form.unit = .bytes }
            }
            Text("This size includes space reserved by the VeraCrypt format.").font(.caption)
        }
    }
}
