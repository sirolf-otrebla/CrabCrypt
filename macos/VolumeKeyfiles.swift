import AppKit

struct PendingTokenKeyfile: Codable, Hashable, Sendable {
    let slot: UInt64
    let uri: String
    let suggestedProvider: URL?

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.slot == rhs.slot && lhs.suggestedProvider == rhs.suggestedProvider && lhs.uri.utf8.elementsEqual(rhs.uri.utf8)
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(slot)
        hasher.combine(suggestedProvider)
        hasher.combine(Data(uri.utf8))
    }
}

enum KeyfileReference: Codable, Hashable, Sendable {
    case local(URL)
    case token(TokenKeyfileSelection)
    case pendingToken(PendingTokenKeyfile)
    case emv(EMVKeyfile)

    init(launchKeyfile: LaunchKeyfile, provider: URL?) {
        switch launchKeyfile {
        case .local(let url): self = .local(url)
        case .token(let slot, let uri): self = .pendingToken(PendingTokenKeyfile(slot: slot, uri: uri, suggestedProvider: provider))
        case .emv(let uri): self = .emv(EMVKeyfile(uri: uri, label: "EMV card"))
        }
    }

    var argument: String {
        switch self {
        case .local(let url): url.path
        case .token(let selection): selection.uri
        case .pendingToken(let keyfile): keyfile.uri
        case .emv(let keyfile): keyfile.uri
        }
    }

    var name: String {
        switch self {
        case .local(let url): url.lastPathComponent
        case .token(let selection): "\(selection.slot.label) · \(selection.slot.objectName(selection.uri))"
        case .pendingToken(let keyfile): keyfile.uri
        case .emv(let keyfile): keyfile.title
        }
    }

    var pendingTokenKeyfile: PendingTokenKeyfile? {
        if case .pendingToken(let keyfile) = self { return keyfile }
        return nil
    }

    var isEMV: Bool {
        if case .emv = self { return true }
        return false
    }

    func resolvingToken(module: URL, slots: [TokenSlot]) -> Self {
        guard let keyfile = pendingTokenKeyfile else { return self }
        guard let slot = slots.first(where: { $0.id == keyfile.slot }) else {
            return .pendingToken(PendingTokenKeyfile(slot: keyfile.slot, uri: keyfile.uri, suggestedProvider: module))
        }
        return .token(TokenKeyfileSelection(module: module, slot: slot, uri: keyfile.uri))
    }
}

extension MountPreset {
    var keyfileReferences: [KeyfileReference]? {
        keyfiles?.map { KeyfileReference(launchKeyfile: $0, provider: profileProvider) }
    }
}

enum VolumeKeyfiles {
    typealias PIN = @MainActor @Sendable (TokenSlot) throws -> String
    typealias MountPIN = @MainActor @Sendable (MountPINRequest) async throws -> String

    @MainActor
    struct MountPINRequest {
        let slot: TokenSlot
        let retry: Bool
        let dialog: MountPINDialog

        func promptForPIN() async throws -> String {
            try await dialog.promptForPIN(slot, retry: retry)
        }
    }

    @MainActor
    final class MountPINDialog: NSObject, NSWindowDelegate {
        private struct Prompt {
            let form: MountPINPanel
            let reply: CheckedContinuation<String, Error>
        }

        private var prompt: Prompt?
        private var dismissed = false

        func promptForPIN(_ slot: TokenSlot, retry: Bool) async throws -> String {
            guard !dismissed else { throw CancellationError() }
            let form = MountPINPanel(slot: slot, retry: retry)
            return try await withCheckedThrowingContinuation { reply in
                prompt = Prompt(form: form, reply: reply)
                form.unlockButton.target = self
                form.unlockButton.action = #selector(submitPIN)
                form.cancelButton.target = self
                form.cancelButton.action = #selector(cancelPIN)
                let window = form.window
                window.delegate = self
                window.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
            }
        }

        func dismissPIN() {
            dismissed = true
            finishPrompt(.failure(CancellationError()))
        }

        @objc private func cancelPIN() {
            finishPrompt(.failure(CocoaError(.userCancelled)))
        }

        func windowShouldClose(_ sender: NSWindow) -> Bool {
            cancelPIN()
            return false
        }

        @objc private func submitPIN() {
            guard let prompt else { return }
            finishPrompt(.success(prompt.form.field.stringValue))
        }

        private func finishPrompt(_ result: Result<String, Error>) {
            guard let prompt else { return }
            self.prompt = nil
            prompt.form.field.stringValue = ""
            prompt.form.window.delegate = nil
            prompt.form.window.orderOut(nil)
            prompt.reply.resume(with: result)
        }
    }

    @MainActor
    private struct MountPINPanel {
        let window: NSPanel
        let field = VolumeKeyfiles.makePINField()
        let unlockButton = NSButton(title: "Unlock Token", target: nil, action: nil)
        let cancelButton = NSButton(title: "Cancel", target: nil, action: nil)

        init(slot: TokenSlot, retry: Bool) {
            let frame = NSRect(x: 0, y: 0, width: 360, height: 150)
            window = NSPanel(contentRect: frame, styleMask: [.titled, .closable], backing: .buffered, defer: false)
            window.title = "Unlock \(slot.label)"
            window.isReleasedWhenClosed = false
            let guidance = NSTextField(wrappingLabelWithString: VolumeKeyfiles.pinGuidance(retry: retry))
            let buttons = NSStackView(views: [cancelButton, unlockButton])
            buttons.orientation = .horizontal
            buttons.spacing = 8
            let content = NSStackView(views: [guidance, field, buttons])
            content.orientation = .vertical
            content.alignment = .leading
            content.spacing = 12
            content.edgeInsets = NSEdgeInsets(top: 18, left: 18, bottom: 18, right: 18)
            window.contentView = content
            NSLayoutConstraint.activate([
                guidance.widthAnchor.constraint(equalTo: content.widthAnchor, constant: -36),
                field.widthAnchor.constraint(equalTo: guidance.widthAnchor),
            ])
            content.setCustomSpacing(16, after: field)
            window.initialFirstResponder = field
            window.defaultButtonCell = unlockButton.cell as? NSButtonCell
            cancelButton.keyEquivalent = "\u{1B}"
            window.center()
        }
    }

    @MainActor
    private struct PINForm {
        let alert = NSAlert()
        let field = VolumeKeyfiles.makePINField()

        init(slot: TokenSlot) {
            alert.messageText = "Unlock \(slot.label)"
            alert.informativeText = VolumeKeyfiles.pinGuidance(retry: false)
            alert.accessoryView = field
            alert.addButton(withTitle: "Unlock Token")
            alert.addButton(withTitle: "Cancel")
            alert.window.initialFirstResponder = field
        }
    }

    struct TokenAuthorization {
        fileprivate let module: URL
        fileprivate let slots: [TokenSlot]
        fileprivate let objects: [TokenKeyfileSelection]

        var mountArguments: [String] { providerArguments(pinMode: "--text-token-pin-events") }
        var noninteractiveArguments: [String] { providerArguments(pinMode: "--token-no-prompt") }

        func selectedSlot(_ id: UInt64) -> TokenSlot? {
            slots.first { $0.id == id }
        }

        func selectedKeyfile(_ uri: String) -> TokenKeyfileSelection? {
            objects.first { $0.uri.utf8.elementsEqual(uri.utf8) }
        }

        private func providerArguments(pinMode: String) -> [String] {
            ["--token-lib", module.path, pinMode] + slots.flatMap { slot in
                slot.serial.map { ["--token-expected-serial", "\(slot.id)=\($0)"] } ?? []
            }
        }
    }

    @MainActor
    static func resolveProfileKeyfiles(_ keyfiles: [KeyfileReference], helper: URL) async throws -> [KeyfileReference] {
        guard let pending = keyfiles.lazy.compactMap(\.pendingTokenKeyfile).first else { return keyfiles }
        guard let provider = pending.suggestedProvider else {
            throw TokenInputError("The saved token keyfiles need a PKCS#11 provider. Set it in the VeraCrypt profile or use --token-lib.")
        }
        let slots = try await ProfileTokenInventory().readSlots(provider: provider, helper: helper)
        return try keyfiles.map { keyfile in
            let resolved = keyfile.resolvingToken(module: provider, slots: slots)
            if let unresolved = resolved.pendingTokenKeyfile {
                throw TokenInputError("Connect the token for slot \(unresolved.slot), then try again.")
            }
            return resolved
        }
    }

    @MainActor
    private final class ProfileTokenInventory {
        private var worker: Process?
        private var output = Data()

        func readSlots(provider: URL, helper: URL) async throws -> [TokenSlot] {
            let request = WorkerRequest(arguments: ["token", "slots", "--json", "--token-lib", provider.path, "--token-no-prompt"], input: Data())
            return try await withTaskCancellationHandler {
                try Task.checkCancellation()
                let observer = WorkerRequest.StreamObserver(launched: { process in
                    self.worker = process
                    if Task.isCancelled { self.stopWorker() }
                }, receiveLine: { line in
                    self.output.append(contentsOf: line.utf8)
                    self.output.append(10)
                })
                _ = try await request.execute(with: helper, observer: observer)
                try Task.checkCancellation()
                return try JSONDecoder().decode([TokenSlot].self, from: output)
            } onCancel: {
                Task { @MainActor in self.stopWorker() }
            }
        }

        private func stopWorker() {
            if let worker, worker.isRunning { worker.terminate() }
        }
    }

    @MainActor
    static func authorizeKeyfiles(_ keyfiles: [KeyfileReference], preferences: MountPreferences, emvEnabled: Bool? = nil) throws -> TokenAuthorization? {
        if !(emvEnabled ?? preferences.emvKeyfilesEnabled) && keyfiles.contains(where: \.isEMV) {
            throw TokenInputError("Turn on “Use EMV cards as keyfiles” in Settings → Credentials to use the selected card.")
        }
        guard !keyfiles.contains(where: { $0.pendingTokenKeyfile != nil }) else {
            throw TokenInputError("Resolve the imported token keyfiles in Settings → Credentials.")
        }
        let objects = keyfiles.compactMap { key -> TokenKeyfileSelection? in
            if case .token(let selection) = key { return selection }
            return nil
        }
        guard let first = objects.first else { return nil }
        guard objects.allSatisfy({ $0.module == first.module }) else {
            throw TokenInputError("Select keyfiles from one PKCS#11 provider for this operation.")
        }

        var selected = [UInt64: TokenSlot]()
        var slots: [TokenSlot] = []
        for object in objects {
            let slot = object.slot
            if let previous = selected[slot.id] {
                guard previous.serial == slot.serial else {
                    throw TokenInputError("Two different tokens were selected in slot \(slot.id). Choose their keyfiles again.")
                }
                continue
            }
            selected[slot.id] = slot
            slots.append(slot)
        }
        return TokenAuthorization(module: first.module, slots: slots, objects: objects)
    }

    @MainActor
    static func authorization(for keyfiles: [KeyfileReference], preferences: MountPreferences = .shared,
                              pin: PIN) throws -> ([String], Data) {
        guard let provider = try authorizeKeyfiles(keyfiles, preferences: preferences) else { return ([], Data()) }
        var arguments = provider.noninteractiveArguments
        let slots = provider.slots.filter(\.needsPIN)
        guard !slots.isEmpty else { return (arguments, Data()) }
        arguments.append("--token-pins-stdin")
        var frame = Data()
        withUnsafeBytes(of: UInt32(slots.count).bigEndian) { frame.append(contentsOf: $0) }
        do {
            for slot in slots {
                let entered = try pin(slot)
                guard let length = UInt32(exactly: entered.utf8.count) else {
                    throw TokenInputError("The PIN is too long to send to the security token.")
                }
                withUnsafeBytes(of: slot.id.bigEndian) { frame.append(contentsOf: $0) }
                withUnsafeBytes(of: length.bigEndian) { frame.append(contentsOf: $0) }
                frame.append(contentsOf: entered.utf8)
            }
        } catch {
            frame.resetBytes(in: frame.indices)
            throw error
        }
        return (arguments, frame)
    }

    @MainActor
    static func promptPIN(_ slot: TokenSlot) throws -> String {
        let form = PINForm(slot: slot)
        defer { form.field.stringValue = "" }
        guard form.alert.runModal() == .alertFirstButtonReturn else { throw CocoaError(.userCancelled) }
        return form.field.stringValue
    }

    @MainActor
    static func promptMountPIN(_ request: MountPINRequest) async throws -> String {
        try await request.promptForPIN()
    }

    @MainActor
    private static func makePINField() -> NSSecureTextField {
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 270, height: 24))
        field.placeholderString = "Token PIN"
        field.setAccessibilityLabel("Token PIN")
        return field
    }

    private static func pinGuidance(retry: Bool) -> String {
        retry ? "The security token rejected the PIN. Enter it again or cancel."
            : "Enter the security token PIN to use its keyfiles for this operation."
    }

    private struct TokenInputError: LocalizedError {
        let errorDescription: String?
        init(_ text: String) { errorDescription = text }
    }
}
