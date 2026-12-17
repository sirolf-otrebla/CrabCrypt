import AppKit
import Darwin
import SwiftUI

typealias HeaderToolError = WorkerRequestError
typealias HeaderToolRequest = WorkerRequest

enum HeaderTarget: Equatable {
    case container(URL, String)
    case disk(ExternalDiskChoice)

    static func container(at url: URL) throws -> Self {
        let resolved = url.resolvingSymlinksInPath()
        var info = stat()
        guard stat(resolved.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else {
            throw HeaderToolError("Choose a container file, or use Choose Disk for a drive or partition.")
        }
        return .container(resolved, "\(UInt64(bitPattern: Int64(info.st_dev))):\(info.st_ino)")
    }

    var label: String {
        switch self {
        case .container(let url, _): url.path
        case .disk(let disk): "\(disk.name) · \(disk.detail)\n\(disk.deviceURL.path)"
        }
    }

    func checkedArguments(currentID: (String) -> UInt64?) throws -> (String, [String]) {
        switch self {
        case .container(let url, let identity):
            guard try Self.container(at: url) == self else {
                throw HeaderToolError("The selected container changed. Choose it again.")
            }
            return (url.path, ["--file-id", identity])
        case .disk(let disk):
            let url = try disk.validatedDeviceURL(currentID: currentID)
            return (url.path, ["--device-id", String(disk.id)])
        }
    }
}

struct HeaderBackupSource {
    let url: URL
    let identity: String

    init(selecting url: URL) throws {
        let file = try HeaderBackupDestination(selecting: url.resolvingSymlinksInPath())
        guard let identity = file.replacementID else {
            throw HeaderToolError("The selected header backup is unavailable. Choose it again.")
        }
        self.url = file.url
        self.identity = identity
    }
}

struct HeaderBackupDestination {
    let url: URL
    let replacementID: String?

    init(selecting url: URL) throws {
        let url = Self.resolvedDestination(url)
        self.url = url
        var info = stat()
        if lstat(url.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG else {
                throw HeaderToolError("Choose a regular file for the header backup.")
            }
            replacementID = "\(UInt64(bitPattern: Int64(info.st_dev))):\(info.st_ino)"
        } else {
            guard errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            replacementID = nil
        }
    }

    func matchesDestination(_ url: URL) -> Bool {
        self.url.path == Self.resolvedDestination(url).path
    }

    private static func resolvedDestination(_ url: URL) -> URL {
        url.deletingLastPathComponent().resolvingSymlinksInPath()
            .appendingPathComponent(url.lastPathComponent, isDirectory: false)
    }
}

@MainActor
final class HeaderBackupPanelSelection: NSObject, NSOpenSavePanelDelegate {
    private var selection: HeaderBackupDestination?

    func panel(_ sender: Any, userEnteredFilename filename: String, confirmed: Bool) -> String? {
        guard confirmed else { return filename }
        guard let panel = sender as? NSSavePanel, let folder = panel.directoryURL else {
            selection = nil
            return nil
        }
        do {
            try recordDestination(at: folder.appendingPathComponent(filename, isDirectory: false))
            return filename
        } catch {
            panel.message = error.localizedDescription
            return nil
        }
    }

    func recordDestination(at url: URL) throws {
        selection = nil
        selection = try HeaderBackupDestination(selecting: url)
    }

    func destination(at url: URL?) throws -> HeaderBackupDestination {
        guard let selection, let url, selection.matchesDestination(url) else {
            throw HeaderToolError("The save panel changed the backup destination. Choose it again.")
        }
        return selection
    }
}

struct HeaderCredentials {
    var password = ""
    var pim = ""
    var prf = ""
    var keyfiles: [KeyfileReference] = []

    func secret(effectiveKeyfiles: [KeyfileReference]? = nil, defaultPIM: UInt32 = 0) throws -> HeaderSecret {
        guard !password.isEmpty || !(effectiveKeyfiles ?? keyfiles).isEmpty else {
            throw HeaderToolError("Enter a volume password or select keyfiles.")
        }
        let limit = VolumePasswordLimit.bytes
        guard password.utf8.count <= limit else { throw HeaderToolError("Use at most \(limit) UTF-8 bytes for each password.") }
        guard let value = pim.isEmpty ? defaultPIM : UInt32(pim) else {
            throw HeaderToolError("Enter a whole number for the PIM, or leave it blank.")
        }
        return HeaderSecret(password: password, pim: value)
    }

    func options(prefix: String = "") -> [String] {
        (prf.isEmpty ? [] : ["--" + prefix + "prf", prf])
            + keyfiles.flatMap { ["--" + prefix + "keyfile", $0.argument] }
    }
}

struct HeaderSecret: Codable, Equatable {
    let password: String
    let pim: UInt32
}

enum HeaderAction: String, CaseIterable {
    case backup = "Back Up", restore = "Restore", change = "Change Credentials"

    var command: String {
        switch self {
        case .backup: "backup"
        case .restore: "restore"
        case .change: "change"
        }
    }
    var verb: String {
        switch self {
        case .backup: "Back Up Header"
        case .restore: "Restore Header"
        case .change: "Change Credentials"
        }
    }
}

struct HeaderLaunchRequest {
    private enum Source {
        case file(URL)
        case disk(ExternalDiskChoice)
    }

    let action: HeaderAction
    private let source: Source?

    init?(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "crabcrypt", components.user == nil, components.password == nil,
              components.port == nil, components.fragment == nil, components.percentEncodedPath.hasPrefix("/") else { return nil }
        switch components.host {
        case "backup-headers": action = .backup
        case "restore-headers": action = .restore
        default: return nil
        }

        var path: String?
        var deviceID: UInt64?
        for item in components.queryItems ?? [] {
            guard let value = item.value else { return nil }
            switch item.name {
            case "path" where path == nil && value.hasPrefix("/") && !value.utf8.contains(0): path = value
            case "device" where deviceID == nil:
                guard let id = UInt64(value), id != 0 else { return nil }
                deviceID = id
            default: return nil
            }
        }
        if let deviceID {
            guard let path, let disk = ExternalDiskChoice(devicePath: path, id: deviceID) else { return nil }
            source = .disk(disk)
        } else {
            source = path.map { .file(URL(fileURLWithPath: $0)) }
        }
        guard NativeMountLaunchTicket.consumeTicket(components.percentEncodedPath.dropFirst(),
                                                    prefix: "\(action.command)-headers-request-",
                                                    query: components.percentEncodedQuery, carriesPims: false,
                                                    registry: registry) != nil else { return nil }
    }

    func selectTarget(currentID: (String) -> UInt64? = ExternalDiskInventory.registryID) throws -> HeaderTarget? {
        switch source {
        case .file(let url): return try .container(at: url)
        case .disk(let disk):
            _ = try disk.validatedDeviceURL(currentID: currentID)
            return .disk(disk)
        case nil: return nil
        }
    }
}

enum HeaderKeyfileChange: String, CaseIterable {
    case keep = "Keep current keyfiles", replace = "Select new keyfiles", remove = "Remove keyfiles"
}

enum HeaderChangeMode: String {
    case credentials = "Change Credentials"
    case keyfiles = "Add/Remove Volume Keyfiles"
    case removeAllKeyfiles = "Remove All Volume Keyfiles"
    case keyDerivation = "Set Header Key Derivation Algorithm"
}

struct HeaderPIMReview: Decodable {
    let prf: String
    let defaultPIM: UInt32

    private enum CodingKeys: String, CodingKey {
        case prf
        case defaultPIM = "default_pim"
    }

    func advisory(for pim: UInt32, mode: HeaderChangeMode) -> String? {
        if pim < defaultPIM {
            return "PIM \(pim) is below the default of \(defaultPIM). It reduces the work needed to guess a password. Use a strong password before confirming."
        }
        if pim > defaultPIM, mode == .keyDerivation {
            let cost = prf == "argon2id"
                ? "Unlocking this volume will take longer and may use more memory."
                : "Unlocking this volume will take longer."
            return "PIM \(pim) is above the default of \(defaultPIM). \(cost)"
        }
        return nil
    }
}

struct HeaderToolForm {
    var action = HeaderAction.backup
    var changeMode = HeaderChangeMode.credentials
    var target: HeaderTarget?
    var backupDestination: HeaderBackupDestination?
    var restoreFile: HeaderBackupSource?
    var externalRestore = false
    var includeHidden = false
    var current = HeaderCredentials()
    var hidden = HeaderCredentials()
    var replacement = HeaderCredentials()
    var confirmPassword = ""
    var keepPassword = false
    var keyfileChange = HeaderKeyfileChange.keep
    var wipePasses = "3"

    var usesNewKDFDefaultPIM: Bool {
        changeMode == .keyDerivation && !replacement.prf.isEmpty && replacement.prf != current.prf && replacement.pim.isEmpty
    }

    var customPIMToReview: UInt32? {
        guard action == .change else { return nil }
        let password: String
        let enteredPIM: String
        switch changeMode {
        case .credentials:
            password = passwordAfterChange
            enteredPIM = replacement.pim.isEmpty ? current.pim : replacement.pim
        case .keyDerivation:
            password = current.password
            enteredPIM = replacement.pim
        case .keyfiles, .removeAllKeyfiles:
            return nil
        }
        guard !password.isEmpty, let pim = UInt32(enteredPIM), pim > 0 else { return nil }
        return pim
    }

    var warnsAboutShortPassword: Bool {
        action == .change && changeMode == .credentials && (1..<12).contains(passwordAfterChange.utf8.count)
    }

    private var passwordAfterChange: String {
        keepPassword ? current.password : replacement.password
    }

    func request(currentID: (String) -> UInt64? = ExternalDiskInventory.registryID,
                 reviewPIM: Bool = false,
                 tokenPIN: @escaping VolumeKeyfiles.PIN = VolumeKeyfiles.promptPIN) throws -> HeaderToolRequest {
        guard let target else { throw HeaderToolError("Choose the volume to work on.") }
        let (path, identity) = try target.checkedArguments(currentID: currentID)
        var args = ["headers", action.command, path] + identity
        var secrets = [try current.secret()]
        var usedKeyfiles = current.keyfiles
        args += current.options()
        switch action {
        case .backup:
            guard let backupDestination else { throw HeaderToolError("Choose where to save the backup.") }
            args.append(backupDestination.url.path)
            if let identity = backupDestination.replacementID { args += ["--replace-backup-id", identity] }
            if includeHidden {
                args += ["--include-hidden"] + hidden.options(prefix: "hidden-")
                usedKeyfiles += hidden.keyfiles
                secrets.append(try hidden.secret())
            }
        case .restore:
            if externalRestore {
                guard let restoreFile else { throw HeaderToolError("Choose the backup file for this volume.") }
                args += ["--from", restoreFile.url.path, "--from-id", restoreFile.identity]
            }
            args.append("--yes")
        case .change:
            let (newCredentials, keyfileChange) = try changeCredentials()
            var next = newCredentials
            var keys: [KeyfileReference]
            switch keyfileChange {
            case .keep:
                keys = current.keyfiles
                next.keyfiles = []
            case .remove:
                keys = []
                next.keyfiles = []
                args.append("--remove-keyfiles")
            case .replace:
                guard !next.keyfiles.isEmpty else { throw HeaderToolError("Select the new keyfiles.") }
                keys = next.keyfiles
                usedKeyfiles += keys
            }
            guard let passes = UInt32(wipePasses), passes > 0 else {
                throw HeaderToolError("Enter at least one header overwrite pass.")
            }
            args += ["--wipe-passes", String(passes)] + next.options(prefix: "new-")
            let newSecret = try next.secret(effectiveKeyfiles: keys, defaultPIM: usesNewKDFDefaultPIM ? 0 : secrets[0].pim)
            secrets.append(newSecret)
            if reviewPIM {
                args.append("--review-pim")
                let keepsPasswordAndPIM = secrets[0].password.utf8.elementsEqual(newSecret.password.utf8)
                    && secrets[0].pim == newSecret.pim
                let detectsCurrentKDF = current.prf.isEmpty && (next.prf.isEmpty || keepsPasswordAndPIM)
                usedKeyfiles = detectsCurrentKDF ? current.keyfiles : []
            }
        }
        args.append("--credentials-stdin")
        return HeaderToolRequest(arguments: args, input: try JSONEncoder().encode(secrets)) { [usedKeyfiles] in
            try VolumeKeyfiles.authorization(for: usedKeyfiles, pin: tokenPIN)
        }
    }

    private func changeCredentials() throws -> (HeaderCredentials, HeaderKeyfileChange) {
        var next = replacement
        switch changeMode {
        case .credentials:
            if !keepPassword && !confirmPassword.utf8.elementsEqual(next.password.utf8) {
                throw HeaderToolError("The new passwords don’t match.")
            }
            next.password = passwordAfterChange
            return (next, keyfileChange)
        case .keyfiles:
            guard !current.keyfiles.isEmpty || !next.keyfiles.isEmpty else {
                throw HeaderToolError("Select the current or new keyfiles.")
            }
            next = HeaderCredentials(password: current.password, keyfiles: next.keyfiles)
            return (next, next.keyfiles.isEmpty ? .remove : .replace)
        case .removeAllKeyfiles:
            guard !current.password.isEmpty && !current.keyfiles.isEmpty else {
                throw HeaderToolError("Enter the current password and select the current keyfiles.")
            }
            return (HeaderCredentials(password: current.password), .remove)
        case .keyDerivation:
            next.password = current.password
            return (next, .keep)
        }
    }

    mutating func clearCredentials() {
        current.password = ""
        hidden.password = ""
        replacement.password = ""
        confirmPassword = ""
        current.pim = ""
        hidden.pim = ""
        replacement.pim = ""
    }
}

@MainActor
final class HeaderToolsSession: ObservableObject {
    struct Selection: Equatable {
        let action: HeaderAction
        let changeMode: HeaderChangeMode
        let target: HeaderTarget?
    }

    @Published private(set) var selection: Selection?
    @Published private(set) var running: HeaderAction?
    @Published private(set) var reviewing = false
    @Published private(set) var message: String?
    @Published private(set) var launchNotice: String?
    @Published private(set) var failed = false

    var isRunning: Bool { running != nil || reviewing }
    var isWriting: Bool { running == .restore || running == .change }

    func clearMessage() {
        guard !isRunning else { return }
        message = nil
        launchNotice = nil
    }
    func showError(_ error: Error) { failed = true; message = error.localizedDescription }

    func prepare(_ action: HeaderAction, changeMode: HeaderChangeMode = .credentials, target: () throws -> HeaderTarget?) {
        guard !isRunning else {
            launchNotice = "A new header request arrived while an operation was running. Run the command again when it finishes."
            return
        }
        clearMessage()
        do {
            selection = Selection(action: action, changeMode: changeMode, target: try target())
        } catch {
            selection = Selection(action: action, changeMode: changeMode, target: nil)
            showError(error)
        }
    }

    func takeStartingForm() -> HeaderToolForm? {
        guard let selection else { return nil }
        self.selection = nil
        return HeaderToolForm(action: selection.action, changeMode: selection.changeMode, target: selection.target)
    }

    func review(_ form: HeaderToolForm, helper: URL?, completed: @escaping (HeaderPIMReview?) -> Void) {
        guard !isRunning else { return }
        do {
            let customPIM = form.customPIMToReview != nil
            let job = try form.request(reviewPIM: customPIM)
            message = nil
            failed = false
            guard customPIM else { completed(nil); return }
            guard let helper else { throw HeaderToolError("CrabCrypt’s header helper is missing.") }
            reviewing = true
            Task {
                defer { reviewing = false }
                do {
                    let output = try await job.execute(with: helper)
                    completed(try JSONDecoder().decode(HeaderPIMReview.self, from: output))
                } catch { showError(error) }
            }
        } catch { showError(error) }
    }

    func perform(_ form: HeaderToolForm, helper: URL?) -> Bool {
        guard !isRunning else { return false }
        do {
            guard let helper else { throw HeaderToolError("CrabCrypt’s header helper is missing.") }
            let job = try form.request()
            running = form.action
            message = nil
            failed = false
            let completed: String = switch form.action {
            case .backup: "Saved the encrypted header backup to \(form.backupDestination!.url.path)."
            case .restore: "Restored the volume header."
            case .change: "Updated the volume credentials. Use the new credentials the next time you unlock it."
            }
            Task { [action = form.action] in
                do {
                    let output = try await job.execute(with: helper)
                    if action == .backup && !output.isEmpty {
                        let notice = String(decoding: output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                        message = "\(completed)\n\(notice)"
                    } else {
                        message = completed
                    }
                } catch { showError(error) }
                running = nil
            }
            return true
        } catch {
            showError(error)
            return false
        }
    }
}

struct HeaderToolsView: View {
    @ObservedObject var session: HeaderToolsSession
    @State private var form = HeaderToolForm()
    @State private var picker = false
    @State private var confirming = false
    @State private var reviewedPIM: HeaderPIMReview?
    @State private var showCurrentCredentials = false
    @State private var showHiddenCredentials = false
    @State private var showNewCredentials = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Picker("Header operation", selection: Binding(get: { form.action }, set: { next in
                form = HeaderToolForm(action: next, target: form.target)
                maskCredentials()
                session.clearMessage()
            })) {
                ForEach(HeaderAction.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden()
            .disabled(session.isRunning)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Text("Volume").font(.headline)
                        Spacer()
                        Button("Choose File…") { selectContainer() }
                        Button("Choose Disk…") { picker = true }
                    }
                    if let target = form.target {
                        Text(target.label).font(.callout).textSelection(.enabled)
                    }
                    if form.action != .backup {
                        Text("Unmount the encrypted volume first. Keep its disk connected.").font(.callout)
                    }
                    Divider()
                    switch form.action {
                    case .backup: backupFields
                    case .restore: restoreFields
                    case .change: changeFields
                    }
                }
                .padding(2).frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(session.isRunning)
            if let message = session.message {
                Text(message).foregroundStyle(session.failed ? Color.red : Color.primary).textSelection(.enabled)
            }
            if let notice = session.launchNotice {
                Text(notice).foregroundStyle(.secondary)
            }
            HStack {
                if session.isRunning { ProgressView().controlSize(.small); Text("Working…") }
                Spacer()
                Button(form.action == .backup ? form.action.verb : "Review Changes…") { review() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(session.isRunning || form.target == nil)
            }
        }
        .padding(20).frame(minWidth: 480, idealWidth: 520, minHeight: 470, idealHeight: 570)
        .onChange(of: session.selection, initial: true) { _, _ in
            guard let startingForm = session.takeStartingForm() else { return }
            form = startingForm
            confirming = false
            reviewedPIM = nil
            maskCredentials()
        }
        .sheet(isPresented: $picker) {
            ExternalDiskPicker(onSelect: { select(.disk($0)) }, title: "Choose a volume for header tools", showsAllDisks: true)
        }
        .alert(form.action == .restore ? "Restore this volume header?" : form.changeMode.rawValue + "?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button(form.action == .change ? form.changeMode.rawValue : form.action.verb, role: .destructive) { perform() }
        } message: {
            Text(reviewText)
        }
    }

    private var reviewText: String {
        let volume = form.target?.label ?? ""
        if form.action == .change {
            let pimAdvisory = form.customPIMToReview.flatMap { reviewedPIM?.advisory(for: $0, mode: form.changeMode) }
            let change: String = switch form.changeMode {
            case .credentials where form.warnsAboutShortPassword:
                "The password is short and easier to guess. A longer password offers better protection."
            case .credentials:
                pimAdvisory ?? "You’ll need the new password, PIM, and keyfiles the next time you unlock this volume."
            case .keyfiles where !form.replacement.keyfiles.isEmpty:
                "The new selection replaces the current keyfiles. Use the new keyfiles the next time you unlock this volume."
            case .keyfiles, .removeAllKeyfiles: "Unlock this volume without keyfiles after this change."
            case .keyDerivation where form.usesNewKDFDefaultPIM && (UInt32(form.current.pim) ?? 0) > 0:
                "The new algorithm will use its default PIM. To use a custom PIM, cancel and enter it before confirming."
            case .keyDerivation:
                pimAdvisory ?? "Use the new key derivation settings the next time you unlock this volume."
            }
            return "\(volume)\n\n\(change)"
        }
        if form.externalRestore, let source = form.restoreFile {
            return "\(volume)\n\nBackup file: \(source.url.path)\n\nThe matching primary header and its embedded copy, if present, will be replaced. A backup from another volume can make this volume inaccessible."
        }
        return "\(volume)\n\nThe embedded backup will replace the matching primary header."
    }

    @ViewBuilder private var backupFields: some View {
        fileRow("Backup file", save: true)
        HeaderCredentialFields(title: "Normal or outer volume", credentials: $form.current, showCredentials: $showCurrentCredentials)
        Toggle("Include the hidden volume header", isOn: $form.includeHidden)
            .onChange(of: form.includeHidden) { _, included in
                if !included { showHiddenCredentials = false }
            }
        if form.includeHidden {
            HeaderCredentialFields(title: "Hidden volume", credentials: $form.hidden, showCredentials: $showHiddenCredentials)
        }
    }

    @ViewBuilder private var restoreFields: some View {
        Picker("Restore from", selection: $form.externalRestore) {
            Text("Embedded backup").tag(false)
            Text("Backup file").tag(true)
        }.pickerStyle(.radioGroup)
        if form.externalRestore { fileRow("Backup file", save: false) }
        Text("To restore only the hidden header, enter the hidden volume’s distinct credentials from the time of backup. If using a file, choose one that includes the hidden header.")
            .font(.callout)
        HeaderCredentialFields(title: "Backup credentials", credentials: $form.current, showCredentials: $showCurrentCredentials)
    }

    @ViewBuilder private var changeFields: some View {
        HeaderCredentialFields(title: "Current credentials", credentials: $form.current, showCredentials: $showCurrentCredentials)
        Divider()
        if form.changeMode != .credentials { Text(form.changeMode.rawValue).font(.headline) }
        switch form.changeMode {
        case .credentials:
            passwordChangeFields
        case .keyfiles:
            Text("New keyfiles").font(.subheadline)
                .keyfileDropDestination(for: $form.replacement.keyfiles)
            KeyfilePicker(keyfiles: $form.replacement.keyfiles)
        case .removeAllKeyfiles:
            EmptyView()
        case .keyDerivation:
            Toggle("Show new PIM", isOn: $showNewCredentials)
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                newDerivationRows
                overwritePassesRow
            }
        }
    }

    @ViewBuilder private var passwordChangeFields: some View {
        Text("New credentials").font(.headline)
        Toggle("Keep current password", isOn: $form.keepPassword)
        if !form.keepPassword {
            CredentialField("New password", text: $form.replacement.password, isVisible: showNewCredentials)
            CredentialField("Confirm new password", text: $form.confirmPassword, isVisible: showNewCredentials)
        }
        Toggle("Show new password and PIM", isOn: $showNewCredentials)
        DisclosureGroup("New unlock options") {
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                newDerivationRows
                GridRow {
                    Text("Keyfiles")
                        .keyfileDropDestination(for: $form.replacement.keyfiles, isEnabled: form.keyfileChange == .replace)
                    Picker("New keyfiles", selection: $form.keyfileChange) {
                        ForEach(HeaderKeyfileChange.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }.labelsHidden()
                }
                if form.keyfileChange == .replace {
                    GridRow { Color.clear.gridCellUnsizedAxes([.horizontal, .vertical]); KeyfilePicker(keyfiles: $form.replacement.keyfiles) }
                }
                overwritePassesRow
            }.padding(.top, 6)
        }
    }

    @ViewBuilder private var newDerivationRows: some View {
        GridRow {
            Text("PIM")
            CredentialField(form.usesNewKDFDefaultPIM ? "Use default PIM" : "Keep current PIM",
                            text: $form.replacement.pim, isVisible: showNewCredentials)
                .accessibilityLabel("New PIM")
        }
        GridRow {
            Text("Key derivation")
            Picker("New key derivation", selection: $form.replacement.prf) {
                Text("Keep current").tag("")
                KeyDerivationOptions()
            }.labelsHidden()
        }
    }

    private var overwritePassesRow: some View {
        GridRow {
            Text("Header overwrite passes")
            Picker("Header overwrite passes", selection: $form.wipePasses) {
                ForEach(["1", "3", "7", "35", "256"], id: \.self) { count in
                    Text(count == "3" ? "3 (default)" : count).tag(count)
                }
            }.labelsHidden()
        }
    }

    private func fileRow(_ title: String, save: Bool) -> some View {
        HStack {
            Text(title).font(.headline)
            if let file = save ? form.backupDestination?.url : form.restoreFile?.url {
                Text(file.path).lineLimit(1).truncationMode(.middle).help(file.path)
            }
            Spacer()
            Button("Choose…") {
                if save {
                    chooseBackupDestination()
                } else {
                    let panel = NSOpenPanel()
                    panel.prompt = "Choose Backup"
                    guard panel.runModal() == .OK, let url = panel.url else { return }
                    do {
                        form.restoreFile = try HeaderBackupSource(selecting: url)
                        session.clearMessage()
                    } catch {
                        form.restoreFile = nil
                        session.showError(error)
                    }
                }
            }.accessibilityLabel("Choose backup file")
        }
    }

    private func chooseBackupDestination() {
        let panel = NSSavePanel()
        let selection = HeaderBackupPanelSelection()
        panel.delegate = selection
        panel.title = "Save encrypted header backup"
        panel.nameFieldStringValue = form.backupDestination?.url.lastPathComponent ?? "Volume header backup"
        panel.prompt = "Save Backup"
        guard panel.runModal() == .OK else { return }
        do {
            form.backupDestination = try selection.destination(at: panel.url)
            session.clearMessage()
        } catch {
            form.backupDestination = nil
            session.showError(error)
        }
    }

    private func selectContainer() {
        let panel = NSOpenPanel()
        panel.prompt = "Choose Volume"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { select(try HeaderTarget.container(at: url)) } catch { session.showError(error) }
    }

    private func select(_ target: HeaderTarget) {
        form = HeaderToolForm(action: form.action, changeMode: form.changeMode, target: target)
        maskCredentials()
        session.clearMessage()
    }

    private func review() {
        reviewedPIM = nil
        if form.action == .backup { perform(); return }
        session.review(form, helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt")) { review in
            reviewedPIM = review
            confirming = true
        }
    }

    private func perform() {
        var confirmedForm = form
        if form.customPIMToReview != nil, form.current.prf.isEmpty && form.replacement.prf.isEmpty, let reviewedPIM {
            confirmedForm.current.prf = reviewedPIM.prf
        }
        if session.perform(confirmedForm, helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt")) {
            reviewedPIM = nil
            maskCredentials()
            form.clearCredentials()
        }
    }

    private func maskCredentials() {
        showCurrentCredentials = false
        showHiddenCredentials = false
        showNewCredentials = false
    }
}

struct HeaderCredentialFields: View {
    let title: String
    @Binding var credentials: HeaderCredentials
    @Binding var showCredentials: Bool
    var confirmation: Binding<String>?
    var allowsAutomaticPRF = true
    @State private var options = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            CredentialField("\(title) password", text: $credentials.password, isVisible: showCredentials)
            if let confirmation {
                CredentialField("Confirm hidden password", text: confirmation, isVisible: showCredentials)
            }
            Toggle("Show password and PIM", isOn: $showCredentials)
            DisclosureGroup("Unlock options", isExpanded: $options) {
                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                    GridRow {
                        Text("PIM")
                        CredentialField("Leave blank for default", text: $credentials.pim, isVisible: showCredentials)
                            .accessibilityLabel("\(title) PIM")
                    }
                    GridRow {
                        Text("Key derivation")
                        Picker("\(title) key derivation", selection: $credentials.prf) {
                            if allowsAutomaticPRF { Text("Automatic").tag("") }
                            KeyDerivationOptions()
                        }.labelsHidden()
                    }
                    GridRow {
                        Text("Keyfiles").keyfileDropDestination(for: $credentials.keyfiles)
                        KeyfilePicker(keyfiles: $credentials.keyfiles)
                    }
                }.padding(.top, 6)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(title)
    }
}
