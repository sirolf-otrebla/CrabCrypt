import AppKit
import SwiftUI

struct TokenSlot: Codable, Hashable, Identifiable, Sendable {
    let id: UInt64
    let label: String
    let loginRequired: Bool
    let protectedAuthenticationPath: Bool
    var serial: String? = nil

    enum CodingKeys: String, CodingKey {
        case id = "slot", label, serial
        case loginRequired = "login_required", protectedAuthenticationPath = "protected_authentication_path"
    }

    var needsPIN: Bool { loginRequired && !protectedAuthenticationPath }
    var title: String { label.isEmpty ? "Slot \(id)" : "\(label) · Slot \(id)" }

    func objectName(_ uri: String) -> String {
        let prefix = "token://slot/\(id)/file/".utf8
        guard uri.utf8.starts(with: prefix) else { return uri }
        return String(decoding: uri.utf8.dropFirst(prefix.count), as: UTF8.self)
    }
}

struct TokenKeyfileSelection: Codable, Hashable, Sendable {
    let module: URL
    let slot: TokenSlot
    let uri: String

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.module == rhs.module && lhs.slot == rhs.slot && lhs.uri.utf8.elementsEqual(rhs.uri.utf8)
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(module)
        hasher.combine(slot)
        hasher.combine(Data(uri.utf8))
    }
}

@MainActor
final class SecurityTokenSession: ObservableObject {
    private let helper: URL?
    fileprivate let defaults: UserDefaults?
    fileprivate static let modulePreference = "securityTokenProviderPath"
    private var providerChoice = TokenProviderChoice.configured
    private var needsConfiguredModuleRefresh = false
    @Published private(set) var module: URL?
    @Published private(set) var slots: [TokenSlot] = []
    @Published private(set) var slot: TokenSlot?
    @Published private(set) var objects: [String] = []
    @Published private(set) var listed = false
    @Published private(set) var busy = false
    @Published private(set) var isWriting = false
    @Published private(set) var error: String?
    @Published private(set) var notice: String?

    init(helper: URL?, defaults: UserDefaults? = nil) {
        self.helper = helper
        self.defaults = defaults
    }

    convenience init() {
        self.init(helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"), defaults: .standard)
    }

    func restoreConfiguredModule() async {
        guard case .configured = providerChoice, effectiveModule != nil else { return }
        await refreshEffectiveModule()
    }

    func useProviderChoice(_ choice: TokenProviderChoice) {
        providerChoice = choice
        Task { await refreshEffectiveModule() }
    }

    private var effectiveModule: URL? {
        switch providerChoice {
        case .configured: defaults.flatMap { Self.configuredModule(defaults: $0) }
        case .supplied(let url): url
        }
    }

    private func refreshEffectiveModule() async {
        let next = effectiveModule
        guard module != next else { return }
        if busy {
            needsConfiguredModuleRefresh = true
            return
        }
        await loadModule(next)
    }

    static func configuredModule(defaults: UserDefaults) -> URL? {
        defaults.string(forKey: modulePreference).map { URL(fileURLWithPath: $0) }
    }

    static func rememberModule(_ url: URL, defaults: UserDefaults) {
        defaults.set(url.path, forKey: modulePreference)
    }

    static func chooseModule(startingAt provider: URL? = nil) -> URL? {
        let panel = NSOpenPanel()
        panel.title = "Choose a PKCS#11 provider library"
        panel.prompt = "Choose Library"
        if let provider { panel.directoryURL = provider.deletingLastPathComponent() }
        return panel.runModal() == .OK ? panel.url : nil
    }

    func selectModule(_ url: URL) async {
        guard !busy else { return }
        providerChoice = .configured
        let previousProvider = defaults.flatMap { Self.configuredModule(defaults: $0) }
        await loadModule(url) {
            if let defaults, Self.configuredModule(defaults: defaults) == previousProvider {
                Self.rememberModule(url, defaults: defaults)
            }
        }
    }

    func refreshSelectedModule() async {
        guard !busy, let module else { return }
        switch providerChoice {
        case .configured: await selectModule(module)
        case .supplied: await loadModule(module)
        }
    }

    private func loadModule(_ url: URL?, afterLoad: () -> Void = {}) async {
        module = url
        slots = []
        slot = nil
        objects = []
        listed = false
        if url == nil {
            error = nil
            notice = nil
            return
        }
        await run(["slots", "--json"]) { output in
            slots = try JSONDecoder().decode([TokenSlot].self, from: output)
            if slots.isEmpty { notice = "No initialized tokens were found. Connect a token and refresh." }
            afterLoad()
        }
    }

    func list(_ selected: TokenSlot, pin: String) async {
        guard !busy, slots.contains(selected) else { return }
        slot = selected
        objects = []
        listed = false
        await run(["list", String(selected.id), "--json"], slot: selected, pin: pin) { output in
            objects = try JSONDecoder().decode([String].self, from: output)
            listed = true
        }
    }

    func importKeyfile(_ file: URL, name: String, pin: String) async {
        guard !busy, let slot else { return }
        guard !name.isEmpty, !name.utf8.contains(0) else {
            error = "Enter a keyfile name without NUL characters."; return
        }
        await run(["import", String(slot.id), file.path, "--name=\(name)", "--yes", "--json"],
                  slot: slot, pin: pin, writes: true) { output in
            let uri = try JSONDecoder().decode(String.self, from: output)
            objects.append(uri)
            notice = "Imported “\(slot.objectName(uri))” into \(slot.title)."
        }
    }

    func exportKeyfile(_ uri: String, to destination: URL, pin: String) async {
        guard !busy, let slot, hasObject(uri) else { return }
        await run(["export", uri, destination.path], slot: slot, pin: pin, writes: true) { _ in
            notice = "Exported the keyfile to \(destination.path)."
        }
    }

    func deleteKeyfile(_ uri: String, pin: String) async {
        guard !busy, let slot, hasObject(uri) else { return }
        if objects.filter({ $0.utf8.elementsEqual(uri.utf8) }).count > 1 {
            error = "Multiple objects share this keyfile path. Select the exact object in your token provider’s management software to delete it."
            return
        }
        await run(["delete", uri, "--yes"], slot: slot, pin: pin, writes: true) { _ in
            objects.removeAll { $0.utf8.elementsEqual(uri.utf8) }
            notice = "Deleted “\(slot.objectName(uri))” from \(slot.title)."
        }
    }

    private func hasObject(_ uri: String) -> Bool { objects.contains { $0.utf8.elementsEqual(uri.utf8) } }

    private func run(_ arguments: [String], slot: TokenSlot? = nil, pin: String = "", writes: Bool = false,
                     result: (Data) throws -> Void) async {
        guard let module else { error = "Choose a PKCS#11 provider library."; return }
        guard let helper else { error = "The security-token helper is missing from the CrabCrypt app."; return }
        busy = true
        isWriting = writes
        error = nil
        notice = nil
        defer {
            busy = false
            isWriting = false
            if needsConfiguredModuleRefresh {
                needsConfiguredModuleRefresh = false
                Task { await refreshEffectiveModule() }
            }
        }
        do {
            var args = ["token"] + arguments + ["--token-lib", module.path, "--token-no-prompt"]
            if let serial = slot?.serial { args.append("--token-serial=\(serial)") }
            var input = Data()
            if slot?.needsPIN == true {
                guard !pin.utf8.contains(10), !pin.utf8.contains(13) else {
                    throw WorkerRequestError("Enter the token PIN on a single line.")
                }
                args.append("--token-pin-stdin")
                input.append(contentsOf: pin.utf8)
                input.append(10)
            }
            let request = WorkerRequest(arguments: args, input: input)
            input.removeAll()
            try result(await request.execute(with: helper))
        } catch { self.error = error.localizedDescription }
    }
}

struct SecurityTokenView: View {
    @ObservedObject var session: SecurityTokenSession
    @ObservedObject private var preferences = MountPreferences.shared

    var body: some View {
        if preferences.emvKeyfilesEnabled {
            TabView {
                TokenBrowser(session: session).tabItem { Text("PKCS#11 Tokens") }
                EMVKeyfilePicker().tabItem { Text("EMV Cards") }
            }
        } else {
            TokenBrowser(session: session)
        }
    }
}

struct TokenKeyfilePicker: View {
    let onSelect: (TokenKeyfileSelection) -> Void
    @StateObject private var session = SecurityTokenSession()
    var body: some View { TokenBrowser(session: session, onSelect: onSelect) }
}

struct TokenObject: Identifiable {
    let uri: String
    let count: Int
    let byteSpelling: String?
    var id: Data { Data(uri.utf8) }

    static func rows(_ uris: [String], on slot: TokenSlot) -> [Self] {
        let occurrences = Dictionary(grouping: uris, by: { Data($0.utf8) })
        let normalized = Dictionary(grouping: occurrences.keys, by: { String(decoding: $0, as: UTF8.self) })
        var seen = Set<Data>()
        return uris.compactMap { uri in
            let id = Data(uri.utf8)
            guard seen.insert(id).inserted else { return nil }
            let spelling = (normalized[uri]?.count ?? 0) > 1
                ? slot.objectName(uri).utf8.map { String(format: "%02X", $0) }.joined(separator: " ") : nil
            return Self(uri: uri, count: occurrences[id]?.count ?? 1, byteSpelling: spelling)
        }
    }
}

private struct TokenAction: Identifiable {
    enum Operation {
        case list, add(URL), export(String, URL), delete(String)
    }
    let id = UUID()
    let provider: URL
    let slot: TokenSlot
    let operation: Operation
    var byteSpelling: String?

    var title: String {
        switch operation {
        case .list: "Show Keyfiles"
        case .add: "Import Keyfile"
        case .export: "Export Keyfile"
        case .delete: "Delete Keyfile"
        }
    }
}

private struct TokenBrowser: View {
    @ObservedObject var session: SecurityTokenSession
    var onSelect: ((TokenKeyfileSelection) -> Void)?
    @Environment(\.dismiss) private var dismiss
    @AppStorage private var configuredModulePath: String?
    @State private var selectedSlot: UInt64?
    @State private var selectedObject: Data?
    @State private var action: TokenAction?

    init(session: SecurityTokenSession, onSelect: ((TokenKeyfileSelection) -> Void)? = nil) {
        self.session = session
        self.onSelect = onSelect
        _configuredModulePath = AppStorage(SecurityTokenSession.modulePreference, store: session.defaults)
    }

    private var currentSlot: TokenSlot? { session.slots.first { $0.id == selectedSlot } }
    private var rows: [TokenObject] { currentSlot.map { TokenObject.rows(session.objects, on: $0) } ?? [] }
    private var currentObject: TokenObject? { rows.first { $0.id == selectedObject } }
    private var currentURI: String? { currentObject?.uri }
    private var showingObjects: Bool { currentSlot != nil && session.slot == currentSlot && session.listed }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if onSelect != nil { Text("Choose token keyfile").font(.title2.bold()) }
            Text("PKCS#11 provider").font(.headline)
            HStack {
                if let module = session.module {
                    Text(module.path).lineLimit(2).truncationMode(.middle).help(module.path)
                } else { Text("Choose the library supplied by your token provider.").foregroundStyle(.secondary) }
                Spacer()
                Button("Choose Library…") {
                    if let url = SecurityTokenSession.chooseModule() { reloadTokens(selecting: url) }
                }
                if session.module != nil {
                    Button { reloadTokens() } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Refresh tokens")
                }
            }
            if !session.slots.isEmpty {
                HStack {
                    Picker("Token", selection: Binding(get: { selectedSlot }, set: { selectedSlot = $0; selectedObject = nil })) {
                        Text("Choose a token").tag(Optional<UInt64>.none)
                        ForEach(session.slots) { Text($0.title).tag(Optional($0.id)) }
                    }
                    Button("Show Keyfiles…") {
                        if let slot = currentSlot { begin(.list, for: slot) }
                    }.disabled(currentSlot == nil)
                }
            }
            if showingObjects, let slot = currentSlot {
                Text("Keyfiles").font(.headline)
                if session.objects.isEmpty {
                    Text("This token contains no keyfiles.").foregroundStyle(.secondary)
                } else {
                    List(rows, selection: $selectedObject) { object in
                        VStack(alignment: .leading) {
                            Text(slot.objectName(object.uri))
                            if let spelling = object.byteSpelling { Text("UTF-8  \(spelling)").font(.caption.monospaced()) }
                            if object.count > 1 {
                                Text("\(object.count) objects share this path. Reading or exporting uses the first match.")
                                    .font(.caption)
                            }
                        }.tag(object.id)
                    }.frame(minHeight: 100)
                }
                if onSelect == nil {
                    HStack {
                        Button("Import…") { chooseImport(slot) }
                        Button("Export…") { if let uri = currentURI { chooseExport(slot, uri: uri) } }.disabled(currentURI == nil)
                        Button("Delete…", role: .destructive) {
                            if let uri = currentURI { begin(.delete(uri), for: slot) }
                        }.disabled(currentObject?.count != 1)
                    }
                }
            }
            Spacer(minLength: 0)
            if let error = session.error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            if let notice = session.notice { Text(notice).textSelection(.enabled) }
            if session.busy { ProgressView("Contacting token…").controlSize(.small) }
            if let onSelect {
                HStack {
                    Spacer()
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Use Keyfile") {
                        if let module = session.module, let slot = currentSlot, let uri = currentURI {
                            onSelect(TokenKeyfileSelection(module: module, slot: slot, uri: uri))
                            dismiss()
                        }
                    }.disabled(!showingObjects || currentURI == nil).keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20).frame(minWidth: 480, idealWidth: 580, minHeight: 310, idealHeight: 420)
        .disabled(session.busy)
        .onChange(of: configuredModulePath, initial: true) { _, _ in
            Task { await session.restoreConfiguredModule(); selectOnlySlot() }
        }
        .onChange(of: session.module) { _, _ in
            action = nil
            selectedObject = nil
            selectedSlot = nil
            selectOnlySlot()
        }
        .onChange(of: session.slots) { _, _ in selectOnlySlot() }
        .sheet(item: $action) { requested in
            TokenActionView(action: requested) { pin, name in
                action = nil
                Task { await perform(requested, pin: pin, name: name) }
            }
        }
    }

    private func reloadTokens(selecting module: URL? = nil) {
        selectedSlot = nil
        selectedObject = nil
        Task {
            if let module { await session.selectModule(module) }
            else { await session.refreshSelectedModule() }
            selectOnlySlot()
        }
    }

    private func selectOnlySlot() {
        if session.slots.count == 1 { selectedSlot = session.slots[0].id }
    }

    private func begin(_ operation: TokenAction.Operation, for slot: TokenSlot) {
        guard let provider = session.module else { return }
        let next = TokenAction(provider: provider, slot: slot, operation: operation, byteSpelling: currentObject?.byteSpelling)
        if case .list = operation, !slot.needsPIN {
            Task { await perform(next, pin: "", name: "") }
        } else { action = next }
    }

    private func chooseImport(_ slot: TokenSlot) {
        let provider = session.module
        let panel = NSOpenPanel()
        panel.prompt = "Choose Keyfile"
        if panel.runModal() == .OK, let file = panel.url, provider == session.module {
            begin(.add(file), for: slot)
        }
    }

    private func chooseExport(_ slot: TokenSlot, uri: String) {
        let provider = session.module
        let label = slot.objectName(uri)
        let basename = (label as NSString).lastPathComponent
        if let url = NewContainerDestination.choose(title: "Export token keyfile", suggestedName: basename.isEmpty ? "Exported keyfile" : basename),
           provider == session.module {
            begin(.export(uri, url), for: slot)
        }
    }

    private func perform(_ requested: TokenAction, pin: String, name: String) async {
        guard requested.provider == session.module else { return }
        switch requested.operation {
        case .list: selectedObject = nil; await session.list(requested.slot, pin: pin)
        case .add(let file): await session.importKeyfile(file, name: name, pin: pin)
        case .export(let uri, let destination): await session.exportKeyfile(uri, to: destination, pin: pin)
        case .delete(let uri): await session.deleteKeyfile(uri, pin: pin); selectedObject = nil
        }
    }
}

private struct TokenActionView: View {
    let action: TokenAction
    let submit: (String, String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var name: String

    init(action: TokenAction, submit: @escaping (String, String) -> Void) {
        self.action = action
        self.submit = submit
        if case .add(let file) = action.operation { _name = State(initialValue: file.lastPathComponent) }
        else { _name = State(initialValue: "") }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(action.title).font(.title2.bold())
            Text(action.slot.title)
            switch action.operation {
            case .list: EmptyView()
            case .add(let file):
                Text(file.path).font(.callout).textSelection(.enabled)
                TextField("Name on token", text: $name)
            case .export(let uri, let destination):
                Text("Save a copy of “\(action.slot.objectName(uri))” to \(destination.path). Anyone with access to this file can use it as a keyfile.")
            case .delete(let uri):
                Text("Permanently delete “\(action.slot.objectName(uri))” from this token? Volumes that use it require another copy of the same keyfile.")
            }
            if let spelling = action.byteSpelling {
                switch action.operation {
                case .export, .delete: Text("Keyfile name in UTF-8  \(spelling)").font(.caption.monospaced())
                default: EmptyView()
                }
            }
            if action.slot.needsPIN {
                SecureField("Token PIN", text: $pin)
            } else if action.slot.protectedAuthenticationPath {
                Text("Use the token’s PIN pad if prompted.")
            }
            HStack {
                Spacer()
                if case .delete = action.operation {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.defaultAction)
                    Button("Delete Keyfile", role: .destructive) { confirm() }
                } else {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button(action.title) { confirm() }.keyboardShortcut(.defaultAction).disabled(invalidName)
                }
            }
        }
        .frame(minWidth: 360).padding(20)
    }

    private var invalidName: Bool {
        if case .add = action.operation { return name.isEmpty }
        return false
    }

    private func confirm() {
        let entered = pin
        pin = ""
        submit(entered, name)
    }
}
