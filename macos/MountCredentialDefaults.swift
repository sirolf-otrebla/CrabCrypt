import SwiftUI

@MainActor
final class MountCredentialDefaults: ObservableObject {
    static let shared = MountCredentialDefaults(defaults: .standard)

    private static let prfKey = "defaultMountKeyDerivation"
    private static let useKeyfilesKey = "useDefaultMountKeyfiles"
    private static let keyfilesKey = "defaultMountKeyfiles"

    private let defaults: UserDefaults

    @Published var prf: String {
        didSet { defaults.set(prf, forKey: Self.prfKey) }
    }
    @Published var useKeyfiles: Bool {
        didSet { defaults.set(useKeyfiles, forKey: Self.useKeyfilesKey) }
    }
    @Published var keyfiles: [KeyfileReference] {
        didSet { defaults.set(try? JSONEncoder().encode(keyfiles), forKey: Self.keyfilesKey) }
    }

    init(defaults: UserDefaults) {
        self.defaults = defaults
        prf = defaults.string(forKey: Self.prfKey) ?? ""
        useKeyfiles = defaults.bool(forKey: Self.useKeyfilesKey)
        keyfiles = defaults.data(forKey: Self.keyfilesKey)
            .flatMap { try? JSONDecoder().decode([KeyfileReference].self, from: $0) } ?? []
    }

    var activeKeyfiles: [KeyfileReference] {
        useKeyfiles && !hasPendingTokenKeyfiles ? keyfiles : []
    }

    var hasPendingTokenKeyfiles: Bool { keyfiles.contains { $0.pendingTokenKeyfile != nil } }

    var suggestedTokenProvider: URL? {
        keyfiles.lazy.compactMap { $0.pendingTokenKeyfile?.suggestedProvider }.first
    }

    var providerForTokenResolution: URL? {
        for keyfile in keyfiles {
            if case .token(let selected) = keyfile { return selected.module }
        }
        let configured = SecurityTokenSession.configuredModule(defaults: defaults)
        if let suggestedTokenProvider, suggestedTokenProvider != configured { return nil }
        return configured
    }

    func resolveImportedTokenKeyfiles(module: URL, slots: [TokenSlot]) throws {
        for keyfile in keyfiles {
            if case .token(let selected) = keyfile, selected.module != module {
                throw WorkerRequestError("Choose the same PKCS#11 provider as the other default token keyfiles.")
            }
        }
        keyfiles = keyfiles.map { $0.resolvingToken(module: module, slots: slots) }
        SecurityTokenSession.rememberModule(module, defaults: defaults)
    }

    var hiddenProtection: HiddenProtection {
        HiddenProtection(prf: prf, keyfiles: activeKeyfiles)
    }
}

struct MountCredentialSettings: View {
    @ObservedObject private var defaults = MountCredentialDefaults.shared
    @ObservedObject private var preferences = MountPreferences.shared
    @State private var resolving = false
    @State private var resolutionMessage: String?

    var body: some View {
        Form {
            Picker("Default key derivation", selection: $defaults.prf) {
                Text("Automatic").tag("")
                KeyDerivationOptions()
            }
            Toggle("Use default keyfiles when mounting", isOn: Binding(
                get: { defaults.useKeyfiles && !defaults.hasPendingTokenKeyfiles },
                set: { defaults.useKeyfiles = $0 }
            )).disabled(defaults.hasPendingTokenKeyfiles || resolving)
            LabeledContent {
                KeyfilePicker(keyfiles: $defaults.keyfiles)
            } label: {
                Text("Default keyfiles").keyfileDropDestination(for: $defaults.keyfiles)
            }.disabled(resolving)
            Toggle("Use EMV cards as keyfiles", isOn: $preferences.emvKeyfilesEnabled)
            Toggle("Close security token sessions after mounting", isOn: $preferences.closeTokenSessionsAfterMount)
            if defaults.hasPendingTokenKeyfiles {
                if let provider = defaults.providerForTokenResolution {
                    LabeledContent("PKCS#11 provider", value: provider.path)
                    Button("Resolve Imported Token Keyfiles") { resolve(using: provider) }.disabled(resolving)
                } else {
                    Button("Choose Provider and Resolve…") {
                        if let provider = SecurityTokenSession.chooseModule(startingAt: defaults.suggestedTokenProvider) {
                            resolve(using: provider)
                        }
                    }.disabled(resolving)
                }
            }
            if resolving { ProgressView("Looking for security tokens…") }
            if let resolutionMessage { Text(resolutionMessage).font(.callout).textSelection(.enabled) }
        }
        .padding(24)
        .frame(width: 390)
    }

    private func resolve(using provider: URL) {
        let original = defaults.keyfiles
        let session = SecurityTokenSession(helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"))
        resolving = true
        resolutionMessage = nil
        Task {
            defer { resolving = false }
            await session.selectModule(provider)
            if let error = session.error { resolutionMessage = error; return }
            guard defaults.keyfiles == original else {
                resolutionMessage = "The default keyfile list changed. Resolve the current list."
                return
            }
            do {
                try defaults.resolveImportedTokenKeyfiles(module: provider, slots: session.slots)
                resolutionMessage = defaults.hasPendingTokenKeyfiles
                    ? "Connect the remaining tokens and resolve the list again."
                    : "Imported token keyfiles resolved."
            } catch {
                resolutionMessage = error.localizedDescription
            }
        }
    }
}
