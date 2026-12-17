import AppKit
import SwiftUI

struct MountPreferencesView: View {
    @ObservedObject var history: VolumeHistory
    let favorites: FavoritesStore
    @ObservedObject private var preferences = MountPreferences.shared
    @State private var aesBackend: AESBackend?
    @State private var backendError: String?
    @State private var pendingProfile: VeraCryptProfile?
    @State private var profileMessage: String?
    @State private var importing = false

    var body: some View {
        Form {
            Picker("Default mount access", selection: $preferences.readWriteByDefault) {
                Text("Read & Write").tag(true)
                Text("Read Only").tag(false)
            }
            Toggle("Open Finder after mounting a volume", isOn: $preferences.openFinderAfterMount)
            Toggle("Preserve container file modification dates", isOn: $preferences.preserveContainerTimestamps)
            Section("Recent volumes") {
                Toggle("Remember recent volumes", isOn: $history.enabled)
                Button("Clear Recent Volumes", action: history.clear).disabled(history.entries.isEmpty)
            }
            Section("AES acceleration") {
                Toggle("Use hardware AES acceleration", isOn: $preferences.useHardwareAcceleration)
                if let aesBackend {
                    LabeledContent("Processor AES support", value: aesBackend.hardwareAvailable ? "Yes" : "No")
                    LabeledContent("AES implementation", value: aesBackend.backend == .hardware ? "Hardware" : "Software")
                }
                if let backendError { Text(backendError).foregroundStyle(.red) }
                Text("Remount open volumes to apply this setting.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Password cache") {
                Toggle("Cache passwords and keyfiles in memory", isOn: $preferences.cachePasswords)
                    .help("Leave the volume password blank to reuse a cached password and keyfile combination. Enter any custom PIM and hidden-volume protection credentials each time.")
                Toggle("Clear cache and close token sessions on automatic eject", isOn: $preferences.wipeOnAutomaticEject)
                Toggle("Clear when closing a volume window", isOn: $preferences.wipeOnWindowClose)
                Button("Wipe Cached Passwords") { preferences.wipePasswords() }
                    .disabled(!preferences.hasCachedPasswords)
            }
            Section("VeraCrypt profile") {
                Button("Import VeraCrypt Profile…", action: selectProfile).disabled(importing)
                Button("Export VeraCrypt Profile…", action: exportProfile).disabled(importing)
                if importing { ProgressView("Importing profile…") }
                if let profileMessage {
                    Text(profileMessage).font(.callout).textSelection(.enabled)
                }
            }
        }
        .padding(24)
        .frame(width: 390)
        .alert("Import VeraCrypt profile?", isPresented: Binding(
            get: { pendingProfile != nil }, set: { if !$0 { pendingProfile = nil } }
        ), presenting: pendingProfile) { profile in
            Button("Cancel", role: .cancel) {}
            if profile.tokenModule != nil {
                Button("Import Settings") { startImport(profile, loadProvider: false) }.keyboardShortcut(.defaultAction)
                Button("Import with Provider") { startImport(profile, loadProvider: true) }
            } else {
                Button("Import") { startImport(profile, loadProvider: false) }.keyboardShortcut(.defaultAction)
            }
        } message: { profile in
            Text("This replaces supported CrabCrypt settings and merges favorites. The imported setting for history controls whether recent volumes are kept."
                 + (profile.tokenModule.map { " Import with Provider loads the PKCS#11 library at \($0.path)." } ?? "")
                 + (profile.hasUnsupportedKeyfiles ? " Reselect unsupported keyfiles before you enable the imported default list." : "")
                 + (profile.allowsWindowSharing ? " This profile allows legacy capture tools to read open CrabCrypt windows." : ""))
        }
        .task(id: preferences.useHardwareAcceleration) {
            aesBackend = nil
            backendError = nil
            guard let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") else {
                backendError = "The CrabCrypt app is missing its volume helper."
                return
            }
            do {
                let data = try await WorkerRequest(arguments: ["aes-backend"], input: Data()).execute(with: helper)
                let result = try JSONDecoder().decode(AESBackend.self, from: data)
                if !Task.isCancelled { aesBackend = result }
            } catch {
                if !Task.isCancelled { backendError = error.localizedDescription }
            }
        }
    }

    private func selectProfile() {
        let picker = NSOpenPanel()
        picker.canChooseFiles = false
        picker.canChooseDirectories = true
        picker.directoryURL = VeraCryptProfile.defaultDirectory
        picker.prompt = "Choose Profile Folder"
        guard picker.runModal() == .OK, let url = picker.url else { return }
        do {
            pendingProfile = try VeraCryptProfile(directory: url)
        } catch {
            profileMessage = error.localizedDescription
        }
    }

    private func exportProfile() {
        guard let directory = NewContainerDestination.choose(title: "Export VeraCrypt profile", suggestedName: "VeraCrypt Profile")
        else { return }
        do {
            let omitted = try VeraCryptProfile.exportProfile(
                to: directory, mount: preferences, credentials: .shared, background: .shared, privacy: .shared,
                history: history, favorites: favorites, configuredProvider: SecurityTokenSession.configuredModule(defaults: .standard)
            )
            var message = "VeraCrypt profile exported."
            if omitted > 0 { message += " Disk entries without a verified current path were skipped." }
            if MountCredentialDefaults.shared.hasPendingTokenKeyfiles {
                message += " Automatic use of default keyfiles is off because some token keyfiles are unresolved."
            }
            profileMessage = message
        } catch {
            profileMessage = error.localizedDescription
        }
    }

    private func startImport(_ profile: VeraCryptProfile, loadProvider: Bool) {
        importing = true
        profileMessage = nil
        Task { await apply(profile, loadProvider: loadProvider) }
    }

    private func apply(_ profile: VeraCryptProfile, loadProvider: Bool) async {
        defer { importing = false }
        var slots: [TokenSlot]?
        var providerError: String?
        if loadProvider, let module = profile.tokenModule {
            let session = SecurityTokenSession(helper: Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"))
            await session.selectModule(module)
            providerError = session.error
            if providerError == nil { slots = session.slots }
        }
        do {
            let result = try profile.apply(mount: preferences, credentials: .shared, background: .shared,
                                           privacy: .shared, history: history, favorites: favorites, tokenSlots: slots)
            if slots != nil, let module = profile.tokenModule {
                SecurityTokenSession.rememberModule(module, defaults: .standard)
            }
            var message = "VeraCrypt profile imported."
            if let providerError { message += " CrabCrypt couldn’t load the PKCS#11 provider. \(providerError)" }
            if MountCredentialDefaults.shared.hasPendingTokenKeyfiles {
                message += " Connect the tokens and resolve the imported keyfiles in Credentials."
            } else if result.tokensNeedSelection {
                message += " Choose the PKCS#11 provider in Security Token Keyfiles."
            }
            if profile.emvKeyfilesWereDisabled { message += " EMV support was off in VeraCrypt." }
            if result.hasUnimportedKeyfiles || profile.emvKeyfilesWereDisabled {
                message += " Review the default keyfiles in Credentials before enabling them."
            }
            profileMessage = message
        } catch {
            profileMessage = error.localizedDescription
        }
    }
}
