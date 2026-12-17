import Foundation

@main
@MainActor
struct VeraCryptProfileTests {
    private struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    private static func check(_ condition: Bool, _ message: String) throws {
        if !condition { throw Failure(description: message) }
    }

    static func main() async throws {
        let suite = "local.crabcrypt.tests.profile." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let directory = root.appendingPathComponent("VeraCrypt", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let preferences = MountPreferences(defaults: defaults)
        try check(!preferences.emvKeyfilesEnabled, "EMV keyfiles were enabled on a fresh profile.")
        try check(!preferences.closeTokenSessionsAfterMount, "Automatic token session close was enabled on a fresh profile.")
        let credentials = MountCredentialDefaults(defaults: defaults)
        BackgroundPreferences(defaults: defaults).options.enabled = false
        let background = BackgroundPreferences(defaults: defaults, startInBackground: true)
        let privacy = WindowPrivacy(defaults: defaults, arguments: [])
        let history = VolumeHistory(defaults: defaults)
        let favorites = FavoritesStore(file: directory.appendingPathComponent("CrabCrypt Favorites.json"))
        let fixtures = URL(fileURLWithPath: "tests/fixtures", isDirectory: true)
        let keyfile = directory.appendingPathComponent("key & café\rfile")
        let source = directory.appendingPathComponent("Existing VeraCrypt Volume.hc")
        let previous = directory.appendingPathComponent("Previously Mounted.hc")
        try FileManager.default.copyItem(at: fixtures.appendingPathComponent("example.key"), to: keyfile)
        try FileManager.default.copyItem(at: fixtures.appendingPathComponent("keyfile.hc"), to: source)
        try Data().write(to: previous)
        history.enabled = true
        history.record(.file(previous))
        try favorites.save(file: previous, readOnly: false, slot: nil)

        func write(_ name: String, _ xml: String) throws {
            try Data(xml.utf8).write(to: directory.appendingPathComponent(name))
        }
        func escape(_ path: URL) -> String { path.path.replacingOccurrences(of: "&", with: "&amp;") }
        let profileSettings = """
        <VeraCrypt><configuration>
        <config key="MountVolumesReadOnly">1</config>
        <config key="LastSelectedSlotNumber">31</config>
        <config key="NoHardwareCrypto">1</config>
        <config key="PreserveTimestamps">0</config>
        <config key="DefaultPRF">HMAC-Whirlpool</config>
        <config key="DefaultPRF">HMAC-SHA-512</config>
        <config key="CachePasswords">1</config>
        <config key="WipeCacheOnClose">1</config>
        <config key="WipeCacheOnAutoDismount">0</config>
        <config key="CloseSecurityTokenSessionsAfterMount">1</config>
        <config key="UseKeyfiles">1</config>
        <config key="SaveHistory">1</config>
        <config key="MaxVolumeIdleTime">30</config>
        <config key="DismountOnInactivity">1</config>
        <config key="DismountOnLogOff">0</config>
        <config key="DismountOnPowerSaving">1</config>
        <config key="ForceAutoDismount">0</config>
        <config key="CloseBackgroundTaskOnNoVolumes">0</config>
        <config key="BackgroundTaskMenuMountItemsEnabled">0</config>
        <config key="BackgroundTaskMenuOpenItemsEnabled">0</config>
        <config key="BackgroundTaskMenuDismountItemsEnabled">0</config>
        <config key="DisableScreenProtection">1</config>
        </configuration></VeraCrypt>
        """
        try write("Configuration.xml", profileSettings)
        let keyfileXML = "<VeraCrypt><defaultkeyfiles><keyfile>\(escape(keyfile))</keyfile></defaultkeyfiles></VeraCrypt>"
        try write("Default Keyfiles.xml", keyfileXML)
        try write("History.xml", "<VeraCrypt><history><volume>\(escape(source))</volume><volume>/dev/disk8s1</volume></history></VeraCrypt>")
        let favoriteXML = "<VeraCrypt><favorites><volume slotnumber=\"5\" readonly=\"1\">\(escape(source))</volume></favorites></VeraCrypt>"
        try write("Favorite Volumes.xml", favoriteXML)
        if CommandLine.arguments.contains("--reference-profile") { try saveWithVeraCrypt(root: root) }
        let sourceFiles = ["Configuration.xml", "Default Keyfiles.xml", "History.xml", "Favorite Volumes.xml"]
            .map { directory.appendingPathComponent($0) }
        let sourceBytes = try sourceFiles.map { try Data(contentsOf: $0) }

        func apply(tokenSlots: [TokenSlot]? = nil) throws -> (profile: VeraCryptProfile, result: VeraCryptProfile.ImportResult) {
            let profile = try VeraCryptProfile(directory: directory)
            let result = try profile.apply(mount: preferences, credentials: credentials, background: background,
                                           privacy: privacy, history: history, favorites: favorites, tokenSlots: tokenSlots)
            return (profile, result)
        }
        let (profile, localResult) = try apply()
        try check(!localResult.tokensNeedSelection && !localResult.hasUnimportedKeyfiles, "A local keyfile was flagged as unsupported.")
        let storedMount = MountPreferences(defaults: defaults)
        try check(storedMount.lastSelectedSlot == 31, "The imported mount slot did not persist.")
        try check(!storedMount.readWriteByDefault && !storedMount.openFinderAfterMount && !storedMount.preserveContainerTimestamps &&
                  !storedMount.useHardwareAcceleration && storedMount.cachePasswords && storedMount.wipeOnWindowClose &&
                  !storedMount.wipeOnAutomaticEject && storedMount.closeTokenSessionsAfterMount,
                  "The imported mount preferences did not persist.")
        let saved = MountCredentialDefaults(defaults: defaults)
        try check(saved.prf == "sha512" && saved.activeKeyfiles == [.local(keyfile)], "The saved KDF or keyfile path changed.")
        let options = BackgroundPreferences(defaults: defaults).options
        try check(options.enabled && options.idleMinutes == 30 && options.ejectWhenIdle && !options.exitWhenEmpty &&
                  !options.forceAutomaticEject && !options.showFavoriteItems && !options.showOpenItems &&
                  !options.showEjectItems && !options.ejectWhenQuitting && options.ejectWhenSleeping,
                  "Background preferences differed from the profile.")
        try check(profile.allowsWindowSharing && WindowPrivacy(defaults: defaults, arguments: []).disableScreenProtection,
                  "The window preference was lost.")
        try check(VolumeHistory(defaults: defaults).entries == [
            .file(source), .unverifiedDisk("/dev/disk8s1"), .file(previous),
        ], "History merged out of order or trusted an unidentified disk.")
        try check(favorites.favorites.count == 2 && favorites.favorites.last?.mountSlot == 5 &&
                  favorites.favorites.last?.readOnly == true, "Favorites did not merge or lost the imported mount options.")
        try check(try sourceFiles.map { try Data(contentsOf: $0) } == sourceBytes,
                  "Import changed the source profile.")
        try checkProfileExport(root: root, mount: preferences, credentials: credentials, background: background,
                               privacy: privacy, history: history, favorites: favorites)

        if CommandLine.arguments.contains("--live-profile") || CommandLine.arguments.contains("--live") {
            try await live(profile: saved, preferences: storedMount, source: source)
        }

        let emv = EMVKeyfile(uri: "emv://slot/1", label: "EMV card")
        let withEMVXML = keyfileXML.replacingOccurrences(of: "<keyfile>", with: "<keyfile>\(emv.uri)</keyfile><keyfile>")
        let emvEnabled = profileSettings.replacingOccurrences(
            of: "</configuration>", with: "<config key=\"EMVSupportEnabled\">1</config></configuration>")
        try write("Configuration.xml", emvEnabled)
        try write("Default Keyfiles.xml", withEMVXML)
        let (withEMV, emvResult) = try apply()
        let emvDefaults = MountCredentialDefaults(defaults: defaults)
        let emvMount = MountPreferences(defaults: defaults)
        try check(!emvResult.tokensNeedSelection && !emvResult.hasUnimportedKeyfiles && !withEMV.emvKeyfilesWereDisabled &&
                  emvMount.emvKeyfilesEnabled && emvDefaults.activeKeyfiles == [.emv(emv), .local(keyfile)],
                  "The EMV reference or the imported keyfile order did not persist.")
        let authorization = try VolumeKeyfiles.authorization(for: emvDefaults.activeKeyfiles, preferences: emvMount) { _ in
            throw Failure(description: "The EMV reference requested a PKCS#11 PIN.")
        }
        try check(authorization.0.isEmpty && authorization.1.isEmpty,
                  "The EMV reference configured a PKCS#11 provider.")

        let emvDisabled = emvEnabled.replacingOccurrences(of: "key=\"EMVSupportEnabled\">1", with: "key=\"EMVSupportEnabled\">0")
        try write("Configuration.xml", emvDisabled)
        let (withDisabledEMV, disabledResult) = try apply()
        try check(withDisabledEMV.emvKeyfilesWereDisabled && !disabledResult.hasUnimportedKeyfiles &&
                  !MountPreferences(defaults: defaults).emvKeyfilesEnabled &&
                  !credentials.useKeyfiles && credentials.keyfiles == [.emv(emv), .local(keyfile)],
                  "Import activated a default keyfile list whose EMV support was disabled.")
        let session = MountSession(preferences: preferences)
        session.mount(helper: directory.appendingPathComponent("unused-worker"), path: source.path, password: "", pim: "1",
                      backup: false, prf: credentials.prf, keyfiles: credentials.keyfiles)
        try check(session.phase == .idle && session.message?.contains("Use EMV cards as keyfiles") == true,
                  "A disabled EMV keyfile reached the helper or failed without a settings instruction.")
        preferences.emvKeyfilesEnabled = true
        try check(MountPreferences(defaults: defaults).emvKeyfilesEnabled && credentials.keyfiles == emvDefaults.keyfiles,
                  "Re-enabling EMV did not retain the saved references and preference.")
        try write("Configuration.xml", emvEnabled)
        try write("Default Keyfiles.xml", withEMVXML.replacingOccurrences(of: emv.uri, with: "emv://slot/not-a-slot"))
        let (_, withMalformedEMV) = try apply()
        try check(withMalformedEMV.hasUnimportedKeyfiles && !credentials.useKeyfiles &&
                  credentials.keyfiles == [.local(keyfile)], "An invalid EMV URI activated a partial keyfile list.")

        try write("Default Keyfiles.xml", """
        <VeraCrypt><defaultkeyfiles><keyfile>\(escape(keyfile))</keyfile>
        <keyfile>token://slot/1/file/test</keyfile></defaultkeyfiles></VeraCrypt>
        """)
        let (_, withToken) = try apply()
        let unbound = PendingTokenKeyfile(slot: 1, uri: "token://slot/1/file/test", suggestedProvider: nil)
        try check(withToken.tokensNeedSelection && !withToken.hasUnimportedKeyfiles && credentials.activeKeyfiles.isEmpty &&
                  credentials.keyfiles == [.local(keyfile), .pendingToken(unbound)],
                  "An offline keyfile was discarded or a partial list was activated.")

        let provider = directory.appendingPathComponent("Example & Token.dylib")
        let tokenSettings = emvEnabled.replacingOccurrences(
            of: "</configuration>", with: "<config key=\"SecurityTokenLibrary\">\(escape(provider))</config></configuration>")
        let first = TokenSlot(id: 1, label: "Private token", loginRequired: true, protectedAuthenticationPath: false, serial: "-A")
        let second = TokenSlot(id: 2, label: "PIN pad", loginRequired: true, protectedAuthenticationPath: true, serial: "B")
        let privateURI = "token://slot/1/file/cafe\u{301}/test & notes"
        let padURI = "token://slot/2/file/second"
        try write("Configuration.xml", tokenSettings)
        try write("Default Keyfiles.xml", """
        <VeraCrypt><defaultkeyfiles><keyfile>\(privateURI.replacingOccurrences(of: "&", with: "&amp;"))</keyfile>
        <keyfile>\(escape(keyfile))</keyfile><keyfile>\(padURI)</keyfile></defaultkeyfiles></VeraCrypt>
        """)
        let (unapproved, unapprovedResult) = try apply()
        try check(unapproved.tokenModule == provider && unapprovedResult.tokensNeedSelection && credentials.activeKeyfiles.isEmpty,
                  "Import activated a provider that was not selected.")
        let pendingFirst = KeyfileReference.pendingToken(PendingTokenKeyfile(slot: 1, uri: privateURI, suggestedProvider: provider))
        let pendingSecond = KeyfileReference.pendingToken(PendingTokenKeyfile(slot: 2, uri: padURI, suggestedProvider: provider))
        let offline = MountCredentialDefaults(defaults: defaults)
        try check(offline.keyfiles == [pendingFirst, .local(keyfile), pendingSecond] &&
                  offline.useKeyfiles && offline.activeKeyfiles.isEmpty &&
                  offline.providerForTokenResolution == nil && offline.suggestedTokenProvider == provider,
                  "The saved list lost offline references or authorized an unselected provider.")
        do {
            _ = try VolumeKeyfiles.authorization(for: offline.keyfiles) { _ in
                throw Failure(description: "Authorization prompted for PIN before resolving the list.")
            }
            throw Failure(description: "Authorization accepted offline references.")
        } catch {
            try check(error.localizedDescription.contains("Resolve the imported token keyfiles"),
                      "Unresolved references returned the wrong error.")
        }

        let (_, incompleteResult) = try apply(tokenSlots: [first])
        try check(!incompleteResult.hasUnimportedKeyfiles && incompleteResult.tokensNeedSelection &&
                  credentials.hasPendingTokenKeyfiles && credentials.activeKeyfiles.isEmpty,
                  "Import activated a list whose token was absent.")

        try offline.resolveImportedTokenKeyfiles(module: provider, slots: [first])
        let reopened = MountCredentialDefaults(defaults: defaults)
        let chosenFirst = KeyfileReference.token(TokenKeyfileSelection(module: provider, slot: first, uri: privateURI))
        let chosenSecond = KeyfileReference.token(TokenKeyfileSelection(module: provider, slot: second, uri: padURI))
        try check(reopened.keyfiles == [chosenFirst, .local(keyfile), pendingSecond] &&
                  reopened.providerForTokenResolution == provider && reopened.activeKeyfiles.isEmpty,
                  "Partial resolution lost the remaining references.")
        do {
            try reopened.resolveImportedTokenKeyfiles(module: directory.appendingPathComponent("Other provider.dylib"), slots: [second])
            throw Failure(description: "Allowed one default list to mix PKCS#11 providers.")
        } catch is WorkerRequestError {}
        try check(reopened.keyfiles == [chosenFirst, .local(keyfile), pendingSecond],
                  "A mismatched provider changed the saved list.")
        try reopened.resolveImportedTokenKeyfiles(module: provider, slots: [second])
        try check(reopened.activeKeyfiles == [chosenFirst, .local(keyfile), chosenSecond],
                  "Resolving the last token did not restore the saved default-keyfile preference and keyfile order.")

        let (_, completeResult) = try apply(tokenSlots: [first, second])
        let importedDefaults = MountCredentialDefaults(defaults: defaults)
        try check(!completeResult.hasUnimportedKeyfiles && !completeResult.tokensNeedSelection &&
                  importedDefaults.activeKeyfiles == [
                    .token(TokenKeyfileSelection(module: provider, slot: first, uri: privateURI)),
                    .local(keyfile),
                    .token(TokenKeyfileSelection(module: provider, slot: second, uri: padURI)),
                  ], "Imported token references, byte spelling, slot identity or order changed.")
        let importedAuthorization = try VolumeKeyfiles.authorization(for: importedDefaults.activeKeyfiles) { slot in
            try check(slot == first, "Import requested a software PIN for the PIN pad slot.")
            return "test token PIN"
        }
        try check(importedAuthorization.0 == [
            "--token-lib", provider.path, "--token-no-prompt",
            "--token-expected-serial", "1=-A", "--token-expected-serial", "2=B", "--token-pins-stdin",
        ] && !importedAuthorization.1.isEmpty, "The imported token selection omitted its PIN or slot identity.")

        _ = try apply()
        let relocated = MountCredentialDefaults(defaults: defaults)
        let newProvider = directory.appendingPathComponent("Relocated provider.dylib")
        try relocated.resolveImportedTokenKeyfiles(module: newProvider, slots: [])
        let deferred = MountCredentialDefaults(defaults: defaults)
        try check(deferred.providerForTokenResolution == newProvider && deferred.activeKeyfiles.isEmpty &&
                  deferred.keyfiles.map(\.argument) == [privateURI, keyfile.path, padURI],
                  "Resolving with an updated provider discarded a URI or required choosing the provider again.")

        let disabledTokenSettings = tokenSettings.replacingOccurrences(of: "key=\"UseKeyfiles\">1", with: "key=\"UseKeyfiles\">0")
        try write("Configuration.xml", disabledTokenSettings)
        _ = try apply()
        try credentials.resolveImportedTokenKeyfiles(module: provider, slots: [first, second])
        try check(!credentials.hasPendingTokenKeyfiles && credentials.activeKeyfiles.isEmpty,
                  "Resolution enabled default keyfiles that were disabled in VeraCrypt.")

        try write("Default Keyfiles.xml", keyfileXML.replacingOccurrences(of: "</defaultkeyfiles>", with: "<keyfile/></defaultkeyfiles>"))
        let (_, withEmptyKeyfile) = try apply()
        try check(withEmptyKeyfile.hasUnimportedKeyfiles && !credentials.useKeyfiles,
                  "An empty entry activated a partially imported keyfile list.")

        let goodFavorites = favorites.favorites
        try write("Configuration.xml", "<VeraCrypt><configuration><config key=\"MaxVolumeIdleTime\">0</config></configuration></VeraCrypt>")
        try write("Favorite Volumes.xml", favoriteXML.replacingOccurrences(of: "\"5\"", with: "\"65\""))
        do {
            _ = try apply()
            throw Failure(description: "Invalid favorites were accepted.")
        } catch FavoritesError.invalidSlot {}
        try check(!preferences.readWriteByDefault && history.enabled && favorites.favorites == goodFavorites,
                  "Failed import applied a partial profile.")
        try write("Favorite Volumes.xml", "<VeraCrypt><history><volume>\(escape(previous))</volume></history></VeraCrypt>")
        do {
            _ = try apply()
            throw Failure(description: "History was interpreted as a favorites list.")
        } catch is LocalizedError {}
        try check(!preferences.readWriteByDefault && history.enabled && favorites.favorites == goodFavorites,
                  "A wrong profile section changed existing settings.")
        try write("Favorite Volumes.xml", favoriteXML)
        _ = try apply()
        try check(!history.enabled && history.entries.isEmpty && preferences.readWriteByDefault &&
                  !preferences.openFinderAfterMount && !credentials.useKeyfiles && !preferences.emvKeyfilesEnabled &&
                  !preferences.closeTokenSessionsAfterMount,
                  "Import did not apply the reference defaults for omitted settings.")
        print("VeraCrypt profile import and export tests passed.")
    }

    private static func checkProfileExport(root: URL, mount: MountPreferences, credentials: MountCredentialDefaults,
                                           background: BackgroundPreferences, privacy: WindowPrivacy, history: VolumeHistory,
                                           favorites: FavoritesStore) throws {
        let exportRoot = root.appendingPathComponent("Exported profile", isDirectory: true)
        let destination = exportRoot.appendingPathComponent("VeraCrypt", isDirectory: true)
        try FileManager.default.createDirectory(at: exportRoot, withIntermediateDirectories: false)
        let omitted = try VeraCryptProfile.exportProfile(to: destination, mount: mount, credentials: credentials,
                                                        background: background, privacy: privacy, history: history,
                                                        favorites: favorites, configuredProvider: nil)
        try check(omitted == 1, "Export did not skip the unverified recent disk.")
        let file = destination.appendingPathComponent("Configuration.xml")
        let original = try Data(contentsOf: file)
        let overwritten = try? VeraCryptProfile.exportProfile(to: destination, mount: mount, credentials: credentials,
                                                               background: background, privacy: privacy, history: history,
                                                               favorites: favorites, configuredProvider: nil)
        try check(overwritten == nil, "Export replaced an existing profile.")
        try check(try Data(contentsOf: file) == original, "Export touched the existing profile.")
        try check(try FileManager.default.contentsOfDirectory(atPath: exportRoot.path) == ["VeraCrypt"],
                  "A rejected export left a staging folder.")
        if CommandLine.arguments.contains("--reference-profile-export") {
            try saveWithVeraCrypt(root: exportRoot)
            try check(try Data(contentsOf: file) != original, "VeraCrypt did not rewrite the exported configuration.")
        }

        let suite = "local.crabcrypt.tests.profile.export." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let exported = try VeraCryptProfile(directory: destination)
        let newMount = MountPreferences(defaults: defaults)
        let newCredentials = MountCredentialDefaults(defaults: defaults)
        let newBackground = BackgroundPreferences(defaults: defaults)
        let newPrivacy = WindowPrivacy(defaults: defaults, arguments: [])
        let newHistory = VolumeHistory(defaults: defaults)
        let newFavorites = FavoritesStore(file: exportRoot.appendingPathComponent("Favorites.json"))
        _ = try exported.apply(mount: newMount, credentials: newCredentials, background: newBackground,
                               privacy: newPrivacy, history: newHistory, favorites: newFavorites)
        try check(!newMount.readWriteByDefault && !newMount.preserveContainerTimestamps && !newMount.useHardwareAcceleration &&
                  newMount.cachePasswords && newMount.wipeOnWindowClose && !newMount.wipeOnAutomaticEject,
                  "The exported mount settings changed.")
        try check(newMount.lastSelectedSlot == mount.lastSelectedSlot, "The exported mount slot changed.")
        try check(newMount.closeTokenSessionsAfterMount && mount.closeTokenSessionsAfterMount,
                  "The exported close-after-mount preference changed.")
        try check(newCredentials.prf == credentials.prf && newCredentials.activeKeyfiles == credentials.activeKeyfiles,
                  "The exported credential defaults changed.")
        try check(newBackground.options == background.options && newPrivacy.disableScreenProtection == privacy.disableScreenProtection,
                  "The exported background or privacy settings changed.")
        let verifiedHistory = history.entries.filter {
            if case .unverifiedDisk = $0 { return false }
            return true
        }
        try check(newHistory.enabled && newHistory.entries == verifiedHistory, "The exported history changed.")
        try check(try newFavorites.exportXML() == favorites.exportXML(), "The exported favorites changed.")

        newHistory.enabled = false
        newMount.rememberSlot(nil)
        newBackground.options.enabled = false
        let pending = PendingTokenKeyfile(slot: 1, uri: "token://slot/1/file/test",
                                         suggestedProvider: exportRoot.appendingPathComponent("unapproved-provider.dylib"))
        newCredentials.keyfiles = [.pendingToken(pending)]
        newCredentials.useKeyfiles = true
        try newFavorites.importEntries([VeraCryptFavoriteEntry(path: "/dev/disk8s1", mountPoint: "", slot: nil,
                                                               readOnly: true, system: false)])
        let backgroundLaunch = BackgroundPreferences(defaults: defaults, startInBackground: true)
        let privateDestination = exportRoot.appendingPathComponent("History Off", isDirectory: true)
        let omittedFavorites = try VeraCryptProfile.exportProfile(to: privateDestination, mount: newMount,
                                                                 credentials: newCredentials, background: backgroundLaunch,
                                                                 privacy: newPrivacy, history: newHistory,
                                                                 favorites: newFavorites, configuredProvider: nil)
        try check(omittedFavorites == 1, "Export did not skip the unverified disk favorite.")
        let favoritesBytes = try Data(contentsOf: privateDestination.appendingPathComponent("Favorite Volumes.xml"))
        try check(try VeraCryptFavoritesXML.decode(favoritesBytes).allSatisfy { $0.path != "/dev/disk8s1" },
                  "Export included an unverified disk favorite.")
        let historyBytes = try Data(contentsOf: privateDestination.appendingPathComponent("History.xml"))
        try check(try VeraCryptFavoritesXML.decodeHistory(historyBytes).isEmpty, "Export revealed history while it was off.")
        let privatelyExported = try VeraCryptProfile(directory: privateDestination)
        newMount.rememberSlot(1)
        _ = try privatelyExported.apply(mount: newMount, credentials: newCredentials, background: newBackground,
                                        privacy: newPrivacy, history: newHistory, favorites: newFavorites)
        try check(newMount.lastSelectedSlot == nil, "A profile with no selected slot restored an old selection.")
        try check(privatelyExported.tokenModule == nil && !newCredentials.useKeyfiles &&
                  newCredentials.hasPendingTokenKeyfiles && newCredentials.keyfiles.first?.argument == pending.uri,
                  "Export activated an unresolved token or lost its saved reference.")
        try check(backgroundLaunch.options.enabled && !newBackground.options.enabled,
                  "Export saved a temporary background launch override.")
    }

    private static func saveWithVeraCrypt(root: URL) throws {
        let reference = Process()
        reference.executableURL = URL(fileURLWithPath: ProcessInfo.processInfo.environment["VERACRYPT"]
                                      ?? "/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt")
        reference.arguments = ["-t", "--non-interactive", "--load-preferences", "--save-preferences"]
        var environment = ProcessInfo.processInfo.environment
        environment["CFFIXED_USER_HOME"] = root.path
        environment["XDG_CONFIG_HOME"] = root.path
        reference.environment = environment
        reference.standardInput = FileHandle.nullDevice
        let errors = Pipe()
        reference.standardError = errors
        try reference.run()
        let diagnostic = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        reference.waitUntilExit()
        try check(reference.terminationStatus == 0, "VeraCrypt could not save the test profile. \(diagnostic)")
    }

    private static func live(profile: MountCredentialDefaults, preferences: MountPreferences, source: URL) async throws {
        let bundle = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
        guard let helper = bundle?.url(forAuxiliaryExecutable: "crabcrypt") else {
            throw Failure(description: "The packaged worker is missing.")
        }
        let session = MountSession(preferences: preferences)
        session.mount(helper: helper, path: source.path, password: "", pim: "1", backup: true,
                      prf: profile.prf, keyfiles: profile.activeKeyfiles)
        let deadline = ContinuousClock.now + .seconds(30)
        while session.phase != .idle && session.phase != .mounted && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        let mounted = session.volume?.readOnly == true && session.phase == .mounted
        session.unmount()
        let ejectDeadline = ContinuousClock.now + .seconds(30)
        while session.phase != .idle && ContinuousClock.now < ejectDeadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try check(mounted && session.phase == .idle, session.detail ?? "The imported keyfile did not mount and eject the fixture.")
    }
}
