import Darwin
import Foundation

struct VeraCryptProfile {
    struct ImportResult {
        let hasUnimportedKeyfiles: Bool
        let tokensNeedSelection: Bool
    }

    private let settings: [String: String]
    private let keyfiles: [KeyfileReference]
    private let recentPaths: [String]
    private let favoriteEntries: [VeraCryptFavoriteEntry]
    private let idleMinutes: Int
    private static let keyDerivationNames = [
        "sha512": "HMAC-SHA-512", "sha256": "HMAC-SHA-256", "blake2s": "HMAC-BLAKE2s-256",
        "whirlpool": "HMAC-Whirlpool", "streebog": "HMAC-Streebog", "argon2id": "Argon2",
    ]
    let hasUnsupportedKeyfiles: Bool
    let tokenModule: URL?
    var emvKeyfilesWereDisabled: Bool { !emvKeyfilesEnabled && keyfiles.contains(where: \.isEMV) }
    var allowsWindowSharing: Bool { enabled("DisableScreenProtection") }
    private var emvKeyfilesEnabled: Bool { enabled("EMVSupportEnabled") }

    static var defaultDirectory: URL {
        if let location = ProcessInfo.processInfo.environment["XDG_CONFIG_HOME"], !location.isEmpty {
            return URL(fileURLWithPath: location, isDirectory: true).appendingPathComponent("VeraCrypt", isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/VeraCrypt", isDirectory: true)
    }

    init(directory: URL) throws {
        let configuration = try Self.xml(in: directory, named: "Configuration.xml", required: true)
        guard let root = configuration?.rootElement(), root.name == "VeraCrypt",
              let group = root.elements(forName: "configuration").first else {
            throw ProfileError("Choose a VeraCrypt profile folder containing Configuration.xml.")
        }
        var saved: [String: String] = [:]
        for node in group.elements(forName: "config") {
            if let key = node.attribute(forName: "key")?.stringValue { saved[key] = node.stringValue ?? "" }
        }
        settings = saved
        var nodes: [XMLElement] = []
        if let defaults = try Self.xml(in: directory, named: "Default Keyfiles.xml") {
            guard let root = defaults.rootElement(), root.name == "VeraCrypt",
                  let group = root.elements(forName: "defaultkeyfiles").first else {
                throw ProfileError("Default Keyfiles.xml has no VeraCrypt default keyfile list.")
            }
            nodes = group.elements(forName: "keyfile")
        }
        let paths = nodes.map { $0.stringValue ?? "" }
        let emvPrefix = "emv://slot/"
        let tokenPrefix = "token://slot/"
        let provider = saved["SecurityTokenLibrary"].flatMap { path in
            path.hasPrefix("/") ? URL(fileURLWithPath: path) : nil
        }
        let imported = paths.compactMap { path -> KeyfileReference? in
            if path.hasPrefix("/") { return .local(URL(fileURLWithPath: path)) }
            if path.hasPrefix(tokenPrefix) {
                let payload = path.dropFirst(tokenPrefix.count)
                guard let separator = payload.range(of: "/file/", options: .literal),
                      let slot = Self.slotNumber(payload[..<separator.lowerBound]),
                      separator.upperBound < payload.endIndex, !path.utf8.contains(0) else { return nil }
                return .pendingToken(PendingTokenKeyfile(slot: slot, uri: path, suggestedProvider: provider))
            }
            guard path.hasPrefix(emvPrefix) else { return nil }
            let slot = path.dropFirst(emvPrefix.count)
            guard Self.slotNumber(slot) != nil else { return nil }
            return .emv(EMVKeyfile(uri: path, label: "EMV card"))
        }
        keyfiles = imported
        tokenModule = provider
        hasUnsupportedKeyfiles = imported.count != paths.count

        recentPaths = if saved["SaveHistory"].map({ $0 != "0" }) == true,
                         let history = try Self.read(in: directory, named: "History.xml") {
            try VeraCryptFavoritesXML.decodeHistory(history)
        } else { [] }
        favoriteEntries = if let favorites = try Self.read(in: directory, named: "Favorite Volumes.xml") {
            try VeraCryptFavoritesXML.decodeProfileFavorites(favorites)
        } else { [] }
        if let minutes = saved["MaxVolumeIdleTime"] {
            let idleEnabled = saved["DismountOnInactivity"].map { $0 != "0" } ?? false
            let text = minutes.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let duration = Int(text.isEmpty ? "0" : text),
                  duration > 0 || (duration == 0 && !idleEnabled) else {
                throw ProfileError("The VeraCrypt profile has an invalid inactivity timeout.")
            }
            idleMinutes = duration == 0 ? BackgroundOptions().idleMinutes : duration
        } else {
            idleMinutes = BackgroundOptions().idleMinutes
        }
    }

    @MainActor
    func apply(mount: MountPreferences, credentials: MountCredentialDefaults, background: BackgroundPreferences,
               privacy: WindowPrivacy, history: VolumeHistory, favorites: FavoritesStore,
               tokenSlots: [TokenSlot]? = nil) throws -> ImportResult {
        if !favoriteEntries.isEmpty { try favorites.importEntries(favoriteEntries) }
        let restored = if let tokenModule, let tokenSlots {
            keyfiles.map { $0.resolvingToken(module: tokenModule, slots: tokenSlots) }
        } else { keyfiles }
        let unresolvedToken = restored.contains { $0.pendingTokenKeyfile != nil }
        let tokensNeedSelection = unresolvedToken || (tokenSlots == nil &&
            settings["SecurityTokenLibrary"].map { !$0.isEmpty } == true)
        mount.readWriteByDefault = !enabled("MountVolumesReadOnly")
        mount.rememberSlot(settings["LastSelectedSlotNumber"].flatMap {
            Int($0.trimmingCharacters(in: .whitespacesAndNewlines))
        })
        mount.openFinderAfterMount = enabled("OpenExplorerWindowAfterMount")
        mount.preserveContainerTimestamps = enabled("PreserveTimestamps", defaultValue: true)
        mount.useHardwareAcceleration = !enabled("NoHardwareCrypto")
        mount.emvKeyfilesEnabled = emvKeyfilesEnabled
        mount.closeTokenSessionsAfterMount = enabled("CloseSecurityTokenSessionsAfterMount")
        mount.cachePasswords = settings["CachePasswords"] == "1"
        mount.wipeOnAutomaticEject = enabled("WipeCacheOnAutoDismount", defaultValue: true)
        mount.wipeOnWindowClose = enabled("WipeCacheOnClose")
        let algorithm = settings["DefaultPRF"] == "Argon2id" ? "Argon2" : settings["DefaultPRF"]
        credentials.prf = Self.keyDerivationNames.first { $0.value == algorithm }?.key ?? ""
        credentials.keyfiles = restored
        credentials.useKeyfiles = enabled("UseKeyfiles") && !hasUnsupportedKeyfiles && !emvKeyfilesWereDisabled
        privacy.disableScreenProtection = allowsWindowSharing

        var options = background.options
        options.enabled = enabled("BackgroundTaskEnabled", defaultValue: true)
        options.exitWhenEmpty = enabled("CloseBackgroundTaskOnNoVolumes", defaultValue: true)
        options.showFavoriteItems = enabled("BackgroundTaskMenuMountItemsEnabled", defaultValue: true)
        options.showOpenItems = enabled("BackgroundTaskMenuOpenItemsEnabled", defaultValue: true)
        options.showEjectItems = enabled("BackgroundTaskMenuDismountItemsEnabled", defaultValue: true)
        options.ejectWhenQuitting = enabled("DismountOnLogOff", defaultValue: true)
        options.ejectWhenSleeping = enabled("DismountOnPowerSaving")
        options.ejectWhenIdle = enabled("DismountOnInactivity")
        options.forceAutomaticEject = enabled("ForceAutoDismount", defaultValue: true)
        options.idleMinutes = idleMinutes
        background.applySavedOptions(options)

        history.enabled = enabled("SaveHistory")
        history.importPaths(recentPaths)
        return ImportResult(hasUnimportedKeyfiles: hasUnsupportedKeyfiles, tokensNeedSelection: tokensNeedSelection)
    }

    @MainActor
    static func exportProfile(to directory: URL, mount: MountPreferences, credentials: MountCredentialDefaults,
                              background: BackgroundPreferences, privacy: WindowPrivacy, history: VolumeHistory,
                              favorites: FavoritesStore, configuredProvider: URL?) throws -> Int {
        let keyfiles = XMLElement(name: "defaultkeyfiles")
        var requiredProvider: URL?
        for keyfile in credentials.keyfiles {
            if case .token(let selection) = keyfile {
                let provider = selection.module
                if let requiredProvider, requiredProvider.resolvingSymlinksInPath() != provider.resolvingSymlinksInPath() {
                    throw ProfileError("A VeraCrypt profile can use one PKCS#11 provider. Choose default keyfiles from the same provider.")
                }
                requiredProvider = provider
            }
            keyfiles.addChild(XMLElement(name: "keyfile", stringValue: keyfile.argument))
        }

        let recent = XMLElement(name: "history")
        var unavailableRecentDisks = 0
        if history.enabled {
            for entry in history.entries {
                let path: String
                switch entry {
                case .file(let url): path = url.path
                case .unverifiedDisk:
                    unavailableRecentDisks += 1
                    continue
                case .disk:
                    guard case .disk(let disk) = try? entry.resolve() else {
                        unavailableRecentDisks += 1
                        continue
                    }
                    path = disk.deviceURL.path
                }
                recent.addChild(XMLElement(name: "volume", stringValue: path))
            }
        }

        let exportedFavorites = try favorites.exportProfileFavorites()
        let files = [
            ("Configuration.xml", configurationXML(mount: mount, credentials: credentials, background: background,
                                                  privacy: privacy, history: history, provider: requiredProvider ?? configuredProvider)),
            ("Default Keyfiles.xml", VeraCryptFavoritesXML.encodeDocument(keyfiles)),
            ("History.xml", VeraCryptFavoritesXML.encodeDocument(recent)),
            ("Favorite Volumes.xml", exportedFavorites.xml),
        ]
        let stage = directory.deletingLastPathComponent().appendingPathComponent(".CrabCrypt-profile-\(UUID().uuidString)")
        guard mkdir(stage.path, 0o700) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { try? FileManager.default.removeItem(at: stage) }
        for (name, bytes) in files {
            try bytes.write(to: stage.appendingPathComponent(name))
        }
        guard renamex_np(stage.path, directory.path, UInt32(RENAME_EXCL)) == 0 else {
            if errno == EEXIST { throw ProfileError("A file or folder already uses that name. Choose a new profile folder.") }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        return unavailableRecentDisks + exportedFavorites.omittedDisks
    }

    @MainActor
    private static func configurationXML(mount: MountPreferences, credentials: MountCredentialDefaults,
                                         background: BackgroundPreferences, privacy: WindowPrivacy, history: VolumeHistory,
                                         provider: URL?) -> Data {
        let options = background.options
        let configuration = XMLElement(name: "configuration")
        let flags = [
            ("MountVolumesReadOnly", !mount.readWriteByDefault),
            ("OpenExplorerWindowAfterMount", mount.openFinderAfterMount),
            ("PreserveTimestamps", mount.preserveContainerTimestamps),
            ("NoHardwareCrypto", !mount.useHardwareAcceleration),
            ("EMVSupportEnabled", mount.emvKeyfilesEnabled),
            ("CloseSecurityTokenSessionsAfterMount", mount.closeTokenSessionsAfterMount),
            ("CachePasswords", mount.cachePasswords),
            ("WipeCacheOnAutoDismount", mount.wipeOnAutomaticEject),
            ("WipeCacheOnClose", mount.wipeOnWindowClose),
            ("UseKeyfiles", credentials.useKeyfiles && !credentials.hasPendingTokenKeyfiles),
            ("DisableScreenProtection", privacy.disableScreenProtection),
            ("BackgroundTaskEnabled", background.savedEnabled),
            ("CloseBackgroundTaskOnNoVolumes", options.exitWhenEmpty),
            ("BackgroundTaskMenuMountItemsEnabled", options.showFavoriteItems),
            ("BackgroundTaskMenuOpenItemsEnabled", options.showOpenItems),
            ("BackgroundTaskMenuDismountItemsEnabled", options.showEjectItems),
            ("DismountOnLogOff", options.ejectWhenQuitting),
            ("DismountOnPowerSaving", options.ejectWhenSleeping),
            ("DismountOnInactivity", options.ejectWhenIdle),
            ("ForceAutoDismount", options.forceAutomaticEject),
            ("SaveHistory", history.enabled),
        ]
        let values = flags.map { ($0.0, $0.1 ? "1" : "0") } + [
            ("DefaultPRF", keyDerivationNames[credentials.prf] ?? "autodetection"),
            ("SecurityTokenLibrary", provider?.path ?? ""),
            ("MaxVolumeIdleTime", String(options.idleMinutes)),
            ("LastSelectedSlotNumber", String(mount.lastSelectedSlot ?? 0)),
        ]
        for (key, value) in values {
            let node = XMLElement(name: "config", stringValue: value)
            node.addAttribute(XMLNode.attribute(withName: "key", stringValue: key) as! XMLNode)
            configuration.addChild(node)
        }

        return VeraCryptFavoritesXML.encodeDocument(configuration)
    }

    private static func slotNumber(_ digits: Substring) -> UInt64? {
        guard digits.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return UInt64(digits)
    }

    private func enabled(_ key: String, defaultValue: Bool = false) -> Bool {
        settings[key].map { $0 != "0" } ?? defaultValue
    }

    private static func read(in directory: URL, named name: String, required: Bool = false) throws -> Data? {
        do {
            return try Data(contentsOf: directory.appendingPathComponent(name))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile && !required {
            return nil
        } catch {
            throw ProfileError("Couldn’t read \(name). \(error.localizedDescription)")
        }
    }

    private static func xml(in directory: URL, named name: String, required: Bool = false) throws -> XMLDocument? {
        guard let data = try read(in: directory, named: name, required: required) else { return nil }
        guard let xml = String(data: data, encoding: .utf8) else { throw ProfileError("\(name) isn’t valid UTF-8.") }
        // VeraCrypt writes literal carriage returns in keyfile paths.
        let preserved = xml.replacing(#/<keyfile>([^<]*)</keyfile>/#.matchingSemantics(.unicodeScalar)) { match in
            "<keyfile>\(match.1.replacingOccurrences(of: "\r", with: "&#13;"))</keyfile>"
        }
        return try XMLDocument(xmlString: preserved, options: [.nodeLoadExternalEntitiesNever, .nodePreserveWhitespace])
    }

    private struct ProfileError: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }
}
