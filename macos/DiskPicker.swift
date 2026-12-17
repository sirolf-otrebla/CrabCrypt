import CryptoKit
import Darwin
import DiskArbitration
import Foundation
import IOKit
import SwiftUI

extension NSSavePanel {
    static func volumePickerDirectory(_ directory: URL? = nil, remembersRecentVolumes: Bool) -> URL? {
        directory ?? (remembersRecentVolumes ? nil : FileManager.default.homeDirectoryForCurrentUser)
    }
}

extension NSOpenPanel {
    static func volumeFilePicker(remembersRecentVolumes: Bool) -> NSOpenPanel {
        let panel = NSOpenPanel()
        panel.title = String(localized: "Choose a VeraCrypt container")
        panel.prompt = String(localized: "Choose File")
        panel.directoryURL = volumePickerDirectory(remembersRecentVolumes: remembersRecentVolumes)
        return panel
    }
}

enum DroppedVolumeFiles {
    static func container(_ urls: [URL]) -> URL? {
        guard let first = urls.first, first.isFileURL,
              let resolved = try? resolveFinderAlias(first.resolvingSymlinksInPath())
        else { return nil }
        let target = resolved.resolvingSymlinksInPath()
        return (try? target.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true ? target : nil
    }

    static func keyfiles(_ urls: [URL]) -> [URL] {
        let files = urls.filter(\.isFileURL)
        return (try? files.map { url in
            let target = url.resolvingSymlinksInPath()
            let attributes = try? target.resourceValues(forKeys: [.isAliasFileKey, .isSymbolicLinkKey])
            guard attributes?.isAliasFile == true, attributes?.isSymbolicLink != true else {
                return url
            }
            return try resolveFinderAlias(target)
        }) ?? []
    }

    private static func resolveFinderAlias(_ url: URL) throws -> URL {
        try URL(resolvingAliasFileAt: url, options: [.withoutUI, .withoutMounting])
    }
}

enum MountFolderPolicy: String {
    case restricted
    case allowUserPath = "allow-user-path"
}

enum VolumeKeyDerivation: String, CaseIterable {
    case sha512, sha256, blake2s, whirlpool, streebog, argon2id

    var label: String {
        switch self {
        case .sha512: "SHA-512"
        case .sha256: "SHA-256"
        case .blake2s: "BLAKE2s-256"
        case .whirlpool: "Whirlpool"
        case .streebog: "Streebog"
        case .argon2id: "Argon2id"
        }
    }
}

struct NativeLaunchPims {
    let outer: UInt32?
    let hidden: UInt32?

    init(outer: UInt32? = nil, hidden: UInt32? = nil) {
        self.outer = outer
        self.hidden = hidden
    }

    fileprivate init?(record: Data) {
        guard record.count == 2 * MemoryLayout<UInt32>.size else { return nil }
        let pair = record.withUnsafeBytes { bytes in
            (UInt32(bigEndian: bytes.loadUnaligned(as: UInt32.self)),
             UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: MemoryLayout<UInt32>.size, as: UInt32.self)))
        }
        outer = pair.0 == .max ? nil : pair.0
        hidden = pair.1 == .max ? nil : pair.1
        guard outer != nil || hidden != nil else { return nil }
    }
}

struct NativeLaunchPasswords {
    let outer: String?
    let hidden: String?

    fileprivate init(outer: String? = nil, hidden: String? = nil) {
        self.outer = outer
        self.hidden = hidden
    }

    fileprivate static let frameLimit = 2 * MemoryLayout<UInt16>.size + 2 * 128

    fileprivate init?(record: Data) {
        let headerSize = 2 * MemoryLayout<UInt16>.size
        guard record.count >= headerSize else { return nil }
        let lengths = record.withUnsafeBytes { bytes in
            (UInt16(bigEndian: bytes.loadUnaligned(as: UInt16.self)),
             UInt16(bigEndian: bytes.loadUnaligned(fromByteOffset: MemoryLayout<UInt16>.size, as: UInt16.self)))
        }
        let outerSize = lengths.0 == .max ? 0 : Int(lengths.0)
        let hiddenSize = lengths.1 == .max ? 0 : Int(lengths.1)
        guard outerSize <= 128, hiddenSize <= 128, record.count == headerSize + outerSize + hiddenSize,
              lengths.0 != .max || lengths.1 != .max,
              let outer = String(bytes: record[headerSize..<headerSize + outerSize], encoding: .utf8),
              let hidden = String(bytes: record[(headerSize + outerSize)...], encoding: .utf8) else { return nil }
        self.outer = lengths.0 == .max ? nil : outer
        self.hidden = lengths.1 == .max ? nil : hidden
    }
}

struct NativeLaunchCredentials {
    let pims: NativeLaunchPims
    let passwords: NativeLaunchPasswords
}

final class MountCommandReply: Equatable {
    enum Outcome: UInt8 {
        case cancelled = 0, mounted = 1, failed = 2, alreadyMounted = 4, finderFailed = 5, cancelFailed = 6
    }

    private var pipe: FileHandle?

    init?(pipe: FileHandle) {
        guard fcntl(pipe.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else { return nil }
        self.pipe = pipe
    }

    static func == (lhs: MountCommandReply, rhs: MountCommandReply) -> Bool { lhs === rhs }

    func confirmCaller() -> Bool { sendByte(3) }

    @discardableResult
    func completeMount(_ outcome: Outcome) -> Bool {
        defer { closePipe() }
        return sendByte(outcome.rawValue)
    }

    private func sendByte(_ byte: UInt8) -> Bool {
        guard let pipe else { return false }
        do {
            try pipe.write(contentsOf: Data([byte]))
            return true
        } catch {
            closePipe()
            return false
        }
    }

    private func closePipe() {
        try? pipe?.close()
        pipe = nil
    }
}

enum NativeMountLaunchTicket {
    static var registry: URL? {
        var storage = [CChar](repeating: 0, count: Int(PATH_MAX))
        return storage.withUnsafeMutableBufferPointer { buffer in
            let size = confstr(_CS_DARWIN_USER_TEMP_DIR, buffer.baseAddress, buffer.count)
            guard size > 0, size <= buffer.count, let path = buffer.baseAddress else { return nil }
            return URL(fileURLWithFileSystemRepresentation: path, isDirectory: true, relativeTo: nil)
                .appendingPathComponent("CrabCrypt-sessions", isDirectory: true)
        }
    }

    static func consumeTicket(_ name: Substring, prefix: String, query: String?, carriesPims: Bool,
                              carriesPasswords: Bool = false, registry: URL?) -> NativeLaunchCredentials? {
        guard let marker = markerURL(name, prefix: prefix, query: query, registry: registry) else { return nil }
        return consumeCredentials(in: marker, carriesPims: carriesPims, carriesPasswords: carriesPasswords)
    }

    struct MountCommand {
        let credentials: NativeLaunchCredentials
        let reply: MountCommandReply
    }

    static func consumeMountCommand(_ name: Substring, prefix: String, query: String?, carriesPims: Bool,
                                    carriesPasswords: Bool, registry: URL?) -> MountCommand? {
        guard let marker = markerURL(name, prefix: prefix, query: query, registry: registry),
              let pipe = takeRecord("mount-result", in: marker, type: S_IFIFO, flags: O_WRONLY),
              let reply = MountCommandReply(pipe: pipe),
              let credentials = consumeCredentials(in: marker, carriesPims: carriesPims,
                                                    carriesPasswords: carriesPasswords) else { return nil }
        return MountCommand(credentials: credentials, reply: reply)
    }

    private static func consumeCredentials(in marker: URL, carriesPims: Bool,
                                           carriesPasswords: Bool) -> NativeLaunchCredentials? {
        let passwords = carriesPasswords ? consumePasswords(in: marker) : NativeLaunchPasswords()
        if carriesPasswords && passwords == nil { return nil }
        let pims = carriesPims ? consumePims(in: marker) : NativeLaunchPims()
        guard let pims, let passwords, removeMarker(marker) else { return nil }
        return NativeLaunchCredentials(pims: pims, passwords: passwords)
    }

    static func consumeReport(_ name: Substring, registry: URL?) -> MountedVolumeReport? {
        guard let marker = markerURL(name, prefix: "volume-report-request-", query: nil, registry: registry),
              let data = consumeRecord("report", in: marker, type: S_IFREG, size: nil),
              removeMarker(marker) else { return nil }
        return try? JSONDecoder().decode(MountedVolumeReport.self, from: data)
    }

    private static func markerURL(_ name: Substring, prefix: String, query: String?, registry: URL?) -> URL? {
        guard name.hasPrefix(prefix), let registry else { return nil }
        let token = name.dropFirst(prefix.count).utf8
        guard token.count == 32, token.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        var markerName = String(name)
        if let query {
            guard !query.isEmpty else { return nil }
            // Bind the exact query to the directory created by the CLI.
            markerName += "-" + SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        }
        return registry.appendingPathComponent(markerName, isDirectory: true)
    }

    private static func consumePims(in marker: URL) -> NativeLaunchPims? {
        guard var record = consumeRecord("pims", in: marker, type: S_IFREG,
                                         size: 2 * MemoryLayout<UInt32>.size) else { return nil }
        defer { record.resetBytes(in: record.indices) }
        return NativeLaunchPims(record: record)
    }

    private static func consumePasswords(in marker: URL) -> NativeLaunchPasswords? {
        guard var record = consumeRecord("passwords", in: marker, type: S_IFIFO,
                                         size: NativeLaunchPasswords.frameLimit) else { return nil }
        defer { record.resetBytes(in: record.indices) }
        return NativeLaunchPasswords(record: record)
    }

    private static func consumeRecord(_ name: String, in marker: URL, type: mode_t, size: Int?) -> Data? {
        guard let file = takeRecord(name, in: marker, type: type, flags: O_RDONLY) else { return nil }
        if let size { return try? file.read(upToCount: size + 1) }
        return try? file.readToEnd()
    }

    private static func takeRecord(_ name: String, in marker: URL, type: mode_t, flags: Int32) -> FileHandle? {
        let directory = marker.withUnsafeFileSystemRepresentation { path in
            path.map { open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) } ?? -1
        }
        guard directory >= 0 else { return nil }
        defer { close(directory) }
        let descriptor = openat(directory, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        // Only the process that unlinks the record can consume it.
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == type,
              unlinkat(directory, name, 0) == 0 else { return nil }
        return file
    }

    private static func removeMarker(_ marker: URL) -> Bool {
        return marker.withUnsafeFileSystemRepresentation { path in
            guard let path else { return false }
            return rmdir(path) == 0
        }
    }
}

struct MountedVolumeReport: Decodable {
    enum Kind: String, Decodable {
        case list, properties, error

        var title: String {
            switch self {
            case .list: String(localized: "Mounted Volumes")
            case .properties: String(localized: "Volume Properties")
            case .error: String(localized: "Couldn’t List Mounted Volumes")
            }
        }
    }

    let kind: Kind
    let text: String

    static func consumeLaunchRequest(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) -> Self? {
        let endpoint = "crabcrypt://volume-report/"
        let address = url.absoluteString
        guard address.hasPrefix(endpoint) else { return nil }
        return NativeMountLaunchTicket.consumeReport(address.dropFirst(endpoint.count), registry: registry)
    }
}

enum TokenProviderChoice: Equatable {
    case configured
    case supplied(URL?)
}

struct TokenToolLaunchRequest {
    let provider: TokenProviderChoice

    init?(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "crabcrypt", components.host == "security-token-keyfiles",
              components.user == nil, components.password == nil, components.port == nil, components.fragment == nil,
              components.percentEncodedPath.hasPrefix("/"), let items = components.queryItems, items.count == 1,
              let item = items.first, item.name == "module", let path = item.value,
              path.isEmpty || (path.hasPrefix("/") && !path.utf8.contains(0)),
              NativeMountLaunchTicket.consumeTicket(components.percentEncodedPath.dropFirst(), prefix: "token-module-request-",
                                                    query: components.percentEncodedQuery, carriesPims: false,
                                                    registry: registry) != nil else { return nil }
        provider = .supplied(path.isEmpty ? nil : URL(fileURLWithFileSystemRepresentation: path, isDirectory: false, relativeTo: nil))
    }
}

enum LaunchKeyfile: Equatable {
    case local(URL)
    case token(slot: UInt64, uri: String)
    case emv(String)

    var localPath: URL? {
        if case .local(let url) = self { return url }
        return nil
    }

    init?(profileURI: String) {
        guard !profileURI.utf8.contains(0) else { return nil }
        let tokenPrefix = "token://slot/"
        if profileURI.hasPrefix(tokenPrefix) {
            let payload = profileURI.dropFirst(tokenPrefix.count)
            guard let separator = payload.range(of: "/file/", options: .literal),
                  separator.upperBound < payload.endIndex, let slot = Self.slotNumber(payload[..<separator.lowerBound]) else { return nil }
            self = .token(slot: slot, uri: profileURI)
        } else if profileURI.hasPrefix("emv://slot/"),
                  Self.slotNumber(profileURI.dropFirst("emv://slot/".count)) != nil {
            self = .emv(profileURI)
        } else { return nil }
    }

    private static func slotNumber(_ digits: Substring) -> UInt64? {
        guard digits.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return UInt64(digits)
    }
}

private struct MountKeyfilePreset: Equatable {
    private(set) var entries: [LaunchKeyfile]?

    mutating func appendKeyfilePath(_ value: String, acceptsProfileURI: Bool = false) -> Bool {
        if value.isEmpty, entries == nil {
            entries = []
            return true
        }
        guard entries?.isEmpty != true, !value.utf8.contains(0) else { return false }
        let entry: LaunchKeyfile
        if value.hasPrefix("/") {
            entry = .local(URL(fileURLWithFileSystemRepresentation: value, isDirectory: false, relativeTo: nil))
        } else if acceptsProfileURI, let parsed = LaunchKeyfile(profileURI: value) { entry = parsed }
        else { return false }
        if entries == nil { entries = [entry] }
        else { entries?.append(entry) }
        return true
    }
}

struct HiddenMountPreset: Equatable {
    fileprivate(set) var choice: Bool?
    fileprivate(set) var prf: VolumeKeyDerivation?
    fileprivate(set) var pim: UInt32?
    fileprivate(set) var password: String?
    private var files = MountKeyfilePreset()

    var keyfiles: [URL]? { files.entries?.compactMap(\.localPath) }
    var protectHidden: Bool? { keyfiles != nil || pim != nil || password != nil ? true : choice }
    var hasOverrides: Bool { choice != nil || prf != nil || keyfiles != nil || pim != nil || password != nil }
    var hasSuppliedKeyfiles: Bool { keyfiles?.isEmpty == false }

    fileprivate mutating func appendKeyfilePath(_ value: String) -> Bool {
        files.appendKeyfilePath(value)
    }

    mutating func preserveCredentials(from previous: Self) {
        if choice != false && keyfiles == nil { files = previous.files }
        if choice != false && pim == nil { pim = previous.pim }
        if choice != false && password == nil { password = previous.password }
        if choice == nil { choice = previous.choice }
        if prf == nil { prf = previous.prf }
    }

    mutating func discardPassword() {
        if password != nil { choice = true }
        password = nil
    }
}

struct MountProfileOptions {
    let updateTimestamps: Bool
    let useHardwareAcceleration: Bool
    var emvEnabled = false
    var closeTokenSessions = false
}

struct MountPreset: Equatable {
    private(set) var slot: Int?
    private(set) var noFilesystem = false
    private(set) var readOnly = false
    private(set) var backupHeader = false
    private(set) var updateTimestamps = false
    private(set) var allowsSharedContainer = false
    private(set) var exploreAfterMount = false
    private(set) var protection = HiddenMountPreset()
    private(set) var prf: VolumeKeyDerivation?
    private(set) var pim: UInt32?
    private(set) var carriesPims = false
    private(set) var password: String?
    private(set) var carriesPasswords = false
    private(set) var usesProfile = false
    private(set) var profileFavoritesFile: URL?
    private(set) var profileProvider: URL?
    private var cachePassword = false
    private var noHardwareCrypto = false
    private var emvEnabled = false
    private var closeTokenSessions = false
    private var files = MountKeyfilePreset()

    var keyfiles: [LaunchKeyfile]? { files.entries }
    var protectHidden: Bool? { protection.protectHidden }
    var cachePasswordOverride: Bool? { usesProfile ? cachePassword : nil }
    var prfOverride: String? { prf?.rawValue ?? (usesProfile ? "" : nil) }
    var profileOptions: MountProfileOptions? {
        usesProfile ? MountProfileOptions(updateTimestamps: updateTimestamps, useHardwareAcceleration: !noHardwareCrypto,
                                          emvEnabled: emvEnabled, closeTokenSessions: closeTokenSessions) : nil
    }
    fileprivate var hasValidProfileKeyfiles: Bool {
        usesProfile || (profileProvider == nil && keyfiles?.contains(where: { $0.localPath == nil }) != true)
    }
    var needsTicket: Bool { usesProfile || profileFavoritesFile != nil || allowsSharedContainer || hasPrivateCredentials }
    private var hasPrivateCredentials: Bool { protection.hasOverrides || carriesPims || pim != nil || carriesPasswords }

    init() {}

    init?(components: URLComponents) {
        for item in components.queryItems ?? [] {
            if item.name == "explore", item.value == "1", !exploreAfterMount {
                exploreAfterMount = true
                continue
            }
            guard let value = item.value, setOption(item.name, value: value) else { return nil }
        }
        guard hasValidProfileKeyfiles else { return nil }
    }

    var hasMountOptions: Bool {
        usesProfile || readOnly || updateTimestamps || allowsSharedContainer || exploreAfterMount || hasUnlockOptions
    }

    var hasUnlockOptions: Bool {
        slot != nil || noFilesystem || backupHeader || protection.hasOverrides || prf != nil || keyfiles != nil || pim != nil || password != nil
    }

    mutating func applyPrivatePims(_ pims: NativeLaunchPims) {
        pim = pims.outer
        protection.pim = pims.hidden
    }

    mutating func applyPrivateCredentials(_ credentials: NativeLaunchCredentials) {
        applyPrivatePims(credentials.pims)
        password = credentials.passwords.outer
        protection.password = credentials.passwords.hidden
    }

    mutating func discardPasswords() {
        password = nil
        protection.discardPassword()
    }

    mutating func preserveProtectedAccess(from previous: Self?) {
        guard !usesProfile, let previous, !previous.usesProfile,
              previous.hasPrivateCredentials || hasPrivateCredentials else { return }
        if pim == nil { pim = previous.pim }
        if password == nil { password = previous.password }
        protection.preserveCredentials(from: previous.protection)
        readOnly = readOnly || previous.readOnly
    }

    mutating func setOption(_ name: String, value: String) -> Bool {
        switch name {
        case "slot" where slot == nil:
            guard let number = Int(value), (1...64).contains(number) else { return false }
            slot = number
        case "filesystem" where value == "none" && !noFilesystem:
            noFilesystem = true
        case "readonly" where value == "1" && !readOnly:
            readOnly = true
        case "headerbak" where value == "1" && !backupHeader:
            backupHeader = true
        case "timestamp" where value == "1" && !updateTimestamps:
            updateTimestamps = true
        case "allow-shared-container" where value == "1" && !allowsSharedContainer:
            allowsSharedContainer = true
        case "pims" where value == "1" && !carriesPims:
            carriesPims = true
        case "passwords" where value == "1" && !carriesPasswords:
            carriesPasswords = true
        case "profile" where value == "1" && !usesProfile:
            usesProfile = true
        case "profile-provider" where profileProvider == nil && value.hasPrefix("/") && !value.utf8.contains(0):
            profileProvider = URL(fileURLWithFileSystemRepresentation: value, isDirectory: false, relativeTo: nil)
        case "profile-emv" where value == "1" && !emvEnabled:
            emvEnabled = true
        case "close-token-sessions" where value == "1" && !closeTokenSessions:
            closeTokenSessions = true
        case "profile-favorites" where profileFavoritesFile == nil && value.hasPrefix("/") && !value.utf8.contains(0):
            profileFavoritesFile = URL(fileURLWithFileSystemRepresentation: value, isDirectory: false, relativeTo: nil)
        case "cache-password" where value == "1" && !cachePassword:
            cachePassword = true
        case "no-hardware-crypto" where value == "1" && !noHardwareCrypto:
            noHardwareCrypto = true
        case "protect-hidden" where protection.choice == nil && (value == "0" || value == "1"):
            protection.choice = value == "1"
        case "hash" where prf == nil:
            guard let algorithm = VolumeKeyDerivation(rawValue: value) else { return false }
            prf = algorithm
        case "protection-hash" where protection.prf == nil:
            guard let algorithm = VolumeKeyDerivation(rawValue: value) else { return false }
            protection.prf = algorithm
        case "keyfile":
            return files.appendKeyfilePath(value, acceptsProfileURI: true)
        case "protection-keyfile":
            return protection.appendKeyfilePath(value)
        default:
            return false
        }
        return true
    }

}

struct DeviceScanRequest: Equatable {
    let id = UUID()
    private(set) var preset: MountPreset

    init(preset: MountPreset) {
        self.preset = preset
    }

    func preservingProtectedAccess(from previous: Self?) -> Self {
        var merged = self
        merged.preset.preserveProtectedAccess(from: previous?.preset)
        return merged
    }

    init?(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "crabcrypt", components.host == "auto-mount-devices",
              components.user == nil, components.password == nil, components.port == nil,
              components.fragment == nil,
              var preset = MountPreset(components: components) else { return nil }
        if preset.needsTicket || preset.exploreAfterMount {
            guard components.percentEncodedPath.hasPrefix("/"),
                  let credentials = NativeMountLaunchTicket.consumeTicket(components.percentEncodedPath.dropFirst(), prefix: "device-request-",
                                                                           query: components.percentEncodedQuery, carriesPims: preset.carriesPims,
                                                                           carriesPasswords: preset.carriesPasswords, registry: registry) else { return nil }
            preset.applyPrivateCredentials(credentials)
        } else if !components.path.isEmpty { return nil }
        self.preset = preset
    }
}

struct MountFileRequest {
    private let preset: MountPreset
    private let command: NativeMountLaunchTicket.MountCommand

    init?(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "crabcrypt-mount", components.host == "choose",
              components.user == nil, components.password == nil, components.port == nil,
              components.fragment == nil, components.percentEncodedPath.hasPrefix("/"),
              let preset = MountPreset(components: components),
              let command = NativeMountLaunchTicket.consumeMountCommand(components.percentEncodedPath.dropFirst(),
                                                                        prefix: "choose-file-request-",
                                                                        query: components.percentEncodedQuery,
                                                                        carriesPims: preset.carriesPims,
                                                                        carriesPasswords: preset.carriesPasswords,
                                                                        registry: registry) else { return nil }
        self.preset = preset
        self.command = command
    }

    func documentRequest(for file: URL) -> VolumeDocumentRequest? {
        guard command.reply.confirmCaller() else { return nil }
        var preset = self.preset
        preset.applyPrivateCredentials(command.credentials)
        return VolumeDocumentRequest(selectedFile: file, preset: preset, mountReply: command.reply)
    }

    func completeMount(_ outcome: MountCommandReply.Outcome) {
        command.reply.completeMount(outcome)
    }
}

struct VolumeDocumentRequest: Equatable {
    let id = UUID()
    private(set) var optionsApplied = false
    let sourceURL: URL
    let disk: ExternalDiskChoice?
    let explore: Bool
    let mountFolder: URL?
    let mountFolderPolicy: MountFolderPolicy?
    let systemScope: Bool
    let mountReply: MountCommandReply?
    private(set) var preset: MountPreset

    var slot: Int? { preset.slot }
    var noFilesystem: Bool { preset.noFilesystem }
    var readOnly: Bool { preset.readOnly }
    var backupHeader: Bool { preset.backupHeader }
    var updateTimestamps: Bool { preset.updateTimestamps }
    var allowsSharedContainer: Bool { preset.allowsSharedContainer }
    var protectHidden: Bool? { preset.protectHidden }
    var protection: HiddenMountPreset { preset.protection }
    var prf: VolumeKeyDerivation? { preset.prf }
    var pim: UInt32? { preset.pim }
    var password: String? { preset.password }
    var keyfiles: [LaunchKeyfile]? { preset.keyfiles }
    var usesProfile: Bool { preset.usesProfile }
    var cachePassword: Bool? { preset.cachePasswordOverride }
    var prfOverride: String? { preset.prfOverride }
    var profileOptions: MountProfileOptions? { preset.profileOptions }

    var hasMountOptions: Bool {
        preset.hasMountOptions || mountFolder != nil || systemScope
    }

    func preservingProtectedAccess(from previous: Self?) -> Self {
        var merged = self
        if let previous, !previous.optionsApplied {
            merged.preset.preserveProtectedAccess(from: previous.preset)
        }
        return merged
    }

    func markingOptionsApplied() -> Self {
        var applied = self
        applied.optionsApplied = true
        applied.preset.discardPasswords()
        return applied
    }

    fileprivate init?(selectedFile: URL, preset: MountPreset, mountReply: MountCommandReply) {
        guard let source = DroppedVolumeFiles.container([selectedFile]) else { return nil }
        sourceURL = source
        disk = nil
        explore = preset.exploreAfterMount
        mountFolder = nil
        mountFolderPolicy = nil
        systemScope = false
        self.mountReply = mountReply
        self.preset = preset
    }

    init?(_ url: URL, registry: URL? = NativeMountLaunchTicket.registry) {
        let candidate: URL
        var reply: MountCommandReply?
        if url.isFileURL {
            candidate = url
            disk = nil
            explore = false
            mountFolder = nil
            mountFolderPolicy = nil
            systemScope = false
            preset = MountPreset()
        } else {
            guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
                  components.scheme == "crabcrypt-mount", let action = components.host,
                  action == "open" || action == "explore", let items = components.queryItems else { return nil }
            var path: String?
            var deviceID: UInt64?
            var requestedPreset = MountPreset()
            var requestedFolder: URL?
            var allowUserPath = false
            var requestedSystemScope = false
            for item in items {
                guard let value = item.value else { return nil }
                switch item.name {
                case "path" where path == nil && value.hasPrefix("/"):
                    path = value
                case "device" where deviceID == nil:
                    guard let id = UInt64(value), id != 0 else { return nil }
                    deviceID = id
                case "mountpoint" where requestedFolder == nil && value.hasPrefix("/"):
                    requestedFolder = URL(fileURLWithPath: value, isDirectory: true)
                case "allow-insecure-mount" where value == "1" && !allowUserPath:
                    allowUserPath = true
                case "system" where value == "1" && !requestedSystemScope:
                    requestedSystemScope = true
                default:
                    guard requestedPreset.setOption(item.name, value: value) else { return nil }
                }
            }
            guard let path, requestedPreset.hasValidProfileKeyfiles, !(requestedPreset.noFilesystem && requestedFolder != nil),
                  !allowUserPath || requestedFolder != nil else { return nil }
            if let deviceID {
                guard let choice = ExternalDiskChoice(devicePath: path, id: deviceID) else { return nil }
                disk = choice
                candidate = choice.deviceURL
            } else {
                guard !requestedSystemScope else { return nil }
                disk = nil
                candidate = URL(fileURLWithPath: path)
            }
            explore = action == "explore"
            mountFolder = requestedFolder
            mountFolderPolicy = requestedFolder.map { _ in allowUserPath ? .allowUserPath : .restricted }
            systemScope = requestedSystemScope
            let name = components.percentEncodedPath.dropFirst()
            let prefix = explore ? "explore-request-" : "document-request-"
            let commandPrefix = "mount-" + prefix
            if name.hasPrefix(commandPrefix) || requestedPreset.needsTicket {
                guard components.user == nil, components.password == nil, components.port == nil,
                      components.fragment == nil, components.percentEncodedPath.hasPrefix("/") else { return nil }
                if name.hasPrefix(commandPrefix) {
                    guard let command = NativeMountLaunchTicket.consumeMountCommand(name, prefix: commandPrefix,
                                                                                     query: components.percentEncodedQuery,
                                                                                     carriesPims: requestedPreset.carriesPims,
                                                                                     carriesPasswords: requestedPreset.carriesPasswords,
                                                                                     registry: registry) else { return nil }
                    requestedPreset.applyPrivateCredentials(command.credentials)
                    reply = command.reply
                } else {
                    guard let credentials = NativeMountLaunchTicket.consumeTicket(name, prefix: prefix, query: components.percentEncodedQuery,
                                                                                    carriesPims: requestedPreset.carriesPims,
                                                                                    carriesPasswords: requestedPreset.carriesPasswords,
                                                                                    registry: registry) else { return nil }
                    requestedPreset.applyPrivateCredentials(credentials)
                }
            } else if !components.path.isEmpty { return nil }
            preset = requestedPreset
        }
        if disk != nil {
            sourceURL = candidate
        } else {
            guard let container = DroppedVolumeFiles.container([candidate]) else {
                reply?.completeMount(.failed)
                return nil
            }
            sourceURL = container
        }
        mountReply = reply
    }
}

struct ExternalDiskChoice: Identifiable, Equatable, Sendable {
    let id: UInt64
    let name: String
    let detail: String
    let deviceURL: URL
    let isPartition: Bool
    var size: UInt64? = nil

    func validatedDeviceURL() throws -> URL {
        try validatedDeviceURL(currentID: ExternalDiskInventory.registryID)
    }

    func validatedDeviceURL(currentID: (String) -> UInt64?) throws -> URL {
        guard currentID(deviceURL.lastPathComponent) == id else {
            throw DiskPickerError.disconnected
        }
        return deviceURL
    }
}

extension ExternalDiskChoice {
    init?(devicePath: String, id: UInt64) {
        guard devicePath.hasPrefix("/dev/disk") else { return nil }
        let parts = devicePath.dropFirst("/dev/disk".count).split(separator: "s", omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } }) else { return nil }
        let url = URL(fileURLWithPath: devicePath)
        self.init(id: id, name: url.lastPathComponent, detail: devicePath,
                  deviceURL: url, isPartition: parts.count > 1)
    }
}

private enum DiskPickerError: LocalizedError {
    case disconnected, unavailable

    var errorDescription: String? {
        switch self {
        case .disconnected: return String(localized: "This disk has disconnected or changed. Choose the disk again.")
        case .unavailable: return String(localized: "macOS couldn’t list disks. Try again.")
        }
    }
}

struct ExternalDiskInventory {
    enum Scope { case external, all, autoMount }

    private struct DeviceNames: Decodable {
        let AllDisks: [String]
    }

    struct Media {
        let id: UInt64
        let wholeID: UInt64
        let model: String?
        let connection: String?
        var isDiskImage = false
    }

    private struct Inventory: Decodable {
        let AllDisksAndPartitions: [Entry]

        struct Entry: Decodable {
            let DeviceIdentifier: String
            let Size: Int64?
            let VolumeName: String?
            let Partitions: [Entry]?
            let APFSVolumes: [Entry]?

            var children: [Entry] { (Partitions ?? []) + (APFSVolumes ?? []) }
        }
    }

    private static func list(_ restrictions: String...) throws -> Data {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        process.arguments = ["list", "-plist"] + restrictions
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw DiskPickerError.unavailable }
        return data
    }

    static func load() throws -> [ExternalDiskChoice] {
        try load(.external)
    }

    static func allDisks() throws -> [ExternalDiskChoice] {
        try load(.all)
    }

    static func batchCandidates() throws -> [ExternalDiskChoice] {
        try load(.autoMount)
    }

    private static func load(_ scope: Scope) throws -> [ExternalDiskChoice] {
        guard let session = DASessionCreate(nil) else { throw DiskPickerError.unavailable }
        let external = scope == .external
        let physical: Set<String> = if external {
            Set(try PropertyListDecoder().decode(DeviceNames.self, from: list("external", "physical")).AllDisks)
        } else {
            []
        }
        return try load(list: { try external ? list("external") : list() }, scope: scope, media: { name in
            guard let disk = DADiskCreateFromBSDName(nil, session, name),
                  let id = mediaID(disk), let whole = DADiskCopyWholeDisk(disk),
                  let wholeID = mediaID(whole) else { return nil }
            let info = DADiskCopyDescription(disk) as? [String: Any]
            let mediaName = (info?[kDADiskDescriptionMediaNameKey as String] as? String)?.trimmedName
            let model = (info?[kDADiskDescriptionDeviceModelKey as String] as? String)?.trimmedName
            let vendor = (info?[kDADiskDescriptionDeviceVendorKey as String] as? String)?.trimmedName
            let connection = info?[kDADiskDescriptionDeviceProtocolKey as String] as? String
            let wholeInfo = id == wholeID ? info : DADiskCopyDescription(whole) as? [String: Any]
            let isDiskImage = wholeInfo?[kDADiskDescriptionDeviceModelKey as String] as? String == "Disk Image"
                && wholeInfo?[kDADiskDescriptionDeviceProtocolKey as String] as? String == "Virtual Interface"
            guard !external || physical.contains(name) || isDiskImage else { return nil }
            let driveName = if let vendor, let model, !model.localizedCaseInsensitiveContains(vendor) {
                "\(vendor) \(model)"
            } else {
                model ?? mediaName
            }
            return Media(id: id, wholeID: wholeID, model: driveName,
                         connection: isDiskImage ? "Disk Image" : connection, isDiskImage: isDiskImage)
        }, currentID: { name in
            DADiskCreateFromBSDName(nil, session, name).flatMap(mediaID)
        })
    }

    static func load(list: () throws -> Data, scope: Scope = .external, media: (String) -> Media?,
                     currentID: (String) -> UInt64?) throws -> [ExternalDiskChoice] {
        let names = try PropertyListDecoder().decode(DeviceNames.self, from: list()).AllDisks
        var snapshot: [String: Media] = [:]
        for name in names { snapshot[name] = media(name) }
        // Bracket diskutil's labels and capacities with registry IDs so a recycled path cannot inherit them.
        return try decode(list(), scope: scope) { name in
            guard let entry = snapshot[name], currentID(name) == entry.id else { return nil }
            return entry
        }
    }

    static func registryID(_ name: String) -> UInt64? {
        guard let session = DASessionCreate(nil),
              let disk = DADiskCreateFromBSDName(nil, session, name) else { return nil }
        return mediaID(disk)
    }

    private static func mediaID(_ disk: DADisk) -> UInt64? {
        let media = DADiskCopyIOMedia(disk)
        guard media != IO_OBJECT_NULL else { return nil }
        defer { IOObjectRelease(media) }
        var id: UInt64 = 0
        return IORegistryEntryGetRegistryEntryID(media, &id) == KERN_SUCCESS ? id : nil
    }

    static func decode(_ data: Data, scope: Scope = .external, media: (String) -> Media?) throws -> [ExternalDiskChoice] {
        if scope == .autoMount {
            let names = try PropertyListDecoder().decode(DeviceNames.self, from: data).AllDisks
            return batchCandidates(names: Set(names), media: media)
        }
        let inventory = try PropertyListDecoder().decode(Inventory.self, from: data)
        var choices: [ExternalDiskChoice] = []
        for disk in inventory.AllDisksAndPartitions {
            guard let drive = media(disk.DeviceIdentifier), drive.wholeID == drive.id else { continue }
            let name = drive.model ?? disk.VolumeName?.trimmedName ?? (scope == .external ? "External drive" : disk.DeviceIdentifier)
            let driveDetail = [String(localized: "Whole disk"), drive.connection].compactMap { $0 }.joined(separator: " · ")
            if scope != .external || !drive.isDiskImage || disk.children.isEmpty {
                choices.append(choice(disk, media: drive, name: name, context: driveDetail, isPartition: false))
            }
            func appendPartition(_ partition: Inventory.Entry) {
                guard let slice = media(partition.DeviceIdentifier), slice.wholeID == drive.id else { return }
                let index = partition.DeviceIdentifier.split(separator: "s").last.map(String.init) ?? ""
                let label = partition.VolumeName?.trimmedName ?? "Partition \(index)"
                choices.append(choice(partition, media: slice, name: label, context: name, isPartition: true))
                for child in partition.children { appendPartition(child) }
            }
            for partition in disk.children { appendPartition(partition) }
        }
        return choices
    }

    private static func batchCandidates(names: Set<String>, media: (String) -> Media?) -> [ExternalDiskChoice] {
        var choices = [ExternalDiskChoice]()
        // VeraCrypt's Darwin scan visits disk0...63 and each disk's direct slices s1...31 in numeric order.
        for number in 0..<64 {
            let whole = "disk" + String(number)
            guard names.contains(whole), let drive = media(whole), drive.wholeID == drive.id else { continue }
            let slices = (1...31).map { whole + "s" + String($0) }.filter(names.contains)
            for name in slices.isEmpty ? [whole] : slices {
                guard let entry = name == whole ? drive : media(name), entry.wholeID == drive.id else { continue }
                let url = URL(fileURLWithPath: "/dev/" + name)
                choices.append(ExternalDiskChoice(id: entry.id, name: drive.model ?? whole, detail: url.path,
                                                  deviceURL: url, isPartition: name != whole))
            }
        }
        return choices
    }

    private static func choice(_ entry: Inventory.Entry, media: Media, name: String,
                               context: String, isPartition: Bool) -> ExternalDiskChoice {
        let capacity = entry.Size.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .decimal) }
        let detail = [capacity, context, entry.DeviceIdentifier].compactMap { $0 }.joined(separator: " · ")
        return ExternalDiskChoice(id: media.id, name: name, detail: detail,
                                  deviceURL: URL(fileURLWithPath: "/dev/" + entry.DeviceIdentifier), isPartition: isPartition,
                                  size: entry.Size.flatMap { UInt64(exactly: $0) })
    }
}

private extension String {
    var trimmedName: String? {
        let value = trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : value
    }
}

// Disk Arbitration also reports unformatted media that never receives a mount notification.
private final class DiskChanges: ObservableObject {
    @Published var revision = 0
    private var session: DASession?

    func observeMediaChanges() {
        guard let session = DASessionCreate(nil) else { return }
        self.session = session
        let changed: DADiskAppearedCallback = { _, context in
            guard let context else { return }
            Unmanaged<DiskChanges>.fromOpaque(context).takeUnretainedValue().revision += 1
        }
        let context = Unmanaged.passUnretained(self).toOpaque()
        DARegisterDiskAppearedCallback(session, nil, changed, context)
        DARegisterDiskDisappearedCallback(session, nil, changed, context)
        DASessionSetDispatchQueue(session, .main)
    }

    func stop() {
        if let session { DASessionSetDispatchQueue(session, nil) }
        session = nil
    }
}

struct ExternalDiskPicker: View {
    let onSelect: (ExternalDiskChoice) -> Void
    var onSelectPath: ((URL) -> Void)? = nil
    var title: LocalizedStringKey? = nil
    var showsAllDisks = false
    var rememberRecentVolumes: Binding<Bool>? = nil

    @Environment(\.dismiss) private var dismiss
    @StateObject private var changes = DiskChanges()
    @State private var choices: [ExternalDiskChoice] = []
    @State private var selection: UInt64?
    @State private var loading = true
    @State private var error: String?
    @State private var entersPath = false
    @State private var devicePath = ""
    @State private var accessRequest: Task<Void, Never>?
    @FocusState private var pathFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(entersPath ? "Enter a device path" : title ?? defaultTitle)
                .font(.title2.weight(.semibold))
            if accessRequest != nil {
                ProgressView("Requesting disk access…").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if entersPath {
                TextField("/dev/disk4s2", text: $devicePath)
                    .accessibilityLabel("Device path")
                    .textFieldStyle(.roundedBorder)
                    .focused($pathFocused)
                Spacer()
            } else {
                diskList
            }
            if !entersPath, let error {
                Text(error).font(.callout).foregroundStyle(.red)
            }
            if let rememberRecentVolumes {
                Toggle("Remember recent volumes", isOn: rememberRecentVolumes)
            }
            HStack {
                if onSelectPath != nil {
                    Button(entersPath ? "Show Disks" : "Enter Device Path…") {
                        entersPath.toggle()
                        error = nil
                        pathFocused = entersPath
                    }
                    .disabled(accessRequest != nil)
                }
                if !entersPath {
                    Button {
                        changes.revision += 1
                    } label: { Image(systemName: "arrow.clockwise") }
                    .disabled(accessRequest != nil)
                    .accessibilityLabel("Refresh disks").help("Refresh disks")
                }
                Spacer()
                Button("Cancel") {
                    accessRequest?.cancel()
                    dismiss()
                }.keyboardShortcut(.cancelAction)
                Button("Choose", action: choose)
                    .keyboardShortcut(.defaultAction)
                    .disabled(accessRequest != nil || (entersPath ? devicePath.isEmpty : selectedChoice == nil || loading))
            }
        }
        .padding(22)
        .frame(width: 490, height: entersPath ? 184 : 365)
        .onAppear { changes.observeMediaChanges() }
        .onDisappear {
            accessRequest?.cancel()
            changes.stop()
        }
        .task(id: changes.revision) { await reload() }
    }

    private var defaultTitle: LocalizedStringKey {
        showsAllDisks ? "Choose a disk or partition" : "Choose a disk or partition to erase"
    }

    @ViewBuilder
    private var diskList: some View {
        if choices.isEmpty {
            VStack(spacing: 9) {
                if loading {
                    ProgressView().controlSize(.small)
                    Text("Looking for disks…")
                } else if error == nil {
                    Image(systemName: "externaldrive").font(.largeTitle)
                    Text(showsAllDisks ? "No disks found" : "No external disks or attached images")
                    Text(showsAllDisks ? "Connect a drive to see it here." : "Connect a drive or attach a disk image.").font(.callout)
                }
            }
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(selection: $selection) {
                ForEach(choices) { choice in
                    HStack(spacing: 10) {
                        Image(systemName: choice.isPartition ? "square.split.2x1" : "externaldrive")
                            .frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(choice.name).fontWeight(choice.isPartition ? .regular : .semibold)
                            Text(choice.detail).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.leading, choice.isPartition ? 22 : 0)
                    .padding(.vertical, 3)
                    .tag(choice.id)
                }
            }
            .accessibilityLabel(showsAllDisks ? "Disks and partitions" : "External disks, partitions and attached images")
            .listStyle(.inset)
        }
    }

    private var selectedChoice: ExternalDiskChoice? { choices.first { $0.id == selection } }

    private func reload() async {
        loading = true
        let allDisks = showsAllDisks
        let result = await Task.detached {
            Result { try allDisks ? ExternalDiskInventory.allDisks() : ExternalDiskInventory.load() }
        }.value
        guard !Task.isCancelled else { return }
        loading = false
        switch result {
        case .success(let updated):
            choices = updated
            if selectedChoice == nil { selection = nil }
            error = nil
        case .failure(let failure):
            choices = []
            selection = nil
            error = failure.localizedDescription
        }
    }

    private func choose() {
        let choice = entersPath ? nil : selectedChoice
        let url: URL
        if let choice {
            do {
                url = try choice.validatedDeviceURL()
            } catch {
                self.error = error.localizedDescription
                selection = nil
                return
            }
        } else if entersPath {
            url = URL(fileURLWithPath: (devicePath as NSString).expandingTildeInPath)
        } else {
            return
        }
        accessRequest = Task {
            await Task.detached { Self.requestDiskPrivacyConsent(url) }.value
            guard !Task.isCancelled else { return }
            if let choice { onSelect(choice) } else { onSelectPath?(url) }
            dismiss()
        }
    }

    nonisolated static func requestDiskPrivacyConsent(_ url: URL,
        openDevice: (String, Int32) -> Int32 = { Darwin.open($0, $1) }) {
        let path = url.path
        guard path.wholeMatch(of: #/\/dev\/r?disk[0-9]+(?:s[0-9]+)*/#) != nil else { return }
        // A foreground open lets macOS ask for removable storage consent. The worker handles device permissions.
        let fd = openDevice(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        if fd >= 0 { Darwin.close(fd) }
    }
}
