import Foundation
import SwiftUI

struct AESBackend: Decodable {
    enum Implementation: String, Decodable { case hardware, software }
    let backend: Implementation
    let hardwareAvailable: Bool

    enum CodingKeys: String, CodingKey {
        case backend
        case hardwareAvailable = "hardware_available"
    }
}

@MainActor
final class MountPreferences: ObservableObject {
    static let shared = MountPreferences(defaults: .standard)
    static let volumeSlots = 1...64

    private let defaults: UserDefaults
    private static let accessKey = "mountReadWriteByDefault"
    private static let lastSlotKey = "lastSelectedVolumeSlot"
    private static let finderKey = "openFinderAfterMount"
    private static let timestampsKey = "preserveContainerTimestamps"
    private static let hardwareKey = "useHardwareAcceleration"
    private static let emvKey = "enableEMVKeyfiles"
    private static let closeTokenSessionsKey = "closeSecurityTokenSessionsAfterMount"
    private static let cacheKey = "cacheVolumePasswords"
    private static let wipeOnEjectKey = "wipePasswordsOnAutomaticEject"
    private static let wipeOnCloseKey = "wipePasswordsOnWindowClose"
    let passwordCache = MountPasswordCache()
    @Published private(set) var hasCachedPasswords = false
    @Published private(set) var lastSelectedSlot: Int?
    @Published var cachePasswords: Bool {
        didSet {
            defaults.set(cachePasswords, forKey: Self.cacheKey)
            if !cachePasswords { wipePasswords() }
        }
    }
    @Published var wipeOnAutomaticEject: Bool {
        didSet { defaults.set(wipeOnAutomaticEject, forKey: Self.wipeOnEjectKey) }
    }
    @Published var wipeOnWindowClose: Bool {
        didSet { defaults.set(wipeOnWindowClose, forKey: Self.wipeOnCloseKey) }
    }

    @Published var readWriteByDefault: Bool {
        didSet { defaults.set(readWriteByDefault, forKey: Self.accessKey) }
    }
    @Published var openFinderAfterMount: Bool {
        didSet { defaults.set(openFinderAfterMount, forKey: Self.finderKey) }
    }
    @Published var preserveContainerTimestamps: Bool {
        didSet { defaults.set(preserveContainerTimestamps, forKey: Self.timestampsKey) }
    }
    @Published var useHardwareAcceleration: Bool {
        didSet { defaults.set(useHardwareAcceleration, forKey: Self.hardwareKey) }
    }
    @Published var emvKeyfilesEnabled: Bool {
        didSet { defaults.set(emvKeyfilesEnabled, forKey: Self.emvKey) }
    }
    @Published var closeTokenSessionsAfterMount: Bool {
        didSet { defaults.set(closeTokenSessionsAfterMount, forKey: Self.closeTokenSessionsKey) }
    }

    init(defaults: UserDefaults) {
        self.defaults = defaults
        defaults.register(defaults: [Self.accessKey: true, Self.finderKey: false, Self.timestampsKey: true,
                                     Self.hardwareKey: true, Self.wipeOnEjectKey: true])
        let lastSlot = defaults.integer(forKey: Self.lastSlotKey)
        lastSelectedSlot = Self.volumeSlots.contains(lastSlot) ? lastSlot : nil
        cachePasswords = defaults.bool(forKey: Self.cacheKey)
        wipeOnAutomaticEject = defaults.bool(forKey: Self.wipeOnEjectKey)
        wipeOnWindowClose = defaults.bool(forKey: Self.wipeOnCloseKey)
        readWriteByDefault = defaults.bool(forKey: Self.accessKey)
        openFinderAfterMount = defaults.bool(forKey: Self.finderKey)
        preserveContainerTimestamps = defaults.bool(forKey: Self.timestampsKey)
        useHardwareAcceleration = defaults.bool(forKey: Self.hardwareKey)
        emvKeyfilesEnabled = defaults.bool(forKey: Self.emvKey)
        closeTokenSessionsAfterMount = defaults.bool(forKey: Self.closeTokenSessionsKey)
    }

    func rememberSlot(_ slot: Int?) {
        let valid = slot.flatMap { Self.volumeSlots.contains($0) ? $0 : nil }
        guard lastSelectedSlot != valid else { return }
        lastSelectedSlot = valid
        defaults.set(valid, forKey: Self.lastSlotKey)
    }

    func workerArguments(_ arguments: [String], hardwareAcceleration: Bool? = nil) -> [String] {
        (hardwareAcceleration ?? useHardwareAcceleration) ? arguments : ["--no-hardware-crypto"] + arguments
    }

    func initialReadWrite(favoriteReadOnly: Bool?, usesProfile: Bool = false) -> Bool {
        (usesProfile || readWriteByDefault) && favoriteReadOnly != true
    }

    func acceptMountedPassword(_ exchange: MountCacheExchange) throws {
        try passwordCache.acceptMounted(exchange)
        hasCachedPasswords = passwordCache.hasEntries
    }

    func wipePasswords() {
        passwordCache.wipe()
        hasCachedPasswords = false
    }

    func clearCredentialsForAutomaticEject(closeTokenSessions: @MainActor () async -> Void) async {
        guard wipeOnAutomaticEject else { return }
        wipePasswords()
        await closeTokenSessions()
    }

    func wipePasswordsForWindowClose() {
        if wipeOnWindowClose { wipePasswords() }
    }
}
