import Carbon.HIToolbox
import Foundation

@MainActor
private final class FakeRegistry: ShortcutRegistry {
    var onPress: ((ShortcutAction) -> Void)?
    var unavailable: GlobalShortcut?
    private(set) var registrations = [ShortcutAction: GlobalShortcut]()
    private(set) var attempts = 0

    func registerShortcut(_ shortcut: GlobalShortcut, for action: ShortcutAction) -> Bool {
        attempts += 1
        guard shortcut != unavailable else { return false }
        registrations[action] = shortcut
        return true
    }

    func pressShortcut(_ shortcut: GlobalShortcut) {
        if let action = registrations.first(where: { $0.value == shortcut })?.key { onPress?(action) }
    }

    func removeShortcut(for action: ShortcutAction) { registrations[action] = nil }
    func stopListening() {
        registrations.removeAll()
        onPress = nil
    }
}

@main
struct GlobalShortcutTests {
    @MainActor static func main() {
        let suite = "local.crabcrypt.shortcut.tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let registry = FakeRegistry()
        var performed: [ShortcutAction] = []
        let shortcuts = GlobalShortcuts(defaults: defaults, registry: registry)
        shortcuts.startListening { performed.append($0) }
        precondition(registry.attempts == 0)
        precondition(ShortcutAction.allCases.allSatisfy { shortcuts.shortcut(for: $0) == nil })

        let mount = GlobalShortcut(code: UInt32(kVK_F7), modifiers: UInt32(cmdKey))
        let eject = GlobalShortcut(code: UInt32(kVK_F8), modifiers: UInt32(controlKey))
        let wipe = GlobalShortcut(code: UInt32(kVK_F8), modifiers: UInt32(cmdKey | controlKey))
        let changed = GlobalShortcut(code: UInt32(kVK_F9), modifiers: UInt32(controlKey | optionKey))

        precondition(shortcuts.assignShortcut(mount, to: .mountFavorites) == nil)
        precondition(shortcuts.assignShortcut(mount, to: .mountFavorites) == nil)
        precondition(shortcuts.assignShortcut(mount, to: .ejectAll) != nil)
        precondition(registry.attempts == 1)
        precondition(shortcuts.assignShortcut(eject, to: .ejectAll) == nil)
        precondition(shortcuts.assignShortcut(wipe, to: .wipePasswords) == nil)
        registry.unavailable = changed
        precondition(shortcuts.assignShortcut(changed, to: .ejectAll) != nil)
        precondition(shortcuts.shortcut(for: .ejectAll) == eject)
        registry.pressShortcut(mount)
        registry.pressShortcut(eject)
        registry.pressShortcut(wipe)
        precondition(performed == [.mountFavorites, .ejectAll, .wipePasswords])
        shortcuts.stopListening()
        precondition(registry.registrations.isEmpty && registry.onPress == nil)

        registry.unavailable = mount
        let restored = GlobalShortcuts(defaults: defaults, registry: registry)
        restored.startListening { performed.append($0) }
        precondition(restored.isUnavailable(.mountFavorites))
        precondition(restored.shortcut(for: .mountFavorites) == mount)
        precondition(registry.registrations == [.ejectAll: eject, .wipePasswords: wipe])
        registry.unavailable = nil
        precondition(restored.assignShortcut(mount, to: .mountFavorites) == nil)
        precondition(!restored.isUnavailable(.mountFavorites))
        precondition(restored.assignShortcut(changed, to: .ejectAll) == nil)
        restored.clearShortcut(for: .wipePasswords)
        registry.pressShortcut(eject)
        registry.pressShortcut(wipe)
        registry.pressShortcut(changed)
        precondition(performed == [.mountFavorites, .ejectAll, .wipePasswords, .ejectAll])
        restored.stopListening()

        let final = GlobalShortcuts(defaults: defaults, registry: registry)
        final.startListening { _ in preconditionFailure() }
        precondition(registry.registrations == [.mountFavorites: mount, .ejectAll: changed])
        precondition(final.shortcut(for: .wipePasswords) == nil)
        final.stopListening()
        print("Global shortcut defaults, registration, conflicts, dispatch, clearing and persistence passed.")
    }
}
