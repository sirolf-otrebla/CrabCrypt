import Carbon.HIToolbox
import SwiftUI

enum ShortcutAction: UInt32, CaseIterable, Identifiable {
    case mountFavorites = 1, ejectAll, wipePasswords

    var id: UInt32 { rawValue }
    var title: String {
        switch self {
        case .mountFavorites: "Mount All Favorites"
        case .ejectAll: "Eject All"
        case .wipePasswords: "Wipe Cached Passwords"
        }
    }
}

struct GlobalShortcut: Codable, Equatable {
    let code: UInt32
    let modifiers: UInt32

    var label: String {
        let prefix = Self.modifierLabels.filter { modifiers & $0.flag != 0 }.map(\.symbol).joined()
        return prefix + (Self.keys[code] ?? "Key \(code)")
    }

    static let modifierLabels: [(flag: UInt32, symbol: String, name: String)] = [
        (UInt32(controlKey), "⌃", "Control"), (UInt32(optionKey), "⌥", "Option"),
        (UInt32(shiftKey), "⇧", "Shift"), (UInt32(cmdKey), "⌘", "Command")
    ]

    // Carbon registers physical keys. Use the active keyboard layout to name them.
    static var keys: [UInt32: String] {
        let functionKeys = [kVK_F1, kVK_F2, kVK_F3, kVK_F4, kVK_F5, kVK_F6, kVK_F7, kVK_F8, kVK_F9, kVK_F10,
                            kVK_F11, kVK_F12, kVK_F13, kVK_F14, kVK_F15, kVK_F16, kVK_F17, kVK_F18, kVK_F19, kVK_F20]
        var result: [UInt32: String] = [UInt32(kVK_Space): "Space", UInt32(kVK_LeftArrow): "←",
                                        UInt32(kVK_RightArrow): "→", UInt32(kVK_UpArrow): "↑", UInt32(kVK_DownArrow): "↓"]
        for (index, key) in functionKeys.enumerated() { result[UInt32(key)] = "F\(index + 1)" }
        let source = TISCopyCurrentASCIICapableKeyboardLayoutInputSource().takeRetainedValue()
        defer { withExtendedLifetime(source) {} }
        guard let property = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData) else { return result }
        let data = Unmanaged<CFData>.fromOpaque(property).takeUnretainedValue()
        let layout = UnsafeRawPointer(CFDataGetBytePtr(data)).assumingMemoryBound(to: UCKeyboardLayout.self)
        for code in UInt16(0)...UInt16(kVK_ANSI_Grave) where code != kVK_Return && code != kVK_Tab && code != kVK_Space {
            var deadKey: UInt32 = 0
            var length = 0
            var character: UniChar = 0
            let status = UCKeyTranslate(layout, code, UInt16(kUCKeyActionDisplay), 0, UInt32(LMGetKbdType()),
                                        UInt32(kUCKeyTranslateNoDeadKeysMask), &deadKey, 1, &length, &character)
            if status == noErr, length == 1, let scalar = UnicodeScalar(character), !CharacterSet.controlCharacters.contains(scalar) {
                result[UInt32(code)] = String(scalar).uppercased()
            }
        }
        return result
    }
}

@MainActor
protocol ShortcutRegistry: AnyObject {
    var onPress: ((ShortcutAction) -> Void)? { get set }
    func registerShortcut(_ shortcut: GlobalShortcut, for action: ShortcutAction) -> Bool
    func removeShortcut(for action: ShortcutAction)
    func stopListening()
}

@MainActor
final class SystemShortcutRegistry: ShortcutRegistry {
    private static let signature: OSType = 0x43724374 // CrCt
    private var handler: EventHandlerRef?
    private var registrations = [ShortcutAction: EventHotKeyRef]()
    var onPress: ((ShortcutAction) -> Void)?

    private func installHandler() -> Bool {
        var type = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        return InstallEventHandler(GetApplicationEventTarget(), { _, event, context in
            var hotKey = EventHotKeyID()
            guard let context, GetEventParameter(event, EventParamName(kEventParamDirectObject),
                EventParamType(typeEventHotKeyID), nil, MemoryLayout<EventHotKeyID>.size, nil, &hotKey) == noErr,
                hotKey.signature == SystemShortcutRegistry.signature, let action = ShortcutAction(rawValue: hotKey.id)
            else { return OSStatus(eventNotHandledErr) }
            let registry = Unmanaged<SystemShortcutRegistry>.fromOpaque(context).takeUnretainedValue()
            MainActor.assumeIsolated { registry.onPress?(action) }
            return noErr
        }, 1, &type, Unmanaged.passUnretained(self).toOpaque(), &handler) == noErr
    }

    func registerShortcut(_ shortcut: GlobalShortcut, for action: ShortcutAction) -> Bool {
        guard handler != nil || installHandler() else { return false }
        let id = EventHotKeyID(signature: Self.signature, id: action.rawValue)
        var reference: EventHotKeyRef?
        guard RegisterEventHotKey(shortcut.code, shortcut.modifiers, id, GetApplicationEventTarget(),
                                  OptionBits(kEventHotKeyExclusive), &reference) == noErr else { return false }
        removeShortcut(for: action)
        registrations[action] = reference
        return true
    }

    func removeShortcut(for action: ShortcutAction) {
        if let reference = registrations.removeValue(forKey: action) { UnregisterEventHotKey(reference) }
    }

    func stopListening() {
        for action in ShortcutAction.allCases { removeShortcut(for: action) }
        if let handler { RemoveEventHandler(handler) }
        handler = nil
        onPress = nil
    }
}

@MainActor
final class GlobalShortcuts: ObservableObject {
    private let defaults: UserDefaults
    private let registry: any ShortcutRegistry
    @Published private var shortcuts = [ShortcutAction: GlobalShortcut]()
    @Published private var unavailable = Set<ShortcutAction>()

    init(defaults: UserDefaults, registry: any ShortcutRegistry) {
        self.defaults = defaults
        self.registry = registry
    }

    func startListening(perform: @escaping (ShortcutAction) -> Void) {
        registry.onPress = perform
        for action in ShortcutAction.allCases {
            guard let data = defaults.data(forKey: preferenceKey(for: action)),
                  let shortcut = try? PropertyListDecoder().decode(GlobalShortcut.self, from: data) else { continue }
            shortcuts[action] = shortcut
            if !registry.registerShortcut(shortcut, for: action) { unavailable.insert(action) }
        }
    }

    func stopListening() { registry.stopListening() }
    private func preferenceKey(for action: ShortcutAction) -> String { "globalShortcut.\(action.id)" }
    func shortcut(for action: ShortcutAction) -> GlobalShortcut? { shortcuts[action] }
    func isUnavailable(_ action: ShortcutAction) -> Bool { unavailable.contains(action) }

    func assignShortcut(_ shortcut: GlobalShortcut, to action: ShortcutAction) -> String? {
        if let existing = shortcuts.first(where: { $0.value == shortcut })?.key {
            if existing != action { return "Already assigned to \(existing.title)." }
            if !isUnavailable(action) { return nil }
        }
        guard registry.registerShortcut(shortcut, for: action) else {
            return "This shortcut is unavailable. Try a different combination."
        }
        shortcuts[action] = shortcut
        unavailable.remove(action)
        defaults.set(try? PropertyListEncoder().encode(shortcut), forKey: preferenceKey(for: action))
        return nil
    }

    func clearShortcut(for action: ShortcutAction) {
        registry.removeShortcut(for: action)
        shortcuts[action] = nil
        unavailable.remove(action)
        defaults.removeObject(forKey: preferenceKey(for: action))
    }
}

struct ShortcutSettings: View {
    @ObservedObject var shortcuts: GlobalShortcuts
    @State private var editing: ShortcutAction?

    var body: some View {
        Form {
            Section {
                ForEach(ShortcutAction.allCases) { action in
                    LabeledContent(action.title) {
                        let shortcut = shortcuts.shortcut(for: action)
                        if shortcuts.isUnavailable(action) {
                            Text("Unavailable").foregroundStyle(.red)
                        }
                        Button(shortcut?.label ?? "Set Shortcut…") { editing = action }
                        Button("Clear") { shortcuts.clearShortcut(for: action) }
                            .disabled(shortcut == nil)
                    }
                }
            } header: {
                Text("Global keyboard shortcuts")
            } footer: {
                Text("These shortcuts work in any app while CrabCrypt is running.")
            }
        }
        .formStyle(.grouped)
        .frame(width: 500, height: 240)
        .sheet(item: $editing) { action in
            ShortcutEditor(action: action, shortcuts: shortcuts)
        }
    }
}

private struct ShortcutEditor: View {
    let action: ShortcutAction
    let shortcuts: GlobalShortcuts
    private let keys = GlobalShortcut.keys.sorted { $0.value.localizedStandardCompare($1.value) == .orderedAscending }
    @Environment(\.dismiss) private var dismiss
    @State private var modifiers: UInt32
    @State private var key: UInt32?
    @State private var error: String?

    init(action: ShortcutAction, shortcuts: GlobalShortcuts) {
        self.action = action
        self.shortcuts = shortcuts
        let current = shortcuts.shortcut(for: action)
        _modifiers = State(initialValue: current?.modifiers ?? 0)
        _key = State(initialValue: current?.code)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(action.title).font(.headline)
            Text("Choose a modifier and a key you don’t use for typing or other app shortcuts.")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                ForEach(GlobalShortcut.modifierLabels, id: \.flag) { modifier in
                    Toggle(modifier.symbol + " " + modifier.name, isOn: Binding(
                        get: { modifiers & modifier.flag != 0 },
                        set: { enabled in
                            if enabled { modifiers |= modifier.flag } else { modifiers &= ~modifier.flag }
                        }
                    ))
                }
            }
            Picker("Key", selection: $key) {
                Text("Choose a key").tag(nil as UInt32?)
                ForEach(keys, id: \.key) { entry in Text(entry.value).tag(entry.key) }
            }
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    guard let key else { return }
                    error = shortcuts.assignShortcut(GlobalShortcut(code: key, modifiers: modifiers), to: action)
                    if error == nil { dismiss() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(key == nil || modifiers == 0)
            }
        }.padding(24)
    }
}
