import ServiceManagement
import SwiftUI

struct BackgroundOptions: Codable, Equatable {
    var enabled = true
    var exitWhenEmpty = true
    var showFavoriteItems = true
    var showOpenItems = true
    var showEjectItems = true
    var ejectWhenQuitting = true
    // Older preference files omit this opt-in setting.
    private var sleepEject: Bool?
    var ejectWhenSleeping: Bool {
        get { sleepEject == true }
        set { sleepEject = newValue ? true : nil }
    }
    private var lockEject: Bool?
    var ejectWhenLocked: Bool {
        get { lockEject == true }
        set { lockEject = newValue ? true : nil }
    }
    var ejectWhenIdle = false
    var idleMinutes = 60
    var forceAutomaticEject = true
}

@MainActor
final class BackgroundPreferences: ObservableObject {
    static let shared = BackgroundPreferences(defaults: .standard, startInBackground: CommandLine.arguments.contains("--background-task"))
    private let defaults: UserDefaults
    private static let key = "backgroundOptions"
    private var backgroundEnabledBeforeLaunch: Bool?
    @Published private var currentOptions: BackgroundOptions
    @Published var sleepMonitoringAvailable = true

    var options: BackgroundOptions {
        get { currentOptions }
        set {
            // SwiftUI can write the same menu-bar insertion state back during a scene update.
            guard newValue != currentOptions else { return }
            if newValue.enabled != currentOptions.enabled { backgroundEnabledBeforeLaunch = nil }
            updateAndSave(newValue)
        }
    }

    var savedEnabled: Bool { backgroundEnabledBeforeLaunch ?? options.enabled }

    init(defaults: UserDefaults, startInBackground: Bool = false) {
        self.defaults = defaults
        var initial = defaults.data(forKey: Self.key).flatMap { try? PropertyListDecoder().decode(BackgroundOptions.self, from: $0) }
            ?? BackgroundOptions()
        if startInBackground && !initial.enabled {
            backgroundEnabledBeforeLaunch = initial.enabled
            initial.enabled = true
        }
        currentOptions = initial
    }

    func applySavedOptions(_ saved: BackgroundOptions) {
        backgroundEnabledBeforeLaunch = nil
        updateAndSave(saved)
    }

    private func updateAndSave(_ value: BackgroundOptions) {
        if currentOptions != value { currentOptions = value }
        var saved = value
        if let backgroundEnabledBeforeLaunch { saved.enabled = backgroundEnabledBeforeLaunch }
        if let data = try? PropertyListEncoder().encode(saved) { defaults.set(data, forKey: Self.key) }
    }
}

struct BackgroundSettings: View {
    @ObservedObject var preferences: BackgroundPreferences
    @State private var loginItem = LoginItem()
    @State private var pendingChange: Change?

    private enum Change {
        case background, force
        var setting: WritableKeyPath<BackgroundOptions, Bool> {
            self == .background ? \.enabled : \.forceAutomaticEject
        }
    }

    private func confirmationBinding(_ change: Change) -> Binding<Bool> {
        Binding(get: { preferences.options[keyPath: change.setting] }, set: { enabled in
            if enabled { preferences.options[keyPath: change.setting] = true }
            else { pendingChange = change }
        })
    }

    var body: some View {
        Form {
            Section("Login") {
                Toggle("Launch CrabCrypt at login", isOn: $loginItem.registered)
                    .onAppear { loginItem.refreshStatus() }
                    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                        loginItem.refreshStatus()
                    }
                if loginItem.status == .requiresApproval {
                    Text("CrabCrypt won’t launch at login until you allow it in System Settings.")
                    Button("Open Login Items…") { SMAppService.openSystemSettingsLoginItems() }
                }
                if let error = loginItem.errorMessage {
                    Text(error).foregroundStyle(.red)
                }
            }
            Section("Menu bar") {
                Toggle("Keep CrabCrypt in the menu bar", isOn: confirmationBinding(.background))
                Group {
                    Toggle("Quit in the background when no volumes are mounted", isOn: $preferences.options.exitWhenEmpty)
                    Toggle("Show favorite volumes", isOn: $preferences.options.showFavoriteItems)
                    Toggle("Show Open in Finder actions", isOn: $preferences.options.showOpenItems)
                    Toggle("Show individual eject actions", isOn: $preferences.options.showEjectItems)
                }.disabled(!preferences.options.enabled)
            }
            Section("Automatic eject") {
                Toggle("Eject volumes on quit, logout or shutdown", isOn: $preferences.options.ejectWhenQuitting)
                Toggle("Eject volumes when this Mac sleeps", isOn: $preferences.options.ejectWhenSleeping)
                    .disabled(!preferences.sleepMonitoringAvailable)
                Toggle("Eject volumes when the screen locks", isOn: $preferences.options.ejectWhenLocked)
                Toggle("Eject volumes after inactivity", isOn: $preferences.options.ejectWhenIdle)
                    .disabled(!preferences.options.enabled)
                if preferences.options.ejectWhenIdle {
                    HStack {
                        TextField("Idle minutes", value: Binding(
                            get: { preferences.options.idleMinutes },
                            set: { if (1...9999).contains($0) { preferences.options.idleMinutes = $0 } }
                        ), format: .number.grouping(.never))
                            .frame(maxWidth: 145)
                        Stepper("Idle minutes", value: $preferences.options.idleMinutes, in: 1...9999).labelsHidden()
                    }.disabled(!preferences.options.enabled)
                }
                Toggle("Force automatic eject if files are open", isOn: confirmationBinding(.force))
                    .help("Unsaved changes in open files can be lost during forced eject.")
            }
        }
        .formStyle(.grouped)
        .frame(width: 495, height: 420)
        .alert(pendingChange == .background ? "Turn off background operation?" : "Turn off forced automatic eject?",
               isPresented: Binding(get: { pendingChange != nil }, set: { if !$0 { pendingChange = nil } }),
               presenting: pendingChange) { change in
            Button("Turn Off") { preferences.options[keyPath: change.setting] = false }
            Button("Cancel", role: .cancel) {}
        } message: { change in
            Text(change == .background
                 ? "The menu bar controls and inactivity timer will be disabled."
                 : "Volumes with open files can stay mounted when an automatic eject is requested.")
        }
    }
}
