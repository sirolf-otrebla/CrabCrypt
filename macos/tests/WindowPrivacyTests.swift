import AppKit

@main
struct WindowPrivacyTests {
    @MainActor static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let suite = "local.crabcrypt.window-privacy.tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 100, height: 100),
                              styleMask: .titled, backing: .buffered, defer: true)
        window.sharingType = .readOnly
        let arguments = ["CrabCryptUI"]
        do {
            let privacy = WindowPrivacy(defaults: defaults, arguments: arguments)
            precondition(!privacy.disableScreenProtection)
            privacy.start()
            precondition(window.sharingType == .none, "Existing window should request restricted sharing")
            let dialog = NSAlert().window
            dialog.sharingType = .readOnly
            dialog.update()
            precondition(dialog.sharingType == .none, "New dialog should adopt restricted sharing")
            privacy.disableScreenProtection = true
            precondition(window.sharingType == .readOnly && dialog.sharingType == .readOnly)
        }
        do {
            let nextLaunch = WindowPrivacy(defaults: defaults, arguments: arguments)
            precondition(nextLaunch.disableScreenProtection)
            nextLaunch.disableScreenProtection = false
        }
        do {
            let override = WindowPrivacy(defaults: defaults, arguments: arguments + ["--allow-screencapture"])
            precondition(override.allowsCaptureThisLaunch && !override.disableScreenProtection)
            override.start()
            precondition(window.sharingType == .readOnly)
            precondition(!WindowPrivacy(defaults: defaults, arguments: arguments).disableScreenProtection)
            override.disableScreenProtection = true
            override.disableScreenProtection = false
            precondition(window.sharingType == .readOnly)
        }
        let restored = WindowPrivacy(defaults: defaults, arguments: arguments)
        restored.start()
        precondition(!restored.disableScreenProtection && window.sharingType == .none)
        precondition(!WindowPrivacy(defaults: defaults, arguments: arguments + ["--", "--allow-screencapture"]).allowsCaptureThisLaunch)
        precondition(!app.isActive && app.windows.allSatisfy { !$0.isVisible && !$0.isKeyWindow },
                     "The window privacy test must stay offscreen")
        print("Window sharing preference, dialog updates and launch override passed.")
    }
}
