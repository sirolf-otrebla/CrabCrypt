import AppKit
import SwiftUI

@MainActor
final class WindowPrivacy: NSObject, ObservableObject {
    static let shared = WindowPrivacy(defaults: .standard, arguments: CommandLine.arguments)

    private let defaults: UserDefaults
    private static let preferenceKey = "disableScreenProtection"
    let allowsCaptureThisLaunch: Bool
    @Published var disableScreenProtection: Bool {
        didSet {
            defaults.set(disableScreenProtection, forKey: Self.preferenceKey)
            applyToOpenWindows()
        }
    }

    init(defaults: UserDefaults, arguments: [String]) {
        self.defaults = defaults
        allowsCaptureThisLaunch = arguments.dropFirst().prefix(while: { $0 != "--" }).contains("--allow-screencapture")
        disableScreenProtection = defaults.bool(forKey: Self.preferenceKey)
    }

    func start() {
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didUpdateNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(windowChanged), name: name, object: nil)
        }
        applyToOpenWindows()
    }

    @objc private func windowChanged(_ notification: Notification) {
        if let window = notification.object as? NSWindow { apply(to: window) }
    }

    private func applyToOpenWindows() {
        for window in NSApplication.shared.windows { apply(to: window) }
    }

    func apply(to window: NSWindow) {
        let sharing: NSWindow.SharingType = disableScreenProtection || allowsCaptureThisLaunch ? .readOnly : .none
        if window.sharingType != sharing { window.sharingType = sharing }
    }
}

struct WindowPrivacySettings: View {
    @ObservedObject private var privacy = WindowPrivacy.shared
    @State private var showSharingNotice = false

    var body: some View {
        Form {
            Section("Window sharing") {
                Toggle("Allow legacy capture tools to read CrabCrypt windows", isOn: $privacy.disableScreenProtection)
                    .onChange(of: privacy.disableScreenProtection) { _, allowed in
                        showSharingNotice = allowed
                    }
                Text("Apps that use ScreenCaptureKit can capture CrabCrypt windows with either setting.")
                    .font(.callout).foregroundStyle(.secondary)
                if privacy.allowsCaptureThisLaunch {
                    Text("The --allow-screencapture launch option allows window sharing for this session.")
                        .font(.callout)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460, height: 200)
        .alert("Legacy capture tools can now read CrabCrypt windows.", isPresented: $showSharingNotice) {
            Button("OK") {}
        }
    }
}
