import AppKit

// This source is linked only into the disposable probe bundle.
extension FavoritesStore {
    convenience init() {
        self.init(file: LaunchProbe.directory.appendingPathComponent("Favorites.json"))
    }
}

@MainActor
enum LaunchProbe {
    static let directory = URL(fileURLWithPath: Bundle.main.object(forInfoDictionaryKey: "LaunchProbeDirectory") as! String)

    private struct Window: Codable, Equatable {
        let number: Int
        let title: String
    }

    private struct Sample: Encodable {
        let sequence: Int
        let changes: Int
        let windows: [Window]
    }

    static func start() {
        FileManager.default.createFile(atPath: directory.appendingPathComponent("launch-\(getpid())").path, contents: nil)
        BackgroundPreferences.shared.options.exitWhenEmpty = false
        BackgroundPreferences.shared.options.ejectWhenQuitting = false
        let status = directory.appendingPathComponent("status.json")
        let stop = directory.appendingPathComponent("stop")
        Task {
            var sequence = 0
            var changes = 0
            var previous = [Window]()
            while !FileManager.default.fileExists(atPath: stop.path) {
                let visible = NSApp.isHidden ? [] : NSApp.windows.filter {
                    $0.canBecomeMain && $0.styleMask.contains(.titled) && $0.isVisible && !$0.isMiniaturized
                }.map { Window(number: $0.windowNumber, title: $0.title) }.sorted { $0.number < $1.number }
                if visible != previous { changes += 1; previous = visible }
                sequence += 1
                let sample = Sample(sequence: sequence, changes: changes, windows: visible)
                do { try JSONEncoder().encode(sample).write(to: status, options: .atomic) }
                catch { exit(1) }
                try await Task.sleep(for: .milliseconds(100))
            }
            try FileManager.default.removeItem(at: status)
            exit(0)
        }
    }
}
