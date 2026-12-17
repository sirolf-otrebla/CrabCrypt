import SwiftUI

@MainActor
final class VolumeHistory: ObservableObject {
    private static let enabledKey = "rememberRecentVolumes"
    private static let entriesKey = "recentVolumeSources"
    private static let capacity = 10
    private let defaults: UserDefaults

    @Published var enabled: Bool {
        didSet {
            defaults.set(enabled, forKey: Self.enabledKey)
            if !enabled { clear() }
        }
    }
    @Published private(set) var entries: [FavoriteSource] = []

    init(defaults: UserDefaults) {
        self.defaults = defaults
        enabled = defaults.bool(forKey: Self.enabledKey)
        if enabled, let data = defaults.data(forKey: Self.entriesKey),
           let saved = try? JSONDecoder().decode([FavoriteSource].self, from: data) {
            entries = saved
        } else if !enabled {
            defaults.removeObject(forKey: Self.entriesKey)
        }
    }

    func record(_ selection: FavoriteSelection) {
        guard enabled else { return }
        let entry: FavoriteSource
        switch selection {
        case .file(let url):
            let alreadyRecorded = entries.contains { entry in
                guard case .file(let saved) = entry else { return false }
                return saved.path.utf8.elementsEqual(url.path.utf8)
            }
            entry = .file(alreadyRecorded ? url : url.standardizedFileURL)
        case .disk(let disk):
            guard let identity = try? FavoriteDiskID.identify(disk) else { return }
            entry = .disk(name: disk.name, identity: identity)
        }
        insert(entry)
    }

    func recordCreationDestination(_ url: URL) {
        guard enabled else { return }
        insert(.file(url))
    }

    func importPaths(_ paths: [String]) {
        guard enabled else { return }
        for path in paths.prefix(Self.capacity).reversed() where path.hasPrefix("/") {
            let url = URL(fileURLWithPath: path).standardizedFileURL
            insert(FavoriteSource.deviceName(for: url) == nil ? .file(url) : .unverifiedDisk(path))
        }
    }

    private func insert(_ entry: FavoriteSource) {
        let earlier = entries.filter {
            if case .file(let saved) = $0, case .file(let mounted) = entry {
                return !saved.path.utf8.elementsEqual(mounted.path.utf8)
            }
            return !$0.sameVolume(as: entry)
        }
        entries = [entry] + earlier.prefix(Self.capacity - 1)
        defaults.set(try? JSONEncoder().encode(entries), forKey: Self.entriesKey)
    }

    func clear() {
        defaults.removeObject(forKey: Self.entriesKey)
        entries = []
    }
}

struct RecentVolumesMenu: View {
    @ObservedObject var history: VolumeHistory
    var title: LocalizedStringKey = "Recent Volumes"
    let select: (FavoriteSource) -> Void

    var body: some View {
        Menu(title) {
            ForEach(Array(history.entries.enumerated()), id: \.offset) { _, entry in
                Button(label(for: entry)) { select(entry) }
            }
            Divider()
            Button("Clear Recent Volumes", action: history.clear)
        }
    }

    private func label(for entry: FavoriteSource) -> String {
        switch entry {
        case .file(let url): (url.path as NSString).abbreviatingWithTildeInPath
        case .disk(let name, .connection(let boot, let id)): "\(name) · Attachment \(id) · \(boot)"
        case .disk: "\(entry.label) · \(entry.detail)"
        case .unverifiedDisk(let path): path
        }
    }
}
