import AppKit
import Combine
import Darwin
import DiskArbitration
import Foundation
import IOKit
import SwiftUI
import UniformTypeIdentifiers

enum FavoriteSelection {
    case file(URL)
    case disk(ExternalDiskChoice)
}

enum FavoriteDiskID: Codable, Equatable {
    case media(UUID, partition: Bool)
    case connection(bootSession: String, registryID: UInt64)

    static func identify(_ choice: ExternalDiskChoice) throws -> Self {
        guard let session = DASessionCreate(nil),
              let disk = DADiskCreateFromBSDName(nil, session, choice.deviceURL.lastPathComponent)
        else { throw FavoritesError.diskChanged }
        let media = DADiskCopyIOMedia(disk)
        guard media != IO_OBJECT_NULL else { throw FavoritesError.diskChanged }
        defer { IOObjectRelease(media) }
        var id: UInt64 = 0
        guard IORegistryEntryGetRegistryEntryID(media, &id) == KERN_SUCCESS, id == choice.id else {
            throw FavoritesError.diskChanged
        }
        let info = DADiskCopyDescription(disk) as? [String: Any]
        if let value = info?[kDADiskDescriptionMediaUUIDKey as String] as CFTypeRef?,
           CFGetTypeID(value) == CFUUIDGetTypeID(),
           let uuid = UUID(uuidString: CFUUIDCreateString(nil, unsafeDowncast(value, to: CFUUID.self)) as String) {
            return .media(uuid, partition: choice.isPartition)
        }

        // A whole encrypted disk may have no media UUID. Its registry ID is valid only for this attachment and boot.
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else {
            throw FavoritesError.diskChanged
        }
        var bytes = [CChar](repeating: 0, count: size)
        let sessionID = bytes.withUnsafeMutableBufferPointer { ptr -> String? in
            guard sysctlbyname("kern.bootsessionuuid", ptr.baseAddress, &size, nil, 0) == 0,
                  let start = ptr.baseAddress else { return nil }
            return String(validatingCString: start)
        }
        guard let sessionID, !sessionID.isEmpty else { throw FavoritesError.diskChanged }
        return .connection(bootSession: sessionID, registryID: id)
    }
}

enum FavoriteSource: Codable, Equatable {
    case file(URL)
    case disk(name: String, identity: FavoriteDiskID)
    case unverifiedDisk(String)

    static func deviceName(for url: URL) -> String? {
        let path = url.standardizedFileURL.resolvingSymlinksInPath().path
        guard path.wholeMatch(of: #/\/dev\/r?disk[0-9]+(?:s[0-9]+)*/#) != nil else { return nil }
        let name = URL(fileURLWithPath: path).lastPathComponent
        return name.hasPrefix("r") ? String(name.dropFirst()) : name
    }

    static func disk(at url: URL) throws -> ExternalDiskChoice {
        guard let name = deviceName(for: url),
              let choice = try ExternalDiskInventory.allDisks().first(where: { $0.deviceURL.lastPathComponent == name })
        else { throw FavoritesError.diskChanged }
        return choice
    }

    var label: String {
        switch self {
        case .file(let url): url.lastPathComponent
        case .disk(let name, _): name
        case .unverifiedDisk(let path): path
        }
    }

    var detail: String {
        switch self {
        case .file(let url): url.path
        case .disk(_, .media(let uuid, _)): "Media UUID \(uuid.uuidString)"
        case .disk(_, .connection(_, let id)): "Device attachment \(id)"
        case .unverifiedDisk: "Choose the device again before mounting this favorite."
        }
    }

    func sameVolume(as other: Self) -> Bool {
        switch (self, other) {
        case (.file(let left), .file(let right)): left.resolvingSymlinksInPath().path == right.resolvingSymlinksInPath().path
        case (.disk(_, let left), .disk(_, let right)): left == right
        case (.unverifiedDisk(let left), .unverifiedDisk(let right)): left == right
        default: false
        }
    }

    func resolve(inventory: () throws -> [ExternalDiskChoice] = ExternalDiskInventory.allDisks,
                 identify: (ExternalDiskChoice) throws -> FavoriteDiskID = FavoriteDiskID.identify) throws -> FavoriteSelection {
        switch self {
        case .file(let url):
            return .file(try Self.resolveFile(url))
        case .disk(_, let identity):
            let matches = try inventory().filter { (try? identify($0)) == identity }
            guard matches.count == 1, let selected = matches.first else { throw FavoritesError.diskChanged }
            return .disk(selected)
        case .unverifiedDisk: throw FavoritesError.diskChanged
        }
    }

    static func resolveFile(_ url: URL) throws -> URL {
        guard let path = realpath(url.path, nil) else { throw FavoritesError.fileUnavailable(url) }
        defer { free(path) }
        var metadata = stat()
        guard stat(path, &metadata) == 0, (metadata.st_mode & S_IFMT) == S_IFREG else {
            throw FavoritesError.fileUnavailable(url)
        }
        return URL(fileURLWithFileSystemRepresentation: path, isDirectory: false, relativeTo: nil)
    }
}

struct FavoriteVolume: Codable, Identifiable, Equatable {
    var id = UUID()
    var source: FavoriteSource {
        didSet {
            if !source.sameVolume(as: oldValue) {
                mountOnArrival = false
                mountAtLogin = false
            }
            if source != oldValue { originalPath = nil; lastDevicePath = nil }
        }
    }
    var mountAtLogin = false
    var mountOnArrival = false
    var supportsArrival: Bool {
        if case .disk(_, .media) = source { return true }
        return false
    }
    var readOnly: Bool
    var slot: Int?
    var mountPoint: URL? {
        didSet { if mountPoint != oldValue { originalFolder = nil } }
    }
    var systemScope = false
    var noFilesystem = false
    var lastDevicePath: String?
    private var originalPath: String?
    private var originalFolder: String?

    // VeraCrypt's macOS mount backend lets the OS choose a directory for its default prefix.
    private static let referenceMountPrefix = "/Volumes/veracrypt"
    var mountFolder: URL? {
        guard !noFilesystem, originalFolder?.hasPrefix(Self.referenceMountPrefix) != true else { return nil }
        return mountPoint
    }

    var mountSlot: Int? {
        if let slot { return slot }
        guard let path = originalFolder, path.hasPrefix(Self.referenceMountPrefix) else { return nil }
        let suffix = path.dropFirst(Self.referenceMountPrefix.count)
        guard let number = Int(suffix), String(number) == suffix, (1...64).contains(number) else { return nil }
        return number
    }

    init(source: FavoriteSource, readOnly: Bool, slot: Int?, mountPoint: URL? = nil,
         systemScope: Bool = false, noFilesystem: Bool = false, lastDevicePath: String? = nil) {
        self.source = source
        self.readOnly = readOnly
        self.slot = slot
        self.mountPoint = mountPoint
        self.systemScope = systemScope
        self.noFilesystem = noFilesystem
        self.lastDevicePath = lastDevicePath
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        id = try fields.decode(UUID.self, forKey: .id)
        source = try fields.decode(FavoriteSource.self, forKey: .source)
        mountAtLogin = try fields.decodeIfPresent(Bool.self, forKey: .mountAtLogin) ?? false
        mountOnArrival = try fields.decodeIfPresent(Bool.self, forKey: .mountOnArrival) ?? false
        readOnly = try fields.decode(Bool.self, forKey: .readOnly)
        slot = try fields.decodeIfPresent(Int.self, forKey: .slot)
        mountPoint = try fields.decodeIfPresent(URL.self, forKey: .mountPoint)
        systemScope = try fields.decodeIfPresent(Bool.self, forKey: .systemScope) ?? false
        noFilesystem = try fields.decodeIfPresent(Bool.self, forKey: .noFilesystem) ?? false
        lastDevicePath = try fields.decodeIfPresent(String.self, forKey: .lastDevicePath)
        originalPath = try fields.decodeIfPresent(String.self, forKey: .originalPath)
        originalFolder = try fields.decodeIfPresent(String.self, forKey: .originalFolder)
    }

    init(xml: VeraCryptFavoriteEntry) {
        let url = URL(fileURLWithPath: xml.path)
        self.init(source: FavoriteSource.deviceName(for: url) == nil ? .file(url) : .unverifiedDisk(xml.path),
                  readOnly: xml.readOnly, slot: xml.slot,
                  mountPoint: xml.mountPoint.isEmpty ? nil : URL(fileURLWithPath: xml.mountPoint),
                  systemScope: xml.system, noFilesystem: xml.mountPoint.isEmpty)
        if xml.path != url.path { originalPath = xml.path }
        if xml.mountPoint.hasPrefix(Self.referenceMountPrefix) || (!xml.mountPoint.isEmpty && xml.mountPoint != mountPoint?.path) {
            originalFolder = xml.mountPoint
        }
    }

    func xml(connectedPath: (FavoriteVolume) -> String? = { entry in
        guard case .disk(let disk) = try? entry.resolve() else { return nil }
        return disk.deviceURL.path
    }) throws -> VeraCryptFavoriteEntry {
        let path: String
        switch source {
        case .file(let url): path = originalPath ?? url.path
        case .unverifiedDisk(let saved): path = saved
        case .disk:
            guard let bsdName = connectedPath(self) ?? lastDevicePath else { throw FavoritesError.diskChanged }
            path = bsdName
        }
        let folder = noFilesystem ? "" : originalFolder ?? mountPoint?.path ?? Self.referenceMountPrefix + (slot.map(String.init) ?? "")
        return VeraCryptFavoriteEntry(path: path, mountPoint: folder, slot: slot, readOnly: readOnly, system: systemScope)
    }

    func mounted(in volumes: [ListedVolume]) -> ListedVolume? {
        switch source {
        case .file(let url):
            let path = url.resolvingSymlinksInPath().path
            return volumes.first { $0.sourceDisconnected != true && URL(fileURLWithPath: $0.source).resolvingSymlinksInPath().path == path }
        case .disk:
            guard volumes.contains(where: { $0.sourceDeviceID != nil }), case .disk(let disk) = try? resolve() else { return nil }
            return volumes.first { $0.sourceDisconnected != true && $0.sourceDeviceID == disk.id }
        case .unverifiedDisk: return nil
        }
    }

    func matchesLocation(of volume: ListedVolume) -> Bool {
        let current = URL(fileURLWithPath: volume.mountPoint).resolvingSymlinksInPath().path
        return noFilesystem == volume.mountPoint.isEmpty
            && (mountFolder.map { $0.resolvingSymlinksInPath().path == current } ?? true)
    }

    func applyingMountPreset(_ preset: MountPreset) -> Self {
        var request = self
        request.readOnly = readOnly || preset.readOnly
        request.noFilesystem = noFilesystem || preset.noFilesystem
        return request
    }

    mutating func selectDisk(_ disk: ExternalDiskChoice) throws {
        source = .disk(name: disk.name, identity: try FavoriteDiskID.identify(disk))
        lastDevicePath = disk.deviceURL.path
    }

    func resolve(inventory: () throws -> [ExternalDiskChoice] = ExternalDiskInventory.allDisks,
                 identify: (ExternalDiskChoice) throws -> FavoriteDiskID = FavoriteDiskID.identify) throws -> FavoriteSelection {
        try source.resolve(inventory: inventory, identify: identify)
    }
}

@MainActor
final class FavoriteArrivals {
    private let changes = DiskChanges()
    private var subscription: AnyCancellable?
    private var scan: Task<Void, Never>?
    private var connected: Set<UInt64>?
    private var pending: [(favorite: FavoriteVolume, attachment: UInt64)] = []
    private var presenting = false

    private var loginPending = false

    var hasPendingArrivals: Bool { loginPending || !pending.isEmpty }

    func queueLogin() {
        loginPending = true
    }

    // Disk Arbitration can announce the same attachment before or after its login prompt opens.
    func handleLoginAttachment(_ id: UInt64) {
        pending.removeAll { $0.attachment == id }
        connected?.insert(id)
    }

    func queueArrival(_ favorite: FavoriteVolume, attachment: UInt64) {
        pending.append((favorite, attachment))
    }

    func presentArrivals(after batch: FavoriteMountBatch, canPresent: () -> Bool,
                         mountLogin: () -> Void, mount: (FavoriteVolume, UInt64) -> Void) async {
        guard !presenting else { return }
        presenting = true
        defer { presenting = false }
        while hasPendingArrivals && canPresent() {
            await batch.waitForBatch()
            // Quit can begin while another favorite is waiting for its password.
            guard canPresent() else { return }
            if loginPending {
                loginPending = false
                mountLogin()
            } else if !pending.isEmpty {
                let arrival = pending.removeFirst()
                mount(arrival.favorite, arrival.attachment)
            }
        }
    }

    func observeFavorites(in store: FavoritesStore, mount: @escaping (FavoriteVolume, UInt64) -> Void) {
        subscription = store.$favorites.combineLatest(changes.$revision).sink { [weak self] entries, _ in
            guard let self else { return }
            scan?.cancel()
            let enabled = entries.filter { $0.mountOnArrival && $0.supportsArrival }
            guard !enabled.isEmpty else {
                connected = nil
                pending.removeAll()
                return
            }
            scan = Task {
                guard !Task.isCancelled else { return }
                let inventory = await Task.detached { try? ExternalDiskInventory.allDisks() }.value
                guard !Task.isCancelled, let inventory else { return }
                self.updateConnections(inventory, favorites: enabled, mount: mount)
            }
        }
        changes.observeMediaChanges()
    }

    func stopObserving() {
        changes.stop()
        subscription = nil
        loginPending = false
        scan?.cancel()
        pending.removeAll()
    }

    func updateConnections(_ disks: [ExternalDiskChoice], favorites: [FavoriteVolume],
                           identify: (ExternalDiskChoice) throws -> FavoriteDiskID = FavoriteDiskID.identify,
                           mount: (FavoriteVolume, UInt64) -> Void) {
        let previous = connected
        let current = Set(disks.map(\.id))
        connected = current
        pending.removeAll { arrival in
            !current.contains(arrival.attachment) || !favorites.contains {
                $0.id == arrival.favorite.id && $0.mountOnArrival && $0.source.sameVolume(as: arrival.favorite.source)
            }
        }
        // Disk Arbitration reports existing drives at registration. Only act on new attachments.
        guard let previous, !current.isSubset(of: previous) else { return }
        for favorite in favorites where favorite.mountOnArrival && favorite.supportsArrival {
            guard case .disk(let disk) = try? favorite.resolve(inventory: { disks }, identify: identify),
                  !previous.contains(disk.id) else { continue }
            mount(favorite, disk.id)
        }
    }

    func isConnected(_ id: UInt64) -> Bool { connected?.contains(id) == true }
}

enum FavoritesError: LocalizedError {
    case fileUnavailable(URL), diskChanged, invalidSlot, duplicateVolume, removed
    var errorDescription: String? {
        switch self {
        case .fileUnavailable(let url): "Choose the container file again. CrabCrypt couldn’t open \(url.path)."
        case .diskChanged: "Reconnect the disk and choose it again so CrabCrypt can verify its identity. For a saved favorite, open Manage Favorites."
        case .invalidSlot: "Choose Automatic or a slot from 1 to 64."
        case .duplicateVolume: "This volume already has a favorite."
        case .removed: "This favorite has been removed."
        }
    }
}

@MainActor
final class FavoritesStore: ObservableObject {
    @Published private(set) var favorites: [FavoriteVolume] = []
    var loginFavorites: [FavoriteVolume] { favorites.filter(\.mountAtLogin) }
    @Published var errorMessage: String?
    private let file: URL

    init(file: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("CrabCrypt/Favorites.json")) {
        self.file = file
        do { favorites = try load() } catch { errorMessage = error.localizedDescription }
    }

    private func load() throws -> [FavoriteVolume] {
        try readSavedFavorites() ?? []
    }

    private func readSavedFavorites() throws -> [FavoriteVolume]? {
        do {
            return try JSONDecoder().decode([FavoriteVolume].self, from: Data(contentsOf: file))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    func favoritesForMount(profileFile: URL) throws -> [FavoriteVolume] {
        let saved = try readSavedFavorites()
        if favorites != (saved ?? []) { favorites = saved ?? [] }
        if let saved { return saved }
        do {
            let xml = try Data(contentsOf: profileFile)
            return try VeraCryptFavoritesXML.decodeProfileFavorites(xml).map(FavoriteVolume.init(xml:))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return []
        }
    }

    func reload() throws {
        let entries = try load()
        if favorites != entries { favorites = entries }
    }

    private func update(_ edit: (inout [FavoriteVolume]) throws -> Void) throws {
        let directory = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let lock = open(file.appendingPathExtension("lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard lock >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(lock) }
        guard flock(lock, LOCK_EX) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var entries = try load()
        try edit(&entries)
        let data = try JSONEncoder().encode(entries)
        let temporary = directory.appendingPathComponent(".favorites-\(UUID().uuidString)")
        let fd = open(temporary.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { unlink(temporary.path) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard rename(temporary.path, file.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        favorites = entries
    }

    func save(file url: URL, readOnly: Bool, slot: Int?, mountPoint: URL? = nil,
              systemScope: Bool = false, noFilesystem: Bool = false) throws {
        let source = url.standardizedFileURL.resolvingSymlinksInPath()
        let entry = FavoriteVolume(source: .file(source), readOnly: readOnly, slot: slot, mountPoint: mountPoint,
                                   systemScope: systemScope, noFilesystem: noFilesystem)
        _ = try entry.resolve()
        try add([entry])
    }

    func save(disk: ExternalDiskChoice, readOnly: Bool, slot: Int?, mountPoint: URL? = nil,
              systemScope: Bool = false, noFilesystem: Bool = false) throws {
        let identity = try FavoriteDiskID.identify(disk)
        try add([FavoriteVolume(source: .disk(name: disk.name, identity: identity), readOnly: readOnly,
                                slot: slot, mountPoint: mountPoint, systemScope: systemScope, noFilesystem: noFilesystem,
                                lastDevicePath: disk.deviceURL.path)])
    }

    private func add(_ entries: [FavoriteVolume]) throws {
        guard entries.allSatisfy({ $0.slot.map((1...64).contains) ?? true }) else { throw FavoritesError.invalidSlot }
        try update { list in
            for var entry in entries {
                if let previous = list.first(where: { $0.source.sameVolume(as: entry.source) }) {
                    entry.id = previous.id
                    entry.mountAtLogin = previous.mountAtLogin
                    entry.mountOnArrival = previous.mountOnArrival
                    list.removeAll { $0.source.sameVolume(as: entry.source) }
                }
                list.append(entry)
            }
        }
    }

    func addMounted(_ volumes: [ListedVolume], inventory: () throws -> [ExternalDiskChoice] = ExternalDiskInventory.allDisks,
                    identify: (ExternalDiskChoice) throws -> FavoriteDiskID = FavoriteDiskID.identify) throws {
        let attached = volumes.filter { $0.volumeAvailable }
        guard !attached.isEmpty else { return }
        let entries = try attached.map { volume in
            let url = URL(fileURLWithPath: volume.source)
            let source: FavoriteSource
            if let name = FavoriteSource.deviceName(for: url) {
                guard let id = volume.sourceDeviceID,
                      let disk = try inventory().first(where: { $0.id == id && $0.deviceURL.lastPathComponent == name })
                else { throw FavoritesError.diskChanged }
                source = .disk(name: disk.name, identity: try identify(disk))
            } else {
                source = .file(url)
            }
            return FavoriteVolume(source: source, readOnly: volume.readOnly, slot: volume.slot,
                                  mountPoint: volume.customMountPoint.map { URL(fileURLWithPath: $0) },
                                  systemScope: volume.systemScope ?? false, noFilesystem: volume.mountPoint.isEmpty,
                                  lastDevicePath: volume.sourceDeviceID == nil ? nil : url.path)
        }
        try add(entries)
    }

    func importXML(_ data: Data) throws {
        try importEntries(VeraCryptFavoritesXML.decode(data))
    }

    func importEntries(_ imported: [VeraCryptFavoriteEntry]) throws {
        let entries = imported.map(FavoriteVolume.init(xml:))
        guard entries.allSatisfy({ $0.slot.map((1...64).contains) ?? true }) else { throw FavoritesError.invalidSlot }
        try update { list in
            list.removeAll { saved in entries.contains { $0.source.sameVolume(as: saved.source) } }
            list.append(contentsOf: entries)
        }
    }

    func exportXML() throws -> Data { try VeraCryptFavoritesXML.encode(try load().map { try $0.xml() }) }

    struct ProfileExport {
        let xml: Data
        let omittedDisks: Int
    }

    func exportProfileFavorites() throws -> ProfileExport {
        let favorites = try load()
        let entries = try favorites.compactMap { favorite -> VeraCryptFavoriteEntry? in
            switch favorite.source {
            case .file: return try favorite.xml()
            case .unverifiedDisk: return nil
            case .disk:
                guard case .disk(let disk) = try? favorite.resolve() else { return nil }
                return try favorite.xml(connectedPath: { _ in disk.deviceURL.path })
            }
        }
        return ProfileExport(xml: try VeraCryptFavoritesXML.encode(entries), omittedDisks: favorites.count - entries.count)
    }

    func edit(_ entry: FavoriteVolume, inventory: () throws -> [ExternalDiskChoice] = ExternalDiskInventory.allDisks,
              identify: (ExternalDiskChoice) throws -> FavoriteDiskID = FavoriteDiskID.identify) throws {
        if let slot = entry.slot, !(1...64).contains(slot) { throw FavoritesError.invalidSlot }
        try update { list in
            guard let index = list.firstIndex(where: { $0.id == entry.id }) else { throw FavoritesError.removed }
            guard !list.contains(where: { $0.id != entry.id && $0.source.sameVolume(as: entry.source) }) else {
                throw FavoritesError.duplicateVolume
            }
            var updated = entry
            if list[index].source != entry.source || list[index].lastDevicePath != entry.lastDevicePath {
                if case .disk(let disk) = try entry.resolve(inventory: inventory, identify: identify) {
                    updated.lastDevicePath = disk.deviceURL.path
                }
            }
            list[index] = updated
        }
    }

    func remove(_ id: UUID) throws { try update { $0.removeAll { $0.id == id } } }
    func removeAll() throws { try update { $0.removeAll() } }

    func move(_ id: UUID, by offset: Int) throws {
        try update { list in
            guard let index = list.firstIndex(where: { $0.id == id }), list.indices.contains(index + offset) else { return }
            let entry = list.remove(at: index)
            list.insert(entry, at: index + offset)
        }
    }
}

struct FavoriteAddAction {
    let save: @MainActor () throws -> Void
    init(_ save: @escaping @MainActor () throws -> Void) { self.save = save }
}

private struct FavoriteAddKey: FocusedValueKey { typealias Value = FavoriteAddAction }
extension FocusedValues {
    var addFavorite: FavoriteAddAction? {
        get { self[FavoriteAddKey.self] }
        set { self[FavoriteAddKey.self] = newValue }
    }
}

struct FavoritesCommands: Commands {
    @ObservedObject var store: FavoritesStore
    @ObservedObject var batch: FavoriteMountBatch
    let mount: @MainActor (FavoriteVolume?) -> Void
    @FocusedValue(\.addFavorite) private var addFavorite
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandMenu("Favorites") {
            Button("Add Current Volume to Favorites") {
                perform { try addFavorite?.save() }
            }.disabled(addFavorite == nil)
            Button("Add All Mounted Volumes to Favorites") {
                Task {
                    let manager = VolumeManager()
                    await manager.refresh()
                    if let error = manager.error { store.errorMessage = error }
                    else if !manager.volumes.contains(where: { $0.volumeAvailable }) {
                        store.errorMessage = "No volumes are mounted."
                    }
                    else { do { try store.addMounted(manager.volumes) } catch { store.errorMessage = error.localizedDescription } }
                    openWindow(id: "favorites")
                }
            }
            Button("Manage Favorites…") { openWindow(id: "favorites") }
            Button("Mount All Favorites") { mount(nil) }.disabled(store.favorites.isEmpty || batch.running)
            if batch.running { Button("Stop Mounting Favorites", action: batch.cancel) }
            Divider()
            ForEach(store.favorites) { favorite in
                let label = favorite.source.label
                let sharedLabel = store.favorites.contains { $0.id != favorite.id && $0.source.label == label }
                Button(sharedLabel ? "\(label) · \(favorite.source.detail)" : label) { mount(favorite) }
                    .disabled(batch.running)
            }
        }
    }

    private func perform(_ action: () throws -> Void) {
        do { try action() } catch {
            store.errorMessage = error.localizedDescription
            openWindow(id: "favorites")
        }
    }
}

struct FavoritesManager: View {
    @ObservedObject var store: FavoritesStore
    @ObservedObject var batch: FavoriteMountBatch
    let mount: @MainActor (FavoriteVolume) -> Void
    @State private var selection: UUID?
    @State private var editing: FavoriteVolume?
    @State private var confirmRemoveAll = false

    var body: some View {
        VStack(alignment: .leading) {
            if store.favorites.isEmpty {
                Text("No favorite volumes").font(.headline)
                Text("Choose a volume in CrabCrypt, then select Favorites › Add Current Volume to Favorites.")
                    .foregroundStyle(.secondary)
                Spacer()
            } else {
                List(selection: $selection) {
                    ForEach(store.favorites) { favorite in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(favorite.source.label)
                            Text(favorite.source.detail).font(.caption).foregroundStyle(.secondary)
                        }.tag(favorite.id)
                    }
                }
                HStack {
                    Button("Move Up") { move(-1) }.disabled(index == nil || index == 0)
                    Button("Move Down") { move(1) }.disabled(index == nil || index == store.favorites.count - 1)
                    Spacer()
                    Menu("Remove") {
                        Button("Remove Selected Favorite") { if let selection { perform { try store.remove(selection) } } }
                            .disabled(current == nil)
                        Button("Remove All Favorites…") { confirmRemoveAll = true }
                    }
                    if let current, case .unverifiedDisk = current.source {
                        Button("Reconnect Disk…") { editing = current }.keyboardShortcut(.defaultAction)
                    } else {
                        Button("Edit…") { editing = current }.disabled(current == nil)
                        Button("Mount") { if let current { mount(current) } }
                            .disabled(current == nil || batch.running).keyboardShortcut(.defaultAction)
                    }
                }
            }
        }
        .safeAreaInset(edge: .bottom, alignment: .leading) {
            HStack {
                Button("Import VeraCrypt Favorites…", action: importFavorites)
                Button("Export…", action: exportFavorites).disabled(store.favorites.isEmpty)
            }
        }
        .frame(minWidth: 480, minHeight: 240)
        .padding()
        .onAppear { perform { try store.reload() } }
        .sheet(item: $editing) { FavoriteEditor(original: $0, store: store) }
        .confirmationDialog("Remove all favorites?", isPresented: $confirmRemoveAll) {
            Button("Remove All Favorites", role: .destructive) { perform { try store.removeAll() } }
        }
        .alert("Favorites", isPresented: Binding(get: { store.errorMessage != nil },
                                                  set: { if !$0 { store.errorMessage = nil } })) {
            Button("OK") { store.errorMessage = nil }
        } message: { Text(store.errorMessage ?? "") }
    }

    private var index: Int? { store.favorites.firstIndex { $0.id == selection } }
    private var current: FavoriteVolume? { index.map { store.favorites[$0] } }
    private func perform(_ action: () throws -> Void) {
        do { try action() } catch { store.errorMessage = error.localizedDescription }
    }
    private func move(_ offset: Int) { if let selection { perform { try store.move(selection, by: offset) } } }

    private func importFavorites() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.xml]
        panel.prompt = "Import"
        if panel.runModal() == .OK, let url = panel.url {
            perform { try store.importXML(Data(contentsOf: url)) }
        }
    }

    private func exportFavorites() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.xml]
        panel.nameFieldStringValue = "Favorite Volumes.xml"
        panel.message = "VeraCrypt identifies disks by their device paths in this file."
        if panel.runModal() == .OK, let url = panel.url {
            perform { try store.exportXML().write(to: url, options: .atomic) }
        }
    }
}

private struct FavoriteEditor: View {
    @State var original: FavoriteVolume
    @ObservedObject var store: FavoritesStore
    @Environment(\.dismiss) private var dismiss
    @State private var picker = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Edit favorite").font(.headline)
            HStack {
                Text(original.source.label)
                Spacer()
                switch original.source {
                case .file:
                    Button("Choose File…") {
                        let panel = NSOpenPanel()
                        if panel.runModal() == .OK, let url = panel.url { original.source = .file(url.resolvingSymlinksInPath()) }
                    }
                case .disk, .unverifiedDisk:
                    Button("Choose Disk…") { picker = true }
                }
            }
            Toggle("Always mount read-only", isOn: $original.readOnly)
            if case .unverifiedDisk = original.source {
                Text("Choose the disk before enabling automatic mounting.").foregroundStyle(.secondary)
            } else {
                Toggle("Mount at login", isOn: $original.mountAtLogin)
                if original.mountAtLogin {
                    Text("Enable “Launch CrabCrypt at login” in Background settings. CrabCrypt will ask you to unlock this volume if needed.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            if original.supportsArrival {
                Toggle("Mount when this drive is connected", isOn: $original.mountOnArrival)
                Text("Keep CrabCrypt running. If needed, it will ask you to unlock the volume.")
                    .font(.callout).foregroundStyle(.secondary)
            } else if case .disk(_, .connection) = original.source {
                Text("This drive has no persistent media ID. Select it again after reconnecting.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            FavoriteMountFields(slot: $original.slot, mountPoint: $original.mountPoint, noFilesystem: $original.noFilesystem,
                                systemScope: $original.systemScope)
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    do { try store.edit(original); dismiss() }
                    catch { self.error = error.localizedDescription }
                }.keyboardShortcut(.defaultAction)
            }
        }.padding().frame(width: 440)
        .sheet(isPresented: $picker) {
            ExternalDiskPicker(onSelect: { select($0) }, onSelectPath: { url in
                do { try select(FavoriteSource.disk(at: url)) }
                catch { self.error = error.localizedDescription }
            }, title: "Choose a favorite disk", showsAllDisks: true)
        }
    }

    private func select(_ disk: ExternalDiskChoice) {
        do {
            try original.selectDisk(disk)
            error = nil
        } catch { self.error = error.localizedDescription }
    }
}

struct FavoriteMountFields: View {
    @Binding var slot: Int?
    @Binding var mountPoint: URL?
    @Binding var noFilesystem: Bool
    @Binding var systemScope: Bool

    var body: some View {
        Toggle("Mount without a filesystem", isOn: $noFilesystem)
        Toggle("Partition in inactive system encryption scope", isOn: $systemScope)
        HStack {
            Picker("Slot", selection: $slot) {
                Text("Automatic").tag(nil as Int?)
                ForEach(1...64, id: \.self) { Text(String($0)).tag(Optional($0)) }
            }.fixedSize()
            Spacer()
        }
        HStack {
            Text("Mount folder")
            Text(mountPoint?.path ?? "Automatic").lineLimit(1).truncationMode(.middle)
                .foregroundStyle(.secondary).help(mountPoint?.path ?? "CrabCrypt chooses a mount folder.")
            Button("Choose…") {
                let panel = NSOpenPanel()
                panel.canChooseDirectories = true
                panel.canChooseFiles = false
                panel.prompt = "Choose Mount Folder"
                if panel.runModal() == .OK { mountPoint = panel.url }
            }
            if mountPoint != nil { Button("Clear") { mountPoint = nil } }
        }.disabled(noFilesystem)
    }
}
