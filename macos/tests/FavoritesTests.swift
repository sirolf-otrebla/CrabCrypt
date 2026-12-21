import CryptoKit
import Foundation

@main
struct FavoritesTests {
    struct Failure: Error { let message: String }
    static func check(_ ok: Bool, _ message: String) throws {
        if !ok { throw Failure(message: message) }
    }

    @MainActor static func main() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let first = directory.appendingPathComponent("First.hc")
        let second = directory.appendingPathComponent("Second.hc")
        let third = directory.appendingPathComponent("Third.hc")
        for url in [first, second, third] { try Data().write(to: url) }

        let file = directory.appendingPathComponent("config/Favorites.json")
        let store = FavoritesStore(file: file)
        let other = FavoritesStore(file: file)
        try check(store.favorites.isEmpty && store.errorMessage == nil, "A fresh store should be empty")
        try checkLaunchPreset(in: directory)
        try store.save(file: first, readOnly: true, slot: 3, mountPoint: directory)
        let original = store.favorites[0]
        try other.save(file: second, readOnly: false, slot: nil)
        try store.save(file: third, readOnly: true, slot: nil)
        try check(store.favorites.map(\.source.label) == ["First.hc", "Second.hc", "Third.hc"], "Concurrent stores lost an entry")
        try store.save(file: first, readOnly: false, slot: 64)
        try check(store.favorites.last?.id == original.id && store.favorites.count == 3, "Adding an existing favorite created a duplicate")
        try store.move(original.id, by: -1)
        try check(store.favorites[1].id == original.id, "Moving a favorite did not update the order")
        var changed = store.favorites[1]
        changed.readOnly = true
        changed.mountPoint = directory
        try store.edit(changed)
        try store.remove(store.favorites[0].id)
        let reopened = FavoritesStore(file: file)
        try check(reopened.favorites == store.favorites && reopened.favorites.first == changed, "The saved changes did not survive reopening")
        try check((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue == 0o600,
                  "Favorites should be accessible only to their owner")
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! [[String: Any]]
        let permitted = Set(["id", "source", "readOnly", "slot", "mountPoint", "noFilesystem", "systemScope", "mountOnArrival", "mountAtLogin"])
        try check(json.allSatisfy { Set($0.keys).isSubset(of: permitted) }, "Unexpected stored mount options")
        guard case .file(let resolved) = try changed.resolve() else { throw Failure(message: "Lost file favorite") }
        let selected = try FileManager.default.attributesOfItem(atPath: resolved.path)
        let expected = try FileManager.default.attributesOfItem(atPath: first.path)
        try check(selected[.systemNumber] as? NSNumber == expected[.systemNumber] as? NSNumber &&
                  selected[.systemFileNumber] as? NSNumber == expected[.systemFileNumber] as? NSNumber,
                  "Wrong file was selected")
        try FileManager.default.removeItem(at: first)
        do { _ = try changed.resolve(); throw Failure(message: "Missing file favorite opened") }
        catch FavoritesError.fileUnavailable { }

        var invalid = changed
        invalid.slot = 65
        do { try store.edit(invalid); throw Failure(message: "Invalid slot persisted") }
        catch FavoritesError.invalidSlot { }
        try check(FavoritesStore(file: file).favorites == reopened.favorites, "Failed edit changed the store")

        try checkDiskIdentity(in: directory)
        try await checkLoginFavorites(in: directory)
        try await checkDeferredArrivals()
        try await checkMigration(directory, existingFile: third)
        try await cancelledBatch(directory)
        let corrupt = Data("broken".utf8)
        try corrupt.write(to: file)
        let bad = FavoritesStore(file: file)
        try check(bad.errorMessage != nil, "Malformed favorites ignored")
        do { try bad.save(file: second, readOnly: true, slot: nil); throw Failure(message: "Corrupt store was overwritten") }
        catch is DecodingError { }
        try check(try Data(contentsOf: file) == corrupt, "Corrupt favorites were changed on failed save")
        try await cancelTokenPromptInBatch(directory)
        if CommandLine.arguments.contains("--live") {
            try await liveFavorites(directory)
            try liveDiskIdentity(directory)
            try await liveSystemFavorite(directory)
        }
        print("Favorite storage, mount options and disk-identity tests passed.")
    }

    @MainActor private static func cancelTokenPromptInBatch(_ directory: URL) async throws {
        let helper = directory.appendingPathComponent("favorite-token-worker")
        let fixture = #"""
        #!/usr/bin/python3
        import base64
        import json
        import signal
        import sys

        assert sys.argv[1:2] == ["--app-argv-base64"]
        argv = json.loads(base64.b64decode(sys.argv[2], validate=True))
        assert "--text-token-pin-events" in argv
        assert sys.stdin.buffer.read() == b"fixture"
        print(json.dumps({"event": "token_pin", "slot": 4, "retry": False}), flush=True)
        signal.alarm(10)
        signal.pause()
        """#
        try Data(fixture.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        let suite = "local.crabcrypt.tests.favorite-pin." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let session = MountSession(preferences: MountPreferences(defaults: defaults))
        let slot = TokenSlot(id: 4, label: "Fixture", loginRequired: true, protectedAuthenticationPath: false)
        let keyfile = KeyfileReference.token(TokenKeyfileSelection(module: directory.appendingPathComponent("provider"),
                                                                  slot: slot, uri: "token://slot/4/file/test"))
        let favorites = ["first.hc", "second.hc"].map {
            FavoriteVolume(source: .file(directory.appendingPathComponent($0)), readOnly: true, slot: nil)
        }
        var attempted = [UUID]()
        let failures: [String]
        do {
            failures = try await runBatch(favorites, snapshot: { [] }) { batch, entry in
                attempted.append(entry.id)
                return await batch.requestUnlock(id: entry.id, session: session) {
                    session.mount(helper: helper, path: entry.source.label, password: "fixture", pim: "",
                                  backup: false, prf: nil, keyfiles: [keyfile], tokenPIN: { _ in
                        throw CancellationError()
                    })
                }
            }
        } catch {
            let detail = session.detail ?? session.message ?? "no worker diagnostic"
            throw Failure(message: "The favorite PIN fixture stopped in \(session.phase). \(detail)")
        }
        try check(attempted == [favorites[0].id] && session.tokenPINCancelled && session.volume == nil && failures.isEmpty,
                  "Canceling a token PIN did not stop the favorite batch.")
    }

    private static func hdiutil(_ arguments: [String]) throws -> Data {
        let child = Process()
        let stream = Pipe()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        child.arguments = arguments
        child.standardInput = FileHandle.nullDevice
        child.standardOutput = stream
        try child.run()
        let data = stream.fileHandleForReading.readDataToEndOfFile()
        child.waitUntilExit()
        try check(child.terminationStatus == 0, "DiskImages could not \(arguments[0]) the test image")
        return data
    }

    @MainActor static func liveDiskIdentity(_ directory: URL) throws {
        let image = directory.appendingPathComponent("identity.dmg")
        let replacementImage = directory.appendingPathComponent("other.dmg")
        _ = try hdiutil(["create", "-size", "32m", "-layout", "GPTSPUD", "-fs", "HFS+", "-volname", "Fixture", image.path])
        _ = try hdiutil(["create", "-size", "32m", "-layout", "GPTSPUD", "-fs", "HFS+", "-volname", "Other", replacementImage.path])
        func withPartition(in image: URL, _ body: (ExternalDiskChoice) throws -> Void) throws {
            let data = try hdiutil(["attach", "-readonly", "-nomount", "-noautoopen", "-plist", image.path])
            let attachment = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            let devices = (attachment?["system-entities"] as? [[String: Any]])?.compactMap { $0["dev-entry"] as? String } ?? []
            guard let root = devices.first(where: { $0.wholeMatch(of: #/\/dev\/disk[0-9]+/#) != nil }),
                  let rootID = ExternalDiskInventory.registryID(URL(fileURLWithPath: root).lastPathComponent)
            else { throw Failure(message: "DiskImages returned no test disk") }
            let result = Result {
                guard let slice = devices.last(where: { $0.hasPrefix(root + "s") }),
                      let id = ExternalDiskInventory.registryID(URL(fileURLWithPath: slice).lastPathComponent)
                else { throw Failure(message: "DiskImages returned no GPT partition") }
                try body(ExternalDiskChoice(id: id, name: "Test GPT partition", detail: "",
                                            deviceURL: URL(fileURLWithPath: slice), isPartition: true))
            }
            try check(ExternalDiskInventory.registryID(URL(fileURLWithPath: root).lastPathComponent) == rootID,
                      "The test disk changed before detach")
            _ = try hdiutil(["detach", root])
            try result.get()
        }
        let favoritesFile = directory.appendingPathComponent("gpt/Favorites.json")
        let store = FavoritesStore(file: favoritesFile)
        var firstDisk: ExternalDiskChoice?
        var pending: FavoriteVolume?
        try withPartition(in: image) { disk in
            firstDisk = disk
            try store.importEntries([VeraCryptFavoriteEntry(path: disk.deviceURL.path, mountPoint: "/Volumes/veracrypt23",
                                                             slot: nil, readOnly: true, system: true)])
            guard var entry = store.favorites.first, case .unverifiedDisk = entry.source else {
                throw Failure(message: "A device path was treated as a verified favorite")
            }
            try entry.selectDisk(disk)
            guard case .disk(_, .media(_, partition: true)) = entry.source else {
                throw Failure(message: "The GPT media UUID was not available")
            }
            pending = entry
        }
        guard let firstDisk, let pending else { throw Failure(message: "The initial disk selection was lost") }
        try withPartition(in: replacementImage) { other in
            try check(other.deviceURL == firstDisk.deviceURL, "The replacement fixture did not reuse the original disk path")
            do {
                try store.edit(pending, inventory: { [other] })
                throw Failure(message: "Saved the favorite while only the replacement disk was present")
            } catch FavoritesError.diskChanged { }
            try withPartition(in: image) { reconnected in
                try check(reconnected.id != firstDisk.id && reconnected.deviceURL != firstDisk.deviceURL,
                          "The fixture did not reattach with a new device identity and path")
                try store.edit(pending, inventory: { [other, reconnected] })
                let reopened = FavoritesStore(file: favoritesFile)
                guard let entry = reopened.favorites.first,
                      case .disk(let resolved) = try entry.resolve(inventory: { [other, reconnected] }) else {
                    throw Failure(message: "A reconnected GPT partition was not recognized")
                }
                try check(resolved == reconnected && entry.id == pending.id && entry.lastDevicePath == reconnected.deviceURL.path &&
                          entry.readOnly && entry.systemScope && entry.mountSlot == 23 && entry.mountFolder == nil,
                          "Reassociation changed mount options or saved the wrong disk")
            }
        }
        print("An imported GPT favorite followed its media UUID after the device path changed.")
    }

    private static func writeSystemImage(_ image: URL) throws {
        let ciphertext = try Data(contentsOf: URL(fileURLWithPath: "tests/fixtures/test.sha512.hc"))
        let header = try Data(contentsOf: URL(fileURLWithPath: "tests/fixtures/system-full.header"))
        let data = (128 * 1024)..<(384 * 1024)
        let bootHeader = (62 * 512)..<(63 * 512)
        var diskImage = Data(count: 4 * 1024 * 1024)
        // The MBR entry matches the offset and length encoded by system-full.header.
        diskImage[450] = 1
        diskImage.replaceSubrange(454..<462, with: [0, 1, 0, 0, 0, 2, 0, 0])
        diskImage.replaceSubrange(510..<512, with: [0x55, 0xaa])
        diskImage.replaceSubrange(bootHeader, with: header)
        diskImage.replaceSubrange(data, with: ciphertext[data])
        try diskImage.write(to: image)
    }

    @MainActor private static func liveSystemFavorite(_ directory: URL) async throws {
        let app = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
        guard let helper = app?.url(forAuxiliaryExecutable: "crabcrypt") else { throw Failure(message: "Build the app first") }
        let image = directory.appendingPathComponent("System Favorite.img")
        try writeSystemImage(image)
        let attachment = try hdiutil(["attach", "-readonly", "-nomount", "-noautoopen", "-plist",
                                     "-imagekey", "diskimage-class=CRawDiskImage", "-blocksize", "512", image.path])
        let plist = try PropertyListSerialization.propertyList(from: attachment, format: nil) as? [String: Any]
        let devices = (plist?["system-entities"] as? [[String: Any]])?.compactMap { $0["dev-entry"] as? String } ?? []
        guard let root = devices.first(where: { $0.wholeMatch(of: #/\/dev\/disk[0-9]+/#) != nil })
        else { throw Failure(message: "DiskImages returned no system fixture device") }
        let suite = "local.crabcrypt.tests.system-favorite." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let preferences = MountPreferences(defaults: defaults)
        preferences.openFinderAfterMount = false
        let session = MountSession(preferences: preferences)
        var failure: Error?
        do {
            let partition = root + "s1"
            try check(devices.contains(partition), "DiskImages returned no system fixture partition")
            let disk = try FavoriteSource.disk(at: URL(fileURLWithPath: partition))
            let file = directory.appendingPathComponent("system/Favorites.json")
            let store = FavoritesStore(file: file)
            let xml = VeraCryptFavoriteEntry(path: partition, mountPoint: "/Volumes/veracrypt", slot: nil,
                                            readOnly: true, system: true)
            try store.importXML(VeraCryptFavoritesXML.encode([xml]))
            guard var selected = store.favorites.first else {
                throw Failure(message: "System favorite missing after import")
            }
            try selected.selectDisk(disk)
            try store.edit(selected)
            let reopened = FavoritesStore(file: file)
            guard let favorite = reopened.favorites.first else {
                throw Failure(message: reopened.errorMessage ?? "System favorite missing after reopening")
            }
            let manager = VolumeManager(helper: helper)
            let errors = try await runBatch([favorite], snapshot: { try await manager.snapshot(verbose: false) }) { batch, entry in
                guard case .disk(let resolved) = try entry.resolve() else { throw Failure(message: "Lost the selected system partition") }
                return await batch.requestUnlock(id: entry.id, session: session) {
                    session.mount(helper: helper, path: resolved.deviceURL.path, password: "public-inactive-system-fixture",
                                  pim: "7", backup: false, prf: "sha256", keyfiles: [], readWrite: !entry.readOnly,
                                  deviceID: resolved.id, slot: entry.mountSlot, mountPoint: entry.mountFolder,
                                  noFilesystem: entry.noFilesystem, systemScope: entry.systemScope)
                }
            }
            let rows = try await manager.snapshot()
            guard errors.isEmpty, let row = favorite.mounted(in: rows), let volume = session.volume else {
                throw Failure(message: (errors + [session.detail ?? session.message ?? "System favorite failed to mount"]).joined(separator: "\n"))
            }
            let marker = URL(fileURLWithPath: volume.mountPoint).appendingPathComponent("DUMMY.TXT")
            let content = try Data(contentsOf: marker)
            try check(row.systemScope == true && row.sourceDeviceID == disk.id && volume.readOnly
                      && content == Data("Dummy".utf8), "System favorite lost its identity, access, or decrypted content")
            let descriptor = open(marker.path, O_WRONLY)
            let readOnlyFilesystem = descriptor == -1 && errno == EROFS
            if descriptor >= 0 { close(descriptor) }
            try check(readOnlyFilesystem, "The system favorite's filesystem did not enforce read-only access")
        } catch {
            failure = (session.detail ?? session.message).map { Failure(message: $0) } ?? error
        }
        if session.phase != .idle { session.unmount() }
        do { try await wait { session.phase == .idle } }
        catch { failure = failure ?? error }
        do { _ = try hdiutil(["detach", root]) }
        catch { failure = failure ?? error }
        if let failure { throw failure }
        print("An imported, verified system-encryption favorite mounted read-only and exposed the expected decrypted file.")
    }

    @MainActor static func liveFavorites(_ directory: URL) async throws {
        let app = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
        guard let helper = app?.url(forAuxiliaryExecutable: "crabcrypt") else { throw Failure(message: "Build the app first") }
        let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc")
        let customFolder = directory.appendingPathComponent("Mount & Folder")
        try FileManager.default.createDirectory(at: customFolder, withIntermediateDirectories: true)
        let store = FavoritesStore(file: directory.appendingPathComponent("live-favorites/Favorites.json"))
        for index in 1...2 {
            let copy = directory.appendingPathComponent("Favorite \(index).hc")
            try FileManager.default.copyItem(at: fixture, to: copy)
            try store.save(file: copy, readOnly: true, slot: nil, mountPoint: index == 1 ? customFolder : nil)
        }
        let noFS = directory.appendingPathComponent("Device Only.hc")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "tests/fixtures/keyfile.hc"), to: noFS)
        let missing = directory.appendingPathComponent("Disconnected.hc")
        let extra = [missing, noFS].map { VeraCryptFavoriteEntry(path: $0.path, mountPoint: "", slot: nil, readOnly: true, system: false) }
        try store.importXML(VeraCryptFavoritesXML.encode(extra))
        let suite = "local.crabcrypt.tests.favorite-batch." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let preferences = MountPreferences(defaults: defaults)
        preferences.openFinderAfterMount = false
        preferences.cachePasswords = true
        let manager = VolumeManager(helper: helper)
        var sessions = [MountSession]()
        var prompted = [String]()
        var failure: Error?
        do {
            let failures = try await runBatch(store.favorites, snapshot: { try await manager.snapshot(verbose: false) }) { batch, favorite in
                guard case .file(let url) = try favorite.resolve() else { throw Failure(message: "Expected a container") }
                let session = MountSession(preferences: preferences)
                sessions.append(session)
                @MainActor func launch(password: String, pim: String = "", keyfiles: [KeyfileReference] = []) {
                    session.mount(helper: helper, path: url.path, password: password, pim: pim, backup: false,
                                  prf: "sha512", keyfiles: keyfiles, readWrite: !favorite.readOnly, slot: favorite.mountSlot,
                                  mountPoint: favorite.mountFolder, noFilesystem: favorite.noFilesystem, systemScope: favorite.systemScope)
                }
                if preferences.hasCachedPasswords, await batch.attemptMount(in: session, launch: { launch(password: "") }) {
                    return true
                }
                return await batch.requestUnlock(id: favorite.id, session: session) {
                    prompted.append(url.lastPathComponent)
                    if favorite.noFilesystem {
                        launch(password: "", pim: "1", keyfiles: [.local(URL(fileURLWithPath: "tests/fixtures/example.key"))])
                    } else {
                        launch(password: "test")
                    }
                }
            }
            try check(failures.count == 1 && failures[0].contains(missing.lastPathComponent) && sessions.count == 3,
                      "A missing favorite was not reported or prevented the next mount")
            try check(prompted == ["Favorite 1.hc", "Device Only.hc"], "Cached and prompted mounts did not run in order")
            for (index, session) in sessions.enumerated() {
                guard let volume = session.volume else { throw Failure(message: session.detail ?? session.message ?? "Mount failed") }
                if index == 2 {
                    try check(volume.mountPoint.isEmpty && volume.filesystemID == nil && volume.readOnly
                              && FileManager.default.fileExists(atPath: volume.device), "Expected a raw decrypted device")
                    continue
                }
                let marker = URL(fileURLWithPath: volume.mountPoint).appendingPathComponent("DUMMY.TXT")
                try check(try Data(contentsOf: marker) == Data("Dummy".utf8) && volume.readOnly, "Wrong mount content or access")
            }
            await manager.refresh()
            try check(manager.error == nil, manager.error ?? "list failed")
            let testRows = store.favorites.compactMap { $0.mounted(in: manager.volumes) }
            try check(testRows.count == 3 && Set(testRows.map(\.slot)).count == 3, "Missing favorite mounts in registry")
            try store.addMounted(testRows)
            let saved = FavoritesStore(file: directory.appendingPathComponent("live-favorites/Favorites.json"))
            let mounted = saved.favorites.filter { $0.mounted(in: testRows) != nil }
            try check(mounted.count == 3 && mounted[0].mountFolder?.resolvingSymlinksInPath().path == customFolder.resolvingSymlinksInPath().path
                      && mounted[1].mountFolder == nil && mounted[2].noFilesystem, "Lost a folder choice or device-only mode")
            try check(mounted.map(\.slot) == testRows.map(\.slot), "Saved slots differ from mounted slots")
            let duplicate = try await runBatch(saved.favorites, snapshot: { testRows }) { _, favorite in
                _ = try favorite.resolve()
                throw Failure(message: "Tried to mount an open favorite twice")
            }
            try check(duplicate.count == 1 && duplicate[0].contains(missing.lastPathComponent), "Opened an active favorite again")
        } catch { failure = error }
        for session in sessions where session.phase != .idle { session.unmount() }
        try await wait { sessions.allSatisfy { $0.phase == .idle } }
        if let failure { throw failure }
        print("Favorites mounted in order through cache and unlock prompts, retained successful mounts, and skipped active favorites.")
    }

    private static func checkLaunchPreset(in directory: URL) throws {
        let name = "device-favorite-request-0123456789abcdef0123456789abcdef"
        let query = "explore=1&slot=22&hash=sha256&keyfile=&filesystem=none&allow-shared-container=1&readonly=1&headerbak=1&timestamp=1"
        let queryDigest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        let marker = directory.appendingPathComponent("\(name)-\(queryDigest)")
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        let endpoint = "crabcrypt://auto-mount-favorites/" + name
        let original = URL(string: endpoint + "?" + query)!
        try check(FavoriteLaunchRequest.consumeTicket(URL(string: endpoint)!, registry: directory) == nil,
                  "Removing the presets authenticated the request")
        let changed = URL(string: endpoint + "?" + query.replacingOccurrences(of: "slot=22", with: "slot=24"))!
        try check(FavoriteLaunchRequest.consumeTicket(changed, registry: directory) == nil,
                  "Changing a preset authenticated the request")
        guard let request = FavoriteLaunchRequest.consumeTicket(original, registry: directory),
              request.action == .devicesAndFavorites else { throw Failure(message: "Expected a combined request") }
        let preset = request.preset
        try check(preset.slot == 22 && preset.prf == .sha256 && preset.keyfiles == [] && preset.backupHeader && preset.updateTimestamps,
                  "The verified ticket lost an unlock preset")
        try check(preset.exploreAfterMount, "The verified ticket lost the Finder request")
        try check(preset.allowsSharedContainer, "The verified ticket lost the shared-container request")
        try check(FavoriteLaunchRequest.consumeTicket(original, registry: directory) == nil, "A used request authenticated again")
        let originalFavorite = FavoriteVolume(source: .file(directory.appendingPathComponent("first.hc")), readOnly: false,
                                              slot: 23, mountPoint: directory)
        let favorite = originalFavorite.applyingMountPreset(preset)
        try check(favorite.readOnly && favorite.noFilesystem && favorite.mountSlot == 23 && favorite.mountFolder == nil,
                  "The preset changed the saved slot or did not override access and filesystem mode")
        try check(!originalFavorite.readOnly && originalFavorite.mountFolder == directory,
                  "The preset changed the saved favorite")

        let privateQuery = "pims=1&filesystem=none"
        let digest = SHA256.hash(data: Data(privateQuery.utf8)).map { String(format: "%02x", $0) }.joined()
        let privateMarker = directory.appendingPathComponent(name + "-" + digest)
        try FileManager.default.createDirectory(at: privateMarker, withIntermediateDirectories: false)
        try Data([0, 0, 0, 1, 0, 0, 0, 2]).write(to: privateMarker.appendingPathComponent("pims"))
        let privateRequest = URL(string: endpoint + "?" + privateQuery)!
        let privatePreset = FavoriteLaunchRequest.consumeTicket(privateRequest, registry: directory)?.preset
        try check(privatePreset?.pim == 1 && privatePreset?.protection.pim == 2 && privatePreset?.noFilesystem == true,
                  "The combined request lost its private multipliers")
        try check(FavoriteLaunchRequest.consumeTicket(privateRequest, registry: directory) == nil,
                  "The request returned private multipliers twice")

        var profile = URLComponents(string: endpoint)!
        let favoritesFile = directory.appendingPathComponent("Favorite Volumes.xml")
        profile.queryItems = [.init(name: "profile", value: "1"), .init(name: "cache-password", value: "1"),
                              .init(name: "profile-favorites", value: favoritesFile.path)]
        let profileDigest = SHA256.hash(data: Data(profile.percentEncodedQuery!.utf8)).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(at: directory.appendingPathComponent(name + "-" + profileDigest), withIntermediateDirectories: false)
        let profilePreset = FavoriteLaunchRequest.consumeTicket(profile.url!, registry: directory)?.preset
        try check(profilePreset?.profileFavoritesFile?.path == favoritesFile.path && profilePreset?.cachePasswordOverride == true,
                  "The batch request lost its authenticated profile")
    }

    @MainActor private static func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(20)
        while !condition() {
            if ContinuousClock.now >= deadline { throw Failure(message: "Timed out waiting for test mounts") }
            try await Task.sleep(for: .milliseconds(25))
        }
    }

    @MainActor private static func runBatch(
        _ favorites: [FavoriteVolume], snapshot: @escaping () async throws -> [ListedVolume],
        mount: @escaping (FavoriteMountBatch, FavoriteVolume) async throws -> Bool
    ) async throws -> [String] {
        let batch = FavoriteMountBatch()
        var failures: [String] = []
        batch.start(favorites, snapshot: snapshot, mount: { try await mount(batch, $0) }, report: { failures = $0 })
        do {
            try await wait { !batch.running }
        } catch {
            await batch.cancelAndWait()
            throw error
        }
        return failures
    }

    @MainActor private static func cancelledBatch(_ directory: URL) async throws {
        let favorites = ["missing", "mounted", "waiting", "not-started"].map {
            FavoriteVolume(source: .file(directory.appendingPathComponent($0)), readOnly: true, slot: nil)
        }
        let first = MountSession { _, reply in reply(nil) }
        let batch = FavoriteMountBatch()
        var attempted = [UUID]()
        var failures: [String] = []
        batch.start(favorites, snapshot: { [] }, mount: { entry in
            attempted.append(entry.id)
            if entry.id == favorites[0].id { throw FavoritesError.fileUnavailable(directory.appendingPathComponent("missing")) }
            let session = entry.id == favorites[1].id ? first : MountSession { _, reply in reply(nil) }
            return await batch.requestUnlock(id: entry.id, session: session) {
                if entry.id == favorites[1].id {
                    session.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                                  path: directory.appendingPathComponent("mounted").path, password: "test", pim: "",
                                  backup: false, prf: nil, keyfiles: [])
                }
            }
        }, report: { failures = $0 })
        try await wait { batch.promptID == favorites[2].id }
        batch.cancelPrompt(favorites[2].id)
        await batch.cancelAndWait()
        let keptMount = first.phase == .mounted
        first.unmount()
        try await wait { first.phase == .idle }
        try check(keptMount && attempted == favorites.prefix(3).map(\.id) && !batch.running,
                  "Closing a favorite prompt ejected a completed mount or started the next favorite")
        try check(failures.count == 1 && failures[0].contains("missing"),
                  "Closing a favorite prompt hid an earlier missing favorite")
    }

    @MainActor static func checkMigration(_ directory: URL, existingFile: URL) async throws {
        let file = directory.appendingPathComponent("import/Favorites.json")
        let store = FavoritesStore(file: file)
        let entries = [
            VeraCryptFavoriteEntry(path: "/dev/rdisk8s1", mountPoint: "", slot: 3, readOnly: true, system: true),
            VeraCryptFavoriteEntry(path: existingFile.path, mountPoint: "/Volumes/veracrypt7", slot: nil, readOnly: false, system: false),
            VeraCryptFavoriteEntry(path: "/unavailable/container & <archive>", mountPoint: "/Custom & Folder", slot: 4,
                                   readOnly: false, system: false)
        ]
        let profileFile = directory.appendingPathComponent("Favorite Volumes.xml")
        let profileXML = try VeraCryptFavoritesXML.encode(entries)
        try profileXML.write(to: profileFile)
        let profileFavorites = try store.favoritesForMount(profileFile: profileFile)
        try check(try profileFavorites.map { try $0.xml() } == entries && store.favorites.isEmpty,
                  "Loading VeraCrypt favorites should not import them into the app")
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("[]".utf8).write(to: file)
        try check(try store.favoritesForMount(profileFile: profileFile).isEmpty,
                  "A saved empty favorites list should take precedence over the VeraCrypt profile")
        try store.importXML(profileXML)
        let imported = store.favorites
        try check(imported[0].source == .unverifiedDisk("/dev/rdisk8s1") && imported[0].noFilesystem
                  && imported[0].systemScope && imported[0].slot == 3, "Lost raw favorite flags or trusted a BSD name")
        do { _ = try imported[0].resolve(inventory: { [] }); throw Failure(message: "Imported BSD name opened before verification") }
        catch FavoritesError.diskChanged { }
        try check(imported[1].mountFolder == nil && imported[1].mountSlot == 7, "Lost VeraCrypt's automatic macOS mount behavior")
        let nativeFolder = URL(fileURLWithPath: "/Volumes/veracrypt-backup")
        let native = FavoriteVolume(source: .file(existingFile), readOnly: true, slot: nil, mountPoint: nativeFolder)
        try check(native.mountFolder == nativeFolder, "A native custom mount was mistaken for an imported automatic mount")
        try check(try VeraCryptFavoritesXML.decode(store.exportXML()) == entries, "VeraCrypt favorites did not round-trip")
        var another = entries[0]
        another.slot = 12
        let variants = FavoritesStore(file: directory.appendingPathComponent("variants/Favorites.json"))
        try variants.importXML(VeraCryptFavoritesXML.encode([entries[0], another]))
        try check(try VeraCryptFavoritesXML.decode(variants.exportXML()) == [entries[0], another], "Duplicate XML sources lost their mount options")
        let relative = VeraCryptFavoriteEntry(path: "relative file.hc", mountPoint: "relative dir/", slot: nil, readOnly: false, system: false)
        var edited = FavoriteVolume(xml: relative)
        try check(try edited.xml() == relative, "Relative XML paths changed during import")
        edited.source = .file(existingFile)
        edited.mountPoint = directory
        let updated = try edited.xml()
        try check(updated.path == existingFile.path && updated.mountPoint == directory.path, "Editing kept stale XML paths")

        func listed(_ source: String, folder: String, id: UInt64? = nil, publicDetached: Bool = false, disconnected: Bool = false) throws -> ListedVolume {
            var json: [String: Any] = ["source": source, "slot": 6, "session_id": "session", "device": "/dev/disk123",
                                      "mount_point": folder, "read_only": false, "system_scope": true]
            if !folder.isEmpty { json["custom_mount_point"] = folder }
            if let id { json["source_device_id"] = id }
            if publicDetached { json["public_detached"] = true }
            if disconnected { json["source_disconnected"] = true }
            return try JSONDecoder().decode(ListedVolume.self, from: JSONSerialization.data(withJSONObject: json))
        }
        try store.addMounted([listed(existingFile.path, folder: directory.path)])
        try check(store.favorites.count == 3 && store.favorites.last?.slot == 6
                  && store.favorites.last?.mountPoint?.path == directory.path && store.favorites.last?.systemScope == true,
                  "Adding mounted volumes did not update the existing favorite")
        try store.addMounted([listed(existingFile.path, folder: "", publicDetached: true)])
        try check(store.favorites.last?.noFilesystem == false && store.favorites.last?.mountPoint?.path == directory.path,
                  "A detached disk changed the saved favorite to a device-only mount")
        var attempted = [FavoriteSource]()
        let errors = try await runBatch(store.favorites, snapshot: { [try listed(existingFile.path, folder: directory.path)] }) { _, favorite in
            attempted.append(favorite.source)
            _ = try favorite.resolve()
            return true
        }
        try check(attempted == [entries[0], entries[2]].map { FavoriteVolume(xml: $0).source } && errors.count == 2,
                  "A favorite batch must skip mounted volumes and report each missing favorite")
        let auto = FavoritesStore(file: directory.appendingPathComponent("auto/Favorites.json"))
        try auto.save(file: existingFile, readOnly: true, slot: nil)
        let disconnected = try listed(existingFile.path, folder: "", disconnected: true)
        try auto.addMounted([disconnected])
        try check(auto.favorites.first?.noFilesystem == false && auto.favorites.first?.mounted(in: [disconnected]) == nil,
                  "A disconnected drive replaced the saved favorite or prevented mounting it again.")
        let rawOnly = try await runBatch(auto.favorites, snapshot: { [try listed(existingFile.path, folder: "")] }) { _, _ in
            throw Failure(message: "Tried to mount a device-only volume twice")
        }
        try check(rawOnly.count == 1 && rawOnly[0].contains("already mounted"), "A device-only mount masked a filesystem favorite")
        let symbolic = directory.appendingPathComponent("folder link")
        try FileManager.default.createSymbolicLink(at: symbolic, withDestinationURL: directory)
        try auto.save(file: existingFile, readOnly: true, slot: nil, mountPoint: symbolic)
        let sameFolder = try await runBatch(auto.favorites, snapshot: { [try listed(existingFile.path, folder: directory.path)] }) { _, _ in
            throw Failure(message: "Tried to mount the same folder twice")
        }
        try check(sameFolder.isEmpty, "Equivalent folder paths were reported as different mounts")
        let choice = ExternalDiskChoice(id: 81, name: "Test", detail: "", deviceURL: URL(fileURLWithPath: "/dev/disk8s1"), isPartition: true)
        let row = try listed("/dev/rdisk8s1", folder: "", id: choice.id)
        let identity = FavoriteDiskID.media(UUID(), partition: true)
        try store.addMounted([row], inventory: { [choice] }, identify: { _ in identity })
        try check(store.favorites.last?.source == .disk(name: "Test", identity: identity) && store.favorites.last?.noFilesystem == true,
                  "Lost disk identity or no-filesystem state while adding a mounted volume")
        try check(try store.favorites.last?.xml(connectedPath: { _ in nil }).path == "/dev/rdisk8s1", "An unplugged device could not be exported")
        do {
            try store.addMounted([listed("/dev/disk8s1", folder: "", id: 99)], inventory: { [choice] }, identify: { _ in identity })
            throw Failure(message: "Added a different mounted device using a recycled path")
        } catch FavoritesError.diskChanged { }
        let gone = imported[0]
        try store.remove(gone.id)
        do { try store.edit(gone); throw Failure(message: "Editing a removed favorite reported success") }
        catch FavoritesError.removed { }
    }

    @MainActor private static func checkLoginFavorites(in directory: URL) async throws {
        let path = directory.appendingPathComponent("LoginFavorites.json")
        let first = directory.appendingPathComponent("Second.hc")
        let second = directory.appendingPathComponent("Third.hc")
        let store = FavoritesStore(file: path)
        try store.save(file: first, readOnly: true, slot: 2)
        try store.save(file: second, readOnly: false, slot: 3)
        try check(store.loginFavorites.isEmpty, "New favorites mounted at login without opting in")
        var legacy = try JSONSerialization.jsonObject(with: Data(contentsOf: path)) as! [[String: Any]]
        legacy[0].removeValue(forKey: "mountAtLogin")
        try JSONSerialization.data(withJSONObject: legacy).write(to: path)
        let migrated = FavoritesStore(file: path)
        try check(migrated.favorites == store.favorites, "Legacy favorites changed their login behavior")
        var selected = store.favorites[1]
        selected.mountAtLogin = true
        try store.edit(selected)
        try store.save(file: second, readOnly: false, slot: 3)
        let reopened = FavoritesStore(file: path)
        try check(reopened.loginFavorites == [selected], "Login must preserve the selected favorite and mount options")
        selected.source = .file(first)
        try check(!selected.mountAtLogin, "Replacing a volume transferred its login opt-in")

        let disk = ExternalDiskChoice(id: 312, name: "Login", detail: "", deviceURL: URL(fileURLWithPath: "/dev/disk8s1"), isPartition: true)
        let identity = FavoriteDiskID.media(UUID(), partition: true)
        var favorite = FavoriteVolume(source: .disk(name: disk.name, identity: identity), readOnly: true, slot: nil)
        favorite.mountOnArrival = true
        favorite.mountAtLogin = true
        let arrivals = FavoriteArrivals()
        let batch = FavoriteMountBatch()
        var attempts = [UUID]()
        var connections = [UInt64]()
        let connect: (Bool) -> Void = { attached in
            arrivals.updateConnections(attached ? [disk] : [], favorites: [favorite],
                                       identify: { _ in identity }, mount: arrivals.queueArrival)
        }
        let mountLogin: () -> Void = {
            batch.start(reopened.loginFavorites + [favorite], snapshot: { [] }, mount: { entry in
                attempts.append(entry.id)
                if entry == favorite { arrivals.handleLoginAttachment(disk.id) }
                return true
            }, report: { _ in })
        }
        let present: @MainActor (Bool) async -> Void = { ready in
            await arrivals.presentArrivals(after: batch, canPresent: { ready }, mountLogin: mountLogin,
                                           mount: { _, id in connections.append(id) })
            await batch.waitForBatch()
        }
        connect(false)
        arrivals.queueLogin()
        await present(false)
        try check(arrivals.hasPendingArrivals && attempts.isEmpty, "Login was lost while the app could not present")
        connect(true)
        await present(true)
        await present(true)
        try check(attempts == [selected.id, favorite.id] && connections.isEmpty, "Login and arrival opened duplicate prompts")
        connect(false)
        arrivals.queueLogin()
        await present(true)
        connect(true)
        await present(true)
        try check(connections.isEmpty, "A delayed connection event repeated the login request")
        connect(false)
        connect(true)
        await present(true)
        try check(connections == [disk.id], "Login suppressed a later reconnection")

        for name in ["Removed.hc", "Changed.hc"] {
            let item = directory.appendingPathComponent(name)
            try Data().write(to: item)
            try store.save(file: item, readOnly: false, slot: nil)
        }
        for var entry in store.favorites {
            entry.mountAtLogin = true
            try store.edit(entry)
        }
        let queued = store.loginFavorites
        var attempted = [FavoriteVolume]()
        var failures = [String]()
        batch.start(queued, loginStore: store, snapshot: { [] }, mount: { entry in
            attempted.append(entry)
            if entry == queued[0] {
                var disabled = queued[1]
                disabled.mountAtLogin = false
                try store.edit(disabled)
                try store.remove(queued[2].id)
                var changed = queued[3]
                changed.readOnly = true
                try store.edit(changed)
            }
            return true
        }, report: { failures = $0 })
        await batch.waitForBatch()
        try check(failures.isEmpty && attempted == store.loginFavorites && attempted.count == 2 && attempted.last?.readOnly == true,
                  "A login batch ignored favorites edited while waiting for credentials")
    }

    @MainActor private static func checkDeferredArrivals() async throws {
        let disk = ExternalDiskChoice(id: 301, name: "Favorite", detail: "", deviceURL: URL(fileURLWithPath: "/dev/disk8s1"), isPartition: true)
        let identity = FavoriteDiskID.media(UUID(), partition: true)
        var favorite = FavoriteVolume(source: .disk(name: disk.name, identity: identity), readOnly: true, slot: nil)
        favorite.mountOnArrival = true
        let arrivals = FavoriteArrivals()
        let batch = FavoriteMountBatch()
        var attempts = [UInt64]()
        let mount: (FavoriteVolume, UInt64) -> Void = { _, id in attempts.append(id) }
        let connect: (Bool) -> Void = { attached in
            arrivals.updateConnections(attached ? [disk] : [], favorites: [favorite],
                                       identify: { _ in identity }, mount: arrivals.queueArrival)
        }
        connect(false)
        connect(true)
        await arrivals.presentArrivals(after: batch, canPresent: { false }, mountLogin: {}, mount: mount)
        try check(attempts.isEmpty && arrivals.hasPendingArrivals, "An arrival during Quit must wait for its outcome")

        var quitting = false
        batch.start([favorite], snapshot: { [] }, mount: { _ in quitting = true; return false }, report: { _ in })
        await arrivals.presentArrivals(after: batch, canPresent: { !quitting }, mountLogin: {}, mount: mount)
        try check(quitting && attempts.isEmpty && arrivals.hasPendingArrivals, "Quit during a batch lost an arrival")
        quitting = false
        for _ in 0..<2 {
            connect(true)
            await arrivals.presentArrivals(after: batch, canPresent: { !quitting }, mountLogin: {}, mount: mount)
        }
        try check(attempts == [disk.id] && !arrivals.hasPendingArrivals, "A canceled Quit should resume the arrival exactly once")

        connect(false)
        connect(true)
        connect(false)
        await arrivals.presentArrivals(after: batch, canPresent: { true }, mountLogin: {}, mount: mount)
        try check(attempts == [disk.id], "A disconnected drive resumed after a canceled Quit")
        let second = ExternalDiskChoice(id: 302, name: "Other", detail: "", deviceURL: URL(fileURLWithPath: "/dev/disk9s1"), isPartition: true)
        let otherID = FavoriteDiskID.media(UUID(), partition: true)
        var other = FavoriteVolume(source: .disk(name: second.name, identity: otherID), readOnly: true, slot: nil)
        other.mountOnArrival = true
        let connectBoth: () -> Void = {
            arrivals.updateConnections([disk, second], favorites: [favorite, other],
                                       identify: { $0 == disk ? identity : otherID }, mount: arrivals.queueArrival)
        }
        attempts = []
        connectBoth()
        await arrivals.presentArrivals(after: batch, canPresent: { true }, mountLogin: {}, mount: mount)
        try check(attempts == [disk.id, second.id], "A second arrival displaced the first")
        connect(false)
        connectBoth()
        other.mountOnArrival = false
        connectBoth()
        attempts = []
        await arrivals.presentArrivals(after: batch, canPresent: { true }, mountLogin: {}, mount: mount)
        try check(attempts == [disk.id], "An opted-out favorite resumed after Quit")
        connect(false)
        connect(true)
        arrivals.stopObserving()
        try check(!arrivals.hasPendingArrivals, "A successful Quit retained pending arrivals")
    }

    @MainActor static func checkDiskIdentity(in directory: URL) throws {
        func disk(_ number: Int, _ id: UInt64) -> ExternalDiskChoice {
            ExternalDiskChoice(id: id, name: "Disk", detail: "", deviceURL: URL(fileURLWithPath: "/dev/disk\(number)s1"), isPartition: true)
        }
        let old = disk(8, 123)
        let replaced = disk(8, 124)
        let reconnected = disk(10, 125)
        let uuid = UUID()
        let identity = FavoriteDiskID.media(uuid, partition: true)
        let entry = FavoriteVolume(source: .disk(name: old.name, identity: identity), readOnly: true, slot: nil)
        let lookup: (ExternalDiskChoice) -> FavoriteDiskID = { item in
            item == reconnected ? identity : .connection(bootSession: "test-boot", registryID: item.id)
        }
        let store = FavoritesStore(file: directory.appendingPathComponent("disk-edit/Favorites.json"))
        try store.importEntries([VeraCryptFavoriteEntry(path: old.deviceURL.path, mountPoint: "", slot: 23,
                                                         readOnly: true, system: true)])
        guard let before = store.favorites.first else { throw Failure(message: "Disk favorite was not imported") }
        var draft = before
        draft.source = entry.source
        draft.lastDevicePath = old.deviceURL.path
        do {
            try store.edit(draft, inventory: { [replaced] }, identify: lookup)
            throw Failure(message: "Saved a disk favorite after the device was replaced")
        } catch FavoritesError.diskChanged { }
        try check(store.favorites.first == before, "A failed reassociation changed the imported favorite")
        try store.edit(draft, inventory: { [replaced, reconnected] }, identify: lookup)
        try check(store.favorites.first?.lastDevicePath == reconnected.deviceURL.path &&
                  store.favorites.first?.id == before.id && store.favorites.first?.noFilesystem == true,
                  "Reassociation lost the current path, favorite ID, or device-only mode")
        guard case .disk(let match) = try entry.resolve(inventory: { [replaced, reconnected] }, identify: lookup) else {
            throw Failure(message: "Expected a disk")
        }
        try check(match == reconnected, "Favorite resolved to the old BSD name")
        for list in [[replaced], [replaced, reconnected]] {
            do {
                _ = try entry.resolve(inventory: { list }, identify: { list.count == 1 ? lookup($0) : identity })
                throw Failure(message: "A missing or duplicated media UUID opened a disk")
            } catch FavoritesError.diskChanged { }
        }
        let raw = FavoriteVolume(source: .disk(name: "Whole disk", identity: .connection(bootSession: "boot-a", registryID: 123)),
                                 readOnly: false, slot: nil)
        try check(!raw.supportsArrival && !before.supportsArrival && entry.supportsArrival,
                  "Only verified, persistent disk identities support mounting on arrival")
        try check(!draft.mountOnArrival, "Automatic mounting must be opt-in")
        draft.mountOnArrival = true
        try store.edit(draft, inventory: { [reconnected] }, identify: lookup)
        let saved = FavoritesStore(file: directory.appendingPathComponent("disk-edit/Favorites.json"))
        try check(saved.favorites.first?.mountOnArrival == true, "Reopening favorites lost the arrival setting")
        let arrivals = FavoriteArrivals()
        var attempts: [UInt64] = []
        let mount: (FavoriteVolume, UInt64) -> Void = { favorite, id in
            precondition(favorite.id == draft.id && favorite.readOnly && favorite.slot == 23)
            attempts.append(id)
        }
        let reconnect: (ExternalDiskChoice) -> FavoriteDiskID = { $0 == replaced ? lookup($0) : identity }
        for devices in [[old], [old], [], [replaced], [replaced, reconnected], [reconnected]] {
            arrivals.updateConnections(devices, favorites: saved.favorites, identify: reconnect, mount: mount)
        }
        try check(attempts == [125], "Launch, a recycled disk name or duplicate events triggered a mount")
        arrivals.updateConnections([], favorites: saved.favorites, identify: reconnect, mount: mount)
        try check(!arrivals.isConnected(125), "A queued mount survived detachment")
        arrivals.updateConnections([old, reconnected], favorites: saved.favorites, identify: reconnect, mount: mount)
        try check(attempts == [125], "Ambiguous media UUIDs triggered a mount")
        arrivals.updateConnections([], favorites: saved.favorites, identify: reconnect, mount: mount)
        arrivals.updateConnections([old], favorites: saved.favorites, identify: reconnect, mount: mount)
        try check(attempts == [125, 123], "A second attachment did not trigger a new mount")
        draft.source = raw.source
        try check(!draft.mountOnArrival, "Changing the selected disk kept the previous opt-in")
        for identity in [FavoriteDiskID.connection(bootSession: "boot-b", registryID: 123),
                         .connection(bootSession: "boot-a", registryID: 124)] {
            do {
                _ = try raw.resolve(inventory: { [old] }, identify: { _ in identity })
                throw Failure(message: "A recycled registry ID or replaced disk reopened")
            } catch FavoritesError.diskChanged { }
        }
    }
}
