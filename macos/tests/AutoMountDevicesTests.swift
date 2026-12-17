import Foundation

@main
struct AutoMountDevicesTests {
    @MainActor
    static func main() async throws {
        try inventory()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let helper = directory.appendingPathComponent("worker")
        try worker.write(to: helper, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)

        try await scan(directory, helper: helper)
        try await cancel(directory, helper: helper)
        try await noMatch(directory, helper: helper)
        try await tokenPIN(directory, helper: helper)
        try await verifyAutomaticEjectTokenSessions(directory, helper: helper)
        try await occupiedSlot(helper)
        try await lastSlot(directory, helper: helper)
        try await skipSourceMountedDuringInventory(directory, helper: helper)
        print("Device auto-mount inventory, identity, credential dispatch, slots, retention and cancellation passed.")
        if CommandLine.arguments.contains("--live") { try await live(directory) }
    }

    private static func inventory() throws {
        let names: [String: UInt64] = ["disk0": 1, "disk0s1": 2, "disk0s2": 3, "disk2": 4, "disk2s1": 5, "disk5": 6,
                                       "disk7": 7, "disk7s1": 8, "disk64": 9, "disk0s1s1": 10, "disk0s32": 11]
        let drives: [[String: Any]] = [
            ["DeviceIdentifier": "disk0", "Size": 1024, "Partitions": [
                ["DeviceIdentifier": "disk0s1", "Size": 128, "Partitions": [["DeviceIdentifier": "disk0s1s1", "Size": 64]]],
                ["DeviceIdentifier": "disk0s2", "Size": 768], ["DeviceIdentifier": "disk0s32", "Size": 64]]],
            ["DeviceIdentifier": "disk2", "Size": 768, "APFSVolumes": [["DeviceIdentifier": "disk2s1", "VolumeName": "Synthetic"]]],
            ["DeviceIdentifier": "disk5", "Size": 2048],
            ["DeviceIdentifier": "disk7", "Size": 1024, "Partitions": [["DeviceIdentifier": "disk7s1", "Size": 768]]],
            ["DeviceIdentifier": "disk64", "Size": 64]
        ]
        let plist = try PropertyListSerialization.data(fromPropertyList: ["AllDisks": Array(names.keys), "AllDisksAndPartitions": drives],
                                                       format: .binary, options: 0)
        func choices(_ scope: ExternalDiskInventory.Scope) throws -> [ExternalDiskChoice] {
            try ExternalDiskInventory.load(list: { plist }, scope: scope, media: { name in
                guard let id = names[name] else { return nil }
                let parent = name.range(of: #"(s\d+)+$"#, options: .regularExpression).map { String(name[..<$0.lowerBound]) } ?? name
                return .init(id: id, wholeID: names[parent]!, model: nil, connection: nil)
            }, currentID: { $0 == "disk7s1" ? 80 : names[$0] })
        }
        let all = try choices(.all)
        precondition(all.map(\.id) == [1, 2, 10, 3, 11, 4, 5, 6, 7, 9])
        let leaves = try choices(.autoMount)
        precondition(leaves.map(\.id) == [2, 3, 5, 6])
    }

    private static func disk(_ name: String, id: UInt64) -> ExternalDiskChoice {
        .init(id: id, name: name, detail: "", deviceURL: URL(fileURLWithPath: "/dev/" + name), isPartition: true)
    }

    @MainActor
    private static func model(_ disks: [ExternalDiskChoice], directory: URL, helper: URL,
                              tokenSessions: MountTokenSessions? = nil,
                              containingMountPoint: @escaping (String) throws -> String? = { _ in "/" }) -> AutoMountDevices {
        let preferences = testPreferences(for: directory)
        return AutoMountDevices(helper: helper, tokenSessions: tokenSessions, preferences: preferences,
                                inventory: { disks }, containingMountPoint: containingMountPoint, prepare: { disk in
            let checked = try disk.validatedDeviceURL { _ in disk.id == 801 ? 123 : disk.id }
            return directory.appendingPathComponent(checked.lastPathComponent)
        }, makeSession: { MountSession(preferences: preferences, openInFinder: { _, _ in preconditionFailure("Device-only mount opened Finder") }) })
    }

    @MainActor
    private static func testPreferences(for directory: URL) -> MountPreferences {
        MountPreferences(defaults: UserDefaults(suiteName: "CrabCrypt.AutoMountDevicesTests." + directory.lastPathComponent)!)
    }

    @MainActor
    private static func scan(_ directory: URL, helper: URL) async throws {
        let disks = [disk("disk2s1", id: 200), disk("disk3s8", id: 308), disk("disk4s1", id: 400), disk("disk8s1", id: 801),
                     disk("disk7s1", id: 701), disk("disk8s2", id: 802), disk("disk9s1", id: 901)]
        let scan = model(disks, directory: directory, helper: helper) { path in
            path == "/Volumes/veracrypt6" ? path : "/"
        }
        let sessions = AppSessions<UInt64>()
        var started = [(UUID, UInt64, MountSession)]()
        var favoriteBatches = 0
        scan.queueFavoriteBatch {
            precondition(!scan.scanning && started.filter { $0.2.phase == .mounted }.count == 3)
            favoriteBatches += 1
        }
        var options = AutoMountOptions(readWrite: true)
        var request = URLComponents(string: "crabcrypt://auto-mount-devices?explore=1&timestamp=1&protection-hash=sha256")!
        request.queryItems?.append(.init(name: "protection-keyfile", value: directory.appendingPathComponent("hidden").path))
        let preset = MountPreset(components: request)!
        options.applyMountPreset(preset)
        precondition(options.exploreAfterMount)
        options.startingSlot = 3
        options.password = "Outer\npassword"
        options.pim = "17"
        options.prf = "sha512"
        options.backup = true
        options.hidden.password = "Hidden\npassword"
        options.hidden.pim = "29"
        options.keyfiles = [.local(directory.appendingPathComponent("outer"))]
        options.noFilesystem = true
        var mountedBatches = 0
        precondition(scan.start(options, didMountVolumes: { mountedBatches += 1 }) { disk, session in
            let workspace = sessions.workspace(UUID(), selection: disk.id, mount: session)
            sessions.closed(workspace)
            started.append((workspace.id, disk.id, session))
        })
        options.clearCredentials()
        precondition(!options.canUnlock(usingCache: false))
        try await wait { !scan.scanning }
        precondition(favoriteBatches == 1 && mountedBatches == 1 && !scan.awaitingFavorites)
        scan.continueToFavorites()
        precondition(favoriteBatches == 1)
        precondition(scan.status == "3 volumes mounted.", scan.status + " " + scan.failures.joined())
        precondition(scan.failures.count == 1 && scan.failures[0].contains("disk8s1") && scan.failures[0].contains("changed"))
        precondition(started.map { $0.1 } == [400, 701, 802, 901])
        precondition(started.compactMap { $0.2.volume?.slot } == [4, 7, 8])
        for (id, number, session) in started where session.phase == .mounted {
            precondition(sessions.workspace(id, selection: number).mount === session)
        }
        try await withCheckedThrowingContinuation { (reply: CheckedContinuation<Void, Error>) in
            let result = sessions.quit(show: { _ in preconditionFailure("Mock ejection failed") },
                                       reply: { ok in precondition(ok); reply.resume() })
            precondition(result == .terminateLater)
        }
        precondition(started.allSatisfy { $0.2.phase == .idle })
    }

    @MainActor
    private static func cancel(_ directory: URL, helper: URL) async throws {
        let scan = model([disk("disk10s1", id: 1001), disk("disk10s2", id: 1002), disk("disk10s3", id: 1003)],
                         directory: directory, helper: helper)
        var launched = [MountSession]()
        var options = AutoMountOptions(password: "cancel", readWrite: false)
        options.noFilesystem = true
        let url = URL(string: "crabcrypt://auto-mount-devices?slot=23&readonly=1&headerbak=1")!
        let first = DeviceScanRequest(url)!
        let second = DeviceScanRequest(url)!
        let slotOnly = DeviceScanRequest(URL(string: "crabcrypt://auto-mount-devices?slot=19")!)!
        var multipliers = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?readonly=1")!)!
        multipliers.applyPrivatePims(NativeLaunchPims(outer: 0))
        scan.queueLaunchRequest(DeviceScanRequest(preset: multipliers))
        scan.queueLaunchRequest(slotOnly)
        scan.queueLaunchRequest(DeviceScanRequest(URL(string: "crabcrypt://auto-mount-devices?slot=20")!)!)
        let mergedPim = scan.takeLaunchRequest()!.preset
        precondition(mergedPim.pim == 0 && mergedPim.readOnly && mergedPim.slot == 20)
        var retry = AutoMountOptions(password: "first attempt", readWrite: true)
        retry.applyMountPreset(mergedPim)
        retry.clearCredentials(preparingRetry: true)
        precondition(retry.pim == "0" && retry.password.isEmpty)
        retry.clearCredentials()
        precondition(retry.pim.isEmpty && !retry.hasLaunchPim)
        var existingDraft = AutoMountOptions(password: "autofill", backup: true, readWrite: false, noFilesystem: true)
        existingDraft.applyMountPreset(slotOnly.preset)
        precondition(existingDraft.startingSlot == 19 && !existingDraft.readWrite && existingDraft.backup
                     && existingDraft.noFilesystem && existingDraft.password == "autofill")
        var newDraft = AutoMountOptions(readWrite: true)
        newDraft.applyMountPreset(first.preset)
        precondition(newDraft.startingSlot == 23 && !newDraft.readWrite && newDraft.backup && !newDraft.noFilesystem)
        scan.queueLaunchRequest(first)
        precondition(!scan.scanning && scan.takeLaunchRequest() == first && scan.takeLaunchRequest() == nil)
        var continuedAfterClose = false
        scan.queueFavoriteBatch {
            precondition(!scan.scanning && launched.count == 2 && launched[1].phase == .idle)
            continuedAfterClose = true
        }
        precondition(scan.start(options) { _, session in launched.append(session) })
        try await wait { launched.count == 2 && launched[1].phase == .attaching }
        scan.queueLaunchRequest(second)
        scan.continueToFavorites()
        precondition(!continuedAfterClose)
        let bare = DeviceScanRequest(URL(string: "crabcrypt://auto-mount-devices")!)!
        scan.queueLaunchRequest(bare)
        precondition(scan.scanning && scan.takeLaunchRequest() == nil && scan.launchRequest == second)
        let explore = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?explore=1")!)!
        scan.queueLaunchRequest(DeviceScanRequest(preset: explore))
        precondition(scan.launchRequest?.preset.exploreAfterMount == true)
        let protected = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?protect-hidden=1")!)!
        scan.queueLaunchRequest(DeviceScanRequest(preset: protected))
        scan.queueLaunchRequest(slotOnly)
        precondition(scan.launchRequest?.preset.protectHidden == true && scan.launchRequest?.preset.slot == 19)
        scan.closeScanPrompt()
        try await wait { continuedAfterClose }
        precondition(!scan.scanning)
        let pending = scan.takeLaunchRequest()
        precondition(pending?.preset.protectHidden == true && scan.takeLaunchRequest() == nil)
        newDraft.applyMountPreset(pending!.preset)
        precondition(newDraft.protectHidden)
        let unprotected = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?protect-hidden=0")!)!
        newDraft.applyMountPreset(unprotected)
        precondition(!newDraft.protectHidden)
        let readOnlyTicket = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?protect-hidden=0&readonly=1")!)!
        scan.queueLaunchRequest(DeviceScanRequest(preset: readOnlyTicket))
        scan.queueLaunchRequest(slotOnly)
        let readOnlyPending = scan.takeLaunchRequest()?.preset
        precondition(readOnlyPending?.protectHidden == false && readOnlyPending?.readOnly == true && readOnlyPending?.slot == 19)
        let timestamped = DeviceScanRequest(URL(string: "crabcrypt://auto-mount-devices?timestamp=1")!)!
        scan.queueLaunchRequest(timestamped)
        existingDraft.applyMountPreset(scan.takeLaunchRequest()!.preset)
        precondition(existingDraft.updateTimestamps)
        scan.queueLaunchRequest(bare)
        existingDraft.applyMountPreset(scan.takeLaunchRequest()!.preset)
        precondition(!existingDraft.updateTimestamps)
        let profile = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?profile=1&cache-password=1")!)!
        scan.queueLaunchRequest(DeviceScanRequest(preset: readOnlyTicket))
        scan.queueLaunchRequest(DeviceScanRequest(preset: profile))
        let freshProfile = scan.takeLaunchRequest()?.preset
        precondition(freshProfile == profile && freshProfile?.protectHidden == nil && freshProfile?.readOnly == false)
        existingDraft.readWrite = false
        existingDraft.applyMountPreset(profile)
        precondition(existingDraft.readWrite && existingDraft.cachePassword == true)
        precondition(existingDraft.profileOptions?.updateTimestamps == false && existingDraft.profileOptions?.useHardwareAcceleration == true)
        existingDraft.clearCredentials(preparingRetry: true)
        precondition(existingDraft.cachePassword == true)
        existingDraft.applyMountPreset(bare.preset)
        precondition(existingDraft.profileOptions == nil && existingDraft.cachePassword == nil)
        precondition(scan.status == "Scan cancelled. 1 volume mounted.")
        precondition(launched.map(\.phase) == [.mounted, .idle])
        launched[0].unmount()
        try await wait { launched[0].phase == .idle }
    }

    @MainActor
    private static func noMatch(_ directory: URL, helper: URL) async throws {
        let scan = model([disk("disk11s2", id: 1102)], directory: directory, helper: helper)
        var favoriteBatches = 0
        scan.queueFavoriteBatch { favoriteBatches += 1 }
        var options = AutoMountOptions(password: "bad", pim: "-2", readWrite: false)
        precondition(!scan.start(options) { _, _ in preconditionFailure() })
        options.pim = ""
        var attempted = false
        precondition(scan.start(options) { _, _ in attempted = true })
        try await wait { !scan.scanning }
        precondition(attempted && scan.status.contains("No volumes mounted.") && scan.failures.isEmpty)
        precondition(favoriteBatches == 0 && scan.awaitingFavorites)
        scan.continueToFavorites()
        scan.closeScanPrompt()
        precondition(favoriteBatches == 1 && !scan.awaitingFavorites)
    }

    @MainActor
    private static func tokenPIN(_ directory: URL, helper: URL) async throws {
        let disks = [disk("disk12s1", id: 1201), disk("disk12s2", id: 1202), disk("disk12s3", id: 1203)]
        let tokenSessions = MountTokenSessions()
        let scan = model(disks, directory: directory, helper: helper, tokenSessions: tokenSessions)
        var profile = URLComponents(string: "crabcrypt://auto-mount-devices?profile=1&readonly=1")!
        profile.queryItems?.append(contentsOf: [
            .init(name: "keyfile", value: "token://slot/4/file/test"),
            .init(name: "profile-provider", value: directory.appendingPathComponent("provider").path)
        ])
        let preset = MountPreset(components: profile)!
        var options = AutoMountOptions(readWrite: false)
        options.applyMountPreset(preset)
        options.keyfiles = preset.keyfileReferences!
        var prompts = 0
        precondition(scan.start(options, promptPIN: { request in
            prompts += 1
            precondition(request.retry == (prompts == 2))
            return prompts == 1 ? "bad" : "good"
        }, register: { _, _ in }))
        try await wait { !scan.scanning }
        precondition(prompts == 2 && scan.failures.isEmpty && scan.status.hasPrefix("No volumes mounted"),
                     "PIN prompts: \(prompts). \(scan.status) \(scan.failures.joined())")

        let favorite = directory.appendingPathComponent("favorite12.hc")
        let preferences = testPreferences(for: directory)
        preferences.closeTokenSessionsAfterMount = true
        defer { preferences.closeTokenSessionsAfterMount = false }
        let batch = FavoriteMountBatch(preferences: preferences)
        let session = MountSession(preferences: preferences,
                                   openInFinder: { _, _ in preconditionFailure("The test opened Finder") })
        batch.start([FavoriteVolume(source: .file(favorite), readOnly: true, slot: 10, noFilesystem: true)],
                    tokenSessions: tokenSessions, snapshot: { [] }, mount: { entry in
            await batch.attemptMount(in: session) {
                session.mount(helper: helper, path: favorite.path, password: "", pim: "", backup: false, prf: nil,
                              keyfiles: options.keyfiles, slot: entry.mountSlot, noFilesystem: entry.noFilesystem,
                              profileOptions: preset.profileOptions,
                              tokenSessions: tokenSessions, closeTokenSessionsOnMount: false, tokenPIN: { _ in
                    throw WorkerRequestError("Favorites should reuse the device scan’s token session.")
                })
            }
        }, report: { preconditionFailure($0.joined(separator: "\n")) })
        try await wait { !batch.running }
        precondition(session.phase == .mounted && session.volume?.slot == 10, session.detail ?? "Favorite did not mount.")
        var cancelledSessions = [MountSession]()
        precondition(scan.start(options, promptPIN: { _ in
            throw CocoaError(.userCancelled)
        }, register: { _, session in cancelledSessions.append(session) }))
        try await wait { !scan.scanning }
        precondition(scan.status.hasPrefix("Scan cancelled") && scan.failures.isEmpty &&
                     cancelledSessions.count == 1 && cancelledSessions[0].volume == nil && session.phase == .mounted)
        session.unmount()
        try await wait { session.phase == .idle }

        let provider = directory.appendingPathComponent("blocked-provider")
        let release = provider.appendingPathExtension("release")
        defer { try? Data().write(to: release) }
        let pending = PendingTokenKeyfile(slot: 4, uri: "token://slot/4/file/test", suggestedProvider: provider)
        session.mount(helper: helper, path: favorite.path, password: "", pim: "", backup: false, prf: nil,
                      keyfiles: [.pendingToken(pending)], noFilesystem: true, profileOptions: preset.profileOptions)
        try await wait { FileManager.default.fileExists(atPath: provider.appendingPathExtension("started").path) }
        var quit = false
        session.quitAfterUnmount { quit = $0 }
        try await wait { FileManager.default.fileExists(atPath: provider.appendingPathExtension("stopping").path) }
        precondition(session.phase == .cancelling && !quit)
        try Data().write(to: release)
        try await wait { session.phase == .idle && quit }
    }

    @MainActor
    private static func verifyAutomaticEjectTokenSessions(_ directory: URL, helper: URL) async throws {
        let preferences = testPreferences(for: directory)
        let sessions = MountTokenSessions()
        let provider = directory.appendingPathComponent("automatic-eject-provider")
        let closing = provider.appendingPathExtension("closing")
        let finishClose = provider.appendingPathExtension("finish-close")
        defer {
            try? Data().write(to: finishClose)
            sessions.closeSessions()
        }
        let slot = TokenSlot(id: 4, label: "Test", loginRequired: true, protectedAuthenticationPath: false, serial: "SELECTED")
        let selection = TokenKeyfileSelection(module: provider, slot: slot, uri: "token://slot/4/file/test")
        var prompts = 0
        let readKeyfile: () async throws -> Void = {
            let dialog = VolumeKeyfiles.MountPINDialog()
            let broker = try sessions.reserveBroker(for: selection, helper: helper, dialog: dialog)
            defer { sessions.releaseBroker(broker) }
            _ = try await broker.readKeyfile(selection, dialog: dialog, tokenPIN: { request in
                prompts += 1
                return request.retry ? "good" : "bad"
            })
        }
        try await readKeyfile()
        guard prompts == 2 else { throw WorkerRequestError("The token did not authenticate with the fixture PIN.") }
        preferences.wipeOnAutomaticEject = false
        await preferences.clearCredentialsForAutomaticEject(closeTokenSessions: sessions.closeSessionsBeforeEject)
        try await readKeyfile()
        guard prompts == 2 else { throw WorkerRequestError("Automatic eject closed a session when credential clearing was off.") }
        preferences.wipeOnAutomaticEject = true
        var clearingFinished = false
        let clearing = Task {
            await preferences.clearCredentialsForAutomaticEject(closeTokenSessions: sessions.closeSessionsBeforeEject)
            clearingFinished = true
        }
        try await wait { clearingFinished || FileManager.default.fileExists(atPath: closing.path) }
        guard !clearingFinished else { throw WorkerRequestError("Automatic eject did not wait for the token session to close.") }
        try Data().write(to: finishClose)
        await clearing.value
        try await readKeyfile()
        guard prompts == 4 else { throw WorkerRequestError("Automatic eject kept using the authenticated token session.") }
    }

    @MainActor
    private static func occupiedSlot(_ helper: URL) async throws {
        let model = AutoMountDevices(helper: helper, inventory: { preconditionFailure("Occupied starting slot probed devices") },
                                     containingMountPoint: { path in
                                         precondition(path == "/Volumes/veracrypt7")
                                         return path
                                     })
        var options = AutoMountOptions(password: "test", readWrite: false)
        for occupied in [2, 7] {
            options.startingSlot = occupied
            precondition(model.start(options) { _, _ in preconditionFailure() })
            try await wait { !model.scanning }
            precondition(model.status == "Mount slot \(occupied) is already in use.")
        }
        let exhausted = AutoMountDevices(helper: helper, inventory: { preconditionFailure("An exhausted scan probed devices") },
                                         containingMountPoint: { $0 })
        options.startingSlot = nil
        precondition(exhausted.start(options) { _, _ in preconditionFailure() })
        try await wait { !exhausted.scanning }
        precondition(exhausted.status == "All mount slots are in use.")
    }

    @MainActor
    private static func lastSlot(_ directory: URL, helper: URL) async throws {
        let disks = [disk("disk13s1", id: 1301), disk("disk13s2", id: 1302)]
        var options = AutoMountOptions(password: "test", readWrite: false)
        options.startingSlot = 63
        options.noFilesystem = true
        options.cachePassword = true
        for mountPointAlreadyOccupied in [true, false] {
            let scan = model(disks, directory: directory, helper: helper) { path in
                mountPointAlreadyOccupied && path == "/Volumes/veracrypt64" ? path : "/"
            }
            var sessions = [MountSession]()
            scan.start(options) { _, session in sessions.append(session) }
            try await wait { !scan.scanning }
            precondition(sessions.count == (mountPointAlreadyOccupied ? 1 : 2))
            precondition(sessions.first?.volume?.slot == 63)
            precondition(scan.status == "No mount slots remain in the selected range. 1 volume mounted.")
            precondition(scan.failures.isEmpty)
            sessions[0].unmount()
            try await wait { sessions.allSatisfy { $0.phase == .idle } }
        }
    }

    @MainActor
    private static func skipSourceMountedDuringInventory(_ directory: URL, helper: URL) async throws {
        let mounted = directory.appendingPathComponent("mounted-during-inventory")
        defer { try? FileManager.default.removeItem(at: mounted) }
        let source = disk("disk15s1", id: 1501)
        let scan = AutoMountDevices(helper: helper, inventory: {
            try Data().write(to: mounted)
            return [source]
        }, containingMountPoint: { _ in "/" }, prepare: { _ in
            preconditionFailure("Retried a source mounted during disk enumeration")
        })
        let options = AutoMountOptions(password: "test", readWrite: false)
        precondition(scan.start(options) { _, _ in preconditionFailure() })
        try await wait { !scan.scanning }
        precondition(scan.status == "The available volumes are already mounted.")
    }

    @MainActor
    private static func live(_ directory: URL) async throws {
        let fixture = directory.appendingPathComponent("raw-fixture.hc")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "tests/fixtures/test.sha512.hc"), to: fixture)
        let host = try FileHandle(forWritingTo: fixture)
        try host.write(contentsOf: Data(count: 512))
        try host.close()
        func hdiutil(_ arguments: [String]) throws -> Data {
            let child = Process(), pipe = Pipe()
            child.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
            child.arguments = arguments
            child.standardInput = FileHandle.nullDevice
            child.standardOutput = pipe
            try child.run()
            let output = pipe.fileHandleForReading.readDataToEndOfFile()
            child.waitUntilExit()
            guard child.terminationStatus == 0 else { throw WorkerRequestError("DiskImages could not \(arguments[0]) the fixture.") }
            return output
        }
        let data = try hdiutil(["attach", "-nomount", "-plist", "-blocksize", "512", "-imagekey",
                               "diskimage-class=CRawDiskImage", fixture.path])
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        let entries = (plist?["system-entities"] as? [[String: Any]])?.compactMap { $0["dev-entry"] as? String } ?? []
        guard let path = entries.first(where: { $0.wholeMatch(of: #/\/dev\/disk[0-9]+/#) != nil }) else {
            throw WorkerRequestError("DiskImages did not return the attached test disk.")
        }
        let url = URL(fileURLWithPath: path)
        guard let id = ExternalDiskInventory.registryID(url.lastPathComponent) else {
            throw WorkerRequestError("Disk Arbitration could not identify the attached test disk.")
        }
        let source = ExternalDiskChoice(id: id, name: "Temporary test volume", detail: path, deviceURL: url, isPartition: false)
        let binary = ProcessInfo.processInfo.environment["CRABCRYPT_TEST_WORKER"] ?? "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt"
        let preferences = testPreferences(for: directory)
        var finderFolders = [String]()
        let scan = AutoMountDevices(helper: URL(fileURLWithPath: binary), preferences: preferences, inventory: { [source] },
                                    makeSession: { MountSession(preferences: preferences, openInFinder: { folder, done in
            finderFolders.append(folder.path)
            done(nil)
        }) })
        var session: MountSession?
        var failure: Error?
        do {
            var options = AutoMountOptions(password: "wrong", prf: "sha512", readWrite: true)
            options.noFilesystem = true
            scan.start(options) { _, child in session = child }
            try await wait { !scan.scanning }
            guard session?.credentialError == true else { throw WorkerRequestError("Wrong credentials: " + scan.status + scan.failures.joined()) }

            for (readWrite, usesProfile) in [(false, false), (true, false), (false, true)] {
                let mode = readWrite ? "filesystem=none" : "readonly=1"
                let opening = usesProfile ? "profile=1&no-hardware-crypto=1" : "explore=1"
                let query = URLComponents(string: "crabcrypt://auto-mount-devices?\(opening)&slot=23&headerbak=1&hash=sha512&\(mode)")!
                preferences.openFinderAfterMount = usesProfile
                let preset = MountPreset(components: query)!
                options = AutoMountOptions(password: "test", prf: preset.prf!.rawValue, readWrite: true)
                options.applyMountPreset(preset)
                let before = finderFolders.count
                scan.start(options) { _, child in session = child }
                try await wait { !scan.scanning }
                guard let volume = session?.volume, volume.slot == 23, volume.readOnly == !readWrite else {
                    throw WorkerRequestError("Expected a mounted test volume. " + scan.status + scan.failures.joined())
                }
                if options.noFilesystem {
                    guard volume.mountPoint.isEmpty else { throw WorkerRequestError("Unexpected mount folder.") }
                    precondition(finderFolders.count == before, "A device-only mount requested Finder.")
                } else {
                    let file = URL(fileURLWithPath: volume.mountPoint).appendingPathComponent("Dummy.txt")
                    guard try Data(contentsOf: file) == Data("Dummy".utf8) else { throw WorkerRequestError("Unexpected test plaintext.") }
                    let expected = usesProfile ? [] : [volume.mountPoint]
                    precondition(Array(finderFolders.dropFirst(before)) == expected, "Finder did not honor the request's settings.")
                }
                scan.start(options) { _, _ in preconditionFailure("Reused an occupied starting slot") }
                try await wait { !scan.scanning }
                guard scan.status == "Mount slot 23 is already in use." else { throw WorkerRequestError(scan.status) }
                options.startingSlot = nil
                scan.start(options) { _, _ in preconditionFailure("Retried a mounted test volume") }
                try await wait { !scan.scanning }
                guard scan.status.contains("already mounted") else { throw WorkerRequestError(scan.status) }
                session?.unmount()
                try await wait { session?.phase == .idle }
            }
        } catch {
            failure = error
            scan.cancel()
            session?.unmount()
            try await wait { !scan.scanning && (session == nil || session?.phase == .idle) }
        }
        _ = try source.validatedDeviceURL()
        _ = try hdiutil(["detach", path])
        if let failure { throw failure }
        print("The release worker rejected a wrong password, used the backup header in slot 23 for both mount modes, read Dummy.txt, skipped both active mounts and ejected.")
    }

    @MainActor
    private static func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(15)
        while !condition() {
            if ContinuousClock.now > deadline { throw WorkerRequestError("Timed out waiting for the test worker.") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    private static let worker = #"""
#!/usr/bin/python3
import base64, json, os, signal, struct, sys, time
from pathlib import Path

args = sys.argv[1:]
if args[:1] == ['--app-argv-base64']:
    args = json.loads(base64.b64decode(args[1]))
if args[:1] == ['--no-hardware-crypto']:
    args = args[1:]
root = Path(__file__).parent
signal.alarm(25)
def emit(event, **details):
    print(json.dumps(dict(event=event, **details)), flush=True)

if args[:2] == ['token', 'mount-session']:
    provider = Path(args[3])
    assert args[2] == '--token-lib' and provider.parent == root and provider.name in ['provider', 'automatic-eject-provider']
    authenticated = False
    with os.fdopen(os.dup(1), 'rb') as channel:
        while request := channel.readline():
            assert json.loads(request) == dict(keyfile='token://slot/4/file/test', serial='SELECTED')
            if not authenticated:
                emit('token_pin', slot=4, retry=False)
                assert channel.read(7) == struct.pack('>I', 3) + b'bad'
                emit('token_pin', slot=4, retry=True)
                assert channel.read(8) == struct.pack('>I', 4) + b'good'
                authenticated = True
            emit('token_keyfile')
            os.write(1, struct.pack('>I', 4) + b'\x00\n\xffk')
    if provider.name == 'automatic-eject-provider':
        provider.with_suffix('.closing').touch()
        while not provider.with_suffix('.finish-close').exists():
            time.sleep(0.01)
    sys.exit(0)
if args[:2] == ['token', 'slots']:
    provider = Path(args[4])
    assert args[2:4] == ['--json', '--token-lib'] and args[5:] == ['--token-no-prompt']
    assert provider.parent == root and provider.name in ['provider', 'blocked-provider']
    if provider.name == 'blocked-provider':
        def finish_lookup(*_):
            provider.with_suffix('.stopping').touch()
            while not provider.with_suffix('.release').exists():
                time.sleep(0.01)
            sys.exit(1)
        signal.signal(signal.SIGTERM, finish_lookup)
        provider.with_suffix('.started').touch()
        signal.pause()
    print(json.dumps([dict(slot=4, serial='SELECTED', label='Test', login_required=True, protected_authentication_path=False)]))
    sys.exit(0)
if args == ['list']:
    def active(slot, path, identity=None):
        return dict(slot=slot, source=path, source_device_id=identity)
    mounts = [active(2, '/dev/rdisk2s1', 200), active(5, '/dev/rdisk3s8'), active(9, '/dev/disk4s1', 99)]
    if (root/'mounted-during-inventory').exists():
        mounts.append(active(29, '/dev/rdisk15s1', 1501))
    print(json.dumps(mounts))
    sys.exit(0)
assert args[0] == 'mount'
source = Path(args[1])
assert source.parent == root
assert args[2:6] == ['--app-events', '--password-stdin', '--parent-pid', str(os.getppid())]
args.remove('--app-eject-events')
name = source.name
slot, identity = {'disk4s1': (3,400), 'disk7s1': (3,701), 'disk8s2': (7,802), 'disk9s1': (8,901),
                  'disk10s1': (1,1001), 'disk10s2': (3,1002), 'disk11s2': (1,1102),
                  'disk12s1': (1,1201), 'disk12s2': (1,1202), 'disk12s3': (1,1203), 'disk13s1': (63,1301), 'disk13s2': (64,1302),
                  'favorite12.hc': (10,None)}[name]
expected = ['--slot-at-least', str(slot)]
data = sys.stdin.buffer.read()
if name.startswith('disk10'):
    expected += ['--no-filesystem', '--device-id', str(identity)]
    assert data == b'cancel'
elif name.startswith('disk13'):
    expected += ['--no-filesystem', '--device-id', str(identity), '--app-password-cache']
    assert data == b'\0test'
    os.write(0, b'\x04test')
elif name == 'disk11s2':
    expected += ['--device-id', str(identity)]
    assert data == b'bad'
elif name.startswith('disk12'):
    expected += ['--device-id', str(identity), '--keyfile', 'token://slot/4/file/test', '--text-token-keyfile-events']
    assert data == b''
elif name == 'favorite12.hc':
    expected = ['--slot', str(slot), '--no-filesystem', '--keyfile', 'token://slot/4/file/test', '--text-token-keyfile-events']
    assert data == b''
else:
    expected += ['--no-filesystem', '--read-write', '--allow-read-only-fallback', '--probe-before-write', '--update-timestamps',
                 '--device-id', str(identity),
                 '--protect-hidden', '--credentials-framed', '--hidden-prf', 'sha256', '--hidden-keyfile', str(root/'hidden'),
                 '--backup', '--prf', 'sha512', '--keyfile', str(root/'outer')]
    outer = b'Outer\npassword'
    assert data == struct.pack('>III', 17, 29, len(outer)) + outer + b'Hidden\npassword'
assert args[6:] == expected, args[6:]
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
if name in ['disk4s1', 'disk11s2']:
    emit('error', kind='credentials', detail='No matching header')
    sys.exit(1)
if name == 'disk13s2':
    emit('error', kind='slot_unavailable', detail='Mount slot 64 is in use.')
    sys.exit(1)
if name.startswith('disk12') or name == 'favorite12.hc':
    with os.fdopen(os.dup(1), 'rb') as channel:
        emit('token_keyfile', keyfile='token://slot/4/file/test')
        assert channel.read(8) == struct.pack('>I', 4) + b'\x00\n\xffk'
    if name.startswith('disk12'):
        emit('error', kind='credentials', detail='No matching header')
        sys.exit(1)
if name == 'disk10s2':
    emit('attaching')
else:
    assigned = 4 if name == 'disk7s1' else slot
    emit('mounted', device='test', mount_point='', read_only='--read-write' not in args, slot=assigned)
signal.pause()
"""#
}
