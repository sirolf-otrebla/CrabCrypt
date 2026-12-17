import Foundation

@main
@MainActor
struct HiddenVolumeTests {
    static func main() async throws {
        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: directory) }

        let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc")
        let copy = directory.appendingPathComponent("outer.hc")
        try files.copyItem(at: fixture, to: copy)
        let target = try HeaderTarget.container(at: copy)
        try await formTests(target)
        let session = HiddenVolumeSession()
        session.selectOuter(copy)
        session.showCredentials = true
        session.form.outer.password = "test"
        session.selectOuter(copy)
        precondition(session.target == target && session.form.outer.password.isEmpty && !session.showCredentials,
                     "Selecting the same outer volume did not reset credential visibility")
        session.form.outer.password = "existing setup"
        let nextOuter = NewHiddenOuterVolume(target: target, credentials: HeaderCredentials(password: "new setup"))
        precondition(!session.prepareNewOuter(nextOuter, helper: nil) && session.form.outer.password == "existing setup",
                     "An unfinished setup must survive a guided handoff from another workspace")
        try await cancelHiddenCreation(in: directory, fixture: fixture)

        if CommandLine.arguments.contains("--live") {
            let worker = ProcessInfo.processInfo.environment["CRABCRYPT_TEST_WORKER"]
                ?? "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt"
            let helper = URL(fileURLWithPath: worker)
            try await live(copy, helper: helper)
            try await liveApfsCapacity(in: directory, helper: helper)
        }

        let original = directory.appendingPathComponent("original.hc")
        try files.moveItem(at: copy, to: original)
        try Data([0]).write(to: copy)
        var form = HiddenVolumeForm()
        form.outer.password = "test"
        try expectError(containing: "changed") { _ = try form.request(for: target) }
        print("Hidden volume wizard tests passed.")
    }

    static func formTests(_ target: HeaderTarget) async throws {
        let capacity = HiddenCapacity(minSize: 40 * 1024, maxSize: 256 * 1024, sectorSize: 512)
        let limit = HiddenCapacity(minSize: 40 * 1024, maxSize: 100 * 1024, sectorSize: 512)
        precondition(!limit.shouldWarnAboutOuterSpace(for: 85 * 1024))
        precondition(limit.shouldWarnAboutOuterSpace(for: 85 * 1024 + 512))
        var form = HiddenVolumeForm()
        form.outer = HeaderCredentials(password: "outer\nsecret", pim: "42", prf: "sha512")
        form.hidden = HeaderCredentials(password: "café ", pim: "73", prf: "sha256")
        form.confirmation = form.hidden.password
        form.size = "128"
        form.unit = .kib
        form.volumeName = "-Private folder"
        let inspect = try form.request(for: target)
        precondition(inspect.arguments.prefix(2) == ["hidden", "capacity"] && !inspect.arguments.contains("--yes"))
        precondition(!inspect.arguments.contains("--volume-name=-Private folder"))
        let outerOnly = try await JSONDecoder().decode([HeaderSecret].self, from: inspect.input)
        precondition(outerOnly == [HeaderSecret(password: form.outer.password, pim: 42)])
        let write = try form.request(for: target, capacity: capacity)
        precondition(write.arguments.prefix(2) == ["hidden", "create"] && write.arguments.contains("--file-id"))
        precondition(write.arguments.contains("--yes") && write.arguments.contains("131072") && write.arguments.contains("--app-events"))
        precondition(write.arguments.contains("--volume-name=-Private folder"))
        precondition(!write.arguments.contains("42") && !write.arguments.contains("73"))
        precondition(!write.arguments.contains(form.outer.password) && !write.arguments.contains(form.hidden.password))
        let both = try await JSONDecoder().decode([HeaderSecret].self, from: write.input)
        precondition(both == outerOnly + [HeaderSecret(password: form.hidden.password, pim: 73)])

        form.confirmation = "cafe\u{301} "
        try expectError(containing: "same hidden password") { _ = try form.request(for: target, capacity: capacity) }
        form.hidden = form.outer
        form.confirmation = form.outer.password
        try expectError(containing: "different") { _ = try form.request(for: target, capacity: capacity) }
        form.outer.pim = ""
        form.hidden.pim = "485"
        try expectError(containing: "different") { _ = try form.request(for: target, capacity: capacity) }
        form.hidden.prf = "argon2id"
        form.hidden.pim = "12"
        try expectError(containing: "different") { _ = try form.request(for: target, capacity: capacity) }
        form.unit = .bytes
        for size in ["40959", "262145"] {
            form.size = size
            try expectError(containing: "Choose a size") { _ = try form.reservedSize(within: capacity) }
        }
        form.size = "40961"
        try expectError(containing: "multiples of 512") { _ = try form.reservedSize(within: capacity) }
        form.size = String(UInt64.max)
        form.unit = .gib
        try expectError(containing: "Choose a size") { _ = try form.reservedSize(within: capacity) }

        let disk = ExternalDiskChoice(id: 45, name: "Test", detail: "Partition",
                                      deviceURL: URL(fileURLWithPath: "/dev/disk999s1"), isPartition: true)
        let selected = try form.request(for: .disk(disk), currentID: { _ in 45 })
        precondition(selected.arguments.contains("--device-id") && selected.arguments.contains("45"))
        try expectError(containing: "changed") { _ = try form.request(for: .disk(disk), currentID: { _ in 46 }) }
    }

    static func expectError(containing fragment: String, _ operation: () throws -> Void) throws {
        do { try operation() }
        catch {
            precondition(error.localizedDescription.contains(fragment), error.localizedDescription)
            return
        }
        preconditionFailure("Expected an error containing '\(fragment)'")
    }

    static func waitFor(_ description: String, _ complete: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(90)
        while !complete() {
            guard ContinuousClock.now < deadline else { throw HeaderToolError("Timed out waiting for \(description).") }
            try await Task.sleep(for: .milliseconds(20))
        }
    }

    static func cancelHiddenCreation(in directory: URL, fixture: URL) async throws {
        let helper = URL(fileURLWithPath: "macos/tests/worker.py")
        for afterWrite in [false, true] {
            let name = afterWrite ? "cancel-hidden-after-write.hc" : "cancel-hidden-before-write.hc"
            let volume = directory.appendingPathComponent(name)
            try FileManager.default.copyItem(at: fixture, to: volume)
            let session = HiddenVolumeSession()
            session.selectOuter(volume)
            session.form.outer = HeaderCredentials(password: "test", prf: "sha512")
            session.check(helper: helper)
            try await waitFor("capacity") { session.phase != .checking }
            session.form.size = "128"
            session.form.unit = .kib
            session.form.hidden = HeaderCredentials(password: "hidden fixture password", pim: "2", prf: "sha256")
            session.form.confirmation = session.form.hidden.password
            guard let review = session.review() else { throw HeaderToolError(session.error ?? "Missing confirmation.") }
            session.create(review, helper: helper)
            try await waitFor("cancellable progress") { session.progress != nil || !session.isWriting }
            precondition(session.progress?.stage == (afterWrite ? .writingData : .preparing) && session.canCancel)
            session.cancelCreation()
            precondition(session.phase == .cancelling && session.isWriting && !session.canCancel)
            try await waitFor("hidden creation cancellation") { !session.isWriting }
            let expected = afterWrite ? "may have been overwritten" : "before writing"
            precondition(session.phase == .choose && session.cancellation?.contains(expected) == true && session.error == nil)
        }
    }

    static func liveApfsCapacity(in directory: URL, helper: URL) async throws {
        let volume = directory.appendingPathComponent("apfs.hc")
        let password = "Disposable APFS outer volume"
        let creation = DiskCreationSession()
        creation.select(.file(volume))
        creation.create(helper: helper, password: password,
                        options: CreationOptions(pim: "1", filesystem: "apfs"), size: 32 << 20)
        try await waitFor("APFS outer format") { !creation.phase.isWorking }
        guard creation.phase == .created else {
            throw HeaderToolError(creation.failure ?? "The APFS outer volume was not created.")
        }
        let hidden = HiddenVolumeSession(entropy: CreationEntropy(helper: helper))
        let outer = NewHiddenOuterVolume(target: try .container(at: volume), credentials: HeaderCredentials(
            password: password, pim: "1", prf: "sha512"))
        precondition(hidden.prepareNewOuter(outer, helper: helper))
        try await waitFor("APFS capacity") { hidden.phase != .checking }
        guard case .configure(let capacity) = hidden.phase, capacity.maxSize >= 8 << 20 else {
            throw HeaderToolError(hidden.error ?? "Missing verified APFS capacity.")
        }
    }

    static func live(_ volume: URL, helper: URL) async throws {
        let session = HiddenVolumeSession(entropy: CreationEntropy(helper: helper))
        let initial = try Data(contentsOf: volume)
        session.selectOuter(volume)
        session.form.outer = HeaderCredentials(password: "wrong", prf: "sha512")
        session.check(helper: helper)
        try await waitFor("credential rejection") { session.phase != .checking }
        precondition(session.phase == .choose && session.error != nil && session.review() == nil)
        session.form.outer.password = "test"
        session.check(helper: helper)
        try await waitFor("capacity") { session.phase != .checking }
        guard case .configure(let capacity) = session.phase else {
            throw HeaderToolError("Checking capacity failed: \(session.error ?? "Missing helper response.")")
        }
        precondition(capacity.maxSize >= 128 * 1024 && capacity.sectorSize == 512)
        session.form.hidden = HeaderCredentials(password: "hidden fixture password", pim: "2", prf: "sha256")
        session.form.confirmation = session.form.hidden.password
        session.form.size = String(capacity.maxSize)
        session.form.unit = .bytes
        precondition(session.review()?.confirmationMessage.contains("little space for adding files to the outer volume") == true)
        session.form.size = "128"
        session.form.unit = .kib
        session.entropy.start()
        session.entropy.setHash(.blake2b)
        session.entropy.record(x: 5, y: 9, timestamp: 12345)
        precondition(session.entropy.events == 1)
        guard let review = session.review() else { throw HeaderToolError(session.error ?? "Missing confirmation.") }
        precondition(!review.confirmationMessage.contains("little space for adding files to the outer volume"))
        let beforeConfirmation = try Data(contentsOf: volume)
        precondition(beforeConfirmation == initial)
        let hidden = session.form.hidden

        session.create(review, helper: helper)
        precondition(session.isWriting && session.form.outer.password.isEmpty && session.form.hidden.password.isEmpty)
        session.reset()
        precondition(session.isWriting)
        try await waitFor("creation") { !session.isWriting }
        guard session.phase == .created else { throw HeaderToolError("Creating the volume failed: \(session.error ?? "Missing helper response.")") }

        for backup in [false, true] {
            let request = HeaderToolRequest(arguments: ["inspect", volume.path, "--password-stdin", "--pim-stdin", "--prf", "sha256"] + (backup ? ["--backup"] : []),
                                            input: Data("\(hidden.pim)\n\(hidden.password)".utf8))
            let result = try await request.execute(with: helper)
            let remainingInput = await request.input
            precondition(remainingInput.isEmpty)
            struct Geometry: Decodable { let hidden: Bool; let bytes: UInt64 }
            let geometry = try JSONDecoder().decode(Geometry.self, from: result)
            precondition(geometry.hidden && geometry.bytes == review.bytes - 4096)
        }

        let mount = MountSession(openInFinder: { _, complete in complete(nil) })
        mount.mount(helper: helper, path: volume.path, password: "test", pim: "", backup: false, prf: "sha512", keyfiles: [])
        try await waitFor("the outer filesystem") { mount.phase == .mounted || mount.phase == .idle }
        guard let mounted = mount.volume else { throw HeaderToolError(mount.detail ?? "Could not open the outer volume.") }
        let originalFile = Result { try Data(contentsOf: URL(fileURLWithPath: mounted.mountPoint).appendingPathComponent("DUMMY.TXT")) }
        mount.unmount()
        try await waitFor("eject") { mount.phase == .idle }
        let contents = try originalFile.get()
        precondition(contents == Data("Dummy".utf8))
    }
}
