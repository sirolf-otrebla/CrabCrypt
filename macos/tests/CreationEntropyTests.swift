import Foundation

@main
struct CreationEntropyTests {
    @MainActor
    static func verifyPreviewWithFullPipe(fixture: URL, folder: URL, expected: String) async throws {
        let helper = folder.appendingPathComponent("preview-paused")
        try FileManager.default.createSymbolicLink(at: helper, withDestinationURL: fixture)
        let model = CreationEntropy(helper: helper)
        model.start()
        for _ in 0..<12_000 { model.record(x: -1.25, y: 6.5, timestamp: 37) }
        for index in 0..<100 { model.setHash(index.isMultiple(of: 2) ? .sha256 : .streebog) }
        model.setPreview(true)
        try Data().write(to: folder.appendingPathComponent("preview-paused.resume"))

        let deadline = ContinuousClock.now + .seconds(3)
        while model.preview == nil && model.error == nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        precondition(model.preview == expected, model.error ?? "The preview never reached the helper after its input pipe drained.")
        var frame = Data()
        try model.take()!.append(to: &frame)
        precondition(frame[1] == 4 && frame[2..<6].contains(where: { $0 != 0 }))
        precondition(frame[6..<10] == Data([1, 0, 0, 0]))
    }

    @MainActor
    static func submissionRetry(fixture: URL, folder: URL) throws {
        let model = CreationEntropy(helper: fixture)
        model.setHash(.blake2b)
        model.start()
        model.record(x: 2, y: 3, timestamp: 5)
        model.setPreview(true)
        weak var retained: EntropyContribution?
        var firstFrame = Data()
        do {
            let first = try model.prepareSubmission()!
            first.append(to: &firstFrame)
            retained = first
            let submit = Process()
            submit.executableURL = folder.appendingPathComponent("missing-executable")
            do { try submit.run(); preconditionFailure("Expected submission launch failure") } catch {}
        }
        model.start()
        model.setHash(.sha256)
        model.setPreview(true)
        model.record(x: 8, y: 13, timestamp: 21)
        precondition(model.prepared && !model.collecting && model.hash == .blake2b && model.events == 1)
        precondition(!model.previewEnabled && model.preview == nil)
        do {
            let retry = try model.prepareSubmission()!
            var retryFrame = Data()
            retry.append(to: &retryFrame)
            precondition(retry === retained && retryFrame.count == 320 && retryFrame == firstFrame)
        }
        model.reset()
        let afterReset = try model.prepareSubmission()
        precondition(retained == nil && afterReset == nil && !model.prepared && model.events == 0)
    }

    @MainActor
    static func main() async throws {
        let fixture = URL(fileURLWithPath: "macos/tests/entropy_worker.py")
        let first = CreationEntropy(helper: fixture), second = CreationEntropy(helper: fixture)
        first.record(x: 2, y: 3, timestamp: 4)
        let untouched = try first.take()
        precondition(untouched == nil && first.events == 0 && first.preview == nil)

        first.setHash(.blake2b)
        first.start()
        second.start()
        second.setHash(.sha256)
        first.record(x: -1.25, y: 6.5, timestamp: 37)
        precondition(first.collecting && first.events == 1 && second.events == 0)
        precondition(first.preview == nil && !first.previewEnabled)

        let sample = [(-1.25 as Double).bitPattern, (6.5 as Double).bitPattern, 37]
            .reduce(into: Data()) { bytes, value in
                withUnsafeBytes(of: value.littleEndian) { bytes.append(contentsOf: $0) }
            }
        let expected = sample.map { String(format: "%02X", $0) }.joined()
        first.setPreview(true)
        let deadline = ContinuousClock.now + .seconds(3)
        while first.preview != expected && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        precondition(first.preview == expected)
        first.setPreview(false)
        precondition(first.preview == nil && !first.previewEnabled)
        first.setHash(.streebog)
        // Take while a preview is outstanding. The final response starts after its 24 bytes.
        first.setPreview(true)
        let collected = try first.take()!
        precondition(collected.hash == .streebog)
        precondition(collected.arguments == ["--entropy-stdin", "--pool-hash", "streebog"])
        var frame = Data([0xCC])
        collected.append(to: &frame)
        precondition(frame.count == 321 && frame.prefix(3) == Data([0xCC, 5, 4]))
        precondition(frame[3] == 1 && frame[7] == 2 && frame[11..<35] == sample)
        precondition(!first.collecting && first.events == 0 && first.preview == nil && !first.previewEnabled)
        await Task.yield()
        precondition(first.preview == nil)

        var masked = Data()
        try second.take()!.append(to: &masked)
        precondition(masked.count == 320 && masked[0] == 0 && masked[1] == 1)
        precondition(masked[2..<10].allSatisfy { $0 == 0 })
        first.start()
        let progressDeadline = ContinuousClock.now + .seconds(3)
        while first.events < CreationEntropy.eventGoal && ContinuousClock.now < progressDeadline {
            for index in 0..<100 { first.record(x: Double(index), y: 2, timestamp: UInt64(index)) }
            try await Task.sleep(for: .milliseconds(2))
        }
        first.record(x: 1, y: 2, timestamp: 3)
        precondition(first.events == CreationEntropy.eventGoal)
        first.reset()
        let cleared = try first.take()
        precondition(cleared == nil && first.events == 0 && !first.collecting)

        let missing = CreationEntropy(helper: nil)
        missing.start()
        precondition(missing.error != nil)
        do { _ = try missing.take(); preconditionFailure("Expected the helper error") } catch {}
        missing.reset()
        precondition(missing.error == nil)

        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        try await verifyPreviewWithFullPipe(fixture: fixture, folder: folder, expected: expected)
        try submissionRetry(fixture: fixture, folder: folder)
        let delayedURL = folder.appendingPathComponent("delayed")
        try FileManager.default.createSymbolicLink(at: delayedURL, withDestinationURL: fixture)
        let delayed = CreationEntropy(helper: delayedURL)
        delayed.start()
        for index in 0..<12_000 { delayed.record(x: Double(index), y: 3, timestamp: UInt64(index)) }
        for index in 0..<100 { delayed.setHash(index.isMultiple(of: 2) ? .sha256 : .whirlpool) }
        precondition(delayed.events > 0 && delayed.error == nil)
        var delayedResult = Data()
        try delayed.take()!.append(to: &delayedResult)
        precondition(delayedResult[1] == 3 && delayedResult[2..<6].contains(where: { $0 != 0 }))

        for mode in ["oversized", "stalled"] {
            let url = folder.appendingPathComponent(mode)
            try FileManager.default.createSymbolicLink(at: url, withDestinationURL: fixture)
            let broken = CreationEntropy(helper: url)
            broken.start()
            precondition(broken.collecting)
            let started = ContinuousClock.now
            do { _ = try broken.take(); preconditionFailure("Expected invalid helper response") } catch {}
            precondition(started.duration(to: .now) < .seconds(6))
            precondition(!broken.collecting && broken.events == 0 && broken.error != nil)
        }
        if CommandLine.arguments.dropFirst().contains("--live") {
            let native = CreationEntropy(helper: URL(fileURLWithPath: "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt"))
            native.start()
            native.setHash(.blake2b)
            native.record(x: 5, y: 9, timestamp: 21)
            var bytes = Data()
            defer { bytes.resetBytes(in: bytes.indices) }
            try native.take()!.append(to: &bytes)
            precondition(bytes.count == 320 && native.events == 0 && !native.collecting)
        }
        print("Creation entropy model tests passed.")
    }
}
