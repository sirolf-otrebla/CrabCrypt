import Combine
import Darwin
import Foundation

enum EntropyHash: String, CaseIterable {
    case sha512, sha256, blake2s, whirlpool, streebog, blake2b

    var title: String {
        switch self {
        case .sha512: "SHA-512"
        case .sha256: "SHA-256"
        case .blake2s: "BLAKE2s-256"
        case .whirlpool: "Whirlpool"
        case .streebog: "Streebog"
        case .blake2b: "BLAKE2b-512"
        }
    }

    fileprivate var wireID: UInt8 {
        switch self {
        case .sha512: 0
        case .sha256: 1
        case .blake2s: 2
        case .whirlpool: 3
        case .streebog: 4
        case .blake2b: 5
        }
    }
}

final class EntropyContribution {
    let hash: EntropyHash
    var arguments: [String] { ["--entropy-stdin", "--pool-hash", hash.rawValue] }
    private var bytes: Data

    fileprivate init(hash: EntropyHash, bytes: Data) {
        self.hash = hash
        self.bytes = bytes
    }

    func append(to frame: inout Data) {
        bytes.withUnsafeBytes { frame.append(contentsOf: $0) }
    }

    deinit { bytes.resetBytes(in: bytes.indices) }
}

private struct EntropyError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

private final class EntropyWorker: Sendable {
    private let process = Process()
    let replies = DispatchQueue(label: "CrabCrypt.EntropyReplies")
    private let input: FileHandle
    private let output: FileHandle
    private let exited = DispatchSemaphore(value: 0)
    @MainActor private var pendingHashes: ArraySlice<UInt8> = []
    @MainActor private var previewWriteSource: (any DispatchSourceWrite)?

    @MainActor init(helper: URL, hash: EntropyHash) throws {
        let stdin = Pipe(), stdout = Pipe()
        input = stdin.fileHandleForWriting
        output = stdout.fileHandleForReading
        let fd = input.fileDescriptor
        guard fcntl(fd, F_SETNOSIGPIPE, 1) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              fcntl(output.fileDescriptor, F_SETFL, O_NONBLOCK) == 0 else {
            throw EntropyError("Couldn’t configure the entropy helper’s pipes.")
        }
        process.executableURL = helper
        process.arguments = MountPreferences.shared.workerArguments(["entropy", "--pool-hash", hash.rawValue])
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [exited] _ in exited.signal() }
        try process.run()
    }

    private func wait(_ fd: Int32, for events: Int16, until deadline: DispatchTime) throws {
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline.uptimeNanoseconds else { throw Self.timeout }
            let milliseconds = Int32((deadline.uptimeNanoseconds - now + 999_999) / 1_000_000)
            let ready = poll(&descriptor, 1, milliseconds)
            if ready > 0 { return }
            if ready == 0 { throw Self.timeout }
            if errno != EINTR { throw EntropyError("Couldn’t communicate with the entropy helper.") }
        }
    }

    // Each command fits in PIPE_BUF, so a nonblocking write sends the whole command or none.
    private func write(_ frame: Data, until deadline: DispatchTime?) throws -> Bool {
        while true {
            let written = frame.withUnsafeBytes { Darwin.write(input.fileDescriptor, $0.baseAddress, $0.count) }
            if written == frame.count { return true }
            if written == -1 && errno == EINTR { continue }
            guard written == -1 && errno == EAGAIN else {
                throw EntropyError("The entropy helper stopped accepting collection commands.")
            }
            guard let deadline else { return false }
            try wait(input.fileDescriptor, for: Int16(POLLOUT), until: deadline)
        }
    }

    @MainActor func setHash(_ hash: EntropyHash) throws {
        pendingHashes.append(hash.wireID)
        _ = try flushHashes(until: nil)
    }

    @MainActor private func flushHashes(until deadline: DispatchTime?) throws -> Bool {
        while let hash = pendingHashes.first {
            guard try write(Data([2, hash]), until: deadline) else { return false }
            pendingHashes.removeFirst()
        }
        return true
    }

    @MainActor func send(_ frame: Data, until deadline: DispatchTime? = nil) throws -> Bool {
        guard try flushHashes(until: deadline) else { return false }
        return try write(frame, until: deadline)
    }

    @MainActor func sendPreviewRequest(whenWritable retryRequest: @escaping @MainActor @Sendable () -> Void) throws -> Bool {
        guard previewWriteSource == nil else { return false }
        if try send(Data([3])) { return true }

        // The source owns its descriptor until its cancellation handler can close it safely.
        let descriptor = fcntl(input.fileDescriptor, F_DUPFD_CLOEXEC, 0)
        guard descriptor >= 0 else { throw EntropyError("Couldn’t monitor the entropy helper’s input pipe.") }
        let source = DispatchSource.makeWriteSource(fileDescriptor: descriptor, queue: .main)
        source.setCancelHandler { Darwin.close(descriptor) }
        source.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.cancelPendingPreviewWrite()
                retryRequest()
            }
        }
        previewWriteSource = source
        source.activate()
        return false
    }

    @MainActor func cancelPendingPreviewWrite() {
        previewWriteSource?.cancel()
        previewWriteSource = nil
    }

    // Preview and final replies share stdout. The serial queue preserves their wire order.
    func readPreview() throws -> String {
        var data = Data(count: 24)
        defer { data.resetBytes(in: data.indices) }
        let deadline = Self.deadline
        try data.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                try wait(output.fileDescriptor, for: Int16(POLLIN), until: deadline)
                let length = Darwin.read(output.fileDescriptor, buffer.baseAddress! + offset, buffer.count - offset)
                if length < 0 && errno == EINTR { continue }
                guard length > 0 else { throw EntropyError("The entropy helper returned an incomplete response.") }
                offset += length
            }
        }
        return data.map { String(format: "%02X", $0) }.joined()
    }

    static var deadline: DispatchTime { .now() + .seconds(3) }
    private static var timeout: EntropyError { EntropyError("The entropy helper did not respond.") }

    @MainActor func finish() throws -> Data {
        let deadline = Self.deadline
        _ = try send(Data([4]), until: deadline)
        return try replies.sync {
            guard exited.wait(timeout: deadline) == .success else { throw Self.timeout }
            guard process.terminationStatus == 0 else { throw EntropyError("The entropy helper failed to finish collection.") }
            // The helper exits after its final frame. At this point any preceding preview has been read.
            var bytes = Data(count: 321)
            let length = bytes.withUnsafeMutableBytes { Darwin.read(output.fileDescriptor, $0.baseAddress, $0.count) }
            guard length == 320 else {
                bytes.resetBytes(in: bytes.indices)
                throw EntropyError("The entropy helper returned an invalid final response.")
            }
            bytes.removeLast()
            return bytes
        }
    }

    func stop() {
        try? input.close()
        if process.isRunning { process.terminate() }
    }
    deinit {
        previewWriteSource?.cancel()
        stop()
    }
}

@MainActor
final class CreationEntropy: ObservableObject {
    static let eventGoal = 2_560
    @Published private(set) var events = 0
    @Published private(set) var hash = EntropyHash.sha512
    @Published private(set) var preview: String?
    @Published private(set) var previewEnabled = false
    @Published private(set) var error: String?
    @Published private(set) var collecting = false
    @Published private(set) var prepared = false

    private let helper: URL?
    private var worker: EntropyWorker?
    private var contribution: EntropyContribution?
    private var previewInFlight = false
    private var refreshPreview = false

    init(helper: URL? = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt")) {
        self.helper = helper
    }

    func start() {
        guard worker == nil, !prepared else { return }
        do {
            guard let helper else { throw EntropyError("The CrabCrypt entropy helper is missing from the app bundle.") }
            worker = try EntropyWorker(helper: helper, hash: hash)
            collecting = true
            error = nil
            try requestPreview()
        } catch { failed(error) }
    }

    func setHash(_ hash: EntropyHash) {
        guard self.hash != hash, !prepared else { return }
        do {
            try worker?.setHash(hash)
            self.hash = hash
            try requestPreview()
        } catch { failed(error) }
    }

    func record(x: Double, y: Double, timestamp: UInt64) {
        guard let worker else { return }
        var frame = Data([1])
        for field in [x.bitPattern, y.bitPattern, timestamp] {
            withUnsafeBytes(of: field.littleEndian) { frame.append(contentsOf: $0) }
        }
        do {
            guard try worker.send(frame) else { return }
            if events < Self.eventGoal { events += 1 }
            try requestPreview()
        } catch { failed(error) }
    }

    func setPreview(_ enabled: Bool) {
        guard !prepared else { return }
        previewEnabled = enabled
        preview = nil
        if !enabled { worker?.cancelPendingPreviewWrite() }
        do { try requestPreview() } catch { failed(error) }
    }

    private func requestPreview() throws {
        guard previewEnabled, let worker else { return }
        if previewInFlight {
            refreshPreview = true
            return
        }
        guard try worker.sendPreviewRequest(whenWritable: { [weak self] in
            guard let self else { return }
            do { try self.requestPreview() } catch { self.failed(error) }
        }) else { return }
        previewInFlight = true
        refreshPreview = false
        worker.replies.async { [weak self] in
            let result = Result { try worker.readPreview() }
            Task { @MainActor in
                guard let self, self.worker === worker else { return }
                self.previewInFlight = false
                do {
                    let sample = try result.get()
                    guard self.previewEnabled else { return }
                    self.preview = sample
                    if self.refreshPreview { try self.requestPreview() }
                } catch { self.failed(error) }
            }
        }
    }

    func prepareSubmission() throws -> EntropyContribution? {
        if let contribution { return contribution }
        if let error { throw EntropyError(error) }
        guard let worker else { return nil }
        do {
            let result = EntropyContribution(hash: hash, bytes: try worker.finish())
            stopCollection()
            contribution = result
            prepared = true
            return result
        } catch {
            failed(error)
            throw error
        }
    }

    func take() throws -> EntropyContribution? {
        let result = try prepareSubmission()
        reset()
        return result
    }

    func reset() {
        stopCollection()
        contribution = nil
        prepared = false
        events = 0
        error = nil
    }

    private func stopCollection() {
        worker?.cancelPendingPreviewWrite()
        worker?.stop()
        worker = nil
        previewEnabled = false
        preview = nil
        previewInFlight = false
        refreshPreview = false
        collecting = false
    }

    private func failed(_ cause: Error) {
        reset()
        error = cause.localizedDescription
    }
}
