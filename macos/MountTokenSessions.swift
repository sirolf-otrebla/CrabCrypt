import Darwin
import Foundation

@MainActor
final class MountTokenSessions {
    private var brokers = [MountTokenBroker]()

    func reserveBroker(for selection: TokenKeyfileSelection, helper: URL,
                       dialog: VolumeKeyfiles.MountPINDialog) throws -> MountTokenBroker {
        if let broker = brokers.first(where: { $0.module == selection.module && $0.available }) {
            broker.assignDialog(dialog)
            return broker
        }
        let broker = try MountTokenBroker(module: selection.module, helper: helper, dialog: dialog)
        brokers.append(broker)
        return broker
    }

    func releaseBroker(_ broker: MountTokenBroker) {
        broker.finishRequest()
        if !broker.reusable { brokers.removeAll { $0 === broker } }
    }

    func discardBroker(_ broker: MountTokenBroker) {
        brokers.removeAll { $0 === broker }
        broker.cancelRequest()
    }

    func closeSessions() {
        _ = closeBrokers()
    }

    func closeSessionsBeforeEject() async {
        for broker in closeBrokers() { await broker.waitForExit() }
    }

    private func closeBrokers() -> [MountTokenBroker] {
        let closing = brokers
        brokers.removeAll()
        for broker in closing { broker.closeSession() }
        return closing
    }

    func expireSessionsAfterMount() {
        for broker in brokers { broker.expireSession() }
        brokers.removeAll { !$0.requestPending }
    }
}

@MainActor
final class MountTokenBroker {
    private struct KeyfileRequest: Encodable {
        let keyfile: String
        let serial: String?
    }

    let module: URL
    private let process = Process()
    private let stream: FileHandle
    private let exitStatus: AsyncStream<Int32>
    private var dialog: VolumeKeyfiles.MountPINDialog?
    private var cancelled = false
    private(set) var reusable = true

    var requestPending: Bool { dialog != nil }
    var available: Bool { reusable && !requestPending }

    init(module: URL, helper: URL, dialog: VolumeKeyfiles.MountPINDialog) throws {
        self.module = module
        self.dialog = dialog
        let sockets = try makeWorkerSocketPair()
        stream = sockets.parent
        defer { try? sockets.child.close() }
        process.executableURL = helper
        process.arguments = try WorkerArguments.preservingTokenLabels(["token", "mount-session", "--token-lib", module.path])
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = sockets.child
        process.standardError = FileHandle.nullDevice
        exitStatus = try WorkerExitStatus.launch(process)
    }

    func assignDialog(_ dialog: VolumeKeyfiles.MountPINDialog) {
        self.dialog = dialog
    }

    func finishRequest() { dialog = nil }

    func expireSession() { reusable = false }

    func closeSession() {
        if requestPending { cancelRequest() }
        else { try? stream.close() }
    }

    func waitForExit() async {
        var exit = exitStatus.makeAsyncIterator()
        _ = await exit.next()
    }

    func readKeyfile(_ selection: TokenKeyfileSelection, dialog: VolumeKeyfiles.MountPINDialog,
                     tokenPIN: VolumeKeyfiles.MountPIN) async throws -> MountTokenFrame.Keyfile {
        var request = try JSONEncoder().encode(KeyfileRequest(keyfile: selection.uri, serial: selection.slot.serial))
        request.append(UInt8(ascii: "\n"))
        try stream.write(contentsOf: request)
        let stream = stream
        while true {
            let event = await Task.detached { try MountTokenFrame.readEvent(from: stream) }.result
            if cancelled { throw CancellationError() }
            switch try event.get() {
            case .tokenPIN(let slot, let retry):
                guard slot == selection.slot.id else {
                    throw WorkerRequestError("The token helper requested a PIN for an unselected token.")
                }
                let request = VolumeKeyfiles.MountPINRequest(slot: selection.slot, retry: retry, dialog: dialog)
                let pin = try await tokenPIN(request)
                if cancelled { throw CancellationError() }
                try MountTokenFrame.sendPIN(pin, to: stream)
            case .tokenKeyfile:
                let keyfile = await Task.detached { try MountTokenFrame.Keyfile(from: stream) }.result
                if cancelled { throw CancellationError() }
                return try keyfile.get()
            case .error(let detail):
                throw WorkerRequestError(detail)
            }
        }
    }

    func cancelRequest() {
        guard !cancelled else { return }
        cancelled = true
        dialog?.dismissPIN()
        shutdown(stream.fileDescriptor, SHUT_RDWR)
        if process.isRunning { process.terminate() }
    }
}

enum MountTokenFrame {
    enum Event: Decodable {
        case tokenPIN(slot: UInt64, retry: Bool)
        case tokenKeyfile
        case error(String)

        private enum Name: String, Decodable {
            case tokenPIN = "token_pin"
            case tokenKeyfile = "token_keyfile"
            case error
        }

        private enum Keys: String, CodingKey { case event, slot, retry, detail }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: Keys.self)
            switch try fields.decode(Name.self, forKey: .event) {
            case .tokenPIN:
                self = .tokenPIN(slot: try fields.decode(UInt64.self, forKey: .slot),
                                 retry: try fields.decode(Bool.self, forKey: .retry))
            case .tokenKeyfile:
                self = .tokenKeyfile
            case .error:
                self = .error(try fields.decode(String.self, forKey: .detail))
            }
        }
    }

    // The buffer is immutable after initialization until deinit wipes it.
    final class Keyfile: @unchecked Sendable {
        private let header: Data
        private var bytes: Data

        init(from stream: FileHandle) throws {
            var header = Data(count: MemoryLayout<UInt32>.size)
            try MountTokenFrame.readBytes(into: &header, from: stream)
            let length = header.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self)) }
            // The worker sends at most the first mebibyte, the VeraCrypt keyfile limit.
            guard (1...1_048_576).contains(length) else {
                throw WorkerRequestError("The token helper returned an invalid keyfile size.")
            }
            self.header = header
            var payload = Data(count: Int(length))
            do {
                try MountTokenFrame.readBytes(into: &payload, from: stream)
            } catch {
                payload.resetBytes(in: payload.indices)
                throw error
            }
            bytes = payload
        }

        deinit { bytes.resetBytes(in: bytes.indices) }

        func sendKeyfile(to output: FileHandle) throws {
            try output.write(contentsOf: header)
            try output.write(contentsOf: bytes)
        }
    }

    static func sendPIN(_ pin: String, to output: FileHandle) throws {
        guard let length = UInt32(exactly: pin.utf8.count) else {
            throw WorkerRequestError("The PIN is too long to send to the security token.")
        }
        var frame = Data()
        defer { frame.resetBytes(in: frame.indices) }
        withUnsafeBytes(of: length.bigEndian) { frame.append(contentsOf: $0) }
        frame.append(contentsOf: pin.utf8)
        try output.write(contentsOf: frame)
    }

    static func readEvent(from stream: FileHandle) throws -> Event {
        var line = Data()
        var byte = Data(count: 1)
        while true {
            try readBytes(into: &byte, from: stream)
            if byte[0] == UInt8(ascii: "\n") { break }
            line.append(byte[0])
        }
        return try JSONDecoder().decode(Event.self, from: line)
    }

    private static func readBytes(into target: inout Data, from stream: FileHandle) throws {
        try target.withUnsafeMutableBytes { bytes in
            guard let start = bytes.baseAddress else { return }
            var received = 0
            while received < bytes.count {
                let count = Darwin.read(stream.fileDescriptor, start + received, bytes.count - received)
                if count < 0 && errno == EINTR { continue }
                if count < 0 { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                if count == 0 { throw WorkerRequestError("The token helper closed its connection.") }
                received += count
            }
        }
    }
}
