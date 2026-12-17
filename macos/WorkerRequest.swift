import Darwin
import Foundation

struct WorkerRequestError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum WorkerArguments {
    static func preservingTokenLabels(_ arguments: [String]) throws -> [String] {
        guard arguments.contains("--token-lib") || arguments.contains("--text-token-keyfile-events") else { return arguments }
        let raw = try JSONEncoder().encode(arguments)
        return ["--app-argv-base64", raw.base64EncodedString()]
    }
}

enum WorkerExitStatus {
    static func launch(_ process: Process) throws -> AsyncStream<Int32> {
        let status = AsyncStream<Int32> { continuation in
            process.terminationHandler = { child in
                continuation.yield(child.terminationStatus)
                continuation.finish()
            }
        }
        try process.run()
        return status
    }
}

actor WorkerRequest {
    struct StreamObserver: Sendable {
        let launched: @MainActor @Sendable (Process) -> Void
        let receiveLine: @MainActor @Sendable (String) -> Void
    }

    let arguments: [String]
    private(set) var input: Data

    typealias Preparation = @MainActor @Sendable () throws -> ([String], Data)
    private let prepare: Preparation

    init(arguments: [String], input: Data, prepare: @escaping Preparation = { ([], Data()) }) {
        self.arguments = arguments
        self.input = input
        self.prepare = prepare
    }

    deinit { input.resetBytes(in: input.indices) }

    func execute(with helper: URL, observer: StreamObserver? = nil) async throws -> Data {
        defer { input.resetBytes(in: input.indices); input.removeAll() }
        let process = Process()
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        process.executableURL = helper
        var prepared = try await prepare()
        defer { prepared.1.resetBytes(in: prepared.1.indices) }
        let nativeArguments = await MountPreferences.shared.workerArguments(arguments + prepared.0)
        process.arguments = try WorkerArguments.preservingTokenLabels(nativeArguments)
        guard fcntl(stdin.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try Task.checkCancellation()
        let exitStatus = try WorkerExitStatus.launch(process)
        if let observer { await observer.launched(process) }
        async let diagnostics = Task.detached { stderr.fileHandleForReading.readDataToEndOfFile() }.value
        let write = Result {
            try stdin.fileHandleForWriting.write(contentsOf: prepared.1)
            try stdin.fileHandleForWriting.write(contentsOf: input)
        }
        prepared.1.resetBytes(in: prepared.1.indices)
        prepared.1.removeAll()
        input.resetBytes(in: input.indices)
        input.removeAll()
        try? stdin.fileHandleForWriting.close()
        let output: Data
        if let observer {
            for await line in stdout.fileHandleForReading.workerLines { await observer.receiveLine(line) }
            output = Data()
        } else {
            output = stdout.fileHandleForReading.readDataToEndOfFile()
        }
        let detail = await diagnostics
        var status = exitStatus.makeAsyncIterator()
        guard await status.next() == 0 else {
            let message = String(decoding: detail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw WorkerRequestError(message.isEmpty ? "CrabCrypt couldn’t complete the operation." : message)
        }
        try write.get()
        return output
    }
}

extension FileHandle {
    var workerLines: AsyncStream<String> {
        AsyncStream { stream in
            DispatchQueue.global().async {
                var pending = Data()
                while true {
                    let chunk = self.availableData
                    if chunk.isEmpty { break }
                    pending.append(chunk)
                    while let newline = pending.firstIndex(of: 0x0A) {
                        stream.yield(String(decoding: pending[..<newline], as: UTF8.self))
                        pending.removeSubrange(...newline)
                    }
                }
                if !pending.isEmpty { stream.yield(String(decoding: pending, as: UTF8.self)) }
                stream.finish()
            }
        }
    }
}
