import Foundation
import SwiftUI

private struct DiagnosticsError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ message: String) { self.message = message }
}

@MainActor
final class DiagnosticsWorker: ObservableObject {
    @Published private(set) var running = false
    @Published var message: String?
    private var process: Process?
    private var stopping = false
    private let helper: URL?
    private let preferences: MountPreferences

    init(helper: URL? = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"), preferences: MountPreferences? = nil) {
        self.helper = helper
        self.preferences = preferences ?? .shared
    }

    func run(_ arguments: [String], input: Data? = nil, completed: @escaping (Data) throws -> Void) {
        guard !running else { return }
        guard let helper else {
            message = "The CrabCrypt app is missing its diagnostics helper."
            return
        }
        let task = Process(), output = Pipe()
        let stdin = input.map { _ in Pipe() }
        task.executableURL = helper
        task.arguments = preferences.workerArguments(arguments)
        task.standardInput = stdin.map { $0 as Any } ?? FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = output
        do { try task.run() } catch {
            message = error.localizedDescription
            return
        }
        process = task
        stopping = false
        running = true
        message = nil
        Task {
            let data = await Task.detached {
                if let stdin, let input {
                    try? stdin.fileHandleForWriting.write(contentsOf: input)
                    try? stdin.fileHandleForWriting.close()
                }
                let result = output.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                return result
            }.value
            if stopping {
                message = "Stopped."
            } else if task.terminationStatus == 0 {
                do { try completed(data) } catch { message = error.localizedDescription }
            } else {
                message = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if message?.isEmpty == true { message = "The diagnostics helper stopped unexpectedly." }
            }
            process = nil
            running = false
        }
    }

    func stop() {
        if let process, process.isRunning {
            stopping = true
            process.terminate()
        }
    }
}

enum BenchmarkMode: String, CaseIterable {
    case encryption = "Encryption"
    case kdf = "Key derivation"
    case hash = "Hash"

    func arguments(buffer: Int, pim: String, boot: BootBenchmark = .volume,
                   selected: [String] = []) -> [String] {
        if self == .kdf {
            return ["benchmark", "kdf", "--pim", pim.isEmpty ? "0" : pim]
                + (boot == .volume ? [] : ["--pre-boot", boot.rawValue])
                + selected.flatMap { ["--prf", $0] }
        }
        return ["benchmark", rawValue.lowercased(), "--buffer-mib", String(buffer)]
    }
}

enum BootBenchmark: String, CaseIterable {
    case volume, mbr, gpt
    var title: String {
        switch self {
        case .volume: return "Volume"
        case .mbr: return "MBR pre-boot"
        case .gpt: return "GPT pre-boot"
        }
    }
    var kdfs: [String] {
        if self == .mbr { return ["sha256", "blake2s"] }
        let hashes = ["sha512", "sha256", "blake2s", "whirlpool", "streebog"]
        return self == .volume ? hashes + ["argon2id"] : hashes
    }
}

struct DiagnosticBenchmarkRow: Decodable, Identifiable {
    var id: String { algorithm }
    let algorithm: String
    let encryptionBytesPerSecond: Double?
    let decryptionBytesPerSecond: Double?
    let meanBytesPerSecond: Double?
    let milliseconds: Double?
    let estimatedBootMilliseconds: Double?
    let iterations: Int?

    static func decode(_ data: Data) throws -> [Self] {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode([Self].self, from: data)
    }
}

struct BenchmarkView: View {
    @State private var mode = BenchmarkMode.encryption
    @State private var buffer = 5
    @State private var pim = ""
    @State private var boot = BootBenchmark.volume
    @State private var selectedKdfs = Set(BootBenchmark.volume.kdfs)
    @State private var rows: [DiagnosticBenchmarkRow] = []
    @StateObject private var worker = DiagnosticsWorker()

    private var pimLimit: Int { boot == .volume ? 2_147_468 : 65_535 }
    private var validPim: Bool { pim.isEmpty || (0...pimLimit).contains(Int(pim) ?? -1) }
    private var enabledKdfs: [String] { boot.kdfs.filter { selectedKdfs.contains($0) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Picker("Benchmark", selection: clearing($mode)) {
                    ForEach(BenchmarkMode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.frame(maxWidth: 260)
                Spacer()
                if mode == .kdf {
                    TextField("PIM", text: clearing($pim), prompt: Text("Default")).frame(width: 145)
                } else {
                    Picker("Buffer", selection: clearing($buffer)) {
                        ForEach([1, 5, 10, 50, 100, 200, 500, 1024], id: \.self) { size in
                            Text(size == 1024 ? "1 GiB" : "\(size) MiB").tag(size)
                        }
                    }.frame(width: 150)
                }
            }.disabled(worker.running)
            if mode == .kdf {
                HStack {
                    Picker("Environment", selection: clearing($boot)) {
                        ForEach(BootBenchmark.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.frame(maxWidth: 260)
                    Menu("Algorithms") {
                        ForEach(boot.kdfs, id: \.self) { name in
                            Toggle(name, isOn: Binding(get: { selectedKdfs.contains(name) }, set: { selected in
                                if selected { selectedKdfs.insert(name) } else { selectedKdfs.remove(name) }
                                rows.removeAll()
                                worker.message = nil
                            }))
                        }
                    }.fixedSize()
                }.disabled(worker.running)
                Table(rows) {
                    TableColumn("Algorithm", value: \.algorithm)
                    TableColumn(boot == .volume ? "Time (ms)" : "Boot estimate (ms)") { row in
                        Text(value(row.estimatedBootMilliseconds ?? row.milliseconds))
                    }
                    TableColumn("Iterations") { row in Text(row.iterations?.formatted() ?? "") }
                }
            } else if mode == .hash {
                Table(rows) {
                    TableColumn("Hash", value: \.algorithm)
                    TableColumn("Mean (MiB/s)") { row in Text(speed(row.meanBytesPerSecond)) }
                }
            } else {
                Table(rows) {
                    TableColumn("Algorithm", value: \.algorithm)
                    TableColumn("Encrypt (MiB/s)") { row in Text(speed(row.encryptionBytesPerSecond)) }
                    TableColumn("Decrypt (MiB/s)") { row in Text(speed(row.decryptionBytesPerSecond)) }
                    TableColumn("Mean (MiB/s)") { row in Text(speed(row.meanBytesPerSecond)) }
                }
            }
            if mode == .kdf && boot != .volume {
                Text("Boot times are estimates calculated from key derivation on this Mac.")
                    .font(.caption).foregroundStyle(.secondary)
            } else if mode != .kdf {
                Text("Throughput is measured in memory using the selected buffer size.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                if worker.running {
                    ProgressView().controlSize(.small)
                    Button("Stop", action: worker.stop)
                } else if mode == .kdf && !validPim {
                    Text("Enter a PIM from 0 to \(pimLimit.formatted()).").foregroundStyle(.secondary)
                } else if mode == .kdf && enabledKdfs.isEmpty {
                    Text("Choose at least one algorithm.").foregroundStyle(.secondary)
                } else if let message = worker.message { Text(message).textSelection(.enabled) }
                Spacer()
                Button("Run Benchmark") {
                    rows.removeAll()
                    worker.run(mode.arguments(buffer: buffer, pim: pim, boot: boot, selected: enabledKdfs)) {
                        rows = try DiagnosticBenchmarkRow.decode($0)
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(worker.running || (mode == .kdf && (!validPim || enabledKdfs.isEmpty)))
            }
        }
        .padding(18)
        .frame(minWidth: 590, minHeight: 370)
        .onDisappear(perform: worker.stop)
    }

    private func clearing<T>(_ binding: Binding<T>) -> Binding<T> {
        Binding(get: { binding.wrappedValue }, set: {
            binding.wrappedValue = $0
            rows.removeAll()
            worker.message = nil
        })
    }
    private func value(_ number: Double?) -> String {
        number?.formatted(.number.precision(.fractionLength(1))) ?? ""
    }
    private func speed(_ bytes: Double?) -> String { value(bytes.map { $0 / 1_048_576 }) }
}

struct EncryptionTestInput {
    var cipher = "AES"
    var xts = true
    var key = String(repeating: "0", count: 64)
    var secondaryKey = String(repeating: "0", count: 64)
    var dataUnit = "0"
    var block = "0"
    var plaintext = String(repeating: "0", count: 32)
    var ciphertext = String(repeating: "0", count: 32)
    var layers: Int { cipher.split(separator: "-").count }

    mutating func resetKeysAndData() {
        key = String(repeating: "0", count: 64 * layers)
        secondaryKey = key
        plaintext = String(repeating: "0", count: 32)
        ciphertext = plaintext
        if layers > 1 { xts = true }
    }

    mutating func request(decrypt: Bool) throws -> Data {
        var values: [String: Any] = ["cipher": cipher, "key": key, "decrypt": decrypt,
                                     "data": decrypt ? ciphertext : plaintext]
        if xts {
            guard let unit = UInt64(dataUnit), unit < .max else { throw DiagnosticsError("Enter a valid data unit number.") }
            guard let position = UInt32(block), position < .max else { throw DiagnosticsError("Enter a valid block number.") }
            let normalized = min(position, 31)
            block = String(normalized)
            values["data_unit"] = unit
            values["block"] = normalized
            values["secondary_key"] = secondaryKey
        }
        return try JSONSerialization.data(withJSONObject: values)
    }
}

struct EncryptionTestView: View {
    let ciphers: [String]
    @State private var input = EncryptionTestInput()
    @StateObject private var worker = DiagnosticsWorker()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                Picker("Encryption algorithm", selection: Binding(get: { input.cipher }, set: {
                    input.cipher = $0
                    input.resetKeysAndData()
                    worker.message = nil
                })) {
                    ForEach(ciphers, id: \.self) { Text($0).tag($0) }
                }
                Toggle("XTS mode", isOn: $input.xts).disabled(input.layers > 1)
                hexField("Key (\(input.layers * 256) bits)", $input.key)
                if input.xts {
                    hexField("Secondary key", $input.secondaryKey)
                    TextField("Data unit number", text: $input.dataUnit)
                    TextField("Block number (0–31)", text: $input.block)
                }
                hexField("Plaintext (hex)", $input.plaintext)
                hexField("Ciphertext (hex)", $input.ciphertext)
            }.disabled(worker.running)
            if let message = worker.message { Text(message).textSelection(.enabled) }
            HStack {
                Button("Run All Self-Tests") {
                    worker.run(["test"]) { data in
                        worker.message = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                }
                if worker.running { ProgressView().controlSize(.small) }
                Spacer()
                Button("Reset") {
                    input.resetKeysAndData()
                    input.dataUnit = "0"
                    input.block = "0"
                    worker.message = nil
                }
                Button("Decrypt") { transform(decrypt: true) }
                Button("Encrypt") { transform(decrypt: false) }
            }.disabled(worker.running)
        }
        .padding(18)
        .frame(minWidth: 540)
        .onDisappear(perform: worker.stop)
    }

    private func hexField(_ title: String, _ value: Binding<String>) -> some View {
        TextField(title, text: value).monospaced().autocorrectionDisabled()
    }

    private func transform(decrypt: Bool) {
        do {
            worker.run(["test-vector"], input: try input.request(decrypt: decrypt)) { data in
                let result = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if decrypt { input.plaintext = result } else { input.ciphertext = result }
            }
        } catch { worker.message = error.localizedDescription }
    }
}
