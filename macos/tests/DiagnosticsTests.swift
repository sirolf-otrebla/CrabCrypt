import Foundation

@main
struct DiagnosticsTests {
    @MainActor static func main() async throws {
        precondition(BenchmarkMode.encryption.arguments(buffer: 5, pim: "") == ["benchmark", "encryption", "--buffer-mib", "5"])
        precondition(BenchmarkMode.hash.arguments(buffer: 1024, pim: "") == ["benchmark", "hash", "--buffer-mib", "1024"])
        precondition(BenchmarkMode.kdf.arguments(buffer: 5, pim: "") == ["benchmark", "kdf", "--pim", "0"])
        precondition(BootBenchmark.mbr.kdfs == ["sha256", "blake2s"])
        precondition(!BootBenchmark.gpt.kdfs.contains("argon2id"))
        precondition(BenchmarkMode.kdf.arguments(buffer: 5, pim: "1", boot: .gpt, selected: ["streebog"]) ==
                     ["benchmark", "kdf", "--pim", "1", "--pre-boot", "gpt", "--prf", "streebog"])
        var input = EncryptionTestInput()
        input.xts = false
        input.cipher = "AES-Twofish-Serpent"
        input.resetKeysAndData()
        precondition(input.xts && input.key.count == 192 && input.secondaryKey == input.key)
        input.block = "32"
        input.dataUnit = String(UInt64.max - 1)
        let encoded = try input.request(decrypt: true)
        let values = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        precondition(values["block"] as? Int == 31 && input.block == "31")
        precondition((values["data_unit"] as? NSNumber)?.uint64Value == UInt64.max - 1)
        input.dataUnit = String(UInt64.max)
        do {
            _ = try input.request(decrypt: true)
            preconditionFailure("VeraCrypt excludes UInt64.max from the data unit field.")
        } catch { }
        input.dataUnit = "-1"
        do {
            _ = try input.request(decrypt: false)
            preconditionFailure("Invalid data unit was accepted.")
        } catch { }
        input.cipher = "AES"
        input.xts = false
        input.resetKeysAndData()
        let raw = try JSONSerialization.jsonObject(with: input.request(decrypt: false)) as! [String: Any]
        precondition(raw["secondary_key"] == nil && raw["data_unit"] == nil)
        let example = Data(#"[{"algorithm":"AES","mean_bytes_per_second":1048576,"decryption_bytes_per_second":1024,"encryption_bytes_per_second":2048}]"#.utf8)
        let rows = try DiagnosticBenchmarkRow.decode(example)
        precondition(rows.count == 1 && rows[0].meanBytesPerSecond == 1_048_576 && rows[0].encryptionBytesPerSecond == 2048)

        if CommandLine.arguments.contains("--live") {
            let helper = URL(fileURLWithPath: "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt")
            let suite = "CrabCrypt.DiagnosticsTests." + UUID().uuidString
            let defaults = UserDefaults(suiteName: suite)!
            defer { defaults.removePersistentDomain(forName: suite) }
            let preferences = MountPreferences(defaults: defaults)
            let worker = DiagnosticsWorker(helper: helper, preferences: preferences)
            let request = try input.request(decrypt: false)
            func run(_ arguments: [String], input: Data? = nil) async throws -> Data {
                var output: Data?
                worker.run(arguments, input: input) { output = $0 }
                while worker.running { try await Task.sleep(for: .milliseconds(10)) }
                guard let output else { preconditionFailure(worker.message ?? "Missing worker output") }
                return output
            }
            for enabled in [true, false] {
                preferences.useHardwareAcceleration = enabled
                let selection = try await JSONDecoder().decode(AESBackend.self, from: run(["aes-backend"]))
                precondition(selection.backend == (enabled && selection.hardwareAvailable ? .hardware : .software))
                let selfTest = try await run(["test"])
                precondition(String(decoding: selfTest, as: UTF8.self).contains("Self-tests of all algorithms passed"))
                let ciphertext = try await run(["test-vector"], input: request)
                precondition(String(decoding: ciphertext, as: UTF8.self) == "dc95c078a2408989ad48a21492842087\n")
                let benchmarks = try await run(BenchmarkMode.encryption.arguments(buffer: 1, pim: ""))
                let aes = try DiagnosticBenchmarkRow.decode(benchmarks).first { $0.algorithm == "AES" }
                precondition((aes?.encryptionBytesPerSecond ?? 0) > 0 && (aes?.decryptionBytesPerSecond ?? 0) > 0)
            }
            let arguments = BenchmarkMode.kdf.arguments(buffer: 5, pim: "1", boot: .mbr, selected: ["sha256"])
            let measured = try await DiagnosticBenchmarkRow.decode(run(arguments))
            precondition(measured.count == 1)
            precondition(measured[0].algorithm == "HMAC-SHA-256" && measured[0].iterations == 2048)
            precondition(measured[0].estimatedBootMilliseconds != nil)
            worker.run(["benchmark", "hash", "--buffer-mib", "1"]) { _ in preconditionFailure("Stopped benchmark completed.") }
            worker.stop()
            while worker.running { try await Task.sleep(for: .milliseconds(10)) }
            precondition(worker.message == "Stopped.")
        }
        print("Encryption diagnostics form tests passed.")
    }
}
