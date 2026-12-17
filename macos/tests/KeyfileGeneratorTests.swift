import Foundation

@main
struct KeyfileGeneratorTests {
    @MainActor static func main() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        var input = KeyfileGeneratorInput()
        precondition(input.problem == nil)
        precondition(input.arguments(in: folder).suffix(2) == ["--size", "64"])
        input.name = "  archive.tar.key "
        input.count = "2"
        input.size = "63"
        precondition(input.problem != nil)
        input.randomSize = true
        precondition(input.problem == nil)
        precondition(input.arguments(in: folder) == ["create-keyfile", folder.appendingPathComponent("archive.tar.key").path,
            "--count", "2", "--parent-pid", String(ProcessInfo.processInfo.processIdentifier), "--random-size"])
        for invalid in ["../elsewhere", "sub/folder", "..", "", "  ", "a\0b"] {
            var bad = input
            bad.name = invalid
            precondition(bad.problem != nil)
        }
        if CommandLine.arguments.dropFirst().contains("--live") {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
            defer { try? FileManager.default.removeItem(at: folder) }
            let helper = URL(fileURLWithPath: "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt")
            let entropy = CreationEntropy(helper: helper)
            entropy.start()
            entropy.setHash(.whirlpool)
            entropy.record(x: 15, y: 28, timestamp: 1234)
            precondition(entropy.events == 1 && entropy.preview == nil)
            let errors = Pipe()
            let process = try input.start(in: folder, helper: helper, entropy: entropy, errors: errors)
            let detail = errors.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            precondition(process.terminationStatus == 0, String(decoding: detail, as: UTF8.self))
            precondition(!entropy.collecting)
            let files = try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
            precondition(files == ["archive.tar.key", "archive.tar_1.key"])
        }
        print("Keyfile generator form tests passed.")
    }
}
