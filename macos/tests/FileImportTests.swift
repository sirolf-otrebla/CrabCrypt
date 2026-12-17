import Darwin
import Foundation

@main
struct FileImportTests {
    static func main() async throws {
        let manager = FileManager.default
        let workspace = manager.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try manager.createDirectory(at: workspace, withIntermediateDirectories: false)
        defer { try? manager.removeItem(at: workspace) }
        let hostPath = workspace.appendingPathComponent("mount")
        try manager.createDirectory(at: hostPath, withIntermediateDirectories: false)
        let inputs = ["a.txt", "b.txt", "c.txt"].map { workspace.appendingPathComponent($0) }
        for input in inputs { try Data(input.lastPathComponent.utf8).write(to: input) }
        precondition(chflags(inputs[0].path, UInt32(UF_IMMUTABLE)) == 0)
        defer { _ = chflags(inputs[0].path, 0) }

        let root = open(hostPath.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        precondition(root >= 0)
        defer { close(root) }
        var identity = stat()
        precondition(fstat(root, &identity) == 0)
        let report = VolumeFileImporter.add(inputs, to: hostPath.path, filesystemID: UInt64(truncatingIfNeeded: identity.st_dev))
        precondition(report.added.isEmpty && report.failure != nil)
        let initiallyEmpty = try manager.contentsOfDirectory(atPath: hostPath.path)
        precondition(initiallyEmpty.isEmpty, "Files landed in the host directory after eject")

        // Reusing the displayed path must not change which directory receives the copy.
        let original = workspace.appendingPathComponent("pinned")
        try manager.moveItem(at: hostPath, to: original)
        try manager.createDirectory(at: hostPath, withIntermediateDirectories: false)
        try Data("keep".utf8).write(to: original.appendingPathComponent("b.txt"))
        let partial = VolumeFileImporter.add(inputs, intoDirectory: root)
        precondition(partial.added == ["a.txt"] && partial.failure?.contains("b.txt") == true)
        let copied = try Data(contentsOf: original.appendingPathComponent("a.txt"))
        let existing = try Data(contentsOf: original.appendingPathComponent("b.txt"))
        precondition(copied == Data("a.txt".utf8) && existing == Data("keep".utf8))
        let entries = try manager.contentsOfDirectory(atPath: original.path)
        let replacement = try manager.contentsOfDirectory(atPath: hostPath.path)
        precondition(Set(entries) == ["a.txt", "b.txt"] && replacement.isEmpty)
        let sameName = "race.txt"
        let contenders = try ["first", "second"].map { value in
            let folder = workspace.appendingPathComponent(value)
            try manager.createDirectory(at: folder, withIntermediateDirectories: false)
            let file = folder.appendingPathComponent(sameName)
            try Data(value.utf8).write(to: file)
            return file
        }
        let tasks = contenders.map { file in Task.detached { VolumeFileImporter.add([file], intoDirectory: root) } }
        let first = await tasks[0].value
        let second = await tasks[1].value
        precondition((first.added + second.added) == [sameName] && (first.failure == nil) != (second.failure == nil))
        let winner = first.failure == nil ? "first" : "second"
        let winningBytes = try Data(contentsOf: original.appendingPathComponent(sameName))
        precondition(winningBytes == Data(winner.utf8))
        print("Locked file import, collision, partial completion and mount identity checks passed.")
    }
}
