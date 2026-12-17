import AppKit
import Foundation

@main
@MainActor
struct VolumeHistoryTests {
    private struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    private static func check(_ condition: Bool, _ message: String) throws {
        if !condition { throw Failure(description: message) }
    }

    private static func wait(_ message: String, until condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(30)
        while !condition() {
            if ContinuousClock.now >= deadline { throw Failure(description: message) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    static func main() async throws {
        let suite = "local.crabcrypt.tests.history." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let paths = (1...11).map { directory.appendingPathComponent("Volume café \($0).hc") }
        let history = VolumeHistory(defaults: defaults)
        history.record(.file(paths[0]))
        try check(!history.enabled && history.entries.isEmpty, "A fresh profile saved history.")
        history.enabled = true
        for path in paths { history.record(.file(path)) }
        try check(history.entries == paths.dropFirst().reversed().map(FavoriteSource.file),
                  "Recent entries did not keep VeraCrypt's order and limit.")
        history.record(.file(paths[4]))
        let reopened = VolumeHistory(defaults: defaults)
        try check(reopened.entries == history.entries && reopened.entries.first == .file(paths[4]) &&
                  reopened.entries.count == 10, "History did not deduplicate and restore the most recent volume.")
        history.clear()
        try check(VolumeHistory(defaults: defaults).enabled && VolumeHistory(defaults: defaults).entries.isEmpty,
                  "Clearing history retained entries or changed the preference.")
        let parent = directory.appendingPathComponent("container parent")
        let child = parent.appendingPathComponent("child")
        let link = directory.appendingPathComponent("folder link")
        try FileManager.default.createDirectory(at: child, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: child)
        let typedPath = link.path + "/../typed.hc"
        let target = try CreationTarget.container(atPath: typedPath)
        history.recordCreationDestination(target.url)
        let actualFile = parent.appendingPathComponent("typed.hc")
        let expected = Data("Typed destination".utf8)
        try expected.write(to: actualFile)
        guard let remembered = VolumeHistory(defaults: defaults).entries.first,
              case .file(let saved) = remembered, case .file(let resolved) = try remembered.resolve() else {
            throw Failure(description: "The typed destination was not recalled.")
        }
        try check(saved.path == typedPath && Data(contentsOf: resolved) == expected,
                  "Recent Destinations rewrote the typed path and selected a different file.")
        history.record(.file(target.url))
        try check(history.entries.count == 1 && history.entries.first == .file(target.url),
                  "Mounting the new container duplicated its recent destination.")
        history.clear()
        history.record(.file(paths[1]))
        history.enabled = false
        let persistedValues = defaults.persistentDomain(forName: suite)?.values
        try check(!VolumeHistory(defaults: defaults).enabled && history.entries.isEmpty &&
                  persistedValues?.contains(where: { $0 is Data }) == false,
                  "Disabling history retained the volume list.")
        try check(NSSavePanel.volumePickerDirectory(remembersRecentVolumes: history.enabled) ==
                  FileManager.default.homeDirectoryForCurrentUser,
                  "A blank volume picker used a remembered folder while history was disabled.")
        try check(NSSavePanel.volumePickerDirectory(parent, remembersRecentVolumes: history.enabled) == parent,
                  "Disabling history ignored the explicitly chosen folder.")
        history.enabled = true
        try check(NSSavePanel.volumePickerDirectory(remembersRecentVolumes: history.enabled) == nil,
                  "An empty picker with history enabled did not defer to AppKit's starting directory.")
        let preferences = MountPreferences(defaults: defaults)
        preferences.openFinderAfterMount = false
        let session = MountSession(preferences: preferences)
        let helper = URL(fileURLWithPath: "macos/tests/worker.py")
        for scenario in ["filesystem", "cancel-attach", "mounted"] {
            let path = directory.appendingPathComponent(scenario)
            session.mount(helper: helper, path: path.path, password: "test", pim: "", backup: false, prf: nil,
                          keyfiles: [], onMounted: { history.record(.file(path)) })
            if scenario == "cancel-attach" {
                try await wait("Worker didn't start attaching.") { session.phase == .attaching }
                session.unmount()
            }
            try await wait("Mount worker didn't reach a result.") { session.phase == .idle || session.phase == .mounted }
            let mounted = session.phase == .mounted
            if mounted {
                session.unmount()
                try await wait("Fixture didn't eject.") { session.phase == .idle }
            }
            try check(mounted == (scenario == "mounted"), "The worker didn't report the expected mount outcome.")
            let expected: [FavoriteSource] = mounted ? [.file(path)] : []
            try check(history.entries == expected, "History recorded a failed or cancelled mount.")
        }
        if CommandLine.arguments.contains("--live-history") || CommandLine.arguments.contains("--live") {
            let packaged = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
            guard let worker = packaged?.url(forAuxiliaryExecutable: "crabcrypt") else {
                throw Failure(description: "The signed app worker is missing.")
            }
            let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc")
            let path = directory.appendingPathComponent("VeraCrypt volume.hc")
            try FileManager.default.copyItem(at: fixture, to: path)
            session.mount(helper: worker, path: path.path, password: "test", pim: "", backup: false, prf: "sha512",
                          keyfiles: [], onMounted: { history.record(.file(path)) })
            try await wait("Fixture mount did not finish.") { session.phase == .mounted || session.phase == .idle }
            guard let mounted = session.volume else { throw Failure(description: session.detail ?? "Fixture did not mount.") }
            let contents = Result { try Data(contentsOf: URL(fileURLWithPath: mounted.mountPoint).appendingPathComponent("Dummy.txt")) }
            session.unmount()
            try await wait("Live fixture didn't eject.") { session.phase == .idle }
            try check(try contents.get() == Data("Dummy".utf8), "The live volume returned unexpected data.")
            try check(VolumeHistory(defaults: defaults).entries.first == .file(path), "The live mount was not remembered.")
        }
        print("Volume history tests passed.")
    }
}
