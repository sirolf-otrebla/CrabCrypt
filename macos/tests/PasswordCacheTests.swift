import Foundation

@main
@MainActor
struct PasswordCacheTests {
    private struct Failure: LocalizedError, CustomStringConvertible {
        let description: String
        var errorDescription: String? { description }
        init(_ description: String) { self.description = description }
    }

    private static func check(_ valid: Bool, _ message: String) throws {
        if !valid { throw Failure(message) }
    }

    private static func wait(_ description: String, for condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(60)
        while !condition() {
            if ContinuousClock.now >= deadline { throw Failure(description) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    private static func eject(_ session: MountSession) async throws {
        session.unmount()
        try await wait("Test volume remained mounted.") { session.phase == .idle }
    }

    private static func confirmMount(_ session: MountSession) async throws {
        try await wait("Mount helper did not report a result.") { session.phase == .mounted || session.phase == .idle }
        try check(session.phase == .mounted, session.detail ?? session.message ?? "Test volume failed to mount.")
    }

    static func main() async throws {
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--isolation-probe" {
            let defaults = UserDefaults(suiteName: CommandLine.arguments[2])!
            let preferences = MountPreferences(defaults: defaults)
            preferences.cachePasswords = true
            try check(!preferences.hasCachedPasswords, "A new application process recovered a cached credential.")
            return
        }
        let suite = "local.crabcrypt.tests.cache." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let preferences = MountPreferences(defaults: defaults)
        preferences.openFinderAfterMount = false
        try await cacheProtocol(preferences, directory: directory, suite: suite)
        if CommandLine.arguments.contains("--live") { try await live(preferences, directory: directory) }
        print("Password cache tests passed.")
    }

    private static func cacheProtocol(_ preferences: MountPreferences, directory: URL, suite: String) async throws {
        let helper = URL(fileURLWithPath: "macos/tests/cache_worker.py")
        var opened = [URL]()
        let session = MountSession(preferences: preferences) { folder, completion in
            opened.append(folder)
            completion(nil)
        }
        func start(_ scenario: String, _ password: String = "", cache: Bool? = nil) {
            session.mount(helper: helper, path: directory.appendingPathComponent(scenario).path, password: password,
                          pim: "", backup: false, prf: nil, keyfiles: [], cachePassword: cache)
        }
        func roundTrip(_ scenario: String, _ password: String = "", cache: Bool? = nil) async throws {
            start(scenario, password, cache: cache)
            try await confirmMount(session)
            try await eject(session)
        }
        try check(!preferences.cachePasswords && !preferences.hasCachedPasswords, "Caching must start off.")
        try await roundTrip("disabled", "fixture-a")
        try check(!preferences.hasCachedPasswords, "A mount without opt-in cached its password.")
        try await roundTrip("store-b", "fixture-b", cache: true)
        try check(preferences.hasCachedPasswords && !preferences.cachePasswords, "Per-mount opt-in changed the default.")
        try await roundTrip("order-b")
        try await checkCancelledCacheMiss(session, helper: helper, directory: directory)
        preferences.wipePasswordsForWindowClose()
        try check(preferences.hasCachedPasswords, "Closing a window ignored the keep-cache preference.")
        preferences.wipeOnWindowClose = true
        preferences.wipePasswordsForWindowClose()
        try check(!preferences.hasCachedPasswords, "Configured window-close wipe retained a password.")
        preferences.wipeOnWindowClose = false

        preferences.cachePasswords = true
        try await roundTrip("disabled", "fixture-a", cache: false)
        try check(!preferences.hasCachedPasswords, "Per-mount opt-out still stored a password.")
        for (scenario, expected, isCredentialError) in [
            ("early-error", "Rejected test password.", true), ("attach-failed", "Test filesystem did not mount.", false),
            ("token-error", "Test token was removed.", false), ("host-error", "Test disk read failed.", false),
        ] {
            start(scenario, isCredentialError ? "bad" : "fixture-z")
            try await wait("Rejected mount did not exit.") { session.phase == .idle }
            try check(session.detail == expected, "The worker did not reach the expected failure.")
            try check(session.credentialError == isCredentialError, "Incorrect failure classification for \(scenario).")
            try check(!preferences.hasCachedPasswords, "A failed mount populated the cache.")
        }
        preferences.openFinderAfterMount = true
        for scenario in ["malformed-reply", "missing-reply"] {
            let requests = opened.count
            start(scenario, "fixture-z")
            try await confirmMount(session)
            try check(opened.count == requests + 1 && opened.last?.path == directory.path,
                      "Finder did not receive the mounted folder.")
            try check(session.message?.contains("cache its password") == true && session.detail != nil,
                      "Automatic Finder opening hid the cache warning.")
            try check(session.volume?.mountPoint == directory.path && !session.credentialError && !preferences.hasCachedPasswords,
                      "An invalid cache reply changed the usable mount or cached a password.")
            try await eject(session)
        }
        preferences.openFinderAfterMount = false
        for label in ["a", "b", "c", "d"] { try await roundTrip("store-" + label, "fixture-" + label) }
        try check(preferences.hasCachedPasswords, "Successful explicit mounts left the cache empty.")
        try await roundTrip("order-dcba")
        try await roundTrip("store-b", "fixture-b")
        try await roundTrip("order-bdca")
        try await roundTrip("store-e", "fixture-e")
        try await roundTrip("order-ebdc")

        let probe = Process()
        probe.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
        probe.arguments = ["--isolation-probe", suite]
        try probe.run()
        probe.waitUntilExit()
        try check(probe.terminationStatus == 0, "Another application process saw the cache.")
        try await roundTrip("order-ebdc")

        try check(preferences.wipeOnAutomaticEject && !preferences.wipeOnWindowClose, "Unexpected cache wipe defaults.")
        let tokenSessions = MountTokenSessions()
        preferences.wipeOnAutomaticEject = false
        await preferences.clearCredentialsForAutomaticEject(closeTokenSessions: tokenSessions.closeSessionsBeforeEject)
        try check(preferences.hasCachedPasswords, "Automatic eject ignored the keep-cache preference.")
        preferences.wipeOnAutomaticEject = true
        await preferences.clearCredentialsForAutomaticEject(closeTokenSessions: tokenSessions.closeSessionsBeforeEject)
        try check(!preferences.hasCachedPasswords && preferences.cachePasswords, "Automatic wipe changed the opt-in setting.")
        let token = TokenSlot(id: 17, label: "Fixture", loginRequired: true, protectedAuthenticationPath: false,
                              serial: "fixture")
        let key = KeyfileReference.token(TokenKeyfileSelection(module: directory.appendingPathComponent("provider"),
                                                               slot: token, uri: "token://slot/17/file/public"))
        session.mount(helper: helper, path: directory.appendingPathComponent("token-protected").path,
                      password: "outer", pim: "19", backup: false, prf: nil, keyfiles: [key], readWrite: true,
                      hiddenProtection: HiddenProtection(password: "hidden", pim: "2")) { _ in "PIN" }
        try await confirmMount(session)
        try await eject(session)
        let otherWindow = MountSession(preferences: preferences)
        otherWindow.mount(helper: helper, path: directory.appendingPathComponent("reuse-protected").path,
                          password: "", pim: "21", backup: false, prf: nil, keyfiles: [], readWrite: true,
                          hiddenProtection: HiddenProtection(password: "next hidden", pim: "3"))
        try await confirmMount(otherWindow)
        try await eject(otherWindow)

        start("wipe-pending", "fixture-z")
        let ready = directory.appendingPathComponent("wipe-pending.ready")
        try await wait("Worker did not reach the pending mount.") { FileManager.default.fileExists(atPath: ready.path) }
        preferences.wipePasswords()
        try Data().write(to: directory.appendingPathComponent("wipe-pending.continue"))
        try await confirmMount(session)
        try await eject(session)
        try check(!preferences.hasCachedPasswords, "A mount started before the wipe repopulated the cache.")
        start("cancel-pending", "fixture-z")
        try await wait("Worker did not reach cancellation.") {
            FileManager.default.fileExists(atPath: directory.appendingPathComponent("cancel-pending.ready").path)
        }
        try await eject(session)
        try check(!preferences.hasCachedPasswords, "A cancelled mount populated the cache.")
        try await roundTrip("store-c", "fixture-c")
        preferences.cachePasswords = false
        try check(!preferences.hasCachedPasswords, "Disabling caching kept its contents.")
        preferences.cachePasswords = true
        try check(!preferences.hasCachedPasswords, "Enabling caching recovered a wiped entry.")
    }

    private static func checkCancelledCacheMiss(_ session: MountSession, helper: URL, directory: URL) async throws {
        let source = directory.appendingPathComponent("cancel-cache-miss")
        session.mount(helper: helper, path: source.path, password: "", pim: "", backup: false, prf: nil,
                      keyfiles: [.local(directory.appendingPathComponent("absent.key"))], keyfilesAreDefault: true)
        try await wait("Worker did not reach the cache miss.") {
            FileManager.default.fileExists(atPath: source.appendingPathExtension("ready").path)
        }
        try await eject(session)
        try check(session.message == nil, "Cancelling a cache miss surfaced a mount failure.")
        try check(!FileManager.default.fileExists(atPath: source.appendingPathExtension("retried").path),
                  "A cancelled unlock tried its saved keyfiles.")
    }

    private static func live(_ preferences: MountPreferences, directory: URL) async throws {
        let helper = URL(fileURLWithPath: "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt")
        let fixtures = URL(fileURLWithPath: "tests/fixtures", isDirectory: true)
        let unrelated = directory.appendingPathComponent("unrelated.hc")
        try FileManager.default.copyItem(at: fixtures.appendingPathComponent("test.sha512.hc"), to: unrelated)
        let fixture = fixtures.appendingPathComponent("keyfile.hc")
        let first = directory.appendingPathComponent("first.hc"), second = directory.appendingPathComponent("second.hc")
        for copy in [first, second] { try FileManager.default.copyItem(at: fixture, to: copy) }
        let keyfile = directory.appendingPathComponent("public.key")
        try FileManager.default.createSymbolicLink(at: keyfile, withDestinationURL: fixtures.appendingPathComponent("example.key"))
        let token = TokenSlot(id: 17, label: "Fixture", loginRequired: true, protectedAuthenticationPath: false, serial: nil)
        let tokenKeyfile = KeyfileReference.token(TokenKeyfileSelection(
            module: directory.appendingPathComponent("disconnected-provider"), slot: token, uri: "token://slot/17/file/public"
        ))

        let window = MountSession(preferences: preferences)
        window.mount(helper: helper, path: unrelated.path, password: "test", pim: "", backup: false, prf: "sha512",
                     keyfiles: [])
        try await confirmMount(window)
        try await eject(window)
        try check(preferences.hasCachedPasswords, "The unrelated fixture did not fill the cache.")

        var unavailableProviderPrompts = 0
        window.mount(helper: helper, path: first.path, password: "", pim: "1", backup: false, prf: "sha512",
                     keyfiles: [tokenKeyfile], keyfilesAreDefault: true) { _ in
            unavailableProviderPrompts += 1
            throw Failure("An unavailable provider requested a PIN.")
        }
        try check(window.phase == .unlocking, "The saved token requested a PIN before the cache attempt.")
        try await wait("Cache miss did not reach the saved token.") { window.phase == .idle }
        try check(window.message?.contains("selected security token") == true && unavailableProviderPrompts == 0,
                  "The saved token failure was missing or prompted for an unavailable provider.")

        window.mount(helper: helper, path: first.path, password: "", pim: "1", backup: false, prf: "sha512",
                     keyfiles: [.local(keyfile)], keyfilesAreDefault: true)
        try await confirmMount(window)
        try await eject(window)
        try FileManager.default.removeItem(at: keyfile)

        let otherWindow = MountSession(preferences: preferences)
        otherWindow.mount(helper: helper, path: second.path, password: "", pim: "1", backup: true, prf: "sha512",
                          keyfiles: [.local(keyfile), tokenKeyfile], keyfilesAreDefault: true) { _ in
            throw Failure("A saved token prompted for a PIN before the cache was tried.")
        }
        try await confirmMount(otherWindow)
        let root = Result {
            guard let mounted = otherWindow.volume, mounted.readOnly else { throw Failure("Missing read-only mount.") }
            return try FileManager.default.contentsOfDirectory(atPath: mounted.mountPoint)
        }
        try await eject(otherWindow)
        _ = try root.get()
        otherWindow.mount(helper: helper, path: second.path, password: "", pim: "1", backup: true, prf: "sha512",
                          keyfiles: [tokenKeyfile]) { _ in
            unavailableProviderPrompts += 1
            throw Failure("An unavailable provider requested a PIN.")
        }
        try await wait("Explicit token failure") { otherWindow.phase == .idle }
        try check(otherWindow.message?.contains("selected security token") == true && unavailableProviderPrompts == 0,
                  "An explicitly selected keyfile was bypassed by the cache.")
        preferences.wipePasswords()
        otherWindow.mount(helper: helper, path: second.path, password: "", pim: "1", backup: false, prf: "sha512",
                          keyfiles: [])
        try await wait("Blank mount after cache wipe did not finish.") {
            otherWindow.phase == .idle || otherWindow.phase == .mounted
        }
        if otherWindow.phase == .mounted {
            try await eject(otherWindow)
            throw Failure("The volume opened with a wiped credential.")
        }
        try check(!preferences.hasCachedPasswords && otherWindow.message != nil,
                  "The empty cache did not report a failed unlock.")
    }
}
