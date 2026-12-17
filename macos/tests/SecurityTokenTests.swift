import Foundation

@main
@MainActor
struct SecurityTokenTests {
    struct Failure: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }

    private static let pin = "public-test-user-pin"
    private static let slotLabel = "CrabCrypt test token"
    private static let unusualLabel = "-café/%2F?#\npart"

    static func main() async {
        do { try await runTests() }
        catch {
            FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
            exit(1)
        }
    }

    private static func runTests() async throws {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments.first == "--app-argv-base64" {
            guard arguments.count == 2, let data = Data(base64Encoded: arguments[1]) else {
                throw Failure("The worker received an invalid token argument envelope.")
            }
            try mockWorker(JSONDecoder().decode([String].self, from: data))
            return
        }
        if arguments.contains("token") { throw Failure("Raw token arguments can change UTF-8 spellings on macOS.") }
        if arguments.first == "--fixture-child" {
            let directory = URL(fileURLWithPath: arguments[1], isDirectory: true)
            try check(ProcessInfo.processInfo.environment["SOFTHSM2_CONF"] == directory.appendingPathComponent("softhsm2.conf").path,
                      "SoftHSM must use the temporary store for this test.")
            try await live(module: URL(fileURLWithPath: arguments[2]), directory: directory)
            return
        }

        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: directory) }
        try checkFixtureInventory()
        try await checkSessionWithMock(in: directory)
        try await checkEarlyWorkerExit()
        if arguments.contains("--live"), let path = ProcessInfo.processInfo.environment["CRABCRYPT_TEST_SOFTHSM"] {
            try startFixture(modulePath: path, directory: directory)
            print("Native security-token management passed with an isolated SoftHSM store.")
        } else {
            print("Native security-token manager tests passed. Set CRABCRYPT_TEST_SOFTHSM and use --live for the SoftHSM round trip.")
        }
    }

    private static var executable: URL {
        URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
    }

    private static func check(_ condition: Bool, _ failure: String) throws {
        if !condition { throw Failure(failure) }
    }

    private static func sameBytes(_ actual: [String], _ expected: [String]) -> Bool {
        actual.count == expected.count && Set(actual.map { Data($0.utf8) }) == Set(expected.map { Data($0.utf8) })
    }

    private static func checkSessionWithMock(in directory: URL) async throws {
        let module = directory.appendingPathComponent("libmock.dylib")
        try Data().write(to: module)
        let suiteName = "local.crabcrypt.tests.token." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let session = SecurityTokenSession(helper: executable, defaults: defaults)
        await session.selectModule(module)
        try check(session.error == nil, session.error ?? "")
        guard let slot = session.slots.first else { throw Failure("The session did not decode the token slot.") }
        try check(slot.id == 51 && slot.label == "Fixture\tA" && slot.serial == "-mock-serial" && slot.loginRequired && !slot.protectedAuthenticationPath,
                  "The slot number, label or authentication flags changed.")
        let composed = "token://slot/51/file/café"
        let decomposed = "token://slot/51/file/cafe\u{301}"
        let rows = TokenObject.rows([composed, decomposed, composed], on: slot)
        try check(rows.count == 2, "The list did not group duplicate byte-identical labels.")
        guard let composedRow = rows.first(where: { $0.id == Data(composed.utf8) }),
              let decomposedRow = rows.first(where: { $0.id == Data(decomposed.utf8) }) else {
            throw Failure("The list merged two PKCS#11 object names with different bytes.")
        }
        try check(composedRow.count == 2 && decomposedRow.count == 1,
                  "The list did not distinguish an exact duplicate from a normalized match.")
        try check(composedRow.byteSpelling != nil && decomposedRow.byteSpelling != nil
                  && composedRow.byteSpelling != decomposedRow.byteSpelling,
                  "The list did not distinguish the byte spellings of otherwise identical labels.")

        await session.list(slot, pin: pin)
        try check(session.error == nil, session.error ?? "")
        try check(sameBytes(session.objects, ["token://slot/51/file/\(unusualLabel)"]), "The manager altered the token URI.")
        await session.list(slot, pin: "incorrect")
        try check(session.error != nil && !session.isWriting, "The manager lost the worker's login failure.")
        guard let keypad = session.slots.first(where: { $0.id == 52 }) else { throw Failure("The PIN-pad slot was missing.") }
        await session.list(keypad, pin: "")
        try check(session.error == nil && session.objects.isEmpty, session.error ?? "The PIN pad incorrectly required a typed PIN.")
        let saved = defaults.persistentDomain(forName: suiteName)
        try check(saved?.count == 1 && saved?.values.first as? String == module.path,
                  "Only the selected library path belongs in the token preferences.")
        let restored = SecurityTokenSession(helper: executable, defaults: defaults)
        await restored.restoreConfiguredModule()
        try check(restored.module == module && restored.slots.count == 2 && restored.error == nil,
                  restored.error ?? "The chosen module did not reopen for slot enumeration.")
        try await checkConfiguredProviderChange(session, originalSlot: slot, defaults: defaults, in: directory)
        restored.useProviderChoice(.supplied(nil))
        await waitForModule(nil, in: restored)
        try check(restored.slots.isEmpty && restored.error == nil, "An empty override kept the token inventory.")
        restored.useProviderChoice(.supplied(module))
        await waitForModule(module, in: restored)
        try check(restored.slots.count == 2, "The launch provider did not load its token inventory.")
        await restored.refreshSelectedModule()
        await restored.restoreConfiguredModule()
        let savedProvider = SecurityTokenSession.configuredModule(defaults: defaults)
        try check(restored.module == module && savedProvider != module, "The launch provider changed the saved selection.")
        restored.useProviderChoice(.configured)
        await waitForModule(savedProvider, in: restored)
        try check(restored.slots.map(\.id) == [61], "An ordinary launch did not restore the saved provider.")
        let missingProvider = directory.appendingPathComponent("libmissing.dylib")
        await restored.selectModule(missingProvider)
        try check(restored.module == missingProvider && restored.error != nil, "Missing provider failure was not displayed.")
        restored.useProviderChoice(.configured)
        await waitForModule(savedProvider, in: restored)
        try check(restored.module == savedProvider && restored.error == nil, "An ordinary launch kept the failed library selected.")
    }

    private static func waitForModule(_ expected: URL?, in session: SecurityTokenSession) async {
        let deadline = ContinuousClock.now + .seconds(5)
        while (session.module != expected || session.busy) && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(10))
        }
    }

    private static func checkConfiguredProviderChange(_ session: SecurityTokenSession, originalSlot: TokenSlot,
                                                      defaults: UserDefaults, in directory: URL) async throws {
        let replacement = directory.appendingPathComponent("libreplacement.dylib")
        try Data().write(to: replacement)
        let pause = directory.appendingPathComponent("hold-token-list")
        let started = directory.appendingPathComponent("token-list-started")
        try Data().write(to: pause)
        defer { try? FileManager.default.removeItem(at: pause) }
        let list = Task { await session.list(originalSlot, pin: pin) }
        let deadline = ContinuousClock.now + .seconds(5)
        while !FileManager.default.fileExists(atPath: started.path) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try check(session.busy && FileManager.default.fileExists(atPath: started.path),
                  "The old provider operation did not start.")
        SecurityTokenSession.rememberModule(replacement, defaults: defaults)
        await session.restoreConfiguredModule()
        try check(session.module != replacement && session.slot == originalSlot,
                  "Import changed the provider during a running operation.")
        try FileManager.default.removeItem(at: pause)
        await list.value
        let refreshDeadline = ContinuousClock.now + .seconds(5)
        while (session.module != replacement || session.busy) && ContinuousClock.now < refreshDeadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try check(session.module == replacement && !session.busy && session.error == nil &&
                  session.slots.map(\.id) == [61] && session.slot == nil && session.objects.isEmpty && !session.listed,
                  "The open session did not replace its previous inventory after the approved provider changed.")
        try check(SecurityTokenSession.configuredModule(defaults: defaults) == replacement,
                  "The previous provider overwrote the newly approved setting.")
    }

    private static func mockWorker(_ arguments: [String]) throws {
        try check(!arguments.contains(pin) && !arguments.contains("incorrect"), "The manager sent a PIN on the command line.")
        try check(arguments.contains("--token-no-prompt") && arguments.contains("--json"), "Missing non-interactive JSON worker mode.")
        guard let flag = arguments.firstIndex(of: "--token-lib"), arguments.indices.contains(flag + 1) else {
            throw Failure("Missing token module path.")
        }
        let module = URL(fileURLWithPath: arguments[flag + 1])
        try check(["libmock.dylib", "libreplacement.dylib"].contains(module.lastPathComponent), "Unexpected token module.")
        let input = FileHandle.standardInput.readDataToEndOfFile()
        let output: Any
        if arguments.contains("slots") {
            try check(input.isEmpty && !arguments.contains("--token-pin-stdin"), "Slot enumeration requested a PIN.")
            output = module.lastPathComponent == "libreplacement.dylib" ? [
                ["slot": 61, "label": "Replacement", "serial": "replacement-serial", "login_required": false, "protected_authentication_path": false]
            ] : [
                ["slot": 51, "label": "Fixture\tA", "serial": "-mock-serial", "login_required": true, "protected_authentication_path": false],
                ["slot": 52, "label": "PIN pad", "login_required": true, "protected_authentication_path": true]
            ]
        } else if arguments.contains("52") {
            try check(arguments.contains("list") && !arguments.contains("--token-pin-stdin") && input.isEmpty,
                      "A token with its own PIN pad was sent a software PIN.")
            output = [String]()
        } else {
            try check(arguments.contains("list") && arguments.contains("51") && arguments.contains("--token-pin-stdin") && arguments.contains("--token-serial=-mock-serial"),
                      "The token list request did not address the selected slot.")
            guard input == Data("\(pin)\n".utf8) else {
                FileHandle.standardError.write(Data("Incorrect fixture PIN\n".utf8))
                exit(1)
            }
            let directory = module.deletingLastPathComponent()
            let pause = directory.appendingPathComponent("hold-token-list")
            if FileManager.default.fileExists(atPath: pause.path) {
                try Data().write(to: directory.appendingPathComponent("token-list-started"))
                let deadline = Date().addingTimeInterval(5)
                while FileManager.default.fileExists(atPath: pause.path) && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.01)
                }
                try check(!FileManager.default.fileExists(atPath: pause.path), "The test did not release its token operation.")
            }
            output = ["token://slot/51/file/\(unusualLabel)"]
        }
        try FileHandle.standardOutput.write(contentsOf: JSONSerialization.data(withJSONObject: output))
    }

    private static func checkEarlyWorkerExit() async throws {
        let helper = URL(fileURLWithPath: "/usr/bin/true")
        for _ in 0..<20 {
            _ = try await WorkerRequest(arguments: [], input: Data()).execute(with: helper)
        }
        let request = WorkerRequest(arguments: [], input: Data(repeating: 42, count: 1 << 20))
        var failure: NSError?
        do { _ = try await request.execute(with: helper) }
        catch { failure = error as NSError }
        let underlying = failure?.userInfo[NSUnderlyingErrorKey] as? NSError
        try check(failure?.domain == NSPOSIXErrorDomain && failure?.code == Int(EPIPE)
                  || underlying?.domain == NSPOSIXErrorDomain && underlying?.code == Int(EPIPE),
                  "A closed worker pipe should return EPIPE, received \(String(describing: failure)).")
        let remaining = await request.input
        try check(remaining.isEmpty, "A failed write kept the credential buffer.")
    }

    private static func startFixture(modulePath: String, directory: URL) throws {
        let module = URL(fileURLWithPath: modulePath)
        try check(modulePath.hasPrefix("/") && ["libsofthsm2.so", "libsofthsm2.dylib"].contains(module.lastPathComponent),
                  "Select an absolute path to the SoftHSM2 fixture library.")
        let files = FileManager.default
        let objects = directory.appendingPathComponent("objects", isDirectory: true)
        try files.createDirectory(at: objects, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let config = directory.appendingPathComponent("softhsm2.conf")
        try Data("directories.tokendir = \(objects.path)\nobjectstore.backend = file\nlog.level = ERROR\n".utf8).write(to: config)
        var environment = ProcessInfo.processInfo.environment
        environment["SOFTHSM2_CONF"] = config.path
        func softHSM(_ arguments: [String]) throws -> String {
            let options = ["--module", module.path] + arguments
            if let tool = environment["CRABCRYPT_TEST_SOFTHSM_UTIL"] {
                return try run(URL(fileURLWithPath: tool), options, environment: environment)
            }
            return try run(URL(fileURLWithPath: "/usr/bin/env"), ["softhsm2-util"] + options, environment: environment)
        }
        let inventory = try softHSM(["--show-slots"])
        try requireEmptySoftHSM(inventory)
        _ = try softHSM(["--init-token", "--free", "--label", slotLabel, "--so-pin", "public-fixture-security-officer", "--pin", pin])
        try check(!files.contentsOfDirectory(atPath: objects.path).isEmpty, "SoftHSM did not initialize the isolated store.")
        try run(executable, ["--fixture-child", directory.path, module.path], environment: environment)
    }

    private static func checkFixtureInventory() throws {
        let empty = "Slot 0\n    Manufacturer ID: SoftHSM project\n    Model: SoftHSM v2\n    Initialized: no"
        try requireEmptySoftHSM(empty)
        for invalid in [empty + "\nSlot 1", empty.replacingOccurrences(of: "SoftHSM project", with: "Other"),
                        empty.replacingOccurrences(of: "Initialized: no", with: "Initialized: yes")] {
            do { try requireEmptySoftHSM(invalid) }
            catch { continue }
            throw Failure("The test would initialize a store outside its disposable SoftHSM fixture.")
        }
    }

    private static func requireEmptySoftHSM(_ inventory: String) throws {
        let lines = inventory.split(separator: "\n")
        let slots = lines.filter { $0.hasPrefix("Slot ") }
        let fields = lines.map { $0.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) } }
        func values(_ field: String) -> [String] {
            fields.compactMap { $0.count == 2 && $0[0] == field ? $0[1] : nil }
        }
        let manufacturers = values("Manufacturer ID")
        try check(slots.count == 1 && !manufacturers.isEmpty
                  && manufacturers.allSatisfy { ["SoftHSM", "SoftHSM project"].contains($0) }
                  && values("Model").count == 1 && values("Model")[0].hasPrefix("SoftHSM")
                  && values("Initialized") == ["no"],
                  "Fixture initialization requires one uninitialized SoftHSM slot in the private token store.")
    }

    @discardableResult
    private static func run(_ program: URL, _ arguments: [String], environment: [String: String]) throws -> String {
        let process = Process()
        process.executableURL = program
        process.arguments = arguments
        process.environment = environment
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let bytes = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let transcript = String(decoding: bytes, as: UTF8.self)
        try check(process.terminationStatus == 0, transcript)
        return transcript
    }

    private static func live(module: URL, directory: URL) async throws {
        let worker = ProcessInfo.processInfo.environment["CRABCRYPT_TEST_WORKER"] ?? "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt"
        let helper = URL(fileURLWithPath: worker)
        let fixture = URL(fileURLWithPath: "tests/fixtures/example.key")
        let session = SecurityTokenSession(helper: helper)
        await session.selectModule(module)
        try check(session.error == nil && session.slots.count == 1, session.error ?? "Expected one initialized token.")
        guard let slot = session.slots.first else { throw Failure("Missing isolated token slot.") }
        try check(slot.label == slotLabel && slot.loginRequired && !slot.protectedAuthenticationPath, "Unexpected token metadata.")
        await session.list(slot, pin: "incorrect fixture PIN")
        try check(session.error != nil, "The wrong PIN opened a private token session.")
        await session.list(slot, pin: pin)
        try check(session.error == nil && session.objects.isEmpty, session.error ?? "The fixture token was not empty.")

        let uri = "token://slot/\(slot.id)/file/\(unusualLabel)"
        await session.importKeyfile(fixture, name: unusualLabel, pin: pin)
        try check(session.error == nil && sameBytes(session.objects, [uri]), session.error ?? "The imported token URI changed. Expected \(Data(uri.utf8).base64EncodedString()), received \(session.objects.map { Data($0.utf8).base64EncodedString() }).")
        try await TokenVolumeInterop.verify(selection: TokenKeyfileSelection(module: module, slot: slot, uri: uri),
                                             pin: pin, helper: helper, fixture: URL(fileURLWithPath: "tests/fixtures/keyfile.hc"))
        await session.importKeyfile(fixture, name: unusualLabel, pin: pin)
        try check(session.error != nil && sameBytes(session.objects, [uri]), "The manager accepted two identical object labels.")

        let secondLabel = "-cafe\u{301}/%2F?#\npart"
        let secondURI = "token://slot/\(slot.id)/file/\(secondLabel)"
        await session.importKeyfile(fixture, name: secondLabel, pin: pin)
        try check(session.error == nil && sameBytes(session.objects, [uri, secondURI]),
                  session.error ?? "The manager merged byte-distinct token labels.")
        await session.list(slot, pin: pin)
        try check(session.error == nil && sameBytes(session.objects, [uri, secondURI]),
                  session.error ?? "The list did not preserve both raw labels.")

        let destination = directory.appendingPathComponent("exported.key")
        await session.exportKeyfile(uri, to: destination, pin: pin)
        try check(session.error == nil, session.error ?? "")
        try check(Data(contentsOf: destination) == Data(contentsOf: fixture), "The exported keyfile changed.")
        let attributes = try FileManager.default.attributesOfItem(atPath: destination.path)
        try check((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600, "The exported keyfile was not private.")
        let existing = Data("existing destination".utf8)
        try existing.write(to: destination)
        await session.exportKeyfile(uri, to: destination, pin: pin)
        try check(session.error != nil, "The manager accepted an existing export destination.")
        try check(Data(contentsOf: destination) == existing, "The manager overwrote the export destination.")

        await session.deleteKeyfile(uri, pin: pin)
        try check(session.error == nil && sameBytes(session.objects, [secondURI]), session.error ?? "Deleting one label removed another.")
        await session.deleteKeyfile(secondURI, pin: pin)
        await session.list(slot, pin: pin)
        try check(session.error == nil && session.objects.isEmpty, session.error ?? "The deleted token keyfiles remained.")
    }
}
