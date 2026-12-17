import CryptoKit
import Foundation

@main
struct HeaderToolsTests {
    @MainActor static func main() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let source = dir.appendingPathComponent("volume.hc")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "tests/fixtures/test.sha512.hc"), to: source)
        let target = try HeaderTarget.container(at: source)
        let backup = dir.appendingPathComponent("backup")
        try checkBackupPanelSelection(directory: dir)
        let session = HeaderToolsSession()
        try checkHeaderLaunchRequests(registry: dir, source: source, target: target, session: session)
        session.prepare(.restore) { target }
        let restore = session.takeStartingForm()
        precondition(restore?.action == .restore && restore?.target == target && session.takeStartingForm() == nil)
        session.prepare(.change) { throw HeaderToolError("The container is unavailable.") }
        let unavailable = session.takeStartingForm()
        precondition(unavailable?.action == .change && unavailable?.target == nil && session.failed)
        session.prepare(.backup) { target }
        let backUp = session.takeStartingForm()
        precondition(backUp?.action == .backup && backUp?.target == target && session.message == nil)
        var form = HeaderToolForm(target: target, backupDestination: try HeaderBackupDestination(selecting: backup), includeHidden: true)
        form.current.password = " unicode\nsecret "
        form.current.pim = "22"
        form.hidden.password = "秘密"
        form.hidden.pim = "493"
        let job = try form.request()
        precondition(job.arguments.contains("--file-id") && job.arguments.contains("--include-hidden"))
        precondition(!job.arguments.contains("--replace-backup-id"))
        precondition(!job.arguments.contains("493") && !job.arguments.contains("22") && !job.arguments.contains(form.current.password))
        let secrets = try await JSONDecoder().decode([HeaderSecret].self, from: job.input)
        precondition(secrets == [HeaderSecret(password: form.current.password, pim: 22),
                                 HeaderSecret(password: form.hidden.password, pim: 493)])

        let synthetic = ExternalDiskChoice(id: 123, name: "Disposable", detail: "1 GB", deviceURL: URL(fileURLWithPath: "/dev/disk999"), isPartition: false)
        form.target = .disk(synthetic)
        let selected = try form.request(currentID: { _ in 123 })
        precondition(selected.arguments.contains("--device-id") && selected.arguments.contains("123"))
        do {
            _ = try form.request(currentID: { _ in 321 })
            preconditionFailure("Accepted a recycled disk path")
        } catch { precondition(error.localizedDescription.contains("changed")) }

        form.action = .restore
        let reviewed = try form.request(currentID: { _ in 123 })
        precondition(reviewed.arguments.contains("--device-id"))
        do {
            _ = try form.request(currentID: { _ in 321 })
            preconditionFailure("Accepted a different disk at restore confirmation")
        } catch { precondition(error.localizedDescription.contains("changed")) }

        form = HeaderToolForm(action: .change, target: target)
        form.current.password = "old"
        form.current.pim = "30"
        form.keepPassword = true
        form.replacement.prf = "sha256"
        form.replacement.pim = "450"
        let changed = try form.request()
        let changeSecrets = try await JSONDecoder().decode([HeaderSecret].self, from: changed.input)
        precondition(changeSecrets.map(\.password) == ["old", "old"] && changeSecrets.map(\.pim) == [30, 450])
        precondition(changed.arguments.contains("sha256") && !changed.arguments.contains("450"))
        form.keepPassword = false
        form.replacement.password = "new"
        form.confirmPassword = "other"
        do {
            _ = try form.request()
            preconditionFailure("Accepted mismatched passwords")
        } catch { precondition(error.localizedDescription.contains("match")) }
        try await checkChangeModes(session: session, target: target, directory: dir)

        if CommandLine.arguments.contains("--live") {
            try await runLive(target: target, backup: backup)
        }

        let moved = dir.appendingPathComponent("original.hc")
        try FileManager.default.moveItem(at: source, to: moved)
        try Data("other".utf8).write(to: source)
        form = HeaderToolForm(action: .restore, target: target)
        form.current.password = "test"
        do {
            _ = try form.request()
            preconditionFailure("Accepted a replaced container at the old path")
        } catch { precondition(error.localizedDescription.contains("changed")) }
        print("Volume header tool tests passed.")
    }

    @MainActor static func checkHeaderLaunchRequests(registry: URL, source: URL, target: HeaderTarget,
                                                     session: HeaderToolsSession) throws {
        let backup = try issueHeaderTicket(action: "backup", query: nil, registry: registry)
        guard let request = HeaderLaunchRequest(backup, registry: registry) else { preconditionFailure("Missing backup request") }
        session.prepare(request.action) { try request.selectTarget() }
        let selection = session.takeStartingForm()
        precondition(selection?.action == .backup && selection?.target == nil)
        precondition(HeaderLaunchRequest(backup, registry: registry) == nil)

        var components = URLComponents()
        components.queryItems = [URLQueryItem(name: "path", value: source.path)]
        let restore = try issueHeaderTicket(action: "restore", query: components.percentEncodedQuery, registry: registry)
        let changed = URL(string: restore.absoluteString + "-other")!
        precondition(HeaderLaunchRequest(changed, registry: registry) == nil)
        let wrongAction = URL(string: restore.absoluteString.replacingOccurrences(of: "crabcrypt://restore-headers/",
                                                                                 with: "crabcrypt://backup-headers/"))!
        precondition(HeaderLaunchRequest(wrongAction, registry: registry) == nil)
        guard let repair = HeaderLaunchRequest(restore, registry: registry) else { preconditionFailure("Missing restore request") }
        session.prepare(repair.action) { try repair.selectTarget() }
        let selected = session.takeStartingForm()
        precondition(selected?.action == .restore && selected?.target == target)
        precondition(HeaderLaunchRequest(restore, registry: registry) == nil)

        let raw = try issueHeaderTicket(action: "restore", query: "path=/dev/disk99s1&device=123", registry: registry)
        guard let diskRequest = HeaderLaunchRequest(raw, registry: registry),
              case .disk(let disk) = try diskRequest.selectTarget(currentID: { _ in 123 }) else {
            preconditionFailure("Missing pinned device target")
        }
        precondition(disk.id == 123 && disk.isPartition && disk.deviceURL.path == "/dev/disk99s1")
        do {
            _ = try diskRequest.selectTarget(currentID: { _ in 456 })
            preconditionFailure("Accepted a recycled device path")
        } catch { precondition(error.localizedDescription.contains("changed")) }
    }

    @MainActor static func checkBackupPanelSelection(directory: URL) throws {
        let selection = HeaderBackupPanelSelection()
        let backup = directory.appendingPathComponent("Header copy é")
        try selection.recordDestination(at: backup)
        try Data("arrived after selection".utf8).write(to: backup)
        let originalChoice = try selection.destination(at: backup)
        precondition(originalChoice.replacementID == nil)

        try selection.recordDestination(at: backup)
        let selected = try selection.destination(at: backup)
        precondition(selected.replacementID != nil)
        let moved = backup.appendingPathExtension("previous")
        try FileManager.default.moveItem(at: backup, to: moved)
        try Data("different file".utf8).write(to: backup)
        let approved = try selection.destination(at: backup)
        let unselected = try HeaderBackupDestination(selecting: backup)
        precondition(approved.replacementID == selected.replacementID && approved.replacementID != unselected.replacementID)
        do {
            _ = try selection.destination(at: moved)
            preconditionFailure("The save panel changed the approved filename.")
        } catch { precondition(error.localizedDescription.contains("changed the backup destination")) }
    }

    static func issueHeaderTicket(action: String, query: String?, registry: URL) throws -> URL {
        let token = UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "")
        let name = "\(action)-headers-request-\(token)"
        let marker = query.map { query in
            name + "-" + SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        } ?? name
        try FileManager.default.createDirectory(at: registry.appendingPathComponent(marker), withIntermediateDirectories: false)
        let suffix = query.map { "?\($0)" } ?? ""
        return URL(string: "crabcrypt://\(action)-headers/\(name)\(suffix)")!
    }

    @MainActor static func checkChangeModes(session: HeaderToolsSession, target: HeaderTarget, directory: URL) async throws {
        let currentKey = KeyfileReference.local(directory.appendingPathComponent("current key"))
        let newKey = KeyfileReference.local(directory.appendingPathComponent("new key"))
        session.prepare(.change, changeMode: .keyfiles) { target }
        guard var form = session.takeStartingForm() else { preconditionFailure("Missing keyfile operation") }
        precondition(form.changeMode == .keyfiles && form.target == target)
        form.current = HeaderCredentials(password: "old", pim: "30", prf: "sha512", keyfiles: [currentKey])
        form.replacement = HeaderCredentials(password: "new", pim: "450", prf: "sha256", keyfiles: [newKey])
        let changedKeys = try form.request()
        let keptCredentials = [HeaderSecret(password: "old", pim: 30), HeaderSecret(password: "old", pim: 30)]
        let changedKeysSecrets = try await JSONDecoder().decode([HeaderSecret].self, from: changedKeys.input)
        precondition(changedKeysSecrets == keptCredentials)
        precondition(changedKeys.arguments.contains("--new-keyfile") && changedKeys.arguments.contains(newKey.argument))
        precondition(!changedKeys.arguments.contains("--new-prf") && !changedKeys.arguments.contains("--remove-keyfiles"))

        form.replacement.keyfiles = []
        let clearedKeys = try form.request()
        precondition(clearedKeys.arguments.contains("--remove-keyfiles"))
        form.changeMode = .removeAllKeyfiles
        form.replacement.keyfiles = [newKey]
        let removedKeys = try form.request()
        let removedKeysSecrets = try await JSONDecoder().decode([HeaderSecret].self, from: removedKeys.input)
        precondition(removedKeysSecrets == keptCredentials && removedKeys.arguments.contains("--remove-keyfiles"))
        precondition(!removedKeys.arguments.contains("--new-keyfile") && !removedKeys.arguments.contains("--new-prf"))
        form.current.password = ""
        do {
            _ = try form.request()
            preconditionFailure("Removed the only credentials for a keyfile-only volume")
        } catch { precondition(error.localizedDescription.contains("password")) }

        form.changeMode = .keyDerivation
        form.current.password = "old"
        for (oldPRF, newPRF, enteredPIM, expectedPIM) in [
            ("sha512", "sha256", "", 0 as UInt32), ("sha512", "sha256", "450", 450),
            ("sha512", "sha512", "", 30), ("sha512", "", "", 30), ("", "sha512", "", 0)
        ] {
            form.current.prf = oldPRF
            form.replacement.prf = newPRF
            form.replacement.pim = enteredPIM
            let changedDerivation = try form.request()
            let credentials = try await JSONDecoder().decode([HeaderSecret].self, from: changedDerivation.input)
            precondition(credentials == [keptCredentials[0], HeaderSecret(password: "old", pim: expectedPIM)])
            precondition(!changedDerivation.arguments.contains("--new-keyfile") && !changedDerivation.arguments.contains("--remove-keyfiles"))
            precondition(changedDerivation.arguments.contains("--new-prf") == !newPRF.isEmpty)
        }
        let advice = HeaderPIMReview(prf: "sha512", defaultPIM: 485)
        precondition(advice.advisory(for: 1, mode: .keyDerivation)?.contains("below") == true)
        precondition(advice.advisory(for: 485, mode: .keyDerivation) == nil)
        precondition(advice.advisory(for: 500, mode: .keyDerivation)?.contains("above") == true)
        let argon2 = HeaderPIMReview(prf: "argon2id", defaultPIM: 12)
        precondition(argon2.advisory(for: 13, mode: .keyDerivation)?.contains("memory") == true)
        form.replacement.pim = "1"
        form.current.password = ""
        precondition(form.customPIMToReview == nil)

        form.changeMode = .credentials
        form.current.password = "existing password"
        form.replacement.pim = ""
        form.replacement.password = "éééééa"
        precondition(form.warnsAboutShortPassword && form.customPIMToReview == 30)
        form.replacement.password = "éééééé"
        precondition(!form.warnsAboutShortPassword)
        form.replacement.password = ""
        precondition(!form.warnsAboutShortPassword && form.customPIMToReview == nil)
        form.keepPassword = true
        precondition(form.customPIMToReview == 30 && !form.warnsAboutShortPassword)
        precondition(advice.advisory(for: 1, mode: .credentials)?.contains("below") == true)
        precondition(advice.advisory(for: 500, mode: .credentials) == nil)
    }

    @MainActor static func runLive(target: HeaderTarget, backup: URL) async throws {
        let helper = URL(fileURLWithPath: "target/release/CrabCrypt.app/Contents/MacOS/crabcrypt")
        let original = HeaderCredentials(password: "test", prf: "sha512")
        let session = HeaderToolsSession()

        func run(_ form: HeaderToolForm, shouldFail: Bool = false) async throws {
            precondition(session.perform(form, helper: helper))
            precondition(session.isRunning && session.isWriting == (form.action != .backup))
            session.prepare(.backup) { target }
            precondition(session.takeStartingForm() == nil)
            precondition(session.launchNotice?.contains("Run the command again") == true)
            while session.isRunning { try await Task.sleep(for: .milliseconds(15)) }
            guard session.failed == shouldFail else { throw HeaderToolError(session.message ?? "Missing operation result") }
        }

        var form = HeaderToolForm(target: target, backupDestination: try HeaderBackupDestination(selecting: backup), current: original)
        try await run(form)
        precondition(session.message?.contains("embedded copy") == false)
        let saved = try Data(contentsOf: backup)
        precondition(saved.count == 131_072)
        try await run(form, shouldFail: true)
        let unchanged = try Data(contentsOf: backup)
        precondition(unchanged == saved)
        form.backupDestination = try HeaderBackupDestination(selecting: backup)
        let moved = backup.appendingPathExtension("previous")
        try FileManager.default.moveItem(at: backup, to: moved)
        let unselected = Data("a different file".utf8)
        try unselected.write(to: backup)
        try await run(form, shouldFail: true)
        guard try Data(contentsOf: backup) == unselected, try Data(contentsOf: moved) == saved else {
            throw HeaderToolError("A changed backup destination lost one of its existing files.")
        }
        guard case .container(let source, _) = target else { preconditionFailure("Expected a file container") }
        var damaged = try Data(contentsOf: source)
        damaged.resetBytes(in: 0..<65_536)
        try damaged.write(to: source)
        form.backupDestination = try HeaderBackupDestination(selecting: backup)
        try await run(form)
        precondition(session.message?.contains("embedded copy") == true)
        guard try Data(contentsOf: source) == damaged else {
            throw HeaderToolError("Saving an external backup changed the damaged volume.")
        }
        let replacement = try Data(contentsOf: backup)
        precondition(replacement.count == saved.count && replacement != saved)
        try await run(HeaderToolForm(action: .restore, target: target, current: original))
        let repaired = try Data(contentsOf: source)
        precondition(repaired.dropFirst(65_536) == damaged.dropFirst(65_536))
        form = HeaderToolForm(action: .change, target: target, current: original)
        form.replacement.password = "new fixture test password"
        form.confirmPassword = form.replacement.password
        form.replacement.prf = "sha512"
        form.wipePasses = "1"
        try await run(form)
        try await checkLivePIMReview(target: target, helper: helper, password: form.replacement.password)
        var keys = HeaderToolForm(action: .change, changeMode: .keyfiles, target: target, current: form.replacement)
        keys.wipePasses = "1"
        for name in ["first keyfile", "replacement keyfile"] {
            let file = backup.deletingLastPathComponent().appendingPathComponent(name)
            try Data(name.utf8).write(to: file)
            keys.replacement.keyfiles = [.local(file)]
            try await run(keys)
            keys.current.keyfiles = keys.replacement.keyfiles
        }
        keys.changeMode = .removeAllKeyfiles
        try await run(keys)
        var repair = HeaderToolForm(action: .restore, target: target, current: original)
        try await run(repair, shouldFail: true)
        repair.current.password = form.replacement.password
        try await run(repair)
        repair.current = original
        repair.externalRestore = true
        repair.restoreFile = try HeaderBackupSource(selecting: backup)
        let before = try Data(contentsOf: source)
        let approved = backup.appendingPathExtension("approved")
        try FileManager.default.moveItem(at: backup, to: approved)
        try replacement.write(to: backup)
        try await run(repair, shouldFail: true)
        precondition(session.message?.contains("backup was replaced") == true)
        let unchangedVolume = try Data(contentsOf: source)
        precondition(unchangedVolume == before)
        repair.restoreFile = try HeaderBackupSource(selecting: backup)
        try await run(repair)
        repair.externalRestore = false
        try await run(repair)
        try await checkHiddenRecovery(directory: backup.deletingLastPathComponent()) { try await run($0) }
    }

    @MainActor static func checkHiddenRecovery(directory: URL, perform: (HeaderToolForm) async throws -> Void) async throws {
        let volume = directory.appendingPathComponent("outer-hidden.hc")
        let backup = directory.appendingPathComponent("both-headers")
        let original = try Data(contentsOf: URL(fileURLWithPath: "tests/fixtures/outer-hidden.hc"))
        try original.write(to: volume)
        let target = try HeaderTarget.container(at: volume)
        let hidden = HeaderCredentials(password: "crabcrypt-hidden-test-password", pim: "2", prf: "sha256")
        let outer = HeaderCredentials(password: "crabcrypt-outer-test-password", pim: "1", prf: "sha512")
        try await perform(HeaderToolForm(target: target, backupDestination: try HeaderBackupDestination(selecting: backup),
                                         includeHidden: true, current: outer, hidden: hidden))

        let slot = 65_536
        let primary = slot..<(2 * slot)
        let embedded = (original.count - slot)..<original.count
        for external in [false, true] {
            var damaged = original
            damaged.resetBytes(in: primary)
            if external { damaged.resetBytes(in: embedded) }
            try damaged.write(to: volume)
            try await perform(HeaderToolForm(action: .restore, target: target, restoreFile: external ? try HeaderBackupSource(selecting: backup) : nil,
                                             externalRestore: external, current: hidden))
            let restored = try Data(contentsOf: volume)
            precondition(restored.count == original.count)
            precondition(restored[..<slot] == original[..<slot])
            precondition(restored[primary.upperBound..<embedded.lowerBound] == original[primary.upperBound..<embedded.lowerBound])
            precondition(restored[primary] != damaged[primary])
            precondition((restored[embedded] != damaged[embedded]) == external)
        }
    }

    @MainActor static func checkLivePIMReview(target: HeaderTarget, helper: URL, password: String) async throws {
        guard case .container(let path, _) = target else { preconditionFailure("Expected the test file container") }
        let original = try Data(contentsOf: path)
        let session = HeaderToolsSession()
        var form = HeaderToolForm(action: .change, changeMode: .keyDerivation, target: target,
                                  current: HeaderCredentials(password: password))
        form.replacement.pim = "1"

        for (prf, expected, defaultPIM) in [("", "sha512", UInt32(485)), ("argon2id", "argon2id", 12)] {
            form.replacement.prf = prf
            var result: HeaderPIMReview?
            session.review(form, helper: helper) { result = $0 }
            precondition(session.isRunning && !session.isWriting)
            while session.isRunning { try await Task.sleep(for: .milliseconds(15)) }
            guard !session.failed else { throw HeaderToolError(session.message ?? "PIM review failed") }
            precondition(result?.prf == expected && result?.defaultPIM == defaultPIM)
        }

        form.current.password = "short"
        session.review(form, helper: helper) { _ in preconditionFailure("Accepted a short password for a new low PIM") }
        while session.isRunning { try await Task.sleep(for: .milliseconds(15)) }
        precondition(session.failed && session.message?.contains("20 UTF-8 bytes") == true)

        form.changeMode = .credentials
        form.current.password = password
        form.replacement = HeaderCredentials(password: "new disposable review password", pim: "1")
        form.confirmPassword = form.replacement.password
        var passwordReview: HeaderPIMReview?
        session.review(form, helper: helper) { passwordReview = $0 }
        while session.isRunning { try await Task.sleep(for: .milliseconds(15)) }
        precondition(!session.failed && passwordReview?.prf == "sha512")

        form.replacement.password = "short"
        form.confirmPassword = form.replacement.password
        session.review(form, helper: helper) { _ in preconditionFailure("Accepted a short replacement at a low PIM") }
        while session.isRunning { try await Task.sleep(for: .milliseconds(15)) }
        precondition(session.failed && session.message?.contains("20 UTF-8 bytes") == true)
        let afterReview = try Data(contentsOf: path)
        precondition(afterReview == original)
    }
}
