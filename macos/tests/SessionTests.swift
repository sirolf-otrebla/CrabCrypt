import AppKit
import SwiftUI
import notify

private struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

@MainActor
private func eventually(_ description: String, timeout: Duration = .seconds(8), _ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now + timeout
    while !condition() {
        if ContinuousClock.now >= deadline { throw Failure("Timed out waiting for " + description) }
        try await Task.sleep(for: .milliseconds(10))
    }
}

private func check(_ condition: Bool, _ description: String) throws {
    if !condition { throw Failure(description) }
}

@MainActor
private final class Suite {
    let directory: URL
    let preferences: MountPreferences
    let helper = URL(fileURLWithPath: "macos/tests/worker.py")
    var opened: [URL] = []
    var finderAvailable = true
    var delayFinder = false
    var finderReply: MountSession.FinderCompletion?
    lazy var session = MountSession(preferences: preferences) { [unowned self] url, reply in
        opened.append(url)
        if delayFinder {
            finderReply = reply
        } else {
            reply(finderAvailable ? nil : Failure("Finder refused to open the folder"))
        }
    }

    init(_ directory: URL, defaults: UserDefaults) {
        self.directory = directory
        preferences = MountPreferences(defaults: defaults)
    }

    func mount(_ scenario: String, password: String = "test", readWrite: Bool = false, deviceID: UInt64? = nil) {
        let path = directory.appendingPathComponent(scenario)
        let options = scenario == "retry"
        session.mount(helper: helper, path: path.path, password: password,
                      pim: options ? "17" : "", backup: options, prf: options ? "sha512" : nil,
                      keyfiles: options ? ["key one", "key two"].map { .local(directory.appendingPathComponent($0)) } : [],
                      readWrite: readWrite, deviceID: deviceID, allowReadOnlyFallback: scenario == "read-only-fallback")
    }

    func tokenKeyfiles() async throws {
        preferences.useHardwareAcceleration = false
        defer { preferences.useHardwareAcceleration = true }
        let module = directory.appendingPathComponent("fixture-provider")
        func key(_ id: UInt64, _ label: String, pinpad: Bool = false) -> KeyfileReference {
            let slot = TokenSlot(id: id, label: "Token \(id)", loginRequired: true,
                                 protectedAuthenticationPath: pinpad, serial: "card-\(id)")
            return .token(TokenKeyfileSelection(module: module, slot: slot, uri: "token://slot/\(id)/file/\(label)"))
        }
        let outer = key(71, "café/%2F#outer")
        let hidden = key(72, "hidden\nlabel")
        let protected = HiddenProtection(password: "hidden secret", pim: "2", keyfiles: [hidden, outer, key(73, "pad", pinpad: true)])
        let source = directory.appendingPathComponent("token-protected")
        var prompts = [UInt64]()
        session.mount(helper: helper, path: source.path, password: "outer secret", pim: "1", backup: false,
                      prf: nil, keyfiles: [outer], readWrite: true, hiddenProtection: protected) { request in
            let slot = request.slot
            guard [71, 72].contains(slot.id) else { throw Failure("A PIN-pad token requested a typed PIN.") }
            prompts.append(slot.id)
            if slot.id == 71 && !request.retry { return "incorrect" }
            return "test-\(slot.id)\nclé"
        }
        try await eventually("protected mount using token keyfiles") { self.session.phase == .mounted || self.session.phase == .idle }
        try check(session.phase == .mounted, session.detail ?? "Token worker did not mount")
        try check(prompts == [71, 71, 72], "The worker did not request the expected PINs and retry.")
        session.unmount()
        try await eventually("protected token fixture eject") { self.session.phase == .idle }

        session.mount(helper: helper, path: source.path, password: "outer secret", pim: "1", backup: false,
                      prf: nil, keyfiles: [outer], readWrite: true, hiddenProtection: protected) { _ in
            throw CocoaError(.userCancelled)
        }
        try await eventually("cancelled token PIN prompt") { self.session.phase == .idle }
        try check(session.tokenPINCancelled && session.volume == nil && session.message == nil,
                  "Canceling a token PIN prompt did not cancel the mount.")

        let exitsEarly = URL(fileURLWithPath: "/usr/bin/false")
        let fillPipe: VolumeKeyfiles.PIN = { _ in String(repeating: "P", count: 1 << 20) }
        let closedChannel = directory.appendingPathComponent("token-pipe-closed")
        var askedForPIN = false
        session.mount(helper: helper, path: closedChannel.path, password: "", pim: "", backup: false,
                      prf: nil, keyfiles: [outer], tokenPIN: { _ in
            askedForPIN = true
            return "fixture PIN"
        })
        try await eventually("rejected token mount") { self.session.phase == .idle }
        try check(askedForPIN && session.message != nil, "A closed PIN channel did not report its failure.")

        let create = DiskCreationSession()
        create.select(.file(directory.appendingPathComponent("token-worker-exited.hc")))
        create.create(helper: exitsEarly, password: "", options: CreationOptions(keyfiles: [outer]),
                      size: 1 << 20, tokenPIN: fillPipe)
        try await eventually("rejected token creation") { create.phase == .failed }
        try check(create.failure != nil, "The creation helper closed stdin without reporting failure.")
    }

    func retryAndOpenInFinder() async throws {
        let before = opened.count
        mount("retry", password: "wrong")
        try await eventually("credential rejection") { self.session.phase == .idle }
        try check(session.credentialError && session.detail == "test password diagnostic", "Lost credential error")
        try check(opened.count == before, "Failed unlock opened Finder")
        mount("retry", password: "  süper secret  ")
        try await eventually("retry to mount") { self.session.phase == .mounted }
        let path = directory.appendingPathComponent("mounted volume", isDirectory: true)
        try check(Array(opened.dropFirst(before)) == [path], "Finder should open once on a successful retry")
        try check(session.message == nil && !session.credentialError, "Retry kept a stale error")
        try check(session.volume?.readOnly == true, "Older worker reported writable access")
        session.showInFinder()
        try check(Array(opened.dropFirst(before)) == [path, path], "Explicit Finder open did not reopen the mounted folder")
        session.unmount()
        try await eventually("retry volume to eject") { self.session.phase == .idle }
        try check(opened.count == before + 2 && session.volume == nil, "Duplicate readiness reopened Finder")
    }

    func liveBackupRecovery() async throws {
        let helper = try packagedWorker()
        preferences.openFinderAfterMount = false
        let fixtures = URL(fileURLWithPath: "tests/fixtures", isDirectory: true)
        try await liveHiddenProtection()
        for protectHidden in [false, true] {
            let name = protectHidden ? "outer-hidden.hc" : "test.sha512.hc"
            let source = directory.appendingPathComponent(name)
            let damagedOffset = protectHidden ? 65_536 : 0
            let damagedRange = damagedOffset..<(damagedOffset + 512)
            let original = protectHidden ? directory.appendingPathComponent("protected.hc") : fixtures.appendingPathComponent(name)
            var ciphertext = try Data(contentsOf: original)
            if !protectHidden {
                try ciphertext.write(to: source)
                session.mount(helper: helper, path: source.path, password: "test", pim: "", backup: false, prf: "sha512",
                              keyfiles: [], cachePassword: true)
                try await eventually("mount to seed cache", timeout: .seconds(60)) {
                    self.session.phase == .idle || self.session.phase == .mounted
                }
                if session.phase == .mounted { session.unmount() }
                try await eventually("eject cache fixture", timeout: .seconds(30)) { self.session.phase == .idle }
                try check(preferences.hasCachedPasswords, "Recovery test could not seed the password cache.")
            }
            ciphertext.replaceSubrange(damagedRange, with: Data(repeating: 0, count: damagedRange.count))
            try ciphertext.write(to: source)
            if !protectHidden {
                for _ in 1...2 {
                    session.mount(helper: helper, path: source.path, password: "", pim: "", backup: false, prf: "sha512",
                                  keyfiles: [], recoverBackupHeader: true)
                    try await eventually("cache-only miss", timeout: .seconds(60)) {
                        self.session.phase == .idle || self.session.phase == .mounted
                    }
                    if session.phase == .mounted {
                        session.unmount()
                        try await eventually("eject unexpected cache-only mount", timeout: .seconds(30)) { self.session.phase == .idle }
                        throw Failure("A cache-only attempt opened the damaged container.")
                    }
                    try check(session.credentialError, "The cache-only attempt did not report an unlock error.")
                }
            }
            let hidden = protectHidden
                ? HiddenProtection(password: "crabcrypt-hidden-test-password", pim: "2", prf: "sha256") : nil
            for attempt in 1...3 {
                session.mount(helper: helper, path: source.path, password: protectHidden ? "crabcrypt-outer-test-password" : "test",
                              pim: protectHidden ? "1" : "", backup: false, prf: "sha512", keyfiles: [],
                              readWrite: protectHidden, hiddenProtection: hidden, recoverBackupHeader: true)
                try await eventually("automatic backup attempt \(attempt) for \(name)", timeout: .seconds(60)) {
                    self.session.phase == .idle || self.session.phase == .mounted
                }
                if let info = session.volume {
                    let result = Result {
                        try check(attempt == 3 && info.recoveredBackupHeader, "Backup recovery ran at the wrong attempt.")
                        try check(info.hiddenProtected == protectHidden, "Backup recovery changed hidden-volume protection.")
                        let filename = protectHidden ? "OUTER.TXT" : "Dummy.txt"
                        let path = URL(fileURLWithPath: info.mountPoint).appendingPathComponent(filename)
                        let data = try Data(contentsOf: path)
                        let expected = protectHidden ? "Protected outer volume" : "Dummy"
                        try check(data == Data(expected.utf8), "Recovery did not open the original data.")
                        if protectHidden { try rejectHiddenFixtureWrite(on: info) }
                    }
                    session.unmount()
                    try await eventually("backup recovery eject", timeout: .seconds(30)) { self.session.phase == .idle }
                    try result.get()
                    if protectHidden {
                        try check(session.ejectWarning?.contains(source.path) == true, "Recovered protection did not warn after a blocked write.")
                    }
                } else {
                    try check(attempt < 3, session.detail ?? session.message ?? "The backup did not mount.")
                    try check(protectHidden ? session.message?.contains("protect the hidden volume") == true : session.credentialError,
                              "The primary failure had the wrong credential category.")
                }
            }
            let after = try Data(contentsOf: source)
            try check(after[damagedRange] == ciphertext[damagedRange], "Recovery rewrote the damaged header.")
            if !protectHidden { try check(after == ciphertext, "Read-only recovery changed the container.") }
        }
        print("Recovered volumes through embedded backup headers after repeated unlock failures.")
    }

    func defaultMountCredentials(defaults: UserDefaults, live: Bool) async throws {
        let config = MountCredentialDefaults(defaults: defaults)
        try check(config.activeKeyfiles.isEmpty && config.prf.isEmpty, "A fresh profile should auto-detect with no keyfiles")
        let fixture = URL(fileURLWithPath: "tests/fixtures").standardizedFileURL
        let local = KeyfileReference.local(fixture.appendingPathComponent("example.key"))
        let slot = TokenSlot(id: 1, label: "Disposable token", loginRequired: true,
                             protectedAuthenticationPath: false, serial: "test-serial")
        let token = KeyfileReference.token(TokenKeyfileSelection(
            module: directory.appendingPathComponent("provider.dylib"), slot: slot, uri: "token://slot/1/file/test"
        ))
        config.prf = "sha512"
        config.keyfiles = [local, token]
        let disabled = MountCredentialDefaults(defaults: defaults)
        try check(disabled.keyfiles == [local, token] && disabled.activeKeyfiles.isEmpty,
                  "Saving a default list enabled it or lost a token reference")
        config.useKeyfiles = true
        let enabled = MountCredentialDefaults(defaults: defaults)
        try check(enabled.activeKeyfiles == [local, token] && enabled.prf == "sha512",
                  "Enabled defaults weren’t restored")
        try check(enabled.hiddenProtection.prf == enabled.prf &&
                  enabled.hiddenProtection.keyfiles == enabled.activeKeyfiles && enabled.hiddenProtection.password.isEmpty,
                  "The protection fields did not inherit default keyfile references and the key derivation method")
        config.keyfiles = [local]
        guard live else { return }

        let restored = MountCredentialDefaults(defaults: defaults)
        let copy = directory.appendingPathComponent("defaults.hc")
        try FileManager.default.copyItem(at: fixture.appendingPathComponent("keyfile.hc"), to: copy)
        let helper = try packagedWorker()
        let marker = "SAVED.TXT"
        let expected = Data("Mounted with saved default credentials".utf8)
        for writable in [true, false] {
            session.mount(helper: helper, path: copy.path, password: "", pim: "1",
                          backup: !writable, prf: restored.prf, keyfiles: restored.activeKeyfiles, readWrite: writable)
            try await eventually("mount with saved keyfiles", timeout: .seconds(60)) {
                self.session.phase == .mounted || self.session.phase == .idle
            }
            guard let volume = session.volume else { throw Failure(session.detail ?? "Saved keyfiles did not unlock the fixture") }
            let url = URL(fileURLWithPath: volume.mountPoint).appendingPathComponent(marker)
            let result = Result {
                if writable { try expected.write(to: url) }
                let actual = try Data(contentsOf: url)
                try check(actual == expected, "Mounted with saved default credentials but the contents differed")
            }
            session.unmount()
            try await eventually("eject defaults test volume", timeout: .seconds(30)) { self.session.phase == .idle }
            try result.get()
        }
    }

    func mountPreferences(defaults: UserDefaults) async throws {
        try check(!preferences.openFinderAfterMount && preferences.initialReadWrite(favoriteReadOnly: nil),
                  "A fresh profile should mount writable volumes without automatically opening Finder")
        try check(preferences.preserveContainerTimestamps, "Container timestamps should be preserved by default")
        try check(preferences.useHardwareAcceleration, "Hardware AES should be enabled by default")
        try check(!preferences.initialReadWrite(favoriteReadOnly: true), "The default overrode a read-only favorite")
        try check(preferences.initialReadWrite(favoriteReadOnly: false), "A normal favorite lost the writable default")
        preferences.readWriteByDefault = false
        preferences.preserveContainerTimestamps = false
        preferences.useHardwareAcceleration = false
        defer {
            preferences.readWriteByDefault = true
            preferences.openFinderAfterMount = false
            preferences.preserveContainerTimestamps = true
            preferences.useHardwareAcceleration = true
        }
        let saved = MountPreferences(defaults: defaults)
        try check(!saved.useHardwareAcceleration, "The hardware AES preference did not persist")
        try check(!saved.preserveContainerTimestamps, "The container timestamp preference did not persist")
        try check(!saved.openFinderAfterMount && !saved.initialReadWrite(favoriteReadOnly: nil),
                  "Mount preferences did not persist")
        try check(!saved.initialReadWrite(favoriteReadOnly: false) && !saved.initialReadWrite(favoriteReadOnly: true),
                  "A favorite weakened the user's requested read-only access")

        let before = opened.count
        mount("update-timestamps", readWrite: true)
        try await eventually("mount without Finder") { self.session.phase == .mounted }
        try check(session.volume?.readOnly == false && opened.count == before,
                  "Automatic Finder or the default access overrode the mount options")
        session.showInFinder()
        try check(opened.count == before + 1, "Explicit Open in Finder ignored the request")
        preferences.openFinderAfterMount = true
        try check(MountPreferences(defaults: defaults).openFinderAfterMount,
                  "The saved Finder opt-in was lost when reopening preferences")
        preferences.preserveContainerTimestamps = true
        preferences.useHardwareAcceleration = true
        session.unmount()
        try await eventually("preferences test eject") { self.session.phase == .idle }
        mount("writable-file", readWrite: true)
        try await eventually("mount with Finder enabled") { self.session.phase == .mounted }
        try check(opened.count == before + 2, "Enabling Finder did not apply to the next mount")
        session.unmount()
        try await eventually("preferences test second eject") { self.session.phase == .idle }
        preferences.openFinderAfterMount = false
        try check(!MountPreferences(defaults: defaults).openFinderAfterMount,
                  "The saved Finder opt-out was lost when reopening preferences")
        var requestedFinder = false
        session.mount(helper: helper, path: directory.appendingPathComponent("writable-file").path,
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [], readWrite: true,
                      exploreAfterMount: { requestedFinder }, onMounted: { requestedFinder = false })
        requestedFinder = true
        try await eventually("mount with an explicit Finder request") { self.session.phase == .mounted }
        try check(opened.count == before + 3 && !preferences.openFinderAfterMount,
                  "The explicit request did not open Finder once with the saved preference off")
        session.unmount()
        try await eventually("eject the explicit Finder test volume") { self.session.phase == .idle }

        let source = directory.appendingPathComponent("explicit-timestamps")
        let folder = directory.appendingPathComponent("custom mount folder")
        session.mount(helper: helper, path: source.path, password: "test", pim: "",
                      backup: false, prf: nil, keyfiles: [], readWrite: true, mountPoint: folder,
                      mountFolderPolicy: .restricted, updateTimestamps: true)
        try await eventually("mount with the timestamp option") { self.session.phase == .mounted }
        try check(session.requestedFolder == folder, "The session lost its explicitly requested mount folder")
        try check(preferences.preserveContainerTimestamps, "The mount option changed the saved timestamp preference")
        try check(opened.count == before + 3, "The Finder request carried into the next mount")
        session.unmount()
        try await eventually("eject the timestamp option volume") { self.session.phase == .idle }

        preferences.preserveContainerTimestamps = false
        preferences.useHardwareAcceleration = false
        preferences.openFinderAfterMount = true
        session.mount(helper: helper, path: directory.appendingPathComponent("profile-timestamps").path,
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [],
                      profileOptions: MountProfileOptions(updateTimestamps: false, useHardwareAcceleration: true))
        try await eventually("mount with the profile timestamp option") { self.session.phase == .mounted }
        try check(opened.count == before + 3, "The app's Finder preference overrode the profile")
        try check(!preferences.preserveContainerTimestamps && !preferences.useHardwareAcceleration && preferences.openFinderAfterMount,
                  "The mount profile modified app preferences")
        session.unmount()
        try await eventually("eject the profile mount") { self.session.phase == .idle }
    }

    func mountAccess() async throws {
        for (mode, write, id) in [("writable-disk", true, UInt64(814)), ("writable-file", true, nil),
                                  ("read-only", false, UInt64(814))] {
            mount(mode, readWrite: write, deviceID: id)
            try await eventually(mode) { self.session.phase == .mounted }
            try check(session.volume?.readOnly == !write, "Incorrect mounted access for " + mode)
            session.unmount()
            try await eventually(mode + " eject") { self.session.phase == .idle }
        }
        mount("read-only-filesystem", readWrite: true)
        try await eventually("read-only filesystem mount") { self.session.phase == .mounted }
        guard let optical = session.volume else { throw Failure("Missing read-only filesystem mount") }
        try check(!optical.readOnly && optical.filesystemID == 42 && optical.filesystemReadOnly == true
                  && !optical.allowsFilesystemWrites,
                  "The session confused the filesystem’s read-only access with the virtual disk’s access")
        await session.addFiles([directory.appendingPathComponent("marker.txt")], to: optical)
        try check(session.importReport?.failure?.contains("available for writing") == true,
                  "The session tried to import files onto a read-only filesystem")
        session.unmount()
        try await eventually("read-only filesystem eject") { self.session.phase == .idle }

        mount("permission", readWrite: true)
        try await eventually("write permission failure") { self.session.phase == .idle }
        try check(session.message?.contains("Read Only") == true, "Missing read-only recovery after a write denial")

        let folder = directory.appendingPathComponent("my mount folder")
        session.mount(helper: helper, path: directory.appendingPathComponent("favorite").path,
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [],
                      slot: 5, mountPoint: folder)
        try await eventually("favorite options to mount") { self.session.phase == .mounted }
        try check(session.volume?.slot == 5 && session.volume?.mountPoint == folder.path,
                  "The mounted session did not retain the worker’s slot and folder")
        session.unmount()
        try await eventually("favorite to eject") { self.session.phase == .idle }

        session.mount(helper: helper, path: directory.appendingPathComponent("system-favorite").path,
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [], deviceID: 814,
                      slot: 9, mountPoint: folder, noFilesystem: true, systemScope: true)
        try await eventually("system favorite to mount") { self.session.phase == .mounted }
        try check(session.volume?.mountPoint.isEmpty == true && session.requestedFolder == nil
                  && session.requestedSystemScope, "Lost the raw attachment or system-scope flags")
        session.unmount()
        try await eventually("system favorite to eject") { self.session.phase == .idle }
    }

    func writeProtectedHost() async throws {
        mount("source-busy", readWrite: true)
        try await eventually("source lock rejection") { self.session.phase == .idle }
        try check(session.volume == nil && session.message?.contains("encrypted source") == true,
                  "A locked source showed eject guidance for a mount that never opened")
        mount("read-only-fallback", readWrite: true)
        try await eventually("read-only fallback") { self.session.phase == .mounted }
        try check(session.volume?.readOnly == true && session.volume?.readOnlyFallback == true,
                  "The mounted volume did not report its effective read-only host access")
        session.unmount()
        try await eventually("ejected write-protected host") { self.session.phase == .idle }
    }

    func hiddenProtection() async throws {
        let outer = " outer\nclé\r\n"
        let inner = " hid\n秘\r\n"
        let options = HiddenProtection(password: inner, pim: "23", prf: "sha256",
                                       keyfiles: [.local(directory.appendingPathComponent("hidden key"))])
        let empty = try HiddenProtection(keyfiles: options.keyfiles).credentialFrame(outerPassword: "", outerPIM: "")
        try check(empty == Data(repeating: 0, count: 12), "Keyfile-only credentials lost their framing")
        for name in ["hidden-credentials", "protected-outer"] {
            let source = directory.appendingPathComponent(name)
            session.mount(helper: helper, path: source.path, password: outer, pim: "19", backup: true,
                          prf: "sha512", keyfiles: [.local(directory.appendingPathComponent("outer key"))],
                          readWrite: true, hiddenProtection: options)
            if name == "hidden-credentials" {
                try await eventually(name) { self.session.phase == .idle }
                try check(session.volume == nil && session.message?.contains("hidden volume") == true,
                          "Incorrect hidden credentials had no specific recovery")
            } else {
                try await eventually(name) { self.session.phase == .mounted && self.session.hiddenProtectionTriggered }
                try check(session.volume?.hiddenProtected == true, "Missing active hidden protection")
                session.showInFinder()
                try check(session.hiddenProtectionTriggered, "Showing Finder cleared the write latch")
                session.unmount()
                try await eventually("protected eject") { self.session.phase == .idle }
                try check(session.ejectWarning?.contains(source.path) == true && session.message == nil,
                          "Successful eject lost the source or reported a failure")
            }
        }
        for mode in ["protected-final", "protected-final-error", "writable-file"] {
            mount(mode, readWrite: true)
            try await eventually("new outer volume") { self.session.phase == .mounted }
            try check(session.ejectWarning == nil && !session.hiddenProtectionTriggered, "Old mount warning leaked into a new mount")
            session.unmount()
            try await eventually("final protection status") { self.session.phase == .idle }
            try check((session.ejectWarning != nil) == (mode != "writable-file"), "Incorrect final protection warning")
            try check(session.terminalEjectError == (mode == "protected-final-error"), "A warning masked the flush result")
            session.dismissEjectWarning()
            try check(session.ejectWarning == nil, "Dismissed mount warning remained visible")
        }
    }

    func importLifecycle() async throws {
        let input = directory.appendingPathComponent("selection.txt")
        mount("writable-file", readWrite: true)
        try await eventually("mount before import") { self.session.phase == .mounted }
        guard let first = session.volume else { throw Failure("Missing import test mount") }
        await session.addFiles([input], to: first)
        try check(session.importReport?.failure != nil, "Missing failed import result")
        session.unmount()
        try await eventually("eject before picker returns") { self.session.phase == .idle }
        try check(session.importReport == nil, "An ejected volume retained its previous import")
        await session.addFiles([input], to: first)
        try check(session.importReport?.failure?.contains(input.lastPathComponent) == true,
                  "Files selected after eject were silently discarded")
        session.clearImport()
        await session.addFiles([input], to: first)
        try check(session.importReport == nil, "A discarded picker restored filenames after changing source")

        let before = opened.count
        session.mount(helper: helper, path: directory.appendingPathComponent("raw-block").path,
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [],
                      readWrite: true, noFilesystem: true)
        try await eventually("raw virtual device") { self.session.phase == .mounted }
        try check(session.volume?.device == "/dev/test-raw" && session.volume?.mountPoint == "", "Lost raw virtual device")
        session.showInFinder()
        try check(opened.count == before, "A raw device with no mounted folder opened Finder")
        await session.addFiles([input], to: first)
        try check(session.importReport == nil, "A previous mount sent import results to a replacement volume")
        session.unmount()
        try await eventually("raw device to eject") { self.session.phase == .idle }
    }

    func finalFlushFailure() async throws {
        for quitting in [false, true] {
            mount("ejected_with_error", readWrite: true)
            try await eventually("mount before final flush error") { self.session.phase == .mounted }
            var quit: Bool?
            if quitting { session.quitAfterUnmount { quit = $0 } } else { session.unmount() }
            try await eventually("detached with error") { self.session.phase == .idle }
            try check(session.volume == nil && session.detail == "test final flush diagnostic"
                      && session.message?.contains("Some recent changes may not have been saved.") == true,
                      "Detached volume or its write failure diagnostic was lost")
            if quitting { try check(quit == false, "The app quit without showing the final flush error") }
        }
    }

    func verifySourceDisconnection() async throws {
        mount("read-only-source-disconnected", readWrite: true)
        try await eventually("disconnected read-only volume") { self.session.phase == .idle }
        try check(session.volume == nil && session.message?.contains("drive disconnected") == true
                  && session.message?.contains("changes") == false
                  && session.detail?.contains("no longer accessible from its host filesystem") == true,
                  "A read-only fallback should explain the disconnect without warning about lost writes.")

        mount("busy-source-disconnected", readWrite: true)
        try await eventually("busy disconnected volume") { self.session.sourceDisconnected && self.session.phase == .mounted }
        try check(!session.volumeAvailable && session.message?.contains("Close any open files") == true,
                  "A disconnected drive was still usable while waiting for a client to close.")
        let before = opened.count
        session.showInFinder()
        try check(opened.count == before, "Finder opened a disconnected volume.")
        session.unmount()
        try await eventually("disconnected writable volume") { self.session.phase == .idle }
        try check(!session.sourceDisconnected && session.volume == nil
                  && session.message?.contains("Reconnect") == true
                  && session.terminalEjectFailure?.report.contains("changes may not have been saved") == true,
                  "Missing recovery instructions or write warning after drive disconnection.")
    }

    func failures() async throws {
        let cases = [
            ("disk_authorization", "Mac administrator"),
            ("disk_restricted", "removable storage"),
            ("permission", "read access"), ("not_found", "missing"), ("volume", "header"),
            ("filesystem", "filesystem"), ("other", "operation"),
            ("unexpected", "unexpectedly"),
        ]
        let before = opened.count
        for (scenario, word) in cases {
            mount(scenario)
            try await eventually(scenario) { self.session.phase == .idle }
            try check(session.message?.contains(word) == true && session.detail?.contains("test") == true,
                      "Missing recovery guidance or original diagnostic for " + scenario)
            try check(!session.credentialError && session.volume == nil, "Invalid error state for " + scenario)
        }
        mount("input")
        try await eventually("invalid input") { self.session.phase == .idle }
        try check(session.message?.contains("128 bytes") == true && session.detail == nil,
                  "Input error hid the actionable diagnostic")
        session.mount(helper: directory.appendingPathComponent("missing-helper"), path: "source",
                      password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        try check(session.phase == .idle && session.message?.contains("start") == true && session.detail != nil,
                  "Missing helper did not leave a recoverable idle state")
        try check(opened.count == before, "Failed mounts opened Finder")
    }

    func createDisk() async throws {
        let creation = DiskCreationSession()
        func disk(_ name: String) -> ExternalDiskChoice {
            .init(id: 81, name: name, detail: "Test partition", deviceURL: directory.appendingPathComponent(name), isPartition: true)
        }
        let password = "  sécret\n"
        try check(CreateDiskView.passwordProblem(password, password) == nil, "Valid volume password was rejected")
        try check(CreateDiskView.passwordProblem("é", "e\u{301}") != nil, "Confirmation accepted different password bytes")
        let tooLong = String(repeating: "é", count: 65)
        try check(CreateDiskView.passwordProblem(tooLong, tooLong) != nil, "UTF-8 password size was ignored")

        let target = disk("new-volume")
        creation.select(.disk(target))
        creation.create(helper: helper, password: password, currentID: { _ in 82 })
        try check(creation.phase == .failed && creation.failure?.contains("disconnected or changed") == true,
                  "A replaced target reached the creation worker")
        creation.create(helper: helper, password: password, currentID: { _ in 81 })
        try await eventually("creation progress") { creation.progress?.fraction == 0.5 || creation.phase != .creating }
        try check(creation.progress?.fraction == 0.5 && creation.progress?.stage == .writingData && creation.phase == .creating,
                  "Lost progress or worker credentials")
        creation.select(.disk(disk("failed-create")))
        try check(creation.target == .disk(target) && creation.phase == .creating, "Target changed during erase")
        try Data().write(to: target.deviceURL.appendingPathExtension("finish"))
        try await eventually("created volume") { creation.phase != .creating }
        try check(creation.phase == .created && creation.failure == nil, "Creation did not finish")

        for (name, diagnostic) in [("failed-create", "busy"), ("unconfirmed-create", "confirm")] {
            creation.select(.disk(disk(name)))
            creation.create(helper: helper, password: password, currentID: { _ in 81 })
            try await eventually(name) { creation.phase != .creating }
            try check(creation.phase == .failed && creation.failure?.contains(diagnostic) == true,
                      "Creation failure was lost for " + name)
        }
    }

    func createContainer() async throws {
        let creation = DiskCreationSession()
        let container = directory.appendingPathComponent("new container.hc")
        try check(creation.destinationStep == nil, "A new volume window started in the creation wizard.")
        creation.chooseContainerDestination()
        try check(creation.destinationStep == .container, "Direct file creation did not choose a destination.")
        let directPath = directory.appendingPathComponent("Direct café.hc").path
        let directDraft = CreationDraft(options: CreationOptions(filesystem: "exfat", volumeName: "Research Disk"),
                                        sizeText: "2", sizeUnit: .gib)
        creation.containerPath = directPath
        creation.select(try .container(atPath: creation.containerPath))
        creation.returnToDestinationPicker(keeping: directDraft)
        try check(creation.destinationStep == .container && creation.target == nil
                  && creation.containerPath.utf8.elementsEqual(directPath.utf8),
                  "Back from direct creation lost the selected destination.")
        let edited = directory.appendingPathComponent("Edited café.hc")
        creation.containerPath = edited.path
        creation.select(try .container(atPath: creation.containerPath))
        try check(creation.containerDraft.options.volumeName == "Research Disk"
                  && creation.containerDraft.options.filesystem == "exfat"
                  && creation.containerDraft.sizeUnit == .gib && creation.containerDraft.sizeText == "2",
                  "Editing the destination reset the name, filesystem, or size.")
        creation.returnToDestinationPicker(keeping: directDraft)
        creation.cancelContainerDestination()
        try check(creation.destinationStep == nil && creation.containerPath.isEmpty
                  && creation.containerDraft.options.volumeName.isEmpty && creation.containerDraft.sizeText.isEmpty,
                  "Cancelling direct file creation kept the destination or form settings.")
        creation.startVolumeWizard()
        try check(creation.destinationStep == .chooseKind && creation.target == nil, "The wizard selected a destination on launch.")
        creation.chooseContainerDestination()
        try check(creation.destinationStep == .container, "The wizard lost its container route.")
        creation.cancelContainerDestination()
        try check(creation.destinationStep == .chooseKind, "Cancelling the destination did not return to the wizard.")
        creation.chooseContainerDestination()
        let options = CreationOptions(cipher: "AES-Twofish-Serpent", prf: "argon2id", pim: "17",
                                      keyfiles: ["key one", "key two"].map { .local(directory.appendingPathComponent($0)) },
                                      filesystem: "fat", volumeName: "Case File", clusterSize: 4096, quick: true)
        let automatic = CreationOptions(filesystem: "auto")
        try check(automatic.resolvedFilesystem(size: 3 << 40) == "hfs+" &&
                  automatic.resolvedFilesystem(size: 1 << 40) == "fat", "Incorrect automatic filesystem")
        var largeFiles = automatic
        largeFiles.largeFiles = true
        try check(largeFiles.resolvedFilesystem(size: 8 << 30) == "hfs+" &&
                  largeFiles.resolvedFilesystem(size: 1 << 30) == "fat", "Large-file preference used wrong filesystem")
        try check(options.clusterPowers == 9...16, "Incorrect FAT cluster choices for macOS virtual disk geometry")
        let size = CreationDraft.SizeUnit.mib.bytes("32")
        try check(size == 33_554_432 && CreationDraft.SizeUnit.gib.bytes(String(UInt64.max)) == nil,
                  "Incorrect file size or unchecked overflow")
        try check(CreationDraft.SizeUnit.kib.bytes("1280") == 1_310_720, "Minimum container size is unreachable")
        try check(CreationDraft.SizeUnit.tib.bytes("1024") == CreationTarget.maximumContainerBytes,
                  "TiB selection does not reach the supported container size limit")
        let destination = try CreationTarget.container(atPath: container.path)
        try check(destination == .file(container), "Typed container path did not preserve the filename")
        let unicodePath = directory.path + "/caf\u{00E9}.hc"
        let unicodeDestination = try CreationTarget.container(atPath: unicodePath)
        try check(unicodeDestination.url.path.utf8.elementsEqual(unicodePath.utf8),
                  "Typed container path normalized the filename’s Unicode bytes")
        for invalid in ["relative.hc", directory.path + "/", container.path + "\0"] {
            do {
                _ = try CreationTarget.container(atPath: invalid)
                throw Failure("Accepted an invalid destination")
            } catch let error as LocalizedError {
                try check(error.errorDescription == "Enter the full path, including the container filename.",
                          "Invalid destination did not explain how to enter the full path")
            }
        }
        creation.select(destination)
        try check(creation.destinationStep == nil && creation.target == destination,
                  "Selecting a destination did not advance to the container form.")
        let wizardDraft = CreationDraft(options: options, sizeText: "32")
        creation.returnToDestinationPicker(keeping: wizardDraft)
        try check(creation.destinationStep == .container && creation.target == nil && creation.openedFromWizard
                  && creation.containerPath == container.path, "Back from the wizard form lost its selected destination.")
        try check(creation.containerDraft.options.pim == options.pim && creation.containerDraft.options.keyfiles == options.keyfiles,
                  "Back from the wizard form lost the PIM or keyfiles.")
        creation.cancelContainerDestination()
        try check(creation.destinationStep == .chooseKind && creation.containerPath.isEmpty
                  && creation.containerDraft.options.keyfiles.isEmpty && creation.containerDraft.options.pim.isEmpty,
                  "Cancelling after Back kept the destination or credentials.")
        creation.select(destination)
        creation.returnToDestinationPicker(keeping: wizardDraft)
        creation.select(try .container(atPath: creation.containerPath))
        let restored = creation.containerDraft
        creation.create(helper: helper, password: "", options: restored.options,
                        size: restored.sizeUnit.bytes(restored.sizeText))
        try await eventually("new container file") { creation.phase != .creating }
        try check(creation.phase == .created, "File creation did not send the requested options and credentials")

        let original = Data("existing file".utf8)
        try original.write(to: container)
        let replacement = try CreationTarget.container(atPath: container.path)
        try check(replacement.erasesExistingData, "The existing file did not produce a replacement target.")
        creation.select(replacement)
        creation.returnToDestinationPicker(keeping: wizardDraft)
        try check(creation.destinationStep == .container && creation.containerPath == container.path
                  && creation.target == nil && creation.containerDraft.options.volumeName == options.volumeName,
                  "Back from the replacement form lost the original path or volume name.")
        creation.select(destination)
        creation.create(helper: helper, password: "test", size: size)
        try check(creation.phase == .failed && creation.failure?.contains("already exists") == true,
                  "Existing container reached the worker")
        let after = try Data(contentsOf: container)
        try check(after == original, "Existing container changed")
    }

    func chooseContainerDestination() async throws {
        let application = NSApplication.shared
        application.setActivationPolicy(.prohibited)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 280, height: 100),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        weak var owner: NSWindow?
        let content = NSHostingView(rootView: ContainerBrowseButton { owner = $0 })
        window.contentView = content
        content.layoutSubtreeIfNeeded()
        try await eventually("the offscreen Browse button") { self.findBrowseButton(in: content) != nil }
        findBrowseButton(in: content)?.performClick(nil)
        try check(owner === window && !application.isActive && !window.isVisible && !window.isKeyWindow,
                  "Browse did not use its own inactive window.")

        let selected = directory.appendingPathComponent("Chosen café.hc")
        try check(try ContainerDestinationView.pathFromPanel(.cancel, selectedURL: selected) == nil,
                  "Cancel applied the panel's selection.")
        let path = try ContainerDestinationView.pathFromPanel(.OK, selectedURL: selected)
        try check(try path.map { try CreationTarget.container(atPath: $0) } == .file(selected),
                  "Choose did not produce the panel's container destination.")
        do {
            _ = try ContainerDestinationView.pathFromPanel(.OK, selectedURL: nil)
            throw Failure("Browse accepted a missing selection.")
        } catch is LocalizedError {}
        try check(!window.isVisible && !application.isActive, "The Browse test showed a window.")
    }

    private func findBrowseButton(in view: NSView) -> NSButton? {
        if let button = view as? NSButton, button.title == "Browse…" { return button }
        return view.subviews.lazy.compactMap { self.findBrowseButton(in: $0) }.first
    }

    func verifyKeyfileDropAvailability() async throws {
        let application = NSApplication.shared
        application.setActivationPolicy(.prohibited)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 280, height: 100),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let label = { (acceptsDrop: Bool, formDisabled: Bool) in
            Text("Keyfiles").keyfileDropDestination(for: .constant([]), isEnabled: acceptsDrop)
                .disabled(formDisabled)
        }
        let content = NSHostingView(rootView: label(true, false))
        window.contentView = content
        content.layoutSubtreeIfNeeded()
        try await eventually("an enabled keyfile destination") { self.hasDropTarget(in: content) }
        content.rootView = label(true, true)
        try await eventually("keyfile destination removal from a disabled form") { !self.hasDropTarget(in: content) }
        content.rootView = label(true, false)
        try await eventually("keyfile destination restoration") { self.hasDropTarget(in: content) }
        content.rootView = label(false, false)
        try await eventually("removal of an explicitly disabled keyfile destination") { !self.hasDropTarget(in: content) }
        try check(!window.isVisible && !window.isKeyWindow && !application.isActive,
                  "The keyfile drop test presented a window.")
    }

    private func hasDropTarget(in view: NSView) -> Bool {
        !view.registeredDraggedTypes.isEmpty || view.subviews.contains { self.hasDropTarget(in: $0) }
    }

    func creationCancellation() async throws {
        let creation = DiskCreationSession()
        let recoveryPath = directory.appendingPathComponent("unfinished container").path
        let cleanupError = "Couldn’t remove \(recoveryPath). Permission denied."
        let scenarios: [(String, CreationProgress.Stage, DiskCreationSession.Phase)] = [
            ("file", .writingHeaders, .cancelled(diskChanged: false)),
            ("cleanup-error", .writingData, .cancelled(diskChanged: false, cleanupError: cleanupError)),
            ("both-errors", .writingData, .cancelled(diskChanged: false, cleanupError: cleanupError)),
            ("early", .preparing, .cancelled(diskChanged: false)),
            ("pristine", .preparing, .cancelled(diskChanged: false)),
            ("flush-error", .writingData, .cancelled(diskChanged: true)),
            ("commit", .writingHeaders, .created),
            ("replace-commit", .writingHeaders, .created),
            ("replace-cancel", .writingData, .cancelled(diskChanged: true)),
            ("race", .flushingData, .created),
            ("failure", .writingData, .failed)
        ]
        for (name, stage, expected) in scenarios {
            let url = directory.appendingPathComponent("cancel-create-" + name)
            let disk = ExternalDiskChoice(id: 81, name: name, detail: "Test disk", deviceURL: url, isPartition: false)
            let target: CreationTarget
            if name.hasPrefix("replace-") {
                try Data("existing container".utf8).write(to: url)
                target = try .container(at: url)
            } else {
                target = ["file", "cleanup-error", "both-errors"].contains(name) ? .file(url) : .disk(disk)
            }
            let committing = name == "commit" || name == "replace-commit"
            creation.select(target)
            creation.create(helper: helper, password: "test", size: 1 << 20, currentID: { _ in 81 })
            try await eventually("creation stage for " + name) { creation.progress?.stage == stage }
            try check(creation.canCancel == !committing, "Incorrect cancellation availability for " + name)
            if stage == .preparing {
                try check(creation.progress?.fraction == nil, "Preparing a disk of unknown size reported a percentage")
            }
            creation.cancel()
            if committing {
                try check(creation.phase == .creating, "The final header write was interrupted")
                try Data().write(to: url.appendingPathExtension("finish"))
            } else {
                try check(creation.phase == .cancelling && !creation.canCancel, "Cancellation did not remain pending")
                creation.select(nil)
                try check(creation.target == target, "Cancellation released the destination before helper exit")
            }
            try await eventually("creation result for " + name) { !creation.phase.isWorking }
            try check(creation.phase == expected, "Incorrect creation result for \(name): \(creation.phase)")
            if expected == .failed {
                try check(creation.failure == "Simulated write failure.", "Cancellation hid a write failure")
            }
            if name == "flush-error" || name == "both-errors" {
                try check(creation.failure?.contains("Simulated disk I/O error.") == true, "Cancellation hid a flush failure")
            }
            if name == "cleanup-error" {
                try check(creation.failure == nil, "A cleanup failure was reported as a failed flush")
            }
            if name == "file" {
                try Data().write(to: url.appendingPathExtension("finish"))
                creation.create(helper: helper, password: "test", size: 1 << 20)
                try await eventually("retry after file cancellation") { !creation.phase.isWorking }
                try check(creation.phase == .created, "Couldn’t retry a cancelled file creation")
            }
        }
        let full = CreationProgress(stage: .writingData, written: 1 << 20, total: 4 << 20, elapsed: .seconds(2), quick: false)
        try check(full.bytesPerSecond == 524_288 && full.timeRemaining == .seconds(6), "Incorrect full-format rate or ETA")
        let quick = CreationProgress(stage: .writingData, written: full.written, total: full.total, elapsed: full.elapsed, quick: true)
        try check(quick.bytesPerSecond == nil && quick.timeRemaining == nil, "Quick format reported a transfer rate")
        let flush = CreationProgress(stage: .flushingData, written: full.written, total: full.total, elapsed: full.elapsed, quick: false)
        try check(flush.bytesPerSecond == nil && flush.timeRemaining == nil, "Stale transfer estimate while flushing")
    }

    func cancellation() async throws {
        let before = opened.count
        for scenario in ["cancel-unlock", "cancel-attach", "cancel-busy"] {
            let pipe = Pipe()
            let reply = MountCommandReply(pipe: pipe.fileHandleForWriting)!
            try check(session.acceptMountCommand(reply), "The mount command was rejected before cancellation")
            mount(scenario)
            let pidFile = directory.appendingPathComponent(scenario + ".pid")
            let phase: MountSession.Phase = scenario == "cancel-unlock" ? .unlocking : .attaching
            try await eventually(scenario) {
                self.session.phase == phase && FileManager.default.fileExists(atPath: pidFile.path)
            }
            var quit: Bool?
            if scenario == "cancel-unlock" {
                session.quitAfterUnmount { quit = $0 }
            } else {
                session.unmount()
            }
            try check(session.phase == .cancelling, "Cancel did not enter the cancelling state")
            if scenario == "cancel-attach" {
                session.quitAfterUnmount { quit = $0 }
            }
            if scenario == "cancel-busy" {
                try await eventually("recoverable busy mount") { self.session.phase == .mounted }
                try check(session.volume != nil && session.message?.contains("in use") == true, "Lost busy mount")
                try check(!session.hasMountCommand, "Busy cancellation left the command waiting")
                session.unmount()
            }
            try await eventually("cancelled worker to exit") { self.session.phase == .idle }
            let expected: MountCommandReply.Outcome = scenario == "cancel-busy" ? .cancelFailed : .cancelled
            let response = try pipe.fileHandleForReading.read(upToCount: 2)
            try check(response == Data([3, expected.rawValue]), "The mount command received the wrong cancellation result")
            try check(session.message == nil && session.detail == nil, "Cancellation showed a failure")
            if scenario != "cancel-busy" { try check(quit == true, "Quit did not finish after cancellation") }
        }
        try check(opened.count == before, "A cancelled mount opened Finder")
    }

    func ejectAndQuit() async throws {
        for scenario in ["busy", "eject_failed", "private-eject-failed"] {
            mount(scenario)
            try await eventually("mounted before eject test") { self.session.phase == .mounted }
            var quit: Bool?
            session.quitAfterUnmount { quit = $0 }
            try check(session.phase == .unmounting, "Quit did not start eject")
            try await eventually("recoverable eject error") { quit == false }
            try check(session.phase == .mounted && session.volume != nil, "Eject failure discarded the live mount")
            try check(session.detail == "test eject diagnostic", "Lost eject error details")
            try check(session.publicDiskDetached == (scenario == "private-eject-failed"),
                      "Eject failure reported the wrong attachment state")
            if scenario == "private-eject-failed", let mounted = session.volume {
                let before = opened.count
                session.showInFinder()
                await session.addFiles([directory.appendingPathComponent("source.txt")], to: mounted)
                try check(opened.count == before && session.importReport?.failure?.contains("no longer available for writing") == true,
                          "A detached public filesystem still accepted file actions")
                try check(session.message?.contains("detached") == true, "Missing incomplete eject diagnostic")
            }
            if scenario == "busy" {
                let pidFile = directory.appendingPathComponent(scenario + ".pid")
                let pid = try String(contentsOf: pidFile, encoding: .utf8)
                try check(kill(Int32(pid)!, SIGUSR1) == 0, "Could not simulate Finder eject")
            } else {
                session.quitAfterUnmount { quit = $0 }
                try await eventually("successful quit after retry") { quit == true }
            }
            try await eventually("external or requested eject") { self.session.phase == .idle }
            try check(session.message == nil, "Eject left stale diagnostics")
            try check(!session.publicDiskDetached, "Eject left stale attachment state")
        }

        let scenario = "private-eject-pending"
        mount(scenario)
        try await eventually("mounted before Finder eject") { self.session.phase == .mounted }
        finderAvailable = false
        session.showInFinder()
        try await eventually("old Finder error") { self.session.message?.contains("Finder") == true }
        finderAvailable = true
        let pid = try String(contentsOf: directory.appendingPathComponent(scenario + ".pid"), encoding: .utf8)
        try check(kill(Int32(pid)!, SIGTERM) == 0, "Could not simulate public disk detach")
        try await eventually("public disk detach before private cleanup") {
            self.session.publicDiskDetached && self.session.phase == .unmounting
        }
        try check(session.volume != nil && session.message == nil, "Public detach reported completed or failed cleanup")
        let before = opened.count
        session.showInFinder()
        try check(opened.count == before, "Finder opened the detached volume during cleanup")
        var quit: Bool?
        session.quitAfterUnmount { quit = $0 }
        try check(quit == nil, "Quit completed before private cleanup")
        try check(kill(Int32(pid)!, SIGUSR1) == 0, "Could not finish private cleanup")
        try await eventually("private cleanup complete") { self.session.phase == .idle }
        try check(!session.publicDiskDetached && session.volume == nil && quit == true,
                  "Cleanup left stale attachment state or did not finish quitting")
    }

    func workspaceEject() async throws {
        mount("busy")
        try await eventually("workspace fixture to mount") { self.session.phase == .mounted }
        let mounted = session.volume?.id
        await session.eject { slot, id in
            try check(slot == 5 && id == "busy-fixture", "Workspace eject selected the wrong session")
            try check(self.session.phase == .unmounting, "Workspace did not show eject progress")
            throw WorkerRequestError("Test volume in use")
        }
        try check(session.phase == .mounted && session.volume?.id == mounted && session.detail == "Test volume in use",
                  "Workspace eject discarded a busy session")

        await session.eject { slot, id in
            try check(slot == 5 && id == "busy-fixture", "Workspace cancel selected the wrong session")
            throw CancellationError()
        }
        try check(session.phase == .mounted && session.volume?.id == mounted && session.message == nil,
                  "Cancelling force eject changed the mount or showed an error")

        let pid = try String(contentsOf: directory.appendingPathComponent("busy.pid"), encoding: .utf8)
        await session.eject { slot, id in
            try check(slot == 5 && id == "busy-fixture", "Workspace retry selected the wrong session")
            try check(kill(Int32(pid)!, SIGUSR1) == 0, "Could not simulate successful eject")
        }
        try await eventually("workspace fixture to eject") { self.session.phase == .idle }
        try check(session.message == nil, "Workspace eject kept the previous error")

        mount("workspace-final-error")
        try await eventually("workspace flush fixture to mount") { self.session.phase == .mounted }
        let finalPID = try String(contentsOf: directory.appendingPathComponent("workspace-final-error.pid"), encoding: .utf8)
        await session.eject { slot, id in
            try check(slot == 6 && id == "workspace-final-fixture", "Workspace flush selected the wrong session")
            try check(kill(Int32(finalPID)!, SIGTERM) == 0, "Could not simulate terminal eject with an error")
        }
        try await eventually("workspace terminal failure") { self.session.phase == .idle }
        try check(session.detail == "test workspace final flush" && session.terminalEjectFailure?.dismountReplyDelivered == false,
                  "Workspace terminal failure was not available for closed-window reporting")
    }

    func finderFailure() async throws {
        finderAvailable = false
        mount("finder")
        try await eventually("Finder open failure") { self.session.phase == .mounted }
        try check(session.message?.contains("Finder") == true && session.volume != nil, "Lost mount after Finder refused")
        finderAvailable = true
        session.showInFinder()
        try check(session.message == nil, "Finder retry kept the previous error")
        session.unmount()
        try await eventually("Finder retry volume to eject") { self.session.phase == .idle }

        delayFinder = true
        mount("finder")
        try await eventually("pending Finder open") { self.finderReply != nil }
        let lateReply = finderReply
        session.unmount()
        try await eventually("eject while Finder opens") { self.session.phase == .idle }
        delayFinder = false
        mount("finder")
        try await eventually("second mount") { self.session.phase == .mounted }
        lateReply?(Failure("stale Finder error"))
        try check(session.message == nil, "A late Finder callback replaced the new mount state")
        session.unmount()
        try await eventually("second mount to eject") { self.session.phase == .idle }
    }

    func rejectStaleFinderMount() async throws {
        let mountFolder = directory.appendingPathComponent("mounted volume", isDirectory: true)
        try FileManager.default.createDirectory(at: mountFolder, withIntermediateDirectories: false)
        let before = opened.count
        mount("stale-finder-mount")
        try await eventually("mount with stale filesystem identity") { self.session.phase == .mounted }
        try check(opened.count == before, "Automatic Finder open reached the plain directory beneath an ejected volume")
        session.showInFinder()
        try check(opened.count == before && session.detail?.contains("mount point changed") == true,
                  "Explicit Finder open reached a replaced mount point or failed to explain it")
        session.unmount()
        try await eventually("stale mount worker to exit") { self.session.phase == .idle }
    }

    private func packagedWorker() throws -> URL {
        let app = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
        guard let binary = app?.url(forAuxiliaryExecutable: "crabcrypt") else {
            throw Failure("Build the local app before running the live test.")
        }
        return binary
    }

    func liveDefaultContainer(verifyWrites: Bool = false, verifyWithVeraCrypt: Bool = false) async throws {
        let helper = try packagedWorker()
        let container = directory.appendingPathComponent("Encrypted volume.hc")
        let creation = DiskCreationSession()
        let password = "Disposable container password"
        let size = CreationDraft.SizeUnit.mib.bytes("32")!
        creation.select(try .container(atPath: container.path))
        creation.create(helper: helper, password: password, options: CreationOptions(filesystem: "auto"),
                        size: size, entropy: CreationEntropy(helper: helper))
        try await eventually("default container creation", timeout: .seconds(60)) { !creation.phase.isWorking }
        try check(creation.phase == .created, "Default creation with \(helper.path): \(creation.failure ?? "missing confirmation")")
        let fileSize = try container.resourceValues(forKeys: [.fileSizeKey]).fileSize
        try check(fileSize == Int(size), "The container size differs from the size selected in the form")
        let request = WorkerRequest(arguments: ["inspect", container.path, "--password-stdin"], input: Data(password.utf8))
        let output = try await request.execute(with: helper)
        let info = try JSONSerialization.jsonObject(with: output) as? [String: Any]
        try check(info?["volume_type"] as? String == "normal" && info?["cipher"] as? String == "AES" &&
                  info?["kdf"] as? String == "sha512" && info?["bytes"] as? UInt64 == size - (256 << 10),
                  "Couldn’t reopen the default container with its password and expected geometry")
        print("Created and reopened a 32 MiB default file container with \(helper.path).")
        guard verifyWrites else { return }
        let marker = directory.appendingPathComponent("SAVED.TXT")
        let bytes = Data("Default container import".utf8)
        try bytes.write(to: marker)
        for writable in [true, false] {
            session.mount(helper: helper, path: container.path, password: password, pim: "",
                          backup: !writable, prf: nil, keyfiles: [], readWrite: writable)
            try await eventually("default container mount", timeout: .seconds(60)) {
                self.session.phase == .mounted || self.session.phase == .idle
            }
            guard let volume = session.volume else { throw Failure(session.detail ?? "Default container did not mount") }
            if writable { await session.addFiles([marker], to: volume) }
            let result = Result {
                if writable {
                    try check(!volume.readOnly && session.importReport?.added == [marker.lastPathComponent],
                              session.importReport?.failure ?? "Default container import failed")
                }
                let saved = URL(fileURLWithPath: volume.mountPoint).appendingPathComponent(marker.lastPathComponent)
                let actual = try Data(contentsOf: saved)
                try check(actual == bytes, "Default container marker differs")
            }
            session.unmount()
            try await eventually("default container eject", timeout: .seconds(60)) { self.session.phase == .idle }
            try result.get()
        }
        if verifyWithVeraCrypt {
            try verifyImport(container, credentials: ["--password=" + password, "--keyfiles=", "--hash=sha512", "--pim=0"])
        }
    }

    func liveContainerReplacement() async throws {
        let helper = try packagedWorker()
        let url = directory.appendingPathComponent("replace selected.hc")
        let alias = directory.appendingPathComponent("replace alias.hc")
        let hardLink = directory.appendingPathComponent("replace hard link.hc")
        let moved = directory.appendingPathComponent("previous.hc")
        let original = Data("previous contents".utf8)
        let replacement = Data("replacement at the selected path".utf8)
        try original.write(to: url)
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: url)
        let selected = try CreationTarget.container(atPath: alias.path)
        guard case .replacement(let selectedURL, let identity) = selected, selectedURL == alias else {
            throw Failure("Expected a confirmation target for the selected alias")
        }
        try FileManager.default.moveItem(at: url, to: moved)
        try replacement.write(to: url)
        try FileManager.default.linkItem(at: url, to: hardLink)

        let size = UInt64(4 << 20)
        let password = "Disposable replacement credential"
        let stale = WorkerRequest(arguments: ["create", alias.path, "--size", String(size),
                                             "--password-stdin", "--replace-file-id", identity],
                                  input: Data(password.utf8))
        do {
            _ = try await stale.execute(with: helper)
            throw Failure("The worker accepted a stale replacement identity")
        } catch let error as WorkerRequestError {
            try check(error.localizedDescription.contains("changed"), "Unexpected replacement error")
        }
        let keptOriginal = try Data(contentsOf: moved)
        let keptReplacement = try Data(contentsOf: url)
        try check(keptOriginal == original && keptReplacement == replacement,
                  "A stale replacement changed a destination file")

        let creation = DiskCreationSession()
        let confirmed = try CreationTarget.container(atPath: alias.path)
        creation.select(confirmed)
        creation.create(helper: helper, password: password, options: CreationOptions(filesystem: "auto"), size: size)
        try await eventually("confirmed replacement", timeout: .seconds(60)) { !creation.phase.isWorking }
        try check(creation.phase == .created, creation.failure ?? "The replacement was not created")
        let request = WorkerRequest(arguments: ["inspect", hardLink.path, "--backup", "--password-stdin"],
                                    input: Data(password.utf8))
        let output = try await request.execute(with: helper)
        let info = try JSONSerialization.jsonObject(with: output) as? [String: Any]
        try check(info?["bytes"] as? UInt64 == size - (256 << 10), "Could not open the replacement backup header")
        try check(try CreationTarget.container(atPath: alias.path) == confirmed,
                  "Replacement changed the file selected through the symbolic link")
        try check(try FileManager.default.destinationOfSymbolicLink(atPath: alias.path) == url.path,
                  "Replacement changed the selected symbolic link")
        print("Replaced the confirmed target through its symbolic link and opened the backup through its hard link.")
    }

    func live(verifyWithVeraCrypt: Bool) async throws {
        try await liveDefaultContainer(verifyWrites: true, verifyWithVeraCrypt: verifyWithVeraCrypt)
        let binary = try packagedWorker()
        let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc")
        let copy = directory.appendingPathComponent("writable.hc")
        try FileManager.default.copyItem(at: fixture, to: copy)
        let contents = Data("Imported directly with CrabCrypt.".utf8)
        for writable in [true, false] {
            let before = opened.count
            session.mount(helper: binary, path: copy.path, password: "test", pim: "",
                          backup: false, prf: "sha512", keyfiles: [], readWrite: writable)
            try await eventually("live volume", timeout: .seconds(60)) { self.session.phase == .mounted || self.session.phase == .idle }
            guard let mounted = session.volume else { throw Failure(session.detail ?? "Missing live volume") }
            let folder = URL(fileURLWithPath: mounted.mountPoint, isDirectory: true)
            if writable {
                let input = directory.appendingPathComponent("SAVED.TXT")
                try contents.write(to: input)
                await session.addFiles([input], to: mounted)
            }
            let result = Result {
                try check(opened.count == before + 1 && opened.last == folder, "Finder received the wrong folder")
                try check(mounted.readOnly == !writable, "Reported and requested access differ")
                let existing = try Data(contentsOf: folder.appendingPathComponent("DUMMY.TXT"))
                try check(existing == Data("Dummy".utf8), "The original VeraCrypt file differed")
                let added = folder.appendingPathComponent("SAVED.TXT")
                if writable {
                    try check(session.importReport?.added == ["SAVED.TXT"],
                              session.importReport?.failure ?? "The native Copy Files action did not complete")
                }
                let saved = try Data(contentsOf: added)
                try check(saved == contents, "The saved file did not survive the mount")
            }
            session.unmount()
            try await eventually("live eject", timeout: .seconds(60)) { self.session.phase == .idle }
            try result.get()
        }
        if verifyWithVeraCrypt {
            try verifyImport(copy, credentials: ["--password=test", "--keyfiles=", "--hash=sha512", "--pim=0"])
        }
        let keyfile = directory.appendingPathComponent("creation key")
        try Data("disposable keyfile".utf8).write(to: keyfile)
        for fs in ["exfat", "hfs+", "apfs"] {
            try await liveConfiguredImport(binary, filesystem: fs, keyfile: keyfile, verifyWithVeraCrypt: verifyWithVeraCrypt)
        }
        try await liveHiddenProtection()
        try await liveProtectedEjectWarning()
    }

    private func verifyImport(_ source: URL, credentials: [String]) throws {
        let verify = Process()
        verify.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        verify.arguments = ["python3", "macos/tests/verify_import.py", source.path,
                            directory.appendingPathComponent("SAVED.TXT").path] + credentials
        try verify.run()
        verify.waitUntilExit()
        try check(verify.terminationStatus == 0, "VeraCrypt could not verify the import in " + source.lastPathComponent)
    }

    private func liveConfiguredImport(_ binary: URL, filesystem: String, keyfile: URL, verifyWithVeraCrypt: Bool) async throws {
        let created = directory.appendingPathComponent(filesystem + ".hc")
        let options = CreationOptions(cipher: "AES-Twofish", prf: "sha256", pim: "1", keyfiles: [.local(keyfile)],
                                      filesystem: filesystem, quick: true)
        let password = "test container with configured options"
        let sizeBytes: UInt64 = 64 << 20
        let creation = DiskCreationSession()
        creation.select(.file(created))
        let entropy = CreationEntropy(helper: binary)
        entropy.start()
        entropy.setHash(.streebog)
        entropy.record(x: 12, y: 16, timestamp: 67890)
        try check(entropy.events == 1, "Could not collect entropy for the test volume")
        creation.create(helper: binary, password: password, options: options, size: sizeBytes, entropy: entropy)
        try await eventually(filesystem + " container creation", timeout: .seconds(60)) { creation.phase != .creating }
        try check(creation.phase == .created, creation.failure ?? "Missing creation confirmation")
        let size = try created.resourceValues(forKeys: [.fileSizeKey]).fileSize
        try check(size == Int(sizeBytes), "Packaged worker created the wrong container size")
        session.mount(helper: binary, path: created.path, password: password, pim: options.pim,
                      backup: false, prf: options.prf, keyfiles: options.keyfiles, readWrite: true)
        try await eventually(filesystem + " container mount", timeout: .seconds(60)) {
            self.session.phase == .mounted || self.session.phase == .idle
        }
        guard let volume = session.volume else { throw Failure(session.detail ?? "Configured container did not unlock") }
        let marker = directory.appendingPathComponent("SAVED.TXT")
        await session.addFiles([marker], to: volume)
        let importSucceeded = session.importReport?.added == [marker.lastPathComponent]
        let diagnostic = session.importReport?.failure
        let oversized = directory.appendingPathComponent("oversized.test")
        if filesystem == "exfat" && importSucceeded {
            try Data().write(to: oversized)
            let handle = try FileHandle(forWritingTo: oversized)
            try handle.truncate(atOffset: sizeBytes + (1 << 20))
            try handle.close()
            await session.addFiles([oversized], to: volume)
        }
        let result = Result {
            try check(importSucceeded, filesystem + " import failed: " + (diagnostic ?? "no report"))
            let folder = URL(fileURLWithPath: volume.mountPoint)
            let saved = folder.appendingPathComponent(marker.lastPathComponent)
            try check(Data(contentsOf: saved) == Data(contentsOf: marker), filesystem + " file contents differed")
            if filesystem == "exfat" {
                try check(session.importReport?.failure?.contains(oversized.lastPathComponent) == true,
                          "A full volume reported a successful import")
                let names = try FileManager.default.contentsOfDirectory(atPath: folder.path)
                try check(!names.contains(oversized.lastPathComponent) && !names.contains { $0.hasPrefix(".CrabCrypt-") },
                          "An out-of-space import left an incomplete file")
            }
        }
        session.unmount()
        try await eventually(filesystem + " container eject", timeout: .seconds(60)) { self.session.phase == .idle }
        try result.get()
        if verifyWithVeraCrypt {
            try verifyImport(created, credentials: ["--password=" + password, "--keyfiles=" + keyfile.path,
                                                    "--hash=sha256", "--pim=1"])
        }
    }

    func liveProtectedEjectWarning() async throws {
        @MainActor final class NotificationObservation { var received = false }
        let source = directory.appendingPathComponent("protected warning.hc")
        let fixture = URL(fileURLWithPath: "tests/fixtures/outer-hidden.hc")
        try FileManager.default.copyItem(at: fixture, to: source)
        let hidden = HiddenProtection(password: "crabcrypt-hidden-test-password", pim: "2", prf: "sha256")
        session.mount(helper: try packagedWorker(), path: source.path, password: "crabcrypt-outer-test-password",
                      pim: "1", backup: false, prf: "sha512", keyfiles: [], readWrite: true,
                      hiddenProtection: hidden, noFilesystem: true)
        var failure: Error?
        var mountedSource: String?
        do {
            try await eventually("live protected attachment", timeout: .seconds(60)) {
                self.session.phase == .mounted || self.session.phase == .idle
            }
            guard let mount = session.volume, mount.hiddenProtected, let reportedSource = mount.source else {
                throw Failure("Protected fixture did not attach. \(session.message ?? "") \(session.detail ?? "")")
            }
            mountedSource = reportedSource
            let observation = NotificationObservation()
            var token: Int32 = 0
            let status = notify_register_dispatch(HiddenProtection.notificationName, &token, .main) { _ in
                Task { @MainActor in observation.received = true }
            }
            try check(status == NOTIFY_STATUS_OK, "Could not register for the native hidden protection notification")
            defer { _ = notify_cancel(token) }
            try rejectHiddenFixtureWrite(on: mount)
            try await eventually("live protected write status and notification") {
                self.session.hiddenProtectionTriggered && observation.received
            }
            guard let slot = mount.slot else { throw Failure("No slot for the protected fixture") }
            let request = WorkerRequest(arguments: ["list", "--slot", String(slot)], input: Data())
            let output = try await request.execute(with: try packagedWorker())
            let rows = try JSONSerialization.jsonObject(with: output) as? [[String: Any]]
            try check(rows?.count == 1 && rows?.first?["hidden_protection"] as? String == "triggered"
                      && rows?.first?["source"] as? String == reportedSource,
                      "The protected write was not visible in the lightweight mount list before eject")
        } catch {
            failure = error
        }
        session.unmount()
        try await eventually("protected attachment to eject", timeout: .seconds(60)) { self.session.phase == .idle }
        if let failure { throw failure }
        try check(session.ejectWarning == mountedSource.map(HiddenProtection.warning(source:))
                  && session.message == nil,
                  "Successful native eject did not identify the protected fixture. Warning: \(session.ejectWarning ?? "-"). Error: \(session.message ?? "-") \(session.detail ?? "")")
        try check(FileManager.default.contentsEqual(atPath: source.path, andPath: fixture.path),
                  "A refused write changed the protected container")
        print("Native eject reported the protected source after a real refused write.")
    }

    private func rejectHiddenFixtureWrite(on mount: MountedVolume) throws {
        let info = Process()
        let pipe = Pipe()
        info.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        info.arguments = ["info", "-plist"]
        info.standardOutput = pipe
        try info.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        info.waitUntilExit()
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        let paths = (plist?["images"] as? [[String: Any]])?.compactMap { image -> String? in
            let devices = image["system-entities"] as? [[String: Any]]
            guard devices?.contains(where: { ($0["dev-entry"] as? String) == mount.device }) == true else { return nil }
            return image["image-path"] as? String
        }
        guard info.terminationStatus == 0, let paths, paths.count == 1,
              URL(fileURLWithPath: paths[0]).lastPathComponent == "volume.img" else {
            throw Failure("Couldn't identify the disposable worker's private disk image")
        }
        // Write only to the private image registered for this test attachment, never to a device node.
        let fd = open(paths[0], O_RDWR | O_SYNC | O_NOFOLLOW)
        guard fd >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
        defer { close(fd) }
        try check(fcntl(fd, F_NOCACHE, 1) == 0, "Could not disable caching for the fixture write")
        let block = Data(repeating: 0x58, count: 512)
        let wrote = block.withUnsafeBytes { pwrite(fd, $0.baseAddress, $0.count, 128 * 1024) }
        try check(wrote == -1 && errno == EIO, "The fixture's hidden-range write was not refused")
        let later = block.withUnsafeBytes { pwrite(fd, $0.baseAddress, $0.count, 32 * 1024) }
        try check(later == -1 && errno == EIO, "Outer writes were still allowed after protection triggered")
    }

    func liveHiddenProtection() async throws {
        let helper = try packagedWorker()
        let source = directory.appendingPathComponent("protected.hc")
        let fixture = URL(fileURLWithPath: "tests/fixtures/outer-hidden.hc")
        try FileManager.default.copyItem(at: fixture, to: source)
        let marker = Data("Protected outer volume".utf8)
        enum Step { case wrongPassword, save, reopen }
        for step in [Step.wrongPassword, .save, .reopen] {
            let hidden = HiddenProtection(password: step == .wrongPassword ? "wrong" : "crabcrypt-hidden-test-password",
                                          pim: "2", prf: "sha256")
            session.mount(helper: helper, path: source.path, password: "crabcrypt-outer-test-password",
                          pim: "1", backup: false, prf: "sha512", keyfiles: [],
                          readWrite: true, hiddenProtection: hidden)
            try await eventually("live hidden protection", timeout: .seconds(60)) {
                self.session.phase == .mounted || self.session.phase == .idle
            }
            guard let mount = session.volume else {
                try check(step == .wrongPassword && session.message?.contains("hidden volume") == true,
                          session.detail ?? "The worker could not mount the protected outer volume")
                try check(FileManager.default.contentsEqual(atPath: source.path, andPath: fixture.path),
                          "Invalid hidden credentials changed the container")
                continue
            }
            let result = Result {
                try check(step != .wrongPassword && mount.hiddenProtected && !mount.readOnly, "Outer volume opened without the requested protection")
                let file = URL(fileURLWithPath: mount.mountPoint).appendingPathComponent("OUTER.TXT")
                if step == .save { try marker.write(to: file) }
                let saved = try Data(contentsOf: file)
                try check(saved == marker, "The protected outer file changed")
            }
            session.unmount()
            try await eventually("live protected eject", timeout: .seconds(60)) { self.session.phase == .idle }
            try result.get()
            try check(session.ejectWarning == nil && session.message == nil, "Safe outer access reported an error or protection warning")
        }
        print("Rejected incorrect hidden credentials and reopened the saved outer file.")
    }
}

@main
struct SessionTests {
    @MainActor static func main() async {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            defer { try? FileManager.default.removeItem(at: directory) }
            let suiteName = "local.crabcrypt.tests." + UUID().uuidString
            let defaults = UserDefaults(suiteName: suiteName)!
            defer { defaults.removePersistentDomain(forName: suiteName) }
            let suite = Suite(directory, defaults: defaults)
            if CommandLine.arguments.contains("--live-backup-recovery") {
                try await suite.liveBackupRecovery()
                return
            }
            let liveDefaults = CommandLine.arguments.contains("--live-credential-defaults")
            try await suite.defaultMountCredentials(defaults: defaults, live: liveDefaults || CommandLine.arguments.contains("--live"))
            if liveDefaults { return }
            if CommandLine.arguments.contains("--live-hidden-eject") {
                try await suite.liveHiddenProtection()
                try await suite.liveProtectedEjectWarning()
                return
            }
            let defaultWrite = CommandLine.arguments.contains("--live-default-write")
            if defaultWrite || CommandLine.arguments.contains("--live-default-create") {
                try await suite.liveDefaultContainer(verifyWrites: defaultWrite,
                    verifyWithVeraCrypt: defaultWrite && CommandLine.arguments.contains("--live-veracrypt"))
                try await suite.liveContainerReplacement()
                return
            }
            try await suite.mountPreferences(defaults: defaults)
            suite.preferences.openFinderAfterMount = true
            try await suite.retryAndOpenInFinder()
            try await suite.mountAccess()
            try await suite.writeProtectedHost()
            try await suite.hiddenProtection()
            try await suite.tokenKeyfiles()
            try await suite.importLifecycle()
            try await suite.finalFlushFailure()
            try await suite.verifySourceDisconnection()
            try await suite.failures()
            try await suite.createDisk()
            try await suite.createContainer()
            try await suite.chooseContainerDestination()
            try await suite.verifyKeyfileDropAvailability()
            try await suite.creationCancellation()
            try await suite.cancellation()
            try await suite.ejectAndQuit()
            try await suite.workspaceEject()
            try await suite.finderFailure()
            try await suite.rejectStaleFinderMount()
            let oracle = CommandLine.arguments.contains("--live-veracrypt")
            if oracle || CommandLine.arguments.contains("--live") { try await suite.live(verifyWithVeraCrypt: oracle) }
            print("Mount session tests passed.")
        } catch {
            print(error)
            exit(1)
        }
    }
}
