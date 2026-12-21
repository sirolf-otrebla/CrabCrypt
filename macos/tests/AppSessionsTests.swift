import AppKit
import Foundation

private struct Failure: Error { let message: String }

@main
struct AppSessionsTests {
    @MainActor static func main() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        try await checkPendingMountsBeforeSleep(dir)
        try await multiWindowQuit(dir)
        try await closedProtectionWarning(dir)
        try await closedEjectFailure(dir)
        try await leaveMountedOnQuit(dir)
        try await quitWithDetachedError(dir)
        try await ejectErrorAfterPreparation(dir)
        try await creatingDisk(dir)
        try await manager(dir)
        try await forceEjectNestedVolumes(dir)
        checkMountedVolumeReports()
        try checkEjectStatus()
        try await rememberMountSlot(dir)
        try await refreshDuringList(dir)
        try await manageDuringEject(dir)
        print("Multi-window quit, busy eject, creation and mounted-volume manager checks passed.")
        if CommandLine.arguments.dropFirst() == ["--live"] { try await liveManager(dir) }
    }

    @MainActor private static func wait(_ description: String, until: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(8))
        while !until() {
            if ContinuousClock.now >= deadline { throw Failure(message: description) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    @MainActor private static func checkMountedVolumeReports() {
        let manager = VolumeManager(helper: nil)
        let list = manager.retainMountedVolumeReport(MountedVolumeReport(kind: .list, text: "List\n"))
        let details = manager.retainMountedVolumeReport(MountedVolumeReport(kind: .properties, text: "Details\n"))
        precondition(list != details && manager.hasMountedVolumeReports)
        precondition(manager.mountedVolumeReport(for: list)?.text == "List\n")
        manager.dismissMountedVolumeReport(list)
        precondition(manager.mountedVolumeReport(for: list) == nil && manager.hasMountedVolumeReports)
        precondition(manager.mountedVolumeReport(for: details)?.text == "Details\n")
        manager.dismissMountedVolumeReport(details)
        precondition(!manager.hasMountedVolumeReports && manager.selectedVolumeID == nil)
    }

    private static func checkEjectStatus() throws {
        let states = [("", "Read Only"),
                      (#", "ejecting":true"#, "Ejecting…"),
                      (#", "public_detached":true, "ejecting":true"#, "Closing encrypted volume…"),
                      (#", "public_detached":true, "ejecting":false"#, "Eject incomplete")]
        for (fields, label) in states {
            let record = #"{"slot":1,"session_id":"fixture","source":"/volume.hc","device":"","mount_point":"","read_only":true\#(fields)}"#
            let volume = try JSONDecoder().decode(ListedVolume.self, from: Data(record.utf8))
            precondition(volume.statusLabel == label)
        }
        let disconnected = #"{"slot":1,"session_id":"fixture","source":"/volume.hc","device":"","mount_point":"/Volumes/Old","read_only":false,"source_disconnected":true}"#
        let lost = try JSONDecoder().decode(ListedVolume.self, from: Data(disconnected.utf8))
        precondition(lost.statusLabel == "Drive disconnected" && !lost.canOpenInFinder)
        precondition(!FilesystemOperation.check.available(for: lost) && !FilesystemOperation.repair.available(for: lost))
        for protection in ["enabled", "triggered"] {
            let record = #"{"slot":1,"session_id":"fixture","source":"/outer.hc","device":"","mount_point":"","read_only":false,"hidden_protection":"\#(protection)"}"#
            let volume = try JSONDecoder().decode(ListedVolume.self, from: Data(record.utf8))
            let writable = protection == "enabled"
            let label = writable ? "Read & Write" : "Writes blocked to protect the hidden volume"
            precondition(volume.statusLabel == label && volume.accessLabel == label)
            precondition(FilesystemOperation.check.available(for: volume))
            precondition(FilesystemOperation.repair.available(for: volume) == writable)
        }
    }

    @MainActor private static func checkPendingMountsBeforeSleep(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let helper = URL(fileURLWithPath: "macos/tests/worker.py")
        let path = dir.appendingPathComponent("cancel-attach").path
        let mount = sessions.workspace(UUID(), selection: path, mount: MountSession { _, _ in }).mount
        mount.mount(helper: helper, path: path, password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        try await wait("mount to begin attaching") { mount.phase == .attaching }
        MountSession.pausedForSleep = true
        defer { MountSession.pausedForSleep = false }
        await sessions.cancelPendingMounts()
        precondition(mount.phase == .idle)
        mount.mount(helper: helper, path: path, password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        precondition(mount.phase == .idle && mount.message?.contains("sleep") == true)
    }

    @MainActor private static func multiWindowQuit(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let helper = URL(fileURLWithPath: "macos/tests/worker.py")
        let first = sessions.workspace(UUID(), selection: "first", mount: MountSession { _, _ in })
        let busy = sessions.workspace(UUID(), selection: "busy", mount: MountSession { _, _ in })
        for (window, mode) in [(first, "writable-file"), (busy, "busy")] {
            window.mount.mount(helper: helper, path: dir.appendingPathComponent(mode).path, password: "test",
                               pim: "", backup: false, prf: nil, keyfiles: [], readWrite: true)
        }
        try await wait("workers didn't both mount") { first.mount.phase == .mounted && busy.mount.phase == .mounted }
        sessions.closed(busy)
        precondition(sessions.workspace(busy.id, selection: "wrong") === busy)
        var replies = [Bool](), shown = [UUID]()
        let response = sessions.quit(show: { shown.append($0) }, reply: { replies.append($0) })
        precondition(response == .terminateLater)
        try await wait("quit didn't report the busy mount") { !replies.isEmpty }
        precondition(replies == [false] && shown == [busy.id])
        precondition(first.mount.phase == .idle && busy.mount.phase == .mounted)
        _ = sessions.quit(show: { shown.append($0) }, reply: { replies.append($0) })
        try await wait("second quit didn't finish") { replies.count == 2 }
        precondition(replies == [false, true] && busy.mount.phase == .idle)
        precondition(sessions.workspace(busy.id, selection: "new") !== busy)
        precondition(sessions.quit(show: { _ in }, reply: { _ in }) == .terminateNow)
    }

    @MainActor private static func closedProtectionWarning(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let window = sessions.workspace(UUID(), selection: "protected-final", mount: MountSession { _, _ in })
        let source = dir.appendingPathComponent("protected-final").path
        var warnings = [String]()
        sessions.reportEjectWarning = { warnings.append($0) }
        window.mount.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"), path: source, password: "test",
                           pim: "", backup: false, prf: nil, keyfiles: [], readWrite: true)
        try await wait("protected mount") { window.mount.phase == .mounted }
        sessions.closed(window)
        window.mount.unmount()
        try await wait("closed window protection report") { window.mount.phase == .idle }
        precondition(warnings.count == 1 && warnings[0].contains(source) && window.mount.message == nil)
    }

    @MainActor private static func closedEjectFailure(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let manager = VolumeManager(helper: nil)
        sessions.reportBackgroundEjectError = { manager.reportBackgroundEjectError($0) }
        sessions.reportEjectWarning = manager.reportProtectionWarning
        let source = dir.appendingPathComponent("protected-final-error")
        let container = dir.appendingPathComponent("resolved-container.hc")
        try Data().write(to: container)
        try FileManager.default.createSymbolicLink(at: source, withDestinationURL: container)
        let helper = URL(fileURLWithPath: "macos/tests/worker.py")
        let window = sessions.workspace(UUID(), selection: source.path, mount: MountSession { _, _ in })
        window.mount.mount(helper: helper, path: source.path, password: "test", pim: "",
                           backup: false, prf: nil, keyfiles: [], readWrite: true)
        try await wait("protected volume to mount") { window.mount.phase == .mounted }
        sessions.closed(window)
        let pid = try String(contentsOf: source.appendingPathExtension("pid"), encoding: .utf8)
        precondition(kill(Int32(pid)!, SIGTERM) == 0)
        try await wait("final write failure after close") { window.mount.phase == .idle }
        guard manager.backgroundEjectErrors.count == 1, let error = manager.backgroundEjectErrors.first else {
            throw Failure(message: "The closed workspace's final write error was lost")
        }
        precondition(error.hasSuffix("/resolved-container.hc\nSlot 8: test final flush diagnostic"))
        precondition(!manager.reportBackgroundEjectError(error))
        precondition(manager.backgroundEjectErrors == [error])
        precondition(manager.protectionWarnings.count == 1 && manager.protectionWarnings[0].contains(container.lastPathComponent))
        precondition(sessions.existingWorkspace { $0.id == window.id } == nil)
        manager.dismissBackgroundEjectErrors()
        window.mount.clearImport()
        precondition(manager.backgroundEjectErrors.isEmpty && manager.protectionWarnings.count == 1)
    }

    @MainActor private static func creatingDisk(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let window = sessions.workspace(UUID(), selection: "create")
        let target = ExternalDiskChoice(id: 81, name: "Test disk", detail: "Test partition",
                                        deviceURL: dir.appendingPathComponent("cancel-create-disk"), isPartition: true)
        window.creation.select(.disk(target))
        window.creation.create(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                               password: "test", currentID: { _ in 81 })
        try await wait("creation didn't start") { window.creation.progress?.fraction == 0.5 }
        sessions.closed(window)
        var shown: UUID?
        precondition(sessions.quit(show: { shown = $0 }, reply: { _ in preconditionFailure() }) == .terminateCancel)
        precondition(shown == window.id)
        shown = nil
        precondition(sessions.quit(ejectMounted: false, show: { shown = $0 }, reply: { _ in preconditionFailure() }) == .terminateCancel)
        precondition(shown == window.id)
        window.creation.cancel()
        try await wait("worker didn't acknowledge SIGINT") {
            FileManager.default.fileExists(atPath: dir.appendingPathComponent("cancel-create-disk.ack").path)
        }
        sessions.closed(window)
        precondition(window.creation.phase == .cancelling && sessions.hasPendingWork)
        precondition(sessions.workspace(window.id, selection: "lost") === window)
        shown = nil
        precondition(sessions.quit(show: { shown = $0 }, reply: { _ in preconditionFailure() }) == .terminateCancel)
        precondition(shown == window.id)
        try Data().write(to: dir.appendingPathComponent("cancel-create-disk.finish"))
        try await wait("cancelled creation didn't finish") { window.creation.phase == .cancelled(diskChanged: true) }
        precondition(!sessions.hasPendingWork)
        precondition(sessions.quit(show: { _ in }, reply: { _ in }) == .terminateNow)
    }

    @MainActor private static func leaveMountedOnQuit(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        func start(_ mode: String) -> VolumeWorkspace<String> {
            let workspace = sessions.workspace(UUID(), selection: mode, mount: MountSession { _, _ in })
            workspace.mount.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                                  path: dir.appendingPathComponent(mode).path,
                                  password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
            return workspace
        }
        let current = start("release-parent"), legacy = start("legacy-parent")
        try await wait("both parent-watch fixtures to mount") { current.mount.phase == .mounted && legacy.mount.phase == .mounted }
        let ack = dir.appendingPathComponent("release-parent.ack")
        let requested = dir.appendingPathComponent("release-parent.requested")
        let watch = dir.appendingPathComponent("release-parent.watch")
        var replies = [Bool](), shown = [UUID]()
        var toolsIdle = true
        func quit() {
            let result = sessions.quit(ejectMounted: false, canQuit: { toolsIdle },
                                       show: { shown.append($0) }, reply: { replies.append($0) })
            precondition(result == .terminateLater)
        }
        func waitForDecision(_ expected: String) async throws {
            try await wait("worker to observe the shared quit decision") {
                (try? String(contentsOf: watch, encoding: .utf8)) == expected
            }
            try FileManager.default.removeItem(at: watch)
        }
        quit()
        try await wait("parent release request") { FileManager.default.fileExists(atPath: requested.path) }
        precondition(replies.isEmpty)
        try Data().write(to: ack)
        try await wait("legacy worker to block quit") { !replies.isEmpty }
        try await waitForDecision("watching")
        precondition(replies == [false] && shown == [legacy.id])
        precondition(legacy.mount.phase == .mounted && legacy.mount.message?.contains("Eject") == true)
        legacy.mount.unmount()
        try await wait("legacy mount to eject") { legacy.mount.phase == .idle }
        try FileManager.default.removeItem(at: ack)
        try FileManager.default.removeItem(at: requested)
        let pending = start("cancel-attach")
        try await wait("pending fixture to attach") { pending.mount.phase == .attaching }
        quit()
        try await wait("pending mount cancellation") { pending.mount.phase == .idle }
        try await wait("second parent release request") { FileManager.default.fileExists(atPath: requested.path) }
        precondition(replies == [false])
        let late = sessions.workspace(UUID(), selection: "creation during quit")
        let target = ExternalDiskChoice(id: 81, name: "Test disk", detail: "Test partition",
                                        deviceURL: dir.appendingPathComponent("cancel-create-late"), isPartition: true)
        late.creation.select(.disk(target))
        late.creation.create(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                             password: "test", currentID: { _ in 81 })
        try await wait("late creation to start") { late.creation.progress?.fraction == 0.5 }
        let newMount = start("late-mount")
        try await wait("new mount to start") { newMount.mount.phase == .mounted }
        try Data().write(to: ack)
        try await wait("late writer to block quit") { replies.count == 2 }
        try await waitForDecision("watching")
        precondition(replies == [false, false] && Set(shown.suffix(2)) == [late.id, newMount.id])
        try Data().write(to: dir.appendingPathComponent("cancel-create-late.finish"))
        newMount.mount.unmount()
        try await wait("new mount to eject") { newMount.mount.phase == .idle }
        try await wait("late creation to finish") { late.creation.phase == .created }
        try FileManager.default.removeItem(at: ack)
        try FileManager.default.removeItem(at: requested)
        quit()
        try await wait("third parent release request") { FileManager.default.fileExists(atPath: requested.path) }
        toolsIdle = false
        try Data().write(to: ack)
        try await wait("active tool to veto quit") { replies.count == 3 }
        try await waitForDecision("watching")
        precondition(replies.last == false)
        toolsIdle = true
        quit()
        try await wait("release acknowledgement") { replies.count == 4 }
        try await waitForDecision("released")
        precondition(replies.last == true && current.mount.phase == .mounted)
        current.mount.unmount()
        try await wait("released synthetic worker to exit") { current.mount.phase == .idle }
    }

    @MainActor private static func quitWithDetachedError(_ dir: URL) async throws {
        let sessions = AppSessions<String>()
        let window = sessions.workspace(UUID(), selection: "retained", mount: MountSession { _, _ in })
        window.mount.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                           path: dir.appendingPathComponent("ejected_with_error").path,
                           password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        try await wait("worker to mount") { window.mount.phase == .mounted }
        sessions.closed(window)
        var reopened: VolumeWorkspace<String>?
        var result: Bool?
        _ = sessions.quit(show: { reopened = sessions.workspace($0, selection: "lost") }, reply: { result = $0 })
        try await wait("quit to return the detached error") { result != nil }
        precondition(result == false && window.mount.phase == .idle)
        precondition(reopened === window && reopened?.mount.detail == "test final flush diagnostic")
    }

    @MainActor private static func ejectErrorAfterPreparation(_ dir: URL) async throws {
        let directory = dir.appendingPathComponent("late-eject")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let sessions = AppSessions<String>()
        let prepared = sessions.workspace(UUID(), selection: "release-parent-error", mount: MountSession { _, _ in })
        let pending = sessions.workspace(UUID(), selection: "release-parent", mount: MountSession { _, _ in })
        for workspace in [prepared, pending] {
            workspace.mount.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                                  path: directory.appendingPathComponent(workspace.selection).path,
                                  password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        }
        try await wait("both workers to mount") { prepared.mount.phase == .mounted && pending.mount.phase == .mounted }
        sessions.closed(prepared)
        try Data().write(to: directory.appendingPathComponent("release-parent-error.ack"))
        var reopened = [UUID: VolumeWorkspace<String>]()
        var reply: Bool?
        _ = sessions.quit(ejectMounted: false, show: { reopened[$0] = sessions.workspace($0, selection: "lost") },
                          reply: { reply = $0 })
        try await wait("first worker acknowledgement") {
            FileManager.default.fileExists(atPath: directory.appendingPathComponent("release-parent-error.prepared").path)
        }
        let late = sessions.workspace(UUID(), selection: "late")
        late.mount.mount(helper: URL(fileURLWithPath: "macos/tests/worker.py"),
                         path: directory.appendingPathComponent("ejected_with_error").path,
                         password: "test", pim: "", backup: false, prf: nil, keyfiles: [])
        try await wait("late volume to mount") { late.mount.phase == .mounted }
        sessions.closed(late)
        late.mount.unmount()
        try await wait("late volume to fail eject") { late.mount.phase == .idle }
        prepared.mount.unmount()
        try await wait("prepared worker to finish ejecting") { prepared.mount.phase == .idle }
        try Data().write(to: directory.appendingPathComponent("release-parent.ack"))
        try await wait("last acknowledgement to surface the eject failure") { reply != nil }
        precondition(reply == false && reopened[prepared.id] === prepared && reopened[late.id] === late)
        precondition(prepared.mount.detail == "test final flush diagnostic" && late.mount.detail == prepared.mount.detail)
        pending.mount.unmount()
        try await wait("remaining fixture to exit") { pending.mount.phase == .idle }
    }

    @MainActor private static func manager(_ dir: URL) async throws {
        let helper = dir.appendingPathComponent("manager-helper")
        let script = #"""
        #!/bin/sh
        if [ "$*" = "list --verbose --app-events" ] && [ -f "\#(dir.path)/empty-inventory" ]; then
          echo '{"slots":[]}'
        elif [ "$*" = "list --verbose --app-events" ]; then
          echo '{"slots":[3,4,5]}'
          echo '{"slot":3,"record":{"slot":3,"session_id":"old","source":"/old","device":"/dev/example","mount_point":"/Volumes/Test","read_only":true,"cipher":"AES","format_version":2,"bytes_read":1024}}'
          echo '{"slot":4,"record":{"slot":4,"session_id":"new","source":"/outer","device":"/dev/example2","mount_point":"/Volumes/Outer","read_only":false,"hidden_protection":"enabled"}}'
          echo '{"slot":5,"record":{"slot":5,"session_id":"detached","source":"/detached","device":"/dev/example3","mount_point":"\#(dir.path)","filesystem_id":1,"read_only":true}}'
        elif [ "$*" = "list --slot 3" ]; then
          echo '[{"slot":3,"session_id":"replacement","source":"/other","device":"/dev/example","mount_point":"/Volumes/Test","read_only":true}]'
        elif [ "$*" = "list --slot 4" ]; then
          if [ -f "\#(dir.path)/public-disk-released" ]; then
            echo '[{"slot":4,"session_id":"new","source":"/outer","device":"/dev/example2","mount_point":"/Volumes/Current","public_detached":true,"read_only":false}]'
          else
            echo '[{"slot":4,"session_id":"new","source":"/outer","device":"/dev/example2","mount_point":"/Volumes/Current","read_only":false}]'
          fi
        elif [ "$*" = "list --slot 5" ]; then
          echo '[{"slot":5,"session_id":"detached","source":"/detached","device":"/dev/example3","mount_point":"\#(dir.path)","filesystem_id":1,"read_only":true}]'
        elif [ "$*" = "dismount --app-events --slot 3 --session-id old" ]; then
          echo "This slot now belongs to a different mount." >&2
          exit 1
        elif [ "$*" = "dismount --app-events --slot 4 --session-id new" ]; then
          echo '{"protected_sources":["/outer"],"errors":[]}'
        elif [ "$*" = "dismount --app-events --slot 5 --session-id detached" ]; then
          echo '{"protected_sources":[],"errors":["Slot 5: Final write failed."]}'
        elif [ "$*" = "dismount --app-events --slot 6 --session-id workspace" ]; then
          echo '{"protected_sources":["/workspace"],"errors":["Slot 6: Final write failed."],"detached_with_error":true}'
        elif [ "$*" = "dismount --app-events --slot 8 --session-id workspace-busy" ]; then
          echo '{"protected_sources":[],"errors":["Slot 8: Volume in use."],"busy_mounts":[{"slot":8,"session_id":"workspace-busy","error":"Slot 8: Volume in use."}]}'
        elif [ "$*" = "dismount --app-events --all" ] && [ -f "\#(dir.path)/empty-inventory" ]; then
          echo '{"protected_sources":[],"errors":[],"empty_selection":true}'
        elif [ "$*" = "dismount --app-events --all" ]; then
          printf '%s\n' '{"protected_sources":["/outer","/second\nouter"],"errors":["Slot 3: Volume in use.","Slot 5: Final write failed."],"busy_mounts":[{"slot":3,"session_id":"old","error":"Slot 3: Volume in use."}]}'
        elif [ "$*" = "dismount --app-events --slot 3 --session-id old --force" ]; then
          echo "This slot now belongs to a different mount." >&2
          exit 1
        elif [ "$*" = "filesystem check --slot 3 --session-id old" ]; then
          echo "The volume appears to be OK"
        elif [ "$*" = "filesystem repair --slot 4 --session-id new" ]; then
          printf 'Repair '
          sleep 0.05
          printf 'completed\n'
        else
          exit 2
        fi
        """#
        try Data(script.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        var finder = [String]()
        var pendingFinder: MountSession.FinderCompletion?
        var confirmations = [VolumeManager.ForceEjectSelection]()
        let manager = VolumeManager(helper: helper, openFolder: { url, completion in
            finder.append(url.path)
            if finder.count == 1 { completion(nil) }
            else { pendingFinder = completion }
        }, confirmForceEject: { selection in
            confirmations.append(selection)
            return confirmations.count == 2
        })
        precondition(manager.freeSlots.isEmpty)
        await manager.refresh()
        guard let row = manager.volumes.first else { throw Failure(message: manager.error ?? "no volumes") }
        precondition(row.slot == 3 && row.readOnly && row.cipher == "AES" && row.bytesRead == 1024)
        precondition(manager.freeSlots == [1, 2] + Array(6...64))
        await manager.showInFinder(row)
        precondition(finder.isEmpty && manager.actionError?.contains("no longer mounted") == true)
        await manager.showInFinder(manager.volumes[2])
        precondition(finder.isEmpty && manager.actionError?.contains("ejected or its mount point changed") == true)
        let publicDiskReleased = dir.appendingPathComponent("public-disk-released")
        try Data().write(to: publicDiskReleased)
        await manager.showInFinder(manager.volumes[1])
        precondition(finder.isEmpty && manager.actionError?.contains("no longer mounted") == true)
        try FileManager.default.removeItem(at: publicDiskReleased)
        await manager.showInFinder(manager.volumes[1])
        precondition(finder == ["/Volumes/Current"] && manager.actionError == nil)
        let opening = Task { await manager.showInFinder(manager.volumes[1]) }
        try await wait("Finder request didn't reach its callback") { pendingFinder != nil }
        precondition(manager.working && manager.actionError == nil)
        pendingFinder?(NSError(domain: NSCocoaErrorDomain, code: NSFileReadUnknownError,
                               userInfo: [NSLocalizedDescriptionKey: "Finder rejected the folder."]))
        await opening.value
        precondition(!manager.working && manager.actionError == "Finder rejected the folder.")
        await manager.maintain(.repair, volume: row)
        precondition(manager.maintenanceReport == nil)
        await manager.maintain(.check, volume: row)
        precondition(manager.maintenanceReport == "The volume appears to be OK")
        await manager.maintain(.repair, volume: manager.volumes[1])
        precondition(manager.maintenanceReport == "Repair completed")
        await manager.eject(row)
        precondition(manager.error?.contains("different mount") == true)
        try await manager.ejectVolume(slot: 6, sessionID: "workspace")
        precondition(manager.protectionWarnings.isEmpty)
        let report = "/previous\nSlot 5: Final write failed."
        manager.reportBackgroundEjectError(report)
        await manager.eject(manager.volumes[2])
        precondition(manager.error == "Slot 5: Final write failed." && manager.backgroundEjectErrors == [report])
        manager.dismissBackgroundEjectErrors()
        await manager.eject(manager.volumes[1])
        precondition(manager.error == nil && manager.protectionWarnings.count == 1 && manager.protectionWarnings[0].contains("/outer."))
        var notices = 0
        manager.onProtectionWarning = { notices += 1 }
        await manager.eject(nil)
        precondition(manager.error == "Slot 5: Final write failed." && !manager.working && notices == 1)
        precondition(confirmations == [.volume(slot: 3)])
        await manager.eject(nil)
        precondition(manager.error == "Slot 5: Final write failed.\nThis slot now belongs to a different mount.")
        precondition(confirmations == [.volume(slot: 3), .volume(slot: 3)] && !manager.working && notices == 1)
        do {
            try await manager.ejectVolume(slot: 8, sessionID: "workspace-busy")
            throw Failure(message: "Workspace treated a declined force eject as success")
        } catch is CancellationError {
            precondition(confirmations == [.volume(slot: 3), .volume(slot: 3), .volume(slot: 8)])
        }
        precondition(manager.protectionWarnings == ["/outer", "/second\nouter"].map { HiddenProtection.warning(source: $0) })
        manager.reportProtectionWarning(HiddenProtection.warning(source: "/second\nouter"))
        await manager.refresh()
        precondition(manager.protectionWarnings.count == 2 && notices == 1)
        manager.dismissProtectionWarnings()
        precondition(manager.protectionWarnings.isEmpty)
        try Data().write(to: dir.appendingPathComponent("empty-inventory"))
        let emptyEject = await manager.eject(nil)
        precondition(emptyEject == .noVolumes && manager.volumes.isEmpty && manager.error == nil)
    }

    @MainActor private static func forceEjectNestedVolumes(_ dir: URL) async throws {
        let helper = dir.appendingPathComponent("nested-eject-worker")
        let order = dir.appendingPathComponent("nested-eject-order")
        let childReply = dir.appendingPathComponent("nested-eject-child-reply")
        let script = #"""
        #!/bin/sh
        case "$*" in
          "dismount --app-events --all")
            echo '{"protected_sources":[],"errors":["Child busy","Host busy"],"busy_mounts":[{"slot":2,"session_id":"child","error":"Child busy"},{"slot":1,"session_id":"host","error":"Host busy","blocked_by":["child"]}]}'
            ;;
          "dismount --app-events --slot 2 --session-id child --force")
            echo child >> "\#(order.path)"
            cat "\#(childReply.path)"
            ;;
          "dismount --app-events --slot 1 --session-id host --force")
            echo host >> "\#(order.path)"
            echo '{"protected_sources":[],"errors":[]}'
            ;;
          "list --verbose --app-events")
            echo '{"slots":[]}'
            ;;
          *) exit 2 ;;
        esac
        """#
        try Data(script.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        let manager = VolumeManager(helper: helper, confirmForceEject: { $0 == .busyVolumes })
        let cases = [
            (#"{"protected_sources":[],"errors":[]}"#, "child\nhost\n", nil),
            (#"{"protected_sources":[],"errors":["Child still busy"]}"#, "child\n",
             "Child still busy\nSlot 1: A nested volume is still mounted."),
            (#"{"protected_sources":[],"errors":["Child write failed"],"detached_with_error":true}"#,
             "child\nhost\n", "Child write failed"),
        ]
        for (reply, expectedOrder, error) in cases {
            try Data(reply.utf8).write(to: childReply)
            try Data().write(to: order)
            await manager.eject(nil)
            let actualOrder = try String(contentsOf: order, encoding: .utf8)
            precondition(actualOrder == expectedOrder)
            precondition(manager.error == error)
        }
    }

    @MainActor private static func rememberMountSlot(_ dir: URL) async throws {
        let suite = "local.crabcrypt.tests.mount-slot." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let preferences = MountPreferences(defaults: defaults)
        let helper = dir.appendingPathComponent("slot-list-helper")
        let fixture = dir.appendingPathComponent("slot-list.json")
        let script = #"""
        #!/bin/sh
        case "$*" in
          "list --verbose --app-events") cat "$(dirname "$0")/slot-list.json" ;;
          "dismount --app-events --slot 4 --session-id other"|"dismount --app-events --slot 3 --session-id replacement")
            echo '{"protected_sources":[],"errors":[]}' ;;
          *) exit 2 ;;
        esac
        """#
        try Data(script.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        let manager = VolumeManager(helper: helper, preferences: preferences)
        preferences.rememberSlot(3)
        await manager.refresh()
        precondition(!manager.hasSnapshot && manager.selectedVolumeID == nil)
        let inventory = #"""
        {"slots":[3,4]}
        {"slot":4,"record":{"slot":4,"session_id":"other","source":"/other.hc","device":"/dev/test4","mount_point":"/Volumes/Other","read_only":true}}
        {"slot":3,"record":{"slot":3,"session_id":"original","source":"/fixture.hc","device":"/dev/test","mount_point":"","read_only":true}}
        """#
        try Data(inventory.utf8).write(to: fixture)
        await manager.refresh()
        precondition(manager.selectedVolumeID == "original" && !manager.selectFreeSlot(3))
        precondition(manager.selectFreeSlot(64))
        let original = MountedVolumeReference(slot: 3, id: "original")
        manager.showVolumeProperties(for: original)
        precondition(manager.propertiesTarget == original && manager.selectedVolumeID == nil)
        precondition(preferences.lastSelectedSlot == 64)
        manager.selectMountedVolume("original")

        let replacement = inventory.replacingOccurrences(of: "original", with: "replacement")
        try Data(replacement.utf8).write(to: fixture)
        await manager.refresh()
        precondition(manager.selectedVolumeID == nil && MountPreferences(defaults: defaults).lastSelectedSlot == 3)
        manager.selectMountedVolume("original")
        precondition(manager.selectedVolumeID == nil && preferences.lastSelectedSlot == 3)
        manager.selectMountedVolume("replacement")
        precondition(manager.propertiesTarget == original)
        manager.dismissVolumeProperties()
        precondition(manager.propertiesTarget == nil)

        precondition(manager.selectFreeSlot(64) && manager.selectedVolumeID == nil)
        let restarted = VolumeManager(helper: helper, preferences: MountPreferences(defaults: defaults))
        await restarted.refresh()
        precondition(restarted.selectedVolumeID == nil && restarted.preferences.lastSelectedSlot == 64)
        restarted.selectMountedVolume("replacement")
        precondition(MountPreferences(defaults: defaults).lastSelectedSlot == 3)
        precondition(!restarted.freeSlots.contains(4))
        try await restarted.ejectVolume(slot: 4, sessionID: "other")
        precondition(restarted.volumes.map(\.id) == ["replacement"] && restarted.freeSlots.contains(4))
        precondition(restarted.selectedVolumeID == "replacement" && restarted.preferences.lastSelectedSlot == 3)
        try await restarted.ejectVolume(slot: 3, sessionID: "replacement")
        precondition(restarted.volumes.isEmpty && restarted.selectedVolumeID == nil && restarted.freeSlots.contains(3))
        precondition(restarted.preferences.lastSelectedSlot == 3)
        restarted.selectMountedVolume(nil)
        precondition(MountPreferences(defaults: defaults).lastSelectedSlot == nil)
    }

    @MainActor private static func refreshDuringList(_ dir: URL) async throws {
        let helper = dir.appendingPathComponent("list-helper")
        let container = dir.appendingPathComponent("second.hc")
        try Data().write(to: container)
        let document = VolumeDocumentRequest(container)!
        let script = #"""
        #!/bin/sh
        cd "$(dirname "$0")"
        healthy='{"slot":2,"session_id":"healthy","source":"\#(container.path)","device":"/dev/second","mount_point":"/Volumes/Second","read_only":true,"cipher":"AES"}'
        if [ "$*" = "list --slot 2" ] || [ "$*" = "list --verbose --slot 2" ]; then
          printf '[%s]\n' "$healthy"
        elif [ "$1 $2 $3" = "list --app-events --app-source" ]; then
          if [ -f lookup-complete ]; then
            [ "$4" -ef "$0" ] || exit 3
            echo '{"slots":[]}'
            exit 0
          fi
          [ "$4" -ef second.hc ] || exit 3
          if [ -f lookup-duplicate ]; then
            echo '{"slots":[1,2]}'
            printf '{"slot":2,"record":%s}\n' "$healthy"
            if [ -f lookup-earlier-error ]; then
              echo '{"slot":1,"error":"Could not read the earlier slot."}'
            else
              echo '{"slot":1,"record":{"slot":1,"session_id":"first","source":"\#(container.path)","device":"/dev/first","mount_point":"/Volumes/First","read_only":true}}'
            fi
          else
            echo '{"slots":[2,3]}'
            printf '{"slot":2,"record":%s}\n' "$healthy"
            if read -r request; then exit 3; fi
            touch lookup-stopped
          fi
        elif [ "$*" != "list --verbose --app-events" ]; then
          exit 2
        elif [ -f snapshot-incomplete ]; then
          echo '{"slots":[1]}'
        elif [ -f snapshot-ready ]; then
          echo '{"slots":[1]}'
          echo '{"slot":1,"record":{"slot":1,"session_id":"live","source":"/test","device":"/dev/test","mount_point":"","read_only":false}}'
        else
          echo '{"slots":[1,2]}'
          printf '{"slot":2,"record":%s}\n' "$healthy"
          touch snapshot-ready
          while [ ! -f snapshot-release ]; do sleep 0.01; done
          echo '{"slot":1,"record":null}'
        fi
        """#
        try Data(script.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        var opened: URL?
        let manager = VolumeManager(helper: helper, openFolder: { url, completion in
            opened = url
            completion(nil)
        })
        let release = dir.appendingPathComponent("snapshot-release")
        defer { try? Data().write(to: release) }
        let reading = Task { await manager.refresh() }
        try await wait("healthy row to arrive while the first worker is waiting") {
            manager.volumes.first?.id == "healthy"
        }
        precondition(manager.refreshing && !manager.working && manager.freeSlots.isEmpty)
        let lookup = Task { try await manager.findMountedDocument(document) }
        defer { lookup.cancel() }
        let stopped = dir.appendingPathComponent("lookup-stopped")
        try await wait("document lookup did not close its inventory stream") {
            FileManager.default.fileExists(atPath: stopped.path)
        }
        let found = try await lookup.value
        precondition(found?.id == "healthy" && manager.refreshing)
        try Data().write(to: dir.appendingPathComponent("lookup-duplicate"))
        let earlierMatch = try await manager.findMountedDocument(document)
        precondition(earlierMatch?.id == "first" && manager.refreshing)
        try Data().write(to: dir.appendingPathComponent("lookup-earlier-error"))
        do {
            _ = try await manager.findMountedDocument(document)
            preconditionFailure("The lookup skipped an earlier slot with an unknown source.")
        } catch {
            precondition(error.localizedDescription == "Could not read the earlier slot.")
        }
        try Data().write(to: dir.appendingPathComponent("lookup-complete"))
        let absent = try await manager.findMountedDocument(VolumeDocumentRequest(helper)!)
        precondition(absent == nil && manager.refreshing)
        await manager.showInFinder(manager.volumes[0])
        precondition(opened?.path == "/Volumes/Second" && manager.refreshing)
        let target = manager.volumes[0].reference
        manager.showVolumeProperties(for: target)
        let properties = try await manager.loadVolumeProperties(for: target)
        precondition(properties.cipher == "AES" && manager.propertiesTarget == target && manager.refreshing)
        manager.dismissVolumeProperties()
        await manager.refresh()
        try Data().write(to: release)
        await reading.value
        guard let row = manager.volumes.first else { throw Failure(message: "Refresh lost while listing") }
        precondition(row.id == "live" && FilesystemOperation.check.available(for: row))
        precondition(FilesystemOperation.repair.available(for: row))
        try Data().write(to: dir.appendingPathComponent("snapshot-incomplete"))
        await manager.refresh()
        precondition(!manager.inventoryComplete && manager.freeSlots.isEmpty && manager.isWaitingForSlot(row))
        precondition(manager.listError == "The volume helper returned an incomplete inventory.")
    }

    @MainActor private static func manageDuringEject(_ dir: URL) async throws {
        let helper = dir.appendingPathComponent("eject-helper")
        let release = dir.appendingPathComponent("eject-release")
        let batchRelease = dir.appendingPathComponent("batch-eject-release")
        defer {
            try? Data().write(to: release)
            try? Data().write(to: batchRelease)
        }
        let script = #"""
        #!/bin/sh
        cd "$(dirname "$0")"
        case "$1" in
          list)
            first='{"slot":1,"session_id":"first","source":"/First.hc","device":"/dev/test1","mount_point":"/Volumes/First","read_only":false}'
            second='{"slot":2,"session_id":"second","source":"/Second.hc","device":"/dev/test2","mount_point":"/Volumes/Second","read_only":true}'
            third='{"slot":3,"session_id":"third","source":"/Third.hc","device":"/dev/test3","mount_point":"/Volumes/Third","read_only":true}'
            if [ -f batch-eject-started ] && [ ! -f batch-eject-release ]; then
              third='{"slot":3,"session_id":"third","source":"/Third.hc","device":"","mount_point":"","read_only":true,"public_detached":true,"ejecting":true}'
            fi
            case "$*" in
              'list --slot 2') printf '[%s]\n' "$second" ;;
              'list --slot 3') printf '[%s]\n' "$third" ;;
              'list --verbose --app-events')
                if [ -f second-ejected ]; then echo '{"slots":[1,3]}'
                else echo '{"slots":[1,2,3]}'
                  printf '{"slot":2,"record":%s}\n' "$second"
                fi
                printf '{"slot":1,"record":%s}\n' "$first"
                printf '{"slot":3,"record":%s}\n' "$third"
                ;;
              *) exit 1 ;;
            esac
            ;;
          dismount)
            if [ "$*" = "dismount --app-events --all" ]; then
              touch batch-eject-started
              while [ ! -f batch-eject-release ] && [ -d "$PWD" ]; do sleep 0.01; done
              echo '{"errors":[],"protected_sources":[]}'
              exit 0
            fi
            case "$4" in
              1)
                echo first >> eject-calls
                while [ ! -f eject-release ] && [ -d "$PWD" ]; do sleep 0.01; done
                echo '{"errors":["Slot 1: Final write failed."],"protected_sources":[]}'
                ;;
              2)
                echo second >> eject-calls
                touch second-ejected
                echo '{"errors":[],"protected_sources":[]}'
                ;;
              *)
                echo unexpected >> eject-calls
                exit 1
                ;;
            esac
            ;;
          *) exit 1 ;;
        esac
        """#
        try Data(script.utf8).write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        let calls = dir.appendingPathComponent("eject-calls")
        var finder = [String]()
        var pendingFinder: MountSession.FinderCompletion?
        let manager = VolumeManager(helper: helper) { url, completion in
            finder.append(url.path)
            if finder.count == 1 { completion(nil) }
            else { pendingFinder = completion }
        }
        await manager.refresh()
        guard manager.volumes.count == 3 else { throw Failure(message: manager.error ?? "Expected three test volumes") }
        let first = manager.volumes[0], second = manager.volumes[1], third = manager.volumes[2]
        let pending = Task { await manager.eject(first) }
        try await wait("first eject didn't start") { FileManager.default.fileExists(atPath: calls.path) }
        precondition(manager.isEjecting(first) && !manager.isEjecting(second) && !manager.working)
        precondition(manager.isEjecting(sessionID: first.id) && !manager.isEjecting(sessionID: second.id))
        var repeatFinished = false
        let repeated = Task {
            let duplicate = await manager.eject(first)
            let overlappingBatch = await manager.eject(nil)
            precondition(duplicate == .skipped && overlappingBatch == .skipped)
            repeatFinished = true
        }
        try await wait("overlapping ejects of the same volume were accepted") { repeatFinished }
        await repeated.value
        await manager.refresh()
        await manager.showInFinder(first)
        await manager.showInFinder(second)
        precondition(finder == [second.mountPoint])
        await manager.eject(second)
        precondition(manager.isEjecting(first) && !manager.isEjecting(second))
        precondition(manager.volumes.map(\.id) == [first.id, third.id])
        let recorded = try String(contentsOf: calls, encoding: .utf8)
        precondition(recorded == "first\nsecond\n")
        let opening = Task { await manager.showInFinder(third) }
        try await wait("Finder request didn't reach its callback") { pendingFinder != nil }
        try Data().write(to: release)
        let finished = await pending.value
        precondition(finished == .finished && !manager.isEjecting() && manager.actionError == "Slot 1: Final write failed.")
        pendingFinder?(NSError(domain: NSCocoaErrorDomain, code: NSFileReadUnknownError,
                               userInfo: [NSLocalizedDescriptionKey: "Finder rejected the folder."]))
        await opening.value
        precondition(finder == [second.mountPoint, third.mountPoint])
        precondition(manager.actionError == "Slot 1: Final write failed.\nFinder rejected the folder.")

        let batch = Task { await manager.eject(nil) }
        let batchStarted = dir.appendingPathComponent("batch-eject-started")
        try await wait("batch eject didn't start") { FileManager.default.fileExists(atPath: batchStarted.path) }
        await manager.refresh()
        let closing = manager.volumes.first { $0.id == third.id }
        precondition(manager.working && closing?.statusLabel == "Closing encrypted volume…")
        try Data().write(to: batchRelease)
        let batchOutcome = await batch.value
        precondition(batchOutcome == .finished && !manager.working)
    }

    @MainActor private static func liveManager(_ dir: URL) async throws {
        let app = Bundle(url: URL(fileURLWithPath: "target/release/CrabCrypt.app"))
        guard let helper = app?.url(forAuxiliaryExecutable: "crabcrypt") else {
            throw Failure(message: "Build the app before running the live test.")
        }
        let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc")
        var finder = [String]()
        let manager = VolumeManager(helper: helper, openFolder: { url, completion in
            finder.append(url.path)
            completion(nil)
        }, confirmForceEject: { _ in false })
        let sessions = AppSessions<URL>()
        var mounted = [VolumeWorkspace<URL>]()
        do {
            for name in ["LiveFirst.hc", "LiveSecond.hc"] {
                await manager.refresh()
                guard let slot = manager.freeSlots.first else { throw Failure(message: "No available mount slot") }
                let source = dir.appendingPathComponent(name)
                try FileManager.default.copyItem(at: fixture, to: source)
                let window = sessions.workspace(UUID(), selection: source, mount: MountSession { _, _ in })
                mounted.append(window)
                window.mount.mount(helper: helper, path: source.path, password: "test", pim: "",
                                   backup: false, prf: "sha512", keyfiles: [], slot: slot)
                try await wait("mount \(name)") { [.mounted, .idle].contains(window.mount.phase) }
                guard window.mount.phase == .mounted else {
                    throw Failure(message: "Mount \(name): \(window.mount.detail ?? window.mount.message ?? "no diagnostic")")
                }
                precondition(window.mount.volume?.slot == slot)
            }
            await manager.refresh()
            let rows = try mounted.map { window in
                let path = window.selection.resolvingSymlinksInPath().path
                guard let row = manager.volumes.first(where: {
                    URL(fileURLWithPath: $0.source).resolvingSymlinksInPath().path == path
                }), let mounted = window.mount.volume, row.reference == mounted.reference, row.cipher != nil, row.readOnly,
                    row.filesystemID != nil, row.filesystemID == mounted.filesystemID else {
                    throw Failure(message: manager.error ?? "Missing volume or encryption properties for \(path)")
                }
                return row
            }
            guard rows[0].slot != rows[1].slot else { throw Failure(message: "Shared slot") }
            let properties = try await manager.loadVolumeProperties(for: rows[1].reference)
            precondition(properties.reference == rows[1].reference && properties.cipher == "AES")
            await manager.showInFinder(rows[1])
            precondition(finder == [rows[1].mountPoint])
            let collision = sessions.workspace(UUID(), selection: mounted[1].selection, mount: MountSession { _, _ in })
            collision.mount.mount(helper: helper, path: collision.selection.path, password: "test", pim: "",
                                  backup: false, prf: "sha512", keyfiles: [], slot: rows[0].slot)
            try await wait("occupied slot result") { [.mounted, .idle].contains(collision.mount.phase) }
            guard collision.mount.phase == .idle, collision.mount.slotUnavailable,
                  collision.mount.message == "Mount slot \(rows[0].slot) is in use." else {
                throw Failure(message: "Wrong occupied slot result: \(collision.mount.message ?? "no diagnostic")")
            }
            sessions.closed(mounted[0])
            await manager.eject(rows[0])
            if let error = manager.error { throw Failure(message: "Eject first volume: \(error)") }
            try await wait("first volume to eject") { mounted[0].mount.phase == .idle }
            guard manager.volumes.contains(where: { $0.id == rows[1].id }),
                  !manager.volumes.contains(where: { $0.id == rows[0].id }) else {
                throw Failure(message: "The manager reported the wrong volumes after eject")
            }
            precondition(manager.freeSlots.contains(rows[0].slot) && !manager.freeSlots.contains(rows[1].slot))
            await manager.showInFinder(rows[0])
            precondition(finder == [rows[1].mountPoint]
                         && manager.actionError == "No matching CrabCrypt volume is mounted.")
            let replacement = sessions.workspace(UUID(), selection: mounted[0].selection, mount: MountSession { _, _ in })
            replacement.mount.mount(helper: helper, path: replacement.selection.path, password: "test", pim: "",
                                    backup: false, prf: "sha512", keyfiles: [], slot: rows[0].slot)
            try await wait("reused slot to mount") { [.mounted, .idle].contains(replacement.mount.phase) }
            guard replacement.mount.phase == .mounted else {
                throw Failure(message: "Could not mount in freed slot: \(replacement.mount.message ?? "no diagnostic")")
            }
            do {
                _ = try await manager.loadVolumeProperties(for: rows[0].reference)
                preconditionFailure("A replacement volume returned properties for the old session.")
            } catch {
                precondition(error.localizedDescription == "This volume is no longer mounted.")
            }
            await manager.showInFinder(rows[0])
            precondition(finder == [rows[1].mountPoint] && manager.actionError?.contains("no longer mounted") == true)
            await manager.eject(rows[0])
            precondition(manager.actionError != nil && replacement.mount.phase == .mounted)
            await manager.maintain(.check, volume: rows[1])
            guard manager.maintenanceReport?.contains("Finished file system verification") == true else {
                throw Failure(message: "Filesystem check: \(manager.maintenanceReport ?? "no result")")
            }
            await replacement.mount.eject(using: manager.ejectVolume)
            try await wait("replacement volume to eject") { replacement.mount.phase == .idle }
            guard manager.freeSlots.contains(rows[0].slot),
                  manager.volumes.contains(where: { $0.reference == rows[1].reference }) else {
                throw Failure(message: "Workspace eject did not release just the replacement slot")
            }
            let file = URL(fileURLWithPath: rows[1].mountPoint).appendingPathComponent("DUMMY.TXT")
            guard try Data(contentsOf: file) == Data("Dummy".utf8) else {
                throw Failure(message: "Second VeraCrypt fixture was unreadable after the first was ejected")
            }
        } catch {
            try await ejectTestVolumes(sessions)
            throw error
        }
        try await ejectTestVolumes(sessions)
        print("Packaged worker listed two VeraCrypt fixtures, returned properties and ejected each individually.")
    }

    @MainActor private static func ejectTestVolumes(_ sessions: AppSessions<URL>) async throws {
        var result: Bool?
        let response = sessions.quit(show: { _ in }, reply: { result = $0 })
        if response == .terminateNow { return }
        try await wait("test mounts to close") { result != nil }
        guard result == true else { throw Failure(message: "Could not eject test mount") }
    }
}
