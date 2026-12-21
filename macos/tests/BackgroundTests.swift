import AppKit
import Combine
import Foundation

private struct Busy: LocalizedError {
    var errorDescription: String? { "Volume in use" }
}

@main
struct BackgroundTests {
    static func row(slot: Int, id: String, read: Int = 0, source: String = "/fixture",
                    hiddenProtection: String? = nil, publicDetached: Bool? = nil) throws -> ListedVolume {
        var fields: [String: Any] = [
            "slot": slot, "session_id": id, "source": source, "device": "/dev/fixture",
            "mount_point": "", "read_only": true, "bytes_read": read, "bytes_written": 0,
        ]
        fields["hidden_protection"] = hiddenProtection
        fields["public_detached"] = publicDetached
        let data = try JSONSerialization.data(withJSONObject: fields)
        return try JSONDecoder().decode(ListedVolume.self, from: data)
    }

    @MainActor static func main() async throws {
        var windows = BackgroundWindows<Int>()
        precondition(!windows.inBackground)
        windows.opened(1)
        windows.opened(2)
        windows.closed(1)
        windows.closed(42)
        precondition(!windows.inBackground)
        windows.hideFromMenu()
        precondition(windows.inBackground)
        windows.opened(2)
        precondition(!windows.inBackground)
        windows.closed(2)
        precondition(windows.inBackground)

        try await checkLastEjectWithMenuOpen()

        let suite = "local.crabcrypt.background.tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let preferences = BackgroundPreferences(defaults: defaults)
        precondition(preferences.options == BackgroundOptions())
        preferences.options.ejectWhenIdle = true
        preferences.options.idleMinutes = 1
        preferences.options.forceAutomaticEject = false
        precondition(BackgroundPreferences(defaults: defaults).options == preferences.options)
        // The pre-sleep settings above encode without the new opt-in key.
        let legacy = BackgroundPreferences(defaults: defaults).options
        precondition(legacy.ejectWhenIdle && !legacy.ejectWhenSleeping && !legacy.forceAutomaticEject)
        preferences.options.ejectWhenSleeping = true
        let previous = BackgroundPreferences(defaults: defaults).options
        precondition(previous.ejectWhenSleeping && !previous.ejectWhenLocked && previous.ejectWhenIdle)
        preferences.options.ejectWhenLocked = true
        precondition(BackgroundPreferences(defaults: defaults).options.ejectWhenLocked)
        preferences.options.ejectWhenLocked = false
        precondition(BackgroundPreferences(defaults: defaults).options == previous)
        var updates = 0
        let observation = preferences.objectWillChange.sink { updates += 1 }
        preferences.options.enabled = false
        preferences.options.enabled = false
        preferences.options = preferences.options
        precondition(updates == 1)
        let launched = BackgroundPreferences(defaults: defaults, startInBackground: true)
        precondition(launched.options.enabled)
        launched.options.showFavoriteItems = false
        launched.options.showOpenItems = false
        launched.options.showEjectItems = false
        let savedMenu = BackgroundPreferences(defaults: defaults).options
        precondition(!savedMenu.enabled && !savedMenu.showFavoriteItems && !savedMenu.showOpenItems && !savedMenu.showEjectItems)
        // Importing the current launch override makes the temporary enabled state permanent.
        launched.applySavedOptions(launched.options)
        precondition(BackgroundPreferences(defaults: defaults).options == launched.options)
        preferences.options.enabled = true
        precondition(updates == 2)
        observation.cancel()

        var time = 0.0
        var rows = [try row(slot: 8, id: "first"), try row(slot: 9, id: "incomplete", publicDetached: true)]
        var ejected = [String]()
        var snapshots = 0
        var listFailure = false
        var exits = 0
        var wipes = 0
        var errors = [String]()
        var pendingEjectError = false
        let monitor = BackgroundController(snapshot: { _ in
            snapshots += 1
            if listFailure { throw Busy() }
            return rows
        }, eject: { volume, force in
            precondition(wipes > 0, "The idle eject started before clearing credentials.")
            ejected.append(volume.id)
            precondition(!force)
            throw Busy()
        }, now: { time }, beforeAutomaticEject: { wipes += 1 })
        func tick(background: Bool = false, busy: Bool = false) async {
            await monitor.tick(options: { preferences.options }, inBackground: { background }, busy: { busy },
                               mayExit: { !pendingEjectError }, exit: { exits += 1 },
                               reportList: { errors.append($0) }, reportEject: { pendingEjectError = true; errors.append($0) })
        }
        await tick()
        time = 61
        await tick(busy: true)
        precondition(snapshots == 1 && ejected.isEmpty && wipes == 0)
        await tick()
        precondition(ejected == ["first"] && errors == ["/fixture\nVolume in use"] && exits == 0 && wipes == 1)
        preferences.options.ejectWhenIdle = false
        await tick(background: true)
        precondition(exits == 0)
        rows = []
        listFailure = true
        await tick(background: true)
        precondition(exits == 0)
        listFailure = false
        await tick(background: true)
        precondition(exits == 0)
        pendingEjectError = false
        await tick(background: true)
        precondition(exits == 1)
        preferences.options.exitWhenEmpty = false
        await tick(background: true)
        precondition(exits == 1)
        preferences.options.enabled = false
        await tick(background: true)
        precondition(exits == 2)

        let defaultsForQuit = BackgroundOptions()
        let manualForce = defaultsForQuit.allowsForcedEjectOnQuit(automaticExit: false, event: nil)
        precondition(!manualForce)
        precondition(defaultsForQuit.allowsForcedEjectOnQuit(automaticExit: true, event: nil))
        precondition(!preferences.options.allowsForcedEjectOnQuit(automaticExit: true, event: nil))
        try await quit(force: manualForce)
        for attribute in [false, true] {
            let quitEvent = NSAppleEventDescriptor(eventClass: kCoreEventClass, eventID: kAEQuitApplication,
                                                   targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID),
                                                   transactionID: AETransactionID(kAnyTransactionID))
            precondition(!defaultsForQuit.allowsForcedEjectOnQuit(automaticExit: false, event: quitEvent))
            for reason in [kAEReallyLogOut, kAEShutDown, kAERestart] {
                let descriptor = NSAppleEventDescriptor(enumCode: reason)
                if attribute { quitEvent.setAttribute(descriptor, forKeyword: kAEQuitReason) }
                else { quitEvent.setParam(descriptor, forKeyword: kAEQuitReason) }
                precondition(defaultsForQuit.allowsForcedEjectOnQuit(automaticExit: false, event: quitEvent))
                precondition(!preferences.options.allowsForcedEjectOnQuit(automaticExit: false, event: quitEvent))
            }
        }
        try await quit(force: true)
        try await reusedSlotOnQuit()
        try await lateWriteOnQuit()
        try await failedWriteDuringQuit()
        try await quitReportsIncompleteEject()
        try await checkScreenLock()
        try await checkLockDuringSleep()
        try await checkSystemSleep()
        try await checkSleepArrivals()
        try await cancelInventoryReadDuringQuit()
        try await waitForCommittedEjectDuringQuit()
        try await checkSleepDuringQuit()
        try activeProtectionWarnings()
        try await workerArguments()
        print("Background settings, window close, inactive volumes, guarded quit and busy workers passed.")
    }

    @MainActor private static func checkLastEjectWithMenuOpen() async throws {
        var windows = BackgroundWindows<Int>()
        var menuVisible = false
        windows.menuIsVisible = { menuVisible }
        windows.opened(1)
        windows.closed(1)
        var mounted = [try row(slot: 1, id: "last")]
        var exits = 0
        var openDuringSnapshot = false
        let monitor = BackgroundController(snapshot: { _ in
            if openDuringSnapshot { menuVisible = true }
            return mounted
        }, eject: { _, _ in preconditionFailure("Closing the window ejected the volume") })
        let checkExit: @MainActor () async -> Void = {
            await monitor.tick(options: { BackgroundOptions() }, inBackground: { windows.inBackground },
                               busy: { false }, mayExit: { true }, exit: { exits += 1 },
                               reportList: { _ in preconditionFailure() }, reportEject: { _ in preconditionFailure() })
        }
        await checkExit()
        precondition(exits == 0)
        mounted.removeAll()
        openDuringSnapshot = true
        await checkExit()
        precondition(menuVisible && exits == 0 && !windows.inBackground)
        openDuringSnapshot = false
        await checkExit()
        precondition(exits == 0)
        menuVisible = false
        await checkExit()
        precondition(exits == 1)
    }

    @MainActor private static func checkSleepArrivals() async throws {
        var settings = BackgroundOptions()
        settings.ejectWhenSleeping = true
        settings.forceAutomaticEject = false
        let first = try row(slot: 1, id: "first")
        let second = try row(slot: 1, id: "replacement")
        let third = try row(slot: 2, id: "late")
        var rows = [ListedVolume]()
        var attempts = [String]()
        let controller = BackgroundController(snapshot: { _ in
            defer { if rows.isEmpty { rows = [first] } }
            return rows
        }, eject: { volume, force in
            precondition(!force)
            attempts.append(volume.id)
            switch volume.id {
            case first.id: rows = [second]
            case second.id: rows.append(third)
            default: break
            }
        })
        try await controller.ejectForSessionEvent(.sleep, options: settings, mayContinue: { true })
        precondition(attempts == [first.id, second.id, third.id], "Sleep missed a late mount or repeated a successful eject")

        var time: TimeInterval = 0
        attempts.removeAll()
        rows = [first]
        settings.forceAutomaticEject = true
        let busy = BackgroundController(snapshot: { _ in rows }, eject: { volume, force in
            precondition(force == (volume.id == first.id && time >= 4))
            attempts.append(volume.id)
            if volume.id == first.id { throw Busy() }
        }, now: { time }, waitForRetry: { time += 4; rows.append(third) })
        do {
            try await busy.ejectForSessionEvent(.sleep, options: settings, mayContinue: { true })
            preconditionFailure("A late mount hid a busy volume")
        } catch {
            precondition(error.localizedDescription == "Volume in use" && attempts == [first.id, first.id, third.id])
        }
    }

    @MainActor private static func checkScreenLock() async throws {
        var settings = BackgroundOptions()
        var rows = [try row(slot: 2, id: "lock")]
        var events = [String]()
        var time: TimeInterval = 0
        let controller = BackgroundController(snapshot: { _ in rows }, eject: { _, force in
            events.append(force ? "forced" : "normal")
            guard force else { throw Busy() }
            rows.removeAll()
        }, now: { time }, waitForRetry: { time += 4 }, beforeAutomaticEject: { events.append("clear") })
        let monitor = SystemSessionMonitor(options: { settings }) { event, options in
            precondition(event == .lock)
            do { try await controller.ejectForSessionEvent(event, options: options, mayContinue: { true }) }
            catch { events.append(error.localizedDescription) }
        }
        monitor.resumeAfterUnlock = { events.append("resume") }
        let lock = SystemSessionMonitor.screenLocked
        let unlock = SystemSessionMonitor.screenUnlocked
        monitor.handleScreenChange(lock, sessionLocked: true)
        monitor.handleScreenChange(unlock, sessionLocked: false)
        await monitor.finishPendingEjects()
        precondition(events.isEmpty && !rows.isEmpty)

        settings.ejectWhenLocked = true
        settings.forceAutomaticEject = false
        monitor.handleScreenChange(lock, sessionLocked: false)
        monitor.handleScreenChange(NSWorkspace.screensDidSleepNotification, sessionLocked: true)
        monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) {}
        await monitor.finishPendingEjects()
        precondition(events.isEmpty)
        monitor.handleScreenChange(lock, sessionLocked: true)
        monitor.handleScreenChange(lock, sessionLocked: true)
        monitor.handleScreenChange(unlock, sessionLocked: true)
        await monitor.finishPendingEjects()
        precondition(events == ["clear", "normal", "normal", "Volume in use"] && !rows.isEmpty)
        monitor.handleScreenChange(unlock, sessionLocked: false)
        precondition(events.last == "resume")

        events.removeAll()
        settings.forceAutomaticEject = true
        monitor.handleScreenChange(lock, sessionLocked: true)
        monitor.handleScreenChange(unlock, sessionLocked: false)
        monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) { events.append("ack") }
        let finished = AsyncStream<Void>.makeStream()
        monitor.afterPendingEjects {
            events.append("reply")
            finished.continuation.yield(())
        }
        var completed = finished.stream.makeAsyncIterator()
        _ = await completed.next()
        precondition(events == ["clear", "normal", "forced", "resume", "ack", "reply"] && rows.isEmpty)
    }

    @MainActor private static func checkLockDuringSleep() async throws {
        for lockFirst in [false, true] {
            var settings = BackgroundOptions()
            settings.ejectWhenSleeping = true
            settings.ejectWhenLocked = true
            var rows = [try row(slot: 3, id: "shared")]
            var events = [String]()
            let ejecting = AsyncStream<Void>.makeStream()
            let overlapping = AsyncStream<Void>.makeStream()
            let finished = AsyncStream<Void>.makeStream()
            let controller = BackgroundController(snapshot: { _ in rows }, eject: { _, _ in
                precondition(events.isEmpty)
                events.append("eject")
                ejecting.continuation.yield(())
                var waiting = overlapping.stream.makeAsyncIterator()
                _ = await waiting.next()
                rows.removeAll()
            })
            let monitor = SystemSessionMonitor(options: { settings }) { event, settings in
                if (event == .lock) != lockFirst { overlapping.continuation.yield(()) }
                do { try await controller.ejectForSessionEvent(event, options: settings, mayContinue: { true }) }
                catch { preconditionFailure(error.localizedDescription) }
            }
            let signal: (Bool) -> Void = { lock in
                if lock {
                    monitor.handleScreenChange(SystemSessionMonitor.screenLocked, sessionLocked: true)
                } else {
                    monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) { events.append("ack") }
                }
            }
            signal(lockFirst)
            var started = ejecting.stream.makeAsyncIterator()
            _ = await started.next()
            signal(!lockFirst)
            monitor.afterPendingEjects {
                events.append("reply")
                finished.continuation.yield(())
            }
            var completed = finished.stream.makeAsyncIterator()
            _ = await completed.next()
            precondition(rows.isEmpty && events == ["eject", "ack", "reply"])
        }
    }

    @MainActor private static func checkSystemSleep() async throws {
        var settings = BackgroundOptions()
        settings.ejectWhenQuitting = false
        let volume = try row(slot: 8, id: "sleep")
        var events = [String]()
        let controller = BackgroundController(snapshot: { verbose in
            precondition(!verbose)
            return [volume]
        }, eject: { _, force in
            events.append(force ? "forced" : "normal")
        }, beforeAutomaticEject: { events.append("clear") })
        let monitor = SystemSessionMonitor(options: { settings }) { event, settings in
            do { try await controller.ejectForSessionEvent(event, options: settings, mayContinue: { true }) }
            catch { preconditionFailure(error.localizedDescription) }
        }
        monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) {}
        await monitor.finishPendingEjects()
        precondition(events.isEmpty)
        settings.ejectWhenSleeping = true
        monitor.handlePowerMessage(SystemSessionMonitor.canSystemSleep) { events.append("allow") }
        precondition(events == ["allow"])
        monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) { events.append("ack") }
        await monitor.finishPendingEjects()
        precondition(events == ["allow", "clear", "normal", "ack"])

        var resumed = 0
        monitor.resumeAfterSleep = { resumed += 1 }
        for message in [SystemSessionMonitor.systemHasPoweredOn, SystemSessionMonitor.systemWillNotSleep] {
            monitor.handlePowerMessage(message) { preconditionFailure("Wake needs no acknowledgement") }
        }
        precondition(resumed == 2)

        var writing = false
        let busy = BackgroundController(snapshot: { _ in [volume] }, eject: { _, force in
            precondition(!writing && !force)
            throw Busy()
        }, waitForRetry: { writing = true })
        do {
            try await busy.ejectForSessionEvent(.sleep, options: settings, mayContinue: { !writing })
            preconditionFailure("An import starting during a sleep retry must block automatic eject.")
        } catch { precondition(writing && error.localizedDescription.contains("before sleep")) }
    }

    @MainActor private static func cancelInventoryReadDuringQuit() async throws {
        let volume = try row(slot: 8, id: "idle")
        let enteredRead = AsyncStream<Void>.makeStream()
        var options = BackgroundOptions()
        options.ejectWhenIdle = true
        options.idleMinutes = 1
        var time: TimeInterval = 0
        var readCancelled = false
        let monitor = BackgroundController(snapshot: { _ in
            if time > 0 {
                enteredRead.continuation.yield(())
                try? await Task.sleep(for: .seconds(4))
                readCancelled = Task.isCancelled
            }
            return [volume]
        }, eject: { _, _ in preconditionFailure("A cancelled inventory read requested eject.") }, now: { time },
           beforeAutomaticEject: { preconditionFailure("A cancelled inventory read requested credential cleanup.") })
        let tick: @MainActor () async -> Void = {
            await monitor.tick(options: { options }, inBackground: { false }, busy: { false },
                               mayExit: { false }, exit: { preconditionFailure() },
                               reportList: { _ in preconditionFailure("A cancelled inventory read reported an error.") },
                               reportEject: { _ in preconditionFailure() })
        }
        await tick()
        time = 61
        let reading = Task { await tick() }
        var started = enteredRead.stream.makeAsyncIterator()
        _ = await started.next()
        await monitor.finishCurrentCheck()
        await reading.value
        precondition(readCancelled)
    }

    @MainActor private static func waitForCommittedEjectDuringQuit() async throws {
        let volume = try row(slot: 8, id: "idle")
        let enteredEject = AsyncStream<Void>.makeStream()
        let releaseEject = AsyncStream<Void>.makeStream()
        let enteredQuit = AsyncStream<Void>.makeStream()
        var options = BackgroundOptions()
        options.ejectWhenIdle = true
        options.idleMinutes = 1
        var time: TimeInterval = 0
        var events = [String]()
        let monitor = BackgroundController(snapshot: { _ in [volume] }, eject: { _, _ in
            enteredEject.continuation.yield(())
            var released = releaseEject.stream.makeAsyncIterator()
            _ = await released.next()
            precondition(!Task.isCancelled)
            events.append("eject")
        }, now: { time })
        let tick: @MainActor () async -> Void = {
            await monitor.tick(options: { options }, inBackground: { false }, busy: { false },
                               mayExit: { false }, exit: { preconditionFailure() },
                               reportList: { _ in preconditionFailure() }, reportEject: { _ in preconditionFailure() })
        }
        await tick()
        time = 61
        let ejecting = Task { await tick() }
        var startingEject = enteredEject.stream.makeAsyncIterator()
        _ = await startingEject.next()
        let quitting = Task {
            enteredQuit.continuation.yield(())
            await monitor.finishCurrentCheck()
            events.append("quit")
        }
        var startingQuit = enteredQuit.stream.makeAsyncIterator()
        _ = await startingQuit.next()
        let sleeping = Task {
            enteredQuit.continuation.yield(())
            await monitor.finishCurrentCheck()
            events.append("sleep")
        }
        _ = await startingQuit.next()
        precondition(events.isEmpty)
        releaseEject.continuation.yield(())
        await ejecting.value
        await quitting.value
        await sleeping.value
        precondition(events.first == "eject" && events.dropFirst().sorted() == ["quit", "sleep"])
    }

    @MainActor static func quitReportsIncompleteEject() async throws {
        var volume = try row(slot: 5, id: "private-cleanup")
        var attempts = 0
        let report = "The private disk could not be closed."
        let controller = BackgroundController(snapshot: { _ in [volume] }, eject: { _, _ in
            attempts += 1
            volume = try row(slot: 5, id: "private-cleanup", publicDetached: true)
            throw NSError(domain: "CrabCrypt", code: 1, userInfo: [NSLocalizedDescriptionKey: report])
        }, now: { 0 }, waitForRetry: {})
        do {
            _ = try await controller.ejectForQuit(force: true)
            preconditionFailure("Incomplete eject allowed quit to proceed")
        } catch {
            precondition(attempts == 1 && error.localizedDescription == report,
                         "Quit retried or lost the detached disk's cleanup failure")
        }
    }

    @MainActor private static func quit(force: Bool) async throws {
        var time = 0.0
        var attempts = [(id: String, force: Bool)]()
        var wipes = 0
        var fileOpen = true
        var rows = [try row(slot: 2, id: "ready"), try row(slot: 3, id: "busy")]
        let monitor = BackgroundController(snapshot: { _ in rows }, eject: { volume, forced in
            precondition(wipes == (fileOpen ? 1 : 2), "The quit eject started before clearing credentials.")
            attempts.append((volume.id, forced))
            if volume.id == "busy" && fileOpen && !forced { throw Busy() }
            rows.removeAll { $0.id == volume.id }
        }, now: { time }, waitForRetry: { time += 0.5 }, beforeAutomaticEject: { wipes += 1 })
        do {
            try await monitor.ejectForQuit(force: force)
            precondition(force && rows.isEmpty)
        } catch {
            precondition(!force && error.localizedDescription == "Volume in use" && rows.map(\.id) == ["busy"])
        }
        precondition(attempts.filter { $0.id == "ready" }.count == 1 && time == 4 && wipes == 1)
        precondition(attempts.dropLast().allSatisfy { !$0.force } && attempts.last?.force == force)
        if !force {
            fileOpen = false
            attempts.removeAll()
            let allowed = try await monitor.ejectForQuit(force: force)
            precondition(allowed && rows.isEmpty && attempts.map(\.id) == ["busy"] && !attempts[0].force)
        }
    }

    @MainActor private static func reusedSlotOnQuit() async throws {
        var rows = [try row(slot: 2, id: "old")]
        let replacement = try row(slot: 2, id: "new")
        var attempts = [String]()
        let monitor = BackgroundController(snapshot: { _ in rows }, eject: { volume, _ in
            attempts.append(volume.id)
            throw Busy()
        }, waitForRetry: { rows = [replacement] })
        do { try await monitor.ejectForQuit(force: true); preconditionFailure("Lost final worker error") }
        catch { precondition(error.localizedDescription == "Volume in use" && attempts == ["old"]) }
    }

    @MainActor private static func workerArguments() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let worker = directory.appendingPathComponent("background-worker")
        let script = #"""
        #!/bin/sh
        [ "$1" = "--no-hardware-crypto" ] && shift
        echo "$*" >> "$0.calls"
        if [ "$*" = "list --verbose" ] && [ -f "$0.block" ]; then
          : > "$0.started"
          exec /bin/sleep 8
        fi
        case "$*" in
          "list"|"list --verbose") echo '[{"slot":6,"session_id":"expected","source":"/test","device":"/dev/test","mount_point":"","read_only":false}]' ;;
          "dismount --app-events --slot 6 --session-id expected"|"dismount --app-events --slot 6 --session-id expected --force")
            echo '{"protected_sources":[],"errors":[]}' ;;
          *) exit 1 ;;
        esac
        """#
        try Data(script.utf8).write(to: worker)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: worker.path)
        let manager = VolumeManager(helper: worker)
        for force in [false, true] {
            let status = try await manager.snapshot(verbose: !force)
            precondition(status.count == 1)
            try await manager.dismount(status[0], force: force)
        }
        let commands = try String(contentsOfFile: worker.path + ".calls", encoding: .utf8).split(separator: "\n")
        precondition(commands == ["list --verbose", "dismount --app-events --slot 6 --session-id expected",
                                  "list", "dismount --app-events --slot 6 --session-id expected --force"])

        try Data().write(to: worker.appendingPathExtension("block"))
        let listing = Task { try await manager.snapshot() }
        let started = worker.appendingPathExtension("started").path
        let deadline = ContinuousClock.now + .seconds(4)
        while !FileManager.default.fileExists(atPath: started) {
            guard ContinuousClock.now < deadline else {
                listing.cancel()
                throw WorkerRequestError("The test inventory helper did not start.")
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        let cancelled = ContinuousClock.now
        listing.cancel()
        do {
            _ = try await listing.value
            preconditionFailure("The inventory helper returned a completed listing after cancellation.")
        } catch is CancellationError {
            precondition(cancelled.duration(to: .now) < .seconds(4), "The cancelled helper ran until it exited on its own.")
        }
    }

    @MainActor private static func lateWriteOnQuit() async throws {
        let volume = try row(slot: 1, id: "writing")
        var writing = false
        var attempts = [Bool]()
        let monitor = BackgroundController(snapshot: { _ in [volume] }, eject: { _, force in
            attempts.append(force)
            throw Busy()
        }, waitForRetry: { writing = true })
        let complete = try await monitor.ejectForQuit(force: true, mayContinue: { !writing })
        precondition(!complete && attempts == [false])
    }

    @MainActor private static func failedWriteDuringQuit() async throws {
        let rows = [try row(slot: 1, id: "failed"), try row(slot: 2, id: "second")]
        let failure = NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "Final write failed."])
        for veto in [true, false] {
            var attempted = false
            let monitor = BackgroundController(snapshot: { _ in
                if attempted { throw Busy() }
                return rows
            }, eject: { _, _ in
                attempted = true
                throw failure
            }, waitForRetry: {})
            do {
                _ = try await monitor.ejectForQuit(force: false, mayContinue: { !veto || !attempted })
                preconditionFailure("An unsuccessful eject was omitted during quit")
            } catch {
                precondition(error.localizedDescription.contains("Final write failed."))
            }
        }
    }

    @MainActor private static func activeProtectionWarnings() throws {
        let affected = try row(slot: 2, id: "original", source: "/protected.hc", hiddenProtection: "triggered")
        let other = try row(slot: 3, id: "unaffected", source: "/other.hc", hiddenProtection: "enabled")
        let replacement = try row(slot: 2, id: "replacement", source: "/protected.hc", hiddenProtection: "triggered")
        var notices = 0
        let manager = VolumeManager(helper: nil)
        manager.onProtectionWarning = { notices += 1 }
        manager.reportActiveProtection([affected, other])
        precondition(notices == 1)
        precondition(manager.protectionWarnings == [HiddenProtection.warning(source: affected.source)])
        manager.dismissProtectionWarnings()
        manager.reportActiveProtection([affected, other])
        precondition(notices == 1 && manager.protectionWarnings.isEmpty)
        manager.reportActiveProtection([replacement, other])
        precondition(notices == 2 && manager.protectionWarnings.count == 1)
        manager.reportActiveProtection([affected, other])
        precondition(notices == 3 && manager.protectionWarnings.count == 1)
    }

    @MainActor private static func checkSleepDuringQuit() async throws {
        for ejectOnQuit in [false, true] {
            var options = BackgroundOptions()
            options.ejectWhenQuitting = ejectOnQuit
            options.ejectWhenSleeping = true
            let quitBusy = AsyncStream<Void>.makeStream()
            let sleepStarted = AsyncStream<Void>.makeStream()
            let finished = AsyncStream<Void>.makeStream()
            var events = [String]()
            var rows = [try row(slot: 1, id: "busy")]
            var now = 0.0
            let controller = BackgroundController(snapshot: { _ in rows }, eject: { _, force in
                if ejectOnQuit && !force { throw Busy() }
                events.append("eject")
                rows.removeAll()
            }, now: { now }, waitForRetry: {
                now += 4
                if events.isEmpty {
                    events.append("quit busy")
                    quitBusy.continuation.yield(())
                    var started = sleepStarted.stream.makeAsyncIterator()
                    _ = await started.next()
                }
            })
            let monitor = SystemSessionMonitor(options: { options }) { event, options in
                events.append("sleep")
                sleepStarted.continuation.yield(())
                do { try await controller.ejectForSessionEvent(event, options: options, mayContinue: { true }) }
                catch { preconditionFailure(error.localizedDescription) }
            }
            if options.ejectWhenQuitting {
                let quit = Task {
                    do {
                        try await controller.ejectForQuit(force: false)
                        preconditionFailure("Quit forced an open file")
                    } catch { precondition(error.localizedDescription == "Volume in use") }
                }
                var busy = quitBusy.stream.makeAsyncIterator()
                _ = await busy.next()
                monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) { events.append("ack") }
                await quit.value
            } else {
                monitor.handlePowerMessage(SystemSessionMonitor.systemWillSleep) { events.append("ack") }
            }
            monitor.afterPendingEjects {
                events.append("reply")
                finished.continuation.yield(())
            }
            var completed = finished.stream.makeAsyncIterator()
            _ = await completed.next()
            let expected = (ejectOnQuit ? ["quit busy"] : []) + ["sleep", "eject", "ack", "reply"]
            precondition(events == expected && rows.isEmpty)
        }
    }
}
