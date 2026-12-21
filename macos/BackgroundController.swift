import AppKit
import IOKit
import IOKit.pwr_mgt

enum SessionEvent {
    case sleep, lock
}

extension BackgroundOptions {
    func allowsForcedEjectOnQuit(automaticExit: Bool, event: NSAppleEventDescriptor?) -> Bool {
        guard forceAutomaticEject else { return false }
        if automaticExit { return true }
        guard let event, event.eventID == kAEQuitApplication else { return false }
        // The SDK specifies a parameter. macOS also delivers the reason as an event attribute.
        let reason = event.paramDescriptor(forKeyword: kAEQuitReason) ?? event.attributeDescriptor(forKeyword: kAEQuitReason)
        switch reason?.enumCodeValue {
        case kAEReallyLogOut, kAEShutDown, kAERestart: return true
        default: return false
        }
    }
}

@MainActor
final class BackgroundController {
    private let snapshot: (Bool) async throws -> [ListedVolume]
    private let eject: (ListedVolume, Bool) async throws -> Void
    private let now: () -> TimeInterval
    private let waitForRetry: () async -> Void
    private let beforeAutomaticEject: @MainActor () async -> Void
    private var activity = VolumeInactivity()
    private var checking = false
    private var inventoryRead: Task<[ListedVolume], Error>?
    private var checkWaiters = [CheckedContinuation<Void, Never>]()

    init(snapshot: @escaping (Bool) async throws -> [ListedVolume],
         eject: @escaping (ListedVolume, Bool) async throws -> Void,
         now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         waitForRetry: @escaping () async -> Void = { try? await Task.sleep(for: .milliseconds(500)) },
         beforeAutomaticEject: @escaping @MainActor () async -> Void = {}) {
        self.snapshot = snapshot
        self.eject = eject
        self.now = now
        self.waitForRetry = waitForRetry
        self.beforeAutomaticEject = beforeAutomaticEject
    }

    func tick(options: () -> BackgroundOptions, inBackground: () -> Bool, busy: () -> Bool,
              mayExit: () -> Bool, exit: () -> Void, reportList: (String) -> Void, reportEject: (String) -> Void) async {
        guard !checking, !busy() else { return }
        let settings = options()
        if !settings.enabled || !settings.ejectWhenIdle { activity = VolumeInactivity() }
        guard settings.enabled else {
            if inBackground() && mayExit() { exit() }
            return
        }
        guard settings.ejectWhenIdle || (inBackground() && settings.exitWhenEmpty) else { return }
        checking = true
        defer { finishCheck() }
        do {
            let read = Task { try await snapshot(settings.ejectWhenIdle) }
            inventoryRead = read
            let result = await read.result
            inventoryRead = nil
            guard !read.isCancelled else { return }
            let volumes = try result.get()
            guard checkWaiters.isEmpty, !busy(), options() == settings else { return }
            if volumes.isEmpty && inBackground() && settings.exitWhenEmpty && mayExit() { exit(); return }
            if settings.ejectWhenIdle {
                let active = volumes.filter { $0.publicDetached != true }
                let idle = activity.idleVolumes(in: active, now: now(), idleMinutes: settings.idleMinutes)
                if !idle.isEmpty { await beforeAutomaticEject() }
                for volume in idle {
                    guard checkWaiters.isEmpty, !busy(), options() == settings else { return }
                    do { try await eject(volume, settings.forceAutomaticEject) }
                    catch { reportEject("\(volume.source)\n\(error.localizedDescription)") }
                }
            }
        } catch {
            reportList(error.localizedDescription)
        }
    }

    private func finishCheck() {
        checking = false
        for waiter in checkWaiters { waiter.resume() }
        checkWaiters.removeAll()
    }

    // Sleep and quit can both arrive during an idle check. Only cancel a pending
    // inventory read, then let each request finish its own eject pass in turn.
    func finishCurrentCheck() async {
        inventoryRead?.cancel()
        while checking { await withCheckedContinuation { checkWaiters.append($0) } }
    }

    func ejectForSessionEvent(_ event: SessionEvent, options: BackgroundOptions, mayContinue: () -> Bool) async throws {
        guard try await ejectForQuit(force: options.forceAutomaticEject, includeArrivals: true, mayContinue: mayContinue) else {
            throw NSError(domain: "CrabCrypt", code: 1, userInfo: [
                NSLocalizedDescriptionKey: event == .sleep
                    ? "CrabCrypt was busy and couldn’t finish ejecting volumes before sleep."
                    : "CrabCrypt was busy and couldn’t finish ejecting volumes when the screen locked."
            ])
        }
    }

    // VeraCrypt gives busy files four seconds to close before its final quit attempt.
    @discardableResult
    func ejectForQuit(force: Bool, includeArrivals: Bool = false, mayContinue: () -> Bool = { true }) async throws -> Bool {
        await finishCurrentCheck()
        checking = true
        defer { finishCheck() }
        guard mayContinue() else { return false }
        await beforeAutomaticEject()
        var remaining = try await snapshot(false)
        let deadline = now() + 4
        var finalErrors = [String]()
        var attempted = Set<ListedVolume.ID>()
        attempts: repeat {
            let finalAttempt = now() >= deadline
            var failed = [(ListedVolume, String)]()
            for volume in remaining {
                guard mayContinue() else {
                    finalErrors += failed.map(\.1)
                    if finalErrors.isEmpty { return false }
                    break attempts
                }
                let newArrival = includeArrivals && attempted.insert(volume.id).inserted
                do { try await eject(volume, finalAttempt && force && !newArrival) }
                catch { failed.append((volume, error.localizedDescription)) }
            }
            if finalAttempt || failed.isEmpty {
                finalErrors += failed.map(\.1)
                guard includeArrivals else { break }
                failed.removeAll()
            } else {
                await waitForRetry()
            }
            let current: [ListedVolume]
            do { current = try await snapshot(false) }
            catch {
                finalErrors += failed.map(\.1)
                finalErrors.append(error.localizedDescription)
                break
            }
            remaining = failed.compactMap { volume, error in
                if let attached = current.first(where: { $0.id == volume.id }), attached.publicDetached != true {
                    return attached
                }
                finalErrors.append(error)
                return nil
            }
            if includeArrivals {
                remaining += current.filter { !attempted.contains($0.id) }
            }
        } while !remaining.isEmpty
        if !finalErrors.isEmpty {
            throw NSError(domain: "CrabCrypt", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: finalErrors.joined(separator: "\n")])
        }
        return true
    }
}

// Let automatic eject finish before acknowledging system sleep or replying to Quit.
@MainActor
final class SystemSessionMonitor {
    // IOKit/IOMessage.h defines these through macros unavailable in Swift.
    static let canSystemSleep: UInt32 = 0xe000_0270
    static let systemWillSleep: UInt32 = 0xe000_0280
    static let systemWillNotSleep: UInt32 = 0xe000_0290
    static let systemHasPoweredOn: UInt32 = 0xe000_0300
    static let screenLocked = Notification.Name("com.apple.screenIsLocked")
    static let screenUnlocked = Notification.Name("com.apple.screenIsUnlocked")
    var resumeAfterUnlock: (@MainActor () -> Void)?
    var resumeAfterSleep: (@MainActor () -> Void)?

    private var service: io_connect_t = 0
    private var port: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var pendingSleep: Task<Void, Never>?
    private var pendingLock: Task<Void, Never>?
    private var locked = false
    private let options: () -> BackgroundOptions
    private let prepareForEject: @MainActor (SessionEvent, BackgroundOptions) async -> Void

    init(options: @escaping () -> BackgroundOptions,
         prepareForEject: @escaping @MainActor (SessionEvent, BackgroundOptions) async -> Void) {
        self.options = options
        self.prepareForEject = prepareForEject
    }

    func startMonitoring() -> Bool {
        for name in [Self.screenLocked, Self.screenUnlocked] {
            DistributedNotificationCenter.default().addObserver(self, selector: #selector(screenChanged),
                                                                name: name, object: nil, suspensionBehavior: .deliverImmediately)
        }
        service = IORegisterForSystemPower(Unmanaged.passUnretained(self).toOpaque(), &port, { ref, _, message, argument in
            let monitor = Unmanaged<SystemSessionMonitor>.fromOpaque(ref!).takeUnretainedValue()
            let id = Int(bitPattern: argument)
            MainActor.assumeIsolated {
                monitor.handlePowerMessage(message) { IOAllowPowerChange(monitor.service, id) }
            }
        }, &notifier)
        guard service != 0 else { return false }
        IONotificationPortSetDispatchQueue(port, .main)
        return true
    }

    @objc private func screenChanged(_ note: Notification) {
        // Distributed notifications can come from other apps. Confirm the lock
        // in this login session before allowing an automatic (possibly forced) eject.
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        handleScreenChange(note.name, sessionLocked: session?["CGSSessionScreenIsLocked"] as? Bool == true)
    }

    func handleScreenChange(_ name: Notification.Name, sessionLocked: Bool) {
        if name == Self.screenUnlocked && !sessionLocked {
            guard locked else { return }
            locked = false
            if pendingLock == nil { resumeAfterUnlock?() }
            return
        }
        guard name == Self.screenLocked, sessionLocked, !locked else { return }
        let settings = options()
        guard settings.ejectWhenLocked else { return }
        locked = true
        guard pendingLock == nil else { return }
        pendingLock = Task {
            await prepareForEject(.lock, settings)
            pendingLock = nil
            if !locked { resumeAfterUnlock?() }
        }
    }

    func handlePowerMessage(_ message: UInt32, acknowledge: @escaping () -> Void) {
        switch message {
        case Self.systemHasPoweredOn, Self.systemWillNotSleep:
            resumeAfterSleep?()
        case Self.canSystemSleep:
            acknowledge()
        case Self.systemWillSleep:
            let settings = options()
            pendingSleep = Task {
                if settings.ejectWhenSleeping { await prepareForEject(.sleep, settings) }
                await pendingLock?.value
                acknowledge()
                pendingSleep = nil
            }
        default:
            break
        }
    }

    func finishPendingEjects() async {
        while let task = pendingSleep ?? pendingLock { await task.value }
    }

    func afterPendingEjects(_ completion: @escaping @MainActor () -> Void) {
        guard pendingSleep != nil || pendingLock != nil else { completion(); return }
        Task {
            await finishPendingEjects()
            completion()
        }
    }

    func stopMonitoring() {
        DistributedNotificationCenter.default().removeObserver(self)
        guard service != 0 else { return }
        IODeregisterForSystemPower(&notifier)
        IOServiceClose(service)
        IONotificationPortDestroy(port)
    }
}
