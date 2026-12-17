import AppKit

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
    private var checkCompletion: CheckedContinuation<Void, Never>?
    private(set) var quitting = false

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
        guard !checking, !quitting, !busy() else { return }
        let settings = options()
        if !settings.enabled || !settings.ejectWhenIdle { activity = VolumeInactivity() }
        guard settings.enabled else {
            if inBackground() && mayExit() { exit() }
            return
        }
        guard settings.ejectWhenIdle || (inBackground() && settings.exitWhenEmpty) else { return }
        checking = true
        defer {
            checking = false
            checkCompletion?.resume()
            checkCompletion = nil
        }
        do {
            let read = Task { try await snapshot(settings.ejectWhenIdle) }
            inventoryRead = read
            let result = await read.result
            inventoryRead = nil
            guard !read.isCancelled else { return }
            let volumes = try result.get()
            guard !quitting, !busy(), options() == settings else { return }
            if volumes.isEmpty && inBackground() && settings.exitWhenEmpty && mayExit() { exit(); return }
            if settings.ejectWhenIdle {
                let active = volumes.filter { $0.publicDetached != true }
                let idle = activity.idleVolumes(in: active, now: now(), idleMinutes: settings.idleMinutes)
                if !idle.isEmpty { await beforeAutomaticEject() }
                for volume in idle {
                    guard !quitting, !busy(), options() == settings else { return }
                    do { try await eject(volume, settings.forceAutomaticEject) }
                    catch { reportEject("\(volume.source)\n\(error.localizedDescription)") }
                }
            }
        } catch {
            reportList(error.localizedDescription)
        }
    }

    func finishCurrentCheck() async {
        inventoryRead?.cancel()
        if checking { await withCheckedContinuation { checkCompletion = $0 } }
    }

    // VeraCrypt gives busy files four seconds to close before its final quit attempt.
    @discardableResult
    func ejectForQuit(force: Bool, mayContinue: () -> Bool = { true }) async throws -> Bool {
        quitting = true
        defer { quitting = false }
        await finishCurrentCheck()
        guard mayContinue() else { return false }
        await beforeAutomaticEject()
        var remaining = try await snapshot(false)
        let deadline = now() + 4
        var finalErrors = [String]()
        attempts: while !remaining.isEmpty {
            let finalAttempt = now() >= deadline
            var failed = [(ListedVolume, String)]()
            for volume in remaining {
                guard mayContinue() else {
                    finalErrors += failed.map(\.1)
                    if finalErrors.isEmpty { return false }
                    break attempts
                }
                do { try await eject(volume, finalAttempt && force) }
                catch { failed.append((volume, error.localizedDescription)) }
            }
            if finalAttempt || failed.isEmpty {
                finalErrors += failed.map(\.1)
                break
            }
            await waitForRetry()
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
        }
        if !finalErrors.isEmpty {
            throw NSError(domain: "CrabCrypt", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: finalErrors.joined(separator: "\n")])
        }
        return true
    }
}
