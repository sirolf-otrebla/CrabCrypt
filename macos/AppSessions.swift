import AppKit
import Combine

@MainActor
final class VolumeWorkspace<Selection>: ObservableObject, Identifiable {
    let id: UUID
    let mount: MountSession
    let creation = DiskCreationSession()
    @Published var selection: Selection
    fileprivate var closed = false
    fileprivate var observation: AnyCancellable?

    init(id: UUID, selection: Selection, mount: MountSession) {
        self.id = id
        self.selection = selection
        self.mount = mount
    }
}

@MainActor
final class AppSessions<Selection>: ObservableObject {
    private var windows = [UUID: VolumeWorkspace<Selection>]()
    private var terminating = false
    @Published private(set) var revision = 0
    var reportEjectWarning: ((String) -> Void)?
    var reportBackgroundEjectError: ((String) -> Void)?

    var creatingWorkspaceID: UUID? {
        windows.values.first { $0.creation.phase.isWorking }?.id
    }

    var hasPendingWork: Bool {
        creatingWorkspaceID != nil || windows.values.contains {
            ($0.mount.phase != .idle && $0.mount.phase != .mounted) || $0.mount.addingFiles || $0.mount.hasMountCommand
        }
    }

    var hasMountCommands: Bool { windows.values.contains { $0.mount.hasMountCommand } }

    var writingWorkspaceID: UUID? {
        creatingWorkspaceID ?? windows.values.first { $0.mount.addingFiles }?.id
    }

    func existingWorkspace(where matches: (VolumeWorkspace<Selection>) -> Bool) -> VolumeWorkspace<Selection>? {
        windows.values.first(where: matches)
    }

    func workspace(_ id: UUID, selection: @autoclosure () -> Selection,
                   mount: MountSession? = nil) -> VolumeWorkspace<Selection> {
        if let existing = windows[id] { return existing }
        let workspace = VolumeWorkspace(id: id, selection: selection(), mount: mount ?? MountSession())
        windows[id] = workspace
        workspace.observation = workspace.mount.$phase.combineLatest(workspace.creation.$phase, workspace.mount.$addingFiles,
                                                                      workspace.mount.$publicDiskDetached.removeDuplicates())
            .dropFirst()
            .sink { [weak self, weak workspace] mounting, creation, importing, _ in
                guard let self, let workspace, windows[id] === workspace else { return }
                revision += 1
                if mounting == .idle && (workspace.closed || terminating),
                   let warning = workspace.mount.ejectWarning, let reportEjectWarning {
                    workspace.mount.dismissEjectWarning()
                    reportEjectWarning(warning)
                }
                if workspace.closed && mounting == .idle && !creation.isWorking && !importing {
                    if let failure = workspace.mount.terminalEjectFailure {
                        if terminating { return }
                        if !failure.dismountReplyDelivered { reportBackgroundEjectError?(failure.report) }
                    }
                    windows[id] = nil
                }
            }
        return workspace
    }

    func closed(_ workspace: VolumeWorkspace<Selection>) {
        workspace.mount.cancelMountCommand()
        workspace.closed = true
        if workspace.mount.phase == .idle && !workspace.creation.phase.isWorking && !workspace.mount.addingFiles
            && !(terminating && workspace.mount.terminalEjectError) {
            windows[workspace.id] = nil
        }
    }

    func cancelPendingMounts() async {
        var pending = [MountSession]()
        for workspace in windows.values {
            let mount = workspace.mount
            switch mount.phase {
            case .unlocking, .attaching:
                mount.unmount()
                pending.append(mount)
            case .cancelling:
                pending.append(mount)
            default: break
            }
        }
        for mount in pending {
            for await phase in mount.$phase.values {
                if phase == .idle || phase == .mounted { break }
            }
        }
    }

    func cancelMountCommands() {
        for workspace in windows.values { workspace.mount.cancelMountCommand() }
    }

    func appeared(_ workspace: VolumeWorkspace<Selection>) {
        workspace.closed = false
        windows[workspace.id] = workspace
    }

    func quit(ejectMounted: Bool = true, canQuit: @escaping () -> Bool = { true }, show: @escaping (UUID) -> Void,
              reply: @escaping (Bool) -> Void) -> NSApplication.TerminateReply {
        if terminating { return .terminateLater }
        if let writingWorkspaceID {
            show(writingWorkspaceID)
            return .terminateCancel
        }
        guard canQuit() else { return .terminateCancel }
        let active = windows.values.filter { $0.mount.phase != .idle }
        guard !active.isEmpty else { return .terminateNow }
        let leaving = Set(active.compactMap { workspace in
            !ejectMounted && workspace.mount.phase == .mounted ? workspace.mount.volume?.id : nil
        })
        let decision: MountQuitDecision?
        do {
            decision = leaving.isEmpty ? nil : try MountQuitDecision()
        } catch {
            active[0].mount.showError("CrabCrypt couldn’t prepare to leave volumes mounted.", detail: error.localizedDescription)
            show(active[0].id)
            return .terminateCancel
        }
        terminating = true
        var remaining = active.count
        var blocked = [UUID: VolumeWorkspace<Selection>]()
        func finish() {
            for workspace in active where workspace.mount.terminalEjectError {
                blocked[workspace.id] = workspace
            }
            for workspace in windows.values where workspace.mount.phase != .idle {
                if let id = workspace.mount.volume?.id, workspace.mount.phase == .mounted, leaving.contains(id) { continue }
                blocked[workspace.id] = workspace
            }
            for workspace in windows.values where workspace.closed && workspace.mount.terminalEjectError {
                blocked[workspace.id] = workspace
            }
            if let writer = writingWorkspaceID { blocked[writer] = windows[writer] }
            if blocked.isEmpty && canQuit() {
                do {
                    try decision?.commit()
                    terminating = false
                    reply(true)
                    return
                } catch {
                    active[0].mount.showError("CrabCrypt couldn’t leave volumes mounted.", detail: error.localizedDescription)
                    blocked[active[0].id] = active[0]
                }
            }
            for workspace in blocked.values {
                windows[workspace.id] = workspace
                show(workspace.id)
            }
            terminating = false
            reply(false)
        }
        for workspace in active {
            let done: (Bool) -> Void = { ok in
                if !ok { blocked[workspace.id] = workspace }
                remaining -= 1
                if remaining == 0 { Task { finish() } }
            }
            if let decision, workspace.mount.phase == .mounted {
                workspace.mount.prepareToLeaveMounted(decision, reply: done)
            } else {
                workspace.mount.quitAfterUnmount(done)
            }
        }
        return .terminateLater
    }
}
