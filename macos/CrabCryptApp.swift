import AppKit
import SwiftUI
import notify

private enum VolumeWindow: String {
    case volume
    case creationWizard = "volume-creation-wizard"
}

private struct VolumeLaunch {
    let id = UUID()
    var source: VolumeSource? {
        didSet {
            favorite = nil
            favoritePreset = MountPreset()
            missedFavoriteCache = false
            exploreAfterMount = false
            documentMountRequest = nil
        }
    }
    var favorite: FavoriteVolume?
    var favoritePreset = MountPreset()
    var preferredSlot: Int?
    var missedFavoriteCache = false
    var exploreAfterMount = false
    var documentMountRequest: VolumeDocumentRequest?
    var window: VolumeWindow = .volume
}

@MainActor
private final class AppDelegate: NSObject, NSApplicationDelegate {
    private enum BackgroundExit { case emptyRegistry, menuBarDisabled }

    @MainActor
    private struct CombinedDeviceStage {
        let id = UUID()
        let scan: AutoMountDevices

        init(tokenSessions: MountTokenSessions) {
            scan = AutoMountDevices(tokenSessions: tokenSessions)
        }
    }

    let shortcuts = GlobalShortcuts(defaults: .standard, registry: SystemShortcutRegistry())
    let sessions = AppSessions<VolumeLaunch>()
    let favorites = FavoritesStore()
    private let favoriteArrivals = FavoriteArrivals()
    let favoriteMountBatch = FavoriteMountBatch()
    let history = VolumeHistory(defaults: .standard)
    let headerTools = HeaderToolsSession()
    let hiddenCreation = HiddenVolumeSession()
    let tokenManager = SecurityTokenSession()
    let mountTokenSessions = MountTokenSessions()
    let volumeManager = VolumeManager()
    lazy var autoMountDevices = AutoMountDevices(tokenSessions: mountTokenSessions)
    private let backgroundTask = CommandLine.arguments.contains("--background-task")
    private var launchedAtLogin = false
    var startsInBackground: Bool {
        let login = launchedAtLogin || LoginItem.isLoginLaunch(event: NSAppleEventManager.shared().currentAppleEvent)
        return backgroundTask || (login && BackgroundPreferences.shared.options.enabled)
    }
    var openWindow: OpenWindowAction?
    private var dismissWindow: DismissWindowAction?
    private var pendingDocuments = [VolumeDocumentRequest]()
    private var routingMountCommands = [UUID: MountCommandReply]()
    private var pendingMountFiles = [MountFileRequest]()
    private var activeMountFile: MountFileRequest?
    private var pendingHeaderTool: HeaderLaunchRequest?
    private var pendingVolumeReports = [MountedVolumeReport]()
    private var pendingKeyfileTools = Set<KeyfileTool>()
    private var pendingTokenProvider = TokenProviderChoice.configured
    private var pendingDeviceScan = false
    private var pendingFavoriteMounts = [FavoriteLaunchRequest]()
    private var presentingFavoriteMounts = false
    private var combinedDeviceStage: CombinedDeviceStage?
    private var suggestRecentOnLaunch = true
    private var quitPending = false
    private var backgroundExit: BackgroundExit?
    private var backgroundWindows = BackgroundWindows<ObjectIdentifier>()
    private var menuHiddenWindows = [NSWindow]()
    private var protectionNotificationToken: Int32?
    private var checkingProtection = false
    private var protectionCheckPending = false
    private lazy var background = BackgroundController(
        snapshot: { try await self.volumeManager.snapshot(verbose: $0) },
        eject: { try await self.volumeManager.dismount($0, force: $1) },
        beforeAutomaticEject: {
            await MountPreferences.shared.clearCredentialsForAutomaticEject(
                closeTokenSessions: self.mountTokenSessions.closeSessionsBeforeEject)
        }
    )

    private lazy var sessionMonitor = SystemSessionMonitor(options: { BackgroundPreferences.shared.options }) {
        [weak self] event, options in
        guard let self else { return }
        switch event {
        case .sleep: MountSession.pausedForSleep = true
        case .lock: MountSession.pausedForLock = true
        }
        self.favoriteMountBatch.cancel()
        await self.autoMountDevices.cancelAndWait()
        await self.combinedDeviceStage?.scan.cancelAndWait()
        await self.favoriteMountBatch.cancelAndWait()
        await self.sessions.cancelPendingMounts()
        do {
            try await self.background.ejectForSessionEvent(event, options: options) {
                self.activeTool == nil && self.sessions.writingWorkspaceID == nil && !self.volumeManager.isEjecting()
            }
        } catch {
            self.reportBackgroundEjectError(error.localizedDescription)
        }
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        WindowPrivacy.shared.start()
        // An empty login session should stay available until the first window closes.
        if backgroundTask { backgroundWindows.hideFromMenu() }
    }

    func applicationShouldOpenUntitledFile(_ sender: NSApplication) -> Bool {
        !startsInBackground
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        #if CRABCRYPT_LAUNCH_PROBE
        LaunchProbe.start()
        #endif
        launchedAtLogin = LoginItem.isLoginLaunch(event: NSAppleEventManager.shared().currentAppleEvent)
        sessions.reportEjectWarning = { [weak self] warning in self?.volumeManager.reportProtectionWarning(warning) }
        sessions.reportBackgroundEjectError = { [weak self] error in self?.reportBackgroundEjectError(error) }
        volumeManager.onProtectionWarning = { [weak self] in self?.showProtectionWarnings() }
        shortcuts.startListening { [weak self] action in self?.performGlobalShortcut(action) }
        observeActiveProtection()
        if launchedAtLogin { mountLoginFavorites() }
        favoriteArrivals.observeFavorites(in: favorites) { [weak self] entry, attachment in
            self?.favoriteArrivals.queueArrival(entry, attachment: attachment)
            self?.presentFavoriteArrivals()
        }
        let preferences = BackgroundPreferences.shared
        sessionMonitor.resumeAfterSleep = { [weak self] in
            MountSession.pausedForSleep = false
            self?.presentFavoriteArrivals()
        }
        sessionMonitor.resumeAfterUnlock = { [weak self] in
            MountSession.pausedForLock = false
            self?.presentFavoriteArrivals()
        }
        preferences.sleepMonitoringAvailable = sessionMonitor.startMonitoring()
        if !preferences.sleepMonitoringAvailable && preferences.options.ejectWhenSleeping {
            reportBackgroundEjectError("CrabCrypt couldn’t monitor system sleep for automatic eject.")
        }
        for window in documentWindows where window.isVisible || window.isMiniaturized {
            backgroundWindows.opened(ObjectIdentifier(window))
        }
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(windowOpened), name: NSWindow.didBecomeMainNotification, object: nil)
        center.addObserver(self, selector: #selector(windowClosed), name: NSWindow.willCloseNotification, object: nil)
        Task {
            while true {
                try? await Task.sleep(for: .seconds(2))
                guard !quitPending else { continue }
                await background.tick(options: { BackgroundPreferences.shared.options },
                                      inBackground: { self.backgroundWindows.inBackground },
                                      busy: { self.backgroundBusy || self.volumeManager.isEjecting() },
                                      mayExit: { !self.hasPendingExitReports },
                                      exit: {
                                          self.perform(#selector(self.requestBackgroundExit), with: nil, afterDelay: 0)
                                      }, reportList: { self.volumeManager.reportListError($0) },
                                      reportEject: { self.reportBackgroundEjectError($0) })
            }
        }
    }

    var hasDocumentWindow: Bool {
        !NSApp.isHidden && documentWindows.contains { $0.isVisible || $0.isMiniaturized }
    }

    private func observeActiveProtection() {
        var token: Int32 = 0
        let status = notify_register_dispatch(HiddenProtection.notificationName, &token, .main) { [weak self] _ in
            Task { await self?.checkActiveProtection() }
        }
        if status == NOTIFY_STATUS_OK { protectionNotificationToken = token }
        Task { await checkActiveProtection() }
    }

    func checkActiveProtection() async {
        guard BackgroundPreferences.shared.options.enabled, !quitPending else { return }
        if checkingProtection {
            protectionCheckPending = true
            return
        }
        checkingProtection = true
        defer { checkingProtection = false }
        repeat {
            protectionCheckPending = false
            let volumes = try? await volumeManager.snapshot(verbose: false)
            guard BackgroundPreferences.shared.options.enabled, !quitPending else { return }
            if let volumes { volumeManager.reportActiveProtection(volumes) }
        } while protectionCheckPending
    }

    private func showProtectionWarnings() {
        guard !quitPending else { return }
        openWindow?(id: "mounted-volumes")
        NSApp.activate(ignoringOtherApps: true)
        Task { await volumeManager.refresh() }
    }

    func installWindowActions(_ open: OpenWindowAction, dismiss: DismissWindowAction) {
        openWindow = open
        dismissWindow = dismiss
        presentFavoriteArrivals()
        if !pendingKeyfileTools.isEmpty || pendingHeaderTool != nil || !pendingVolumeReports.isEmpty
            || pendingDeviceScan || !pendingFavoriteMounts.isEmpty || !pendingDocuments.isEmpty || !pendingMountFiles.isEmpty {
            Task { presentPendingRequests() }
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if urls.allSatisfy({ $0.absoluteString == "crabcrypt://background-task" }) { return }
        for url in urls {
            if let request = TokenToolLaunchRequest(url) {
                pendingTokenProvider = request.provider
                pendingKeyfileTools.insert(.tokens)
            } else if let tool = KeyfileTool.allCases.first(where: { url.absoluteString == "crabcrypt://\($0.rawValue)" }) {
                if tool == .tokens { pendingTokenProvider = .configured }
                pendingKeyfileTools.insert(tool)
            } else if let request = HeaderLaunchRequest(url) {
                pendingHeaderTool = request
            } else if let report = MountedVolumeReport.consumeLaunchRequest(url) {
                pendingVolumeReports.append(report)
            } else if let request = DeviceScanRequest(url) {
                autoMountDevices.queueLaunchRequest(request)
                pendingDeviceScan = true
            } else if let request = FavoriteLaunchRequest.consumeTicket(url) {
                pendingFavoriteMounts.append(request)
            } else if let request = MountFileRequest(url) {
                pendingMountFiles.append(request)
            } else if let request = VolumeDocumentRequest(url) {
                pendingDocuments.append(request)
            }
        }
        presentPendingRequests()
    }

    private func presentPendingRequests() {
        guard let openWindow, let dismissWindow else { return }
        defer { presentNextMountFilePicker() }
        let keyfileTools = pendingKeyfileTools
        let provider = pendingTokenProvider
        pendingKeyfileTools.removeAll()
        pendingTokenProvider = .configured
        for tool in KeyfileTool.allCases where keyfileTools.contains(tool) {
            NSApp.unhideWithoutActivation()
            switch tool {
            case .generator: openWindow(id: tool.rawValue)
            case .tokens: showTokenKeyfiles(using: openWindow, provider: provider)
            }
        }
        if let request = pendingHeaderTool {
            pendingHeaderTool = nil
            headerTools.prepare(request.action) { try request.selectTarget() }
            NSApp.unhideWithoutActivation()
            openWindow(id: "volume-header-tools")
        }
        let reports = pendingVolumeReports
        pendingVolumeReports.removeAll()
        for report in reports {
            let id = volumeManager.retainMountedVolumeReport(report)
            NSApp.unhideWithoutActivation()
            openWindow(id: "mounted-volume-report", value: id)
        }
        presentFavoriteMounts(using: openWindow, dismiss: dismissWindow)
        if pendingDeviceScan {
            pendingDeviceScan = false
            NSApp.unhideWithoutActivation()
            openWindow(id: "auto-mount-devices")
        }
        guard !quitPending, !pendingDocuments.isEmpty else { return }
        suggestRecentOnLaunch = false
        let documents = pendingDocuments
        pendingDocuments.removeAll()
        for request in documents {
            if request.explore || request.mountReply != nil {
                if let reply = request.mountReply { routingMountCommands[request.id] = reply }
                Task {
                    defer { routingMountCommands[request.id] = nil }
                    await mountDocument(request, using: openWindow)
                }
            } else {
                openDocumentWindow(request, using: openWindow)
            }
        }
        if documents.contains(where: { !$0.explore }) { NSApp.activate() }
    }

    private func presentNextMountFilePicker() {
        guard !quitPending, activeMountFile == nil, !pendingMountFiles.isEmpty else { return }
        let request = pendingMountFiles.removeFirst()
        let panel = NSOpenPanel.volumeFilePicker(remembersRecentVolumes: history.enabled)
        panel.treatsFilePackagesAsDirectories = true
        activeMountFile = request
        NSApp.unhideWithoutActivation()
        NSApp.activate()
        panel.begin { [weak self] response in
            guard let self else { return }
            activeMountFile = nil
            let selectedFile = !quitPending && response == .OK ? panel.url : nil
            if let document = selectedFile.flatMap(request.documentRequest(for:)) {
                pendingDocuments.append(document)
            } else {
                request.completeMount(selectedFile == nil ? .cancelled : .failed)
            }
            presentPendingRequests()
        }
    }

    private func presentFavoriteMounts(using open: OpenWindowAction, dismiss: DismissWindowAction) {
        guard !presentingFavoriteMounts, !pendingFavoriteMounts.isEmpty, !quitPending else { return }
        presentingFavoriteMounts = true
        Task {
            defer { presentingFavoriteMounts = false }
            while !pendingFavoriteMounts.isEmpty && !quitPending {
                await favoriteMountBatch.waitForBatch()
                guard !quitPending else { return }
                let request = pendingFavoriteMounts.removeFirst()
                if request.action == .devicesAndFavorites {
                    await scanDevicesBeforeFavorites(preset: request.preset, using: open, dismiss: dismiss)
                    await favoriteMountBatch.waitForBatch()
                }
                guard !quitPending else { return }
                mountFavorites(nil, preset: request.preset, using: open, dismiss: dismiss)
            }
        }
    }

    private func scanDevicesBeforeFavorites(preset: MountPreset, using open: OpenWindowAction, dismiss: DismissWindowAction) async {
        let stage = CombinedDeviceStage(tokenSessions: mountTokenSessions)
        stage.scan.queueLaunchRequest(DeviceScanRequest(preset: preset))
        combinedDeviceStage = stage
        await withCheckedContinuation { reply in
            stage.scan.queueFavoriteBatch { reply.resume() }
            NSApp.unhideWithoutActivation()
            open(id: "auto-mount-devices-and-favorites", value: stage.id)
        }
        combinedDeviceStage = nil
        dismiss(id: "auto-mount-devices-and-favorites", value: stage.id)
    }

    func combinedScan(for id: UUID) -> AutoMountDevices? {
        guard let stage = combinedDeviceStage, stage.id == id else { return nil }
        return stage.scan
    }

    func registerScannedDisk(_ disk: ExternalDiskChoice, session: MountSession) {
        let workspace = sessions.workspace(UUID(), selection: VolumeLaunch(source: .disk(disk)), mount: session)
        sessions.closed(workspace)
    }

    private func mountDocument(_ request: VolumeDocumentRequest, using openWindow: OpenWindowAction) async {
        guard request.mountReply?.confirmCaller() != false else { return }
        do {
            let current = try await volumeManager.findMountedDocument(request)
            if quitPending {
                pendingDocuments.append(request)
                return
            }
            if let mounted = current {
                if request.explore && mounted.canOpenInFinder {
                    try await revealMountedDocument(mounted, for: request)
                } else {
                    request.mountReply?.completeMount(.alreadyMounted)
                }
                return
            }
            let workspace = openDocumentWindow(request, using: openWindow)
            // The workspace can finish mounting while the helper looks for the document.
            if request.explore && workspace.mount.phase == .mounted {
                workspace.selection.exploreAfterMount = false
                if let mounted = try await volumeManager.findMountedDocument(request), mounted.canOpenInFinder {
                    try await revealMountedDocument(mounted, for: request)
                    return
                }
                request.mountReply?.completeMount(.alreadyMounted)
            }
        } catch {
            request.mountReply?.completeMount(.failed)
            volumeManager.reportActionError(error.localizedDescription)
            openWindow(id: "mounted-volumes")
        }
        NSApp.activate()
    }

    private func revealMountedDocument(_ volume: ListedVolume, for request: VolumeDocumentRequest) async throws {
        guard request.mountReply?.confirmCaller() != false else { return }
        do {
            try await volumeManager.openVerifiedInFinder(volume)
            request.mountReply?.completeMount(.mounted)
        } catch {
            request.mountReply?.completeMount(.finderFailed)
            throw error
        }
    }

    @discardableResult
    func openDocumentWindow(_ request: VolumeDocumentRequest,
                            using openWindow: OpenWindowAction) -> VolumeWorkspace<VolumeLaunch> {
        let existing = sessions.existingWorkspace {
            guard $0.mount.volumeAvailable, $0.creation.destinationStep == nil, $0.creation.target == nil else { return false }
            if request.mountReply != nil && $0.selection.favorite != nil { return false }
            if let disk = request.disk, case .disk(let selected) = $0.selection.source {
                return selected.id == disk.id
            }
            if request.disk == nil, case .file(let url) = $0.selection.source {
                return url.resolvingSymlinksInPath().standardizedFileURL == request.sourceURL.standardizedFileURL
            }
            return false
        }
        let empty = sessions.existingWorkspace {
            $0.selection.window == .volume && $0.selection.source == nil &&
            $0.mount.phase == .idle && $0.creation.target == nil && $0.creation.destinationStep == nil
        }
        let workspace = existing ?? empty ?? sessions.workspace(UUID(), selection: VolumeLaunch())
        if let reply = request.mountReply {
            if request.explore && workspace.mount.phase == .mounted { return workspace }
            guard workspace.mount.acceptMountCommand(reply) else { return workspace }
        }
        if existing == nil {
            let source = request.disk.map(VolumeSource.disk) ?? .file(request.sourceURL)
            workspace.selection = VolumeLaunch(source: source, preferredSlot: workspace.selection.preferredSlot,
                                               documentMountRequest: request.hasMountOptions || request.mountReply != nil ? request : nil)
        }
        if existing != nil && workspace.mount.phase == .idle {
            if request.mountReply != nil {
                workspace.selection.documentMountRequest = request
            } else if request.hasMountOptions && !workspace.mount.hasMountCommand {
                workspace.selection.documentMountRequest = request.preservingProtectedAccess(from: workspace.selection.documentMountRequest)
            }
        }
        if request.mountReply != nil || request.explore { workspace.selection.exploreAfterMount = request.explore }
        openWindow(id: workspace.selection.window.rawValue, value: workspace.id)
        return workspace
    }

    func initialSelection() -> VolumeLaunch {
        guard suggestRecentOnLaunch else { return VolumeLaunch() }
        suggestRecentOnLaunch = false
        guard !startsInBackground, pendingDocuments.isEmpty, !hasMountFileRequest,
              let recent = history.entries.first, let source = try? VolumeSource(recent: recent)
        else { return VolumeLaunch() }
        return VolumeLaunch(source: source)
    }

    func showVolumeCreationWizard(using open: OpenWindowAction) {
        let workspace = sessions.workspace(UUID(), selection: VolumeLaunch(window: .creationWizard))
        workspace.creation.startVolumeWizard()
        open(id: workspace.selection.window.rawValue, value: workspace.id)
    }

    func showTokenKeyfiles(using open: OpenWindowAction, provider: TokenProviderChoice = .configured) {
        tokenManager.useProviderChoice(provider)
        open(id: KeyfileTool.tokens.rawValue)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        guard !hasVisibleWindows, let openWindow else { return true }
        showWindows(using: openWindow)
        return false
    }

    @objc private func requestBackgroundExit() {
        guard backgroundWindows.inBackground, !backgroundBusy,
              !volumeManager.isEjecting(), !hasPendingExitReports else { return }
        let settings = BackgroundPreferences.shared.options
        guard !settings.enabled || settings.exitWhenEmpty else { return }
        backgroundExit = settings.enabled ? .emptyRegistry : .menuBarDisabled
        NSApp.terminate(nil)
    }

    private var hasPendingExitReports: Bool {
        !pendingVolumeReports.isEmpty || volumeManager.hasMountedVolumeReports
            || !volumeManager.backgroundEjectErrors.isEmpty || !volumeManager.protectionWarnings.isEmpty
    }

    private func reportBackgroundEjectError(_ message: String) {
        if volumeManager.reportBackgroundEjectError(message) { openWindow?(id: "mounted-volumes") }
    }

    @objc private func windowOpened(_ note: Notification) {
        guard let window = note.object as? NSWindow, isDocumentWindow(window) else { return }
        menuHiddenWindows.removeAll { $0 === window }
        backgroundWindows.opened(ObjectIdentifier(window))
    }

    @objc private func windowClosed(_ note: Notification) {
        guard let window = note.object as? NSWindow else { return }
        menuHiddenWindows.removeAll { $0 === window }
        backgroundWindows.closed(ObjectIdentifier(window))
    }

    var backgroundBusy: Bool {
        quitPending || activeTool != nil || sessions.hasPendingWork || autoMountDevices.scanning || combinedDeviceStage != nil
            || favoriteMountBatch.running || volumeManager.working || hasPendingMountRequest
    }

    private var hasMountFileRequest: Bool { activeMountFile != nil || !pendingMountFiles.isEmpty }

    private var hasPendingMountRequest: Bool {
        favoriteArrivals.hasPendingArrivals || hasMountFileRequest || !routingMountCommands.isEmpty || pendingDocuments.contains { $0.mountReply != nil }
    }

    private var documentWindows: [NSWindow] {
        NSApp.windows.filter(isDocumentWindow)
    }

    private func isDocumentWindow(_ window: NSWindow) -> Bool {
        window.canBecomeMain && window.styleMask.contains(.titled)
    }

    private func performGlobalShortcut(_ action: ShortcutAction) {
        switch action {
        case .wipePasswords:
            MountPreferences.shared.wipePasswords()
        case .mountFavorites, .ejectAll:
            guard !backgroundBusy, !MountSession.mountsPaused, NSApp.modalWindow == nil,
                  let openWindow, let dismissWindow else { return }
            if action == .mountFavorites {
                mountFavorites(nil, using: openWindow, dismiss: dismissWindow)
            } else {
                ejectAllVolumes(using: openWindow)
            }
        }
    }

    func ejectAllVolumes(using openWindow: OpenWindowAction) {
        Task {
            let outcome = await volumeManager.eject(nil)
            if outcome == .noVolumes || (outcome == .finished && volumeManager.error != nil) {
                openWindow(id: "mounted-volumes")
            }
        }
    }

    func observeMenuView(_ view: NSView) {
        backgroundWindows.menuIsVisible = { [weak view] in view?.window?.isVisible == true }
    }

    func showOrHide(using open: OpenWindowAction) {
        let visible = NSApp.orderedWindows.filter { isDocumentWindow($0) && $0.isVisible && !$0.isMiniaturized }
        guard !NSApp.isHidden, !visible.isEmpty else {
            showWindows(using: open)
            return
        }
        // Opening the menu can activate the app. Keep its windows out of view until Show.
        for window in visible {
            window.orderOut(nil)
            backgroundWindows.closed(ObjectIdentifier(window))
        }
        NSApp.hide(nil)
        menuHiddenWindows.removeAll { hidden in visible.contains { $0 === hidden } }
        menuHiddenWindows.insert(contentsOf: visible, at: 0)
        backgroundWindows.hideFromMenu()
    }

    private func showWindows(using open: OpenWindowAction) {
        let hidden = menuHiddenWindows
        menuHiddenWindows.removeAll()
        NSApp.unhide(nil)
        if let front = hidden.first {
            for window in hidden.dropFirst().reversed() {
                window.orderFront(nil)
                backgroundWindows.opened(ObjectIdentifier(window))
            }
            front.makeKeyAndOrderFront(nil)
            backgroundWindows.opened(ObjectIdentifier(front))
        } else if let window = documentWindows.first(where: \.isMiniaturized) {
            window.deminiaturize(nil)
            window.makeKeyAndOrderFront(nil)
        } else if !hasDocumentWindow {
            open(id: "volume", value: UUID())
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    func mountLoginFavorites() {
        guard !favorites.loginFavorites.isEmpty else { return }
        favoriteArrivals.queueLogin()
        presentFavoriteArrivals()
    }

    private var canPresentFavoriteArrivals: Bool { !quitPending && !MountSession.mountsPaused }

    private func presentFavoriteArrivals() {
        guard favoriteArrivals.hasPendingArrivals, canPresentFavoriteArrivals,
              let openWindow, let dismissWindow else { return }
        Task {
            await favoriteArrivals.presentArrivals(after: favoriteMountBatch, canPresent: { self.canPresentFavoriteArrivals }, mountLogin: {
                self.mountFavorites(nil, atLogin: true, using: openWindow, dismiss: dismissWindow)
            }) {
                self.mountFavorites($0, attachment: $1, using: openWindow, dismiss: dismissWindow)
            }
        }
    }

    func mountFavorites(_ selected: FavoriteVolume?, preset: MountPreset = MountPreset(), attachment: UInt64? = nil, atLogin: Bool = false,
                        using open: OpenWindowAction, dismiss: DismissWindowAction) {
        guard !quitPending && !MountSession.mountsPaused && !favoriteMountBatch.running else { return }
        do {
            let entries: [FavoriteVolume]
            if selected == nil, let profileFile = preset.profileFavoritesFile {
                entries = try favorites.favoritesForMount(profileFile: profileFile)
            } else if let selected {
                try favorites.reload()
                guard let entry = favorites.favorites.first(where: { $0.id == selected.id }) else { throw FavoritesError.removed }
                if attachment != nil {
                    guard entry.mountOnArrival, entry.source.sameVolume(as: selected.source) else { return }
                }
                entries = [entry]
            } else {
                try favorites.reload()
                entries = atLogin ? favorites.loginFavorites : favorites.favorites
            }
            favoriteMountBatch.start(entries, loginStore: atLogin ? favorites : nil, tokenSessions: mountTokenSessions,
                                     closeTokenSessions: preset.profileOptions?.closeTokenSessions,
                                     snapshot: { try await self.volumeManager.snapshot(verbose: false) },
                                     mount: { try await self.mountFavorite($0.applyingMountPreset(preset), preset: preset,
                                                                          attachment: attachment, atLogin: atLogin,
                                                                          using: open, dismiss: dismiss) },
                                     report: { self.showFavoriteErrors($0, using: open) })
        } catch {
            showFavoriteErrors([error.localizedDescription], using: open)
        }
    }

    private func mountFavorite(_ favorite: FavoriteVolume, preset: MountPreset, attachment: UInt64?, atLogin: Bool,
                               using open: OpenWindowAction, dismiss: DismissWindowAction) async throws -> Bool {
        if let slot = favorite.mountSlot, !MountPreferences.volumeSlots.contains(slot) { throw FavoritesError.invalidSlot }
        let source = VolumeSource(try favorite.resolve())
        if atLogin, case .disk(let disk) = source {
            favoriteArrivals.handleLoginAttachment(disk.id)
        }
        if let attachment {
            guard case .disk(let disk) = source, disk.id == attachment else { return false }
        }
        let url = try source.resolve()
        let workspace = sessions.workspace(UUID(), selection: VolumeLaunch(source: source, favorite: favorite,
                                                                           favoritePreset: preset, exploreAfterMount: preset.exploreAfterMount))
        let session = workspace.mount
        let preferences = MountPreferences.shared
        let defaults = MountCredentialDefaults.shared
        let readWrite = preferences.initialReadWrite(favoriteReadOnly: favorite.readOnly, usesProfile: preset.usesProfile)
        let protected = readWrite && preset.protectHidden == true
        let protection = (preset.usesProfile ? HiddenProtection() : defaults.hiddenProtection).applyingMountPreset(preset.protection)
        let suppliedProtection = preset.protection.hasSuppliedKeyfiles || !protection.password.isEmpty
        let useDefaultKeyfiles = preset.keyfiles == nil && preset.password != nil
        let keyfiles = preset.keyfileReferences ?? (useDefaultKeyfiles ? defaults.activeKeyfiles : [])
        let suppliedPassword = preset.password ?? ""
        if !protected || suppliedProtection, preferences.hasCachedPasswords || !keyfiles.isEmpty || !suppliedPassword.isEmpty,
           let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") {
            let prf = preset.prfOverride ?? defaults.prf
            let deviceID: UInt64?
            if case .disk(let disk) = source { deviceID = disk.id } else { deviceID = nil }
            let mounted = await favoriteMountBatch.attemptMount(in: session) {
                session.mount(helper: helper, path: url.path, password: suppliedPassword, pim: preset.pim.map(String.init) ?? "", backup: preset.backupHeader,
                              prf: prf.isEmpty ? nil : prf, keyfiles: keyfiles,
                              readWrite: readWrite, deviceID: deviceID,
                              hiddenProtection: protected ? protection : nil,
                              slot: favorite.mountSlot, mountPoint: favorite.mountFolder, noFilesystem: favorite.noFilesystem,
                              systemScope: favorite.systemScope, updateTimestamps: preset.updateTimestamps,
                              allowReadOnlyFallback: true, allowSharedContainer: preset.allowsSharedContainer,
                              cachePassword: preset.cachePasswordOverride, keyfilesAreDefault: useDefaultKeyfiles,
                              profileOptions: preset.profileOptions,
                              tokenSessions: mountTokenSessions, closeTokenSessionsOnMount: false,
                              exploreAfterMount: { [explore = preset.exploreAfterMount] in explore })
            }
            if mounted || Task.isCancelled || session.tokenPINCancelled {
                workspace.selection.favoritePreset.discardPasswords()
                if mounted, let selection = source.historySelection { history.record(selection) }
                sessions.closed(workspace)
                return mounted
            }
            if session.credentialError {
                workspace.selection.favoritePreset.discardPasswords()
                workspace.selection.missedFavoriteCache = true
                session.clearError()
            }
        }
        var presented = false
        let mounted = await favoriteMountBatch.requestUnlock(id: workspace.id, session: session) {
            presented = true
            open(id: "volume", value: workspace.id)
            NSApp.activate(ignoringOtherApps: true)
        }
        workspace.selection.favoritePreset.discardPasswords()
        if !mounted && presented { dismiss(id: "volume", value: workspace.id) }
        if !presented { sessions.closed(workspace) }
        return mounted
    }

    private func showFavoriteErrors(_ messages: [String], using open: OpenWindowAction) {
        guard !quitPending else { return }
        favorites.errorMessage = messages.joined(separator: "\n")
        open(id: "favorites")
        NSApp.activate(ignoringOtherApps: true)
    }

    private var activeTool: String? {
        if hiddenCreation.isWriting { return "create-hidden-volume" }
        if volumeManager.maintaining { return "mounted-volumes" }
        if headerTools.isWriting { return "volume-header-tools" }
        if tokenManager.isWriting { return KeyfileTool.tokens.rawValue }
        return nil
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if quitPending { return .terminateLater }
        let backgroundExit = self.backgroundExit
        self.backgroundExit = nil
        let settings = BackgroundPreferences.shared.options
        let forceEject = settings.allowsForcedEjectOnQuit(automaticExit: backgroundExit != nil,
                                                           event: NSAppleEventManager.shared().currentAppleEvent)
        let show: (UUID) -> Void = { id in
            let window = self.sessions.existingWorkspace { $0.id == id }?.selection.window ?? .volume
            self.openWindow?(id: window.rawValue, value: id)
            sender.activate(ignoringOtherApps: true)
        }
        let allowsBackgroundExit = { backgroundExit == nil || (!self.hasPendingMountRequest && !self.sessions.hasMountCommands) }
        let mayQuit: () -> Bool = {
            guard allowsBackgroundExit() else { return false }
            if let tool = self.activeTool {
                self.openWindow?(id: tool)
                sender.activate(ignoringOtherApps: true)
                return false
            }
            if let id = self.sessions.writingWorkspaceID { show(id); return false }
            return true
        }
        guard mayQuit() else { return .terminateCancel }
        let finishQuit: (Bool) -> Void = { allowed in
            if allowed && !self.volumeManager.protectionWarnings.isEmpty {
                let alert = NSAlert()
                alert.alertStyle = .warning
                alert.messageText = "Hidden volume protection"
                alert.informativeText = self.volumeManager.protectionWarnings.joined(separator: "\n")
                alert.addButton(withTitle: "OK")
                sender.activate(ignoringOtherApps: true)
                alert.runModal()
                self.volumeManager.dismissProtectionWarnings()
            }
            let canTerminate = allowed && allowsBackgroundExit()
            self.quitPending = false
            sender.reply(toApplicationShouldTerminate: canTerminate)
            if !canTerminate {
                self.presentPendingRequests()
                self.presentFavoriteArrivals()
                if !self.volumeManager.protectionWarnings.isEmpty { self.showProtectionWarnings() }
                Task { await self.checkActiveProtection() }
            }
        }
        let reply: (Bool) -> Void = { allowed in
            self.sessionMonitor.afterPendingEjects { finishQuit(allowed) }
        }
        quitPending = true
        Task {
            do {
                favoriteMountBatch.cancel()
                await autoMountDevices.cancelAndWait()
                await combinedDeviceStage?.scan.cancelAndWait()
                combinedDeviceStage?.scan.continueToFavorites()
                await favoriteMountBatch.cancelAndWait()
                await sessionMonitor.finishPendingEjects()
                await background.finishCurrentCheck()
                if backgroundExit == .emptyRegistry {
                    let volumes = try await volumeManager.snapshot(verbose: false)
                    guard volumes.isEmpty, backgroundWindows.inBackground, !sessions.hasPendingWork,
                          sessions.existingWorkspace(where: { $0.mount.phase == .mounted }) == nil,
                          !hasPendingExitReports, allowsBackgroundExit() else { reply(false); return }
                } else if settings.ejectWhenQuitting {
                    guard try await background.ejectForQuit(force: forceEject,
                        mayContinue: { mayQuit() && !self.autoMountDevices.scanning }) else { reply(false); return }
                }
            } catch {
                volumeManager.reportActionError(error.localizedDescription)
                openWindow?(id: "mounted-volumes")
                sender.activate(ignoringOtherApps: true)
                reply(false)
                return
            }
            let result = sessions.quit(ejectMounted: settings.ejectWhenQuitting,
                                       canQuit: { mayQuit() && !self.autoMountDevices.scanning },
                                       show: show, reply: reply)
            if result != .terminateLater { reply(result == .terminateNow) }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        shortcuts.stopListening()
        favoriteArrivals.stopObserving()
        sessionMonitor.stopMonitoring()
        volumeManager.cancelInventoryRefresh()
        if let protectionNotificationToken { _ = notify_cancel(protectionNotificationToken) }
        sessions.cancelMountCommands()
        pendingDocuments.forEach { $0.mountReply?.completeMount(.cancelled) }
        routingMountCommands.values.forEach { $0.completeMount(.cancelled) }
        pendingMountFiles.forEach { $0.completeMount(.cancelled) }
        activeMountFile?.completeMount(.cancelled)
        mountTokenSessions.closeSessions()
        MountPreferences.shared.wipePasswords()
    }
}

private enum KeyfileTool: String, CaseIterable {
    case generator = "keyfile-generator"
    case tokens = "security-token-keyfiles"
}

private enum SettingsPane {
    case mounting, credentials, background, privacy, shortcuts
}

@main
struct CrabCryptMain {
    @MainActor static func main() {
        let arguments = CommandLine.arguments.dropFirst()
        if arguments.first == "--show-self-test-result" {
            let result = arguments.dropFirst()
            guard let status = result.first, status == "passed" || status == "failed",
                  let message = result.dropFirst().first else { exit(1) }
            presentSelfTestResult(message, passed: status == "passed",
                                  background: arguments.contains("--background-task"))
            return
        }
        if arguments.first == "--confirm-force-eject" {
            let selection: VolumeManager.ForceEjectSelection
            switch Array(arguments.dropFirst()) {
            case ["single"]: selection = .selectedVolume
            case ["multiple"]: selection = .busyVolumes
            default: exit(1)
            }
            let application = NSApplication.shared
            application.setActivationPolicy(.accessory)
            application.finishLaunching()
            application.activate()
            print(VolumeManager.confirmForceEject(selection) ? "force" : "cancel")
            return
        }
        CrabCryptApp.main()
    }

    @MainActor private static func presentSelfTestResult(_ message: String, passed: Bool, background: Bool) {
        let application = NSApplication.shared
        application.setActivationPolicy(.accessory)
        application.finishLaunching()
        if !background { application.activate() }

        let alert = NSAlert()
        alert.messageText = String(localized: "Encryption Self-Tests")
        alert.informativeText = message
        alert.alertStyle = passed ? .informational : .critical
        alert.addButton(withTitle: String(localized: "OK"))
        WindowPrivacy.shared.apply(to: alert.window)
        alert.runModal()
        print("dismissed")
    }
}

struct CrabCryptApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var backgroundPreferences = BackgroundPreferences.shared
    @State private var helpTopic: HelpTopic? = .gettingStarted
    @State private var settingsPane: SettingsPane = .mounting
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some Scene {
        let _ = delegate.installWindowActions(openWindow, dismiss: dismissWindow)
        // The AppKit delegate routes document requests, including multi-file opens.
        windows.handlesExternalEvents(matching: [])
            .restorationBehavior(delegate.startsInBackground ? .disabled : .automatic)
            .onChange(of: backgroundPreferences.options.enabled) { _, enabled in
                if enabled { Task { await delegate.checkActiveProtection() } }
            }
        creationWizardWindow
            .handlesExternalEvents(matching: [])
            .restorationBehavior(.disabled)
        MenuBarExtra("CrabCrypt", systemImage: "lock.shield", isInserted: $backgroundPreferences.options.enabled) {
            BackgroundMenuContent(delegate: delegate)
        }.menuBarExtraStyle(.window).handlesExternalEvents(matching: [])
    }

    @SceneBuilder private var windows: some Scene {
        WindowGroup("CrabCrypt", id: "volume", for: UUID.self) { $id in
            WorkspaceView(workspace: delegate.sessions.workspace(id, selection: delegate.initialSelection()),
                          favoriteMountBatch: delegate.favoriteMountBatch,
                          delegate: delegate)
        } defaultValue: { UUID() }
            .windowResizability(.contentSize)
            .defaultLaunchBehavior(delegate.startsInBackground ? .suppressed : .automatic)
            .commands {
                VolumeCommands(delegate: delegate, headerTools: delegate.headerTools, volumeManager: delegate.volumeManager,
                               helpTopic: $helpTopic, settingsPane: $settingsPane)
            }
        Window("Mounted Volumes", id: "mounted-volumes") {
            ManagedVolumesWindow(delegate: delegate, sessions: delegate.sessions)
        }
        WindowGroup("Mounted Volumes", id: "mounted-volume-report", for: UUID.self) { $id in
            if let id, let report = delegate.volumeManager.mountedVolumeReport(for: id) {
                MountedVolumeReportView(report: report)
                    .onDisappear { delegate.volumeManager.dismissMountedVolumeReport(id) }
            }
        }
        .commandsRemoved()
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        Window("Auto-Mount Devices", id: "auto-mount-devices") {
            AutoMountDevicesView(model: delegate.autoMountDevices, register: delegate.registerScannedDisk)
        }
        WindowGroup("Auto-Mount Devices and Favorites", id: "auto-mount-devices-and-favorites", for: UUID.self) { $id in
            if let id, let scan = delegate.combinedScan(for: id) {
                AutoMountDevicesView(model: scan, register: delegate.registerScannedDisk)
            }
        }
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        Window("Keyfile Generator", id: KeyfileTool.generator.rawValue) { KeyfileGeneratorView() }
            .windowResizability(.contentSize)
        Window("Benchmark", id: "benchmark") { BenchmarkView() }
        Window("Test Vectors", id: "test-vectors") { EncryptionTestView(ciphers: CreationOptions.ciphers) }
        Window("Security Token Keyfiles", id: KeyfileTool.tokens.rawValue) { SecurityTokenView(session: delegate.tokenManager) }
        Window("Create Hidden Volume", id: "create-hidden-volume") {
            HiddenVolumeView(session: delegate.hiddenCreation, history: delegate.history)
        }.windowResizability(.contentSize)
        Window("Volume Header Tools", id: "volume-header-tools") {
            HeaderToolsView(session: delegate.headerTools)
        }.windowResizability(.contentSize)
        Window("Manage Favorites", id: "favorites") { FavoritesWindow(delegate: delegate) }
        Window("CrabCrypt Help", id: "help") { HelpGuide(topic: $helpTopic) }
        Settings {
            TabView(selection: $settingsPane) {
                MountPreferencesView(history: delegate.history, favorites: delegate.favorites)
                    .tabItem { Label("Mounting", systemImage: "externaldrive") }
                    .tag(SettingsPane.mounting)
                MountCredentialSettings()
                    .tabItem { Label("Credentials", systemImage: "key") }
                    .tag(SettingsPane.credentials)
                BackgroundSettings(preferences: backgroundPreferences)
                    .tabItem { Label("Background", systemImage: "menubar.rectangle") }
                    .tag(SettingsPane.background)
                WindowPrivacySettings()
                    .tabItem { Label("Privacy", systemImage: "hand.raised") }
                    .tag(SettingsPane.privacy)
                ShortcutSettings(shortcuts: delegate.shortcuts)
                    .tabItem { Label("Shortcuts", systemImage: "keyboard") }
                    .tag(SettingsPane.shortcuts)
            }.fixedSize()
        }
    }

    private var creationWizardWindow: some Scene {
        WindowGroup("Volume Creation Wizard", id: VolumeWindow.creationWizard.rawValue, for: UUID.self) { $id in
            if let id {
                WorkspaceView(workspace: delegate.sessions.workspace(id, selection: VolumeLaunch(window: .creationWizard)),
                              favoriteMountBatch: delegate.favoriteMountBatch, delegate: delegate)
            }
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
    }
}

private struct BackgroundMenuContent: View {
    let delegate: AppDelegate
    @Environment(\.self) private var environment

    var body: some View {
        BackgroundMenu(preferences: .shared, favorites: delegate.favorites, manager: delegate.volumeManager,
                       favoriteMountBatch: delegate.favoriteMountBatch,
                       onMountFavorites: { delegate.mountFavorites($0, using: environment.openWindow, dismiss: environment.dismissWindow) },
                       onMenuView: delegate.observeMenuView,
                       onShowHide: { delegate.showOrHide(using: environment.openWindow) }, onSettings: {
                           environment.openSettings()
                           NSApp.activate(ignoringOtherApps: true)
                       }, operationsBusy: { delegate.backgroundBusy })
    }
}

private struct WorkspaceView: View {
    @ObservedObject var workspace: VolumeWorkspace<VolumeLaunch>
    @ObservedObject var favoriteMountBatch: FavoriteMountBatch
    let delegate: AppDelegate
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some View {
        VolumeView(session: workspace.mount, creation: workspace.creation, source: $workspace.selection.source,
                   initialFavorite: workspace.selection.favorite, favoritePreset: workspace.selection.favoritePreset,
                   preferredSlot: $workspace.selection.preferredSlot,
                   exploreAfterMount: $workspace.selection.exploreAfterMount,
                   documentMountRequest: $workspace.selection.documentMountRequest,
                   mountingFavoriteBatch: favoriteMountBatch.promptID == workspace.id,
                   tokenSessions: delegate.mountTokenSessions,
                   missedFavoriteCache: workspace.selection.missedFavoriteCache,
                   volumeManager: delegate.volumeManager,
                   stopFavoriteBatch: favoriteMountBatch.cancel,
                   openDroppedContainer: { request in delegate.openDocumentWindow(request, using: openWindow) },
                   closeCreationWizard: { dismissWindow(id: workspace.selection.window.rawValue, value: workspace.id) },
                   openHiddenCreation: { target in
                       switch target {
                       case .file(let url), .replacement(let url, _): delegate.hiddenCreation.selectOuter(url)
                       case .disk(let disk): delegate.hiddenCreation.selectOuter(disk)
                       }
                       openWindow(id: "create-hidden-volume")
                   }, prepareHiddenVolume: { outer in
                       let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt")
                       guard delegate.hiddenCreation.prepareNewOuter(outer, helper: helper) else { return false }
                       openWindow(id: "create-hidden-volume")
                       return true
                   })
            .id(workspace.selection.id)
            .environmentObject(delegate.favorites)
            .environmentObject(delegate.history)
            .navigationTitle(workspace.selection.source?.name ??
                             (workspace.selection.window == .creationWizard ? String(localized: "Volume Creation Wizard") : "CrabCrypt"))
            .onAppear {
                delegate.installWindowActions(openWindow, dismiss: dismissWindow)
                delegate.sessions.appeared(workspace)
            }
            .onDisappear {
                favoriteMountBatch.cancelPrompt(workspace.id)
                if workspace.selection.window == .volume || workspace.selection.source != nil {
                    MountPreferences.shared.wipePasswordsForWindowClose()
                }
                delegate.sessions.closed(workspace)
            }
    }
}

private struct FavoritesWindow: View {
    let delegate: AppDelegate
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    var body: some View {
        FavoritesManager(store: delegate.favorites, batch: delegate.favoriteMountBatch) {
            delegate.mountFavorites($0, using: openWindow, dismiss: dismissWindow)
        }
    }
}

private struct ManagedVolumesWindow: View {
    let delegate: AppDelegate
    @ObservedObject var sessions: AppSessions<VolumeLaunch>
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VolumeManagerView(manager: delegate.volumeManager, addFavorite: { try delegate.favorites.addMounted([$0]) },
                          mountInSlot: { slot in
                              let workspace = sessions.workspace(UUID(), selection: VolumeLaunch(preferredSlot: slot))
                              openWindow(id: "volume", value: workspace.id)
                          }, revision: sessions.revision)
    }
}

private struct VolumeCommands: Commands {
    let delegate: AppDelegate
    @ObservedObject var headerTools: HeaderToolsSession
    @ObservedObject var volumeManager: VolumeManager
    @Binding var helpTopic: HelpTopic?
    @Binding var settingsPane: SettingsPane
    @ObservedObject private var preferences = MountPreferences.shared
    @FocusedValue(\.selectedHeaderTarget) private var selectedHeaderTarget
    @FocusedValue(\.volumeMenuActions) private var volumeMenuActions
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.openURL) private var openURL
    @Environment(\.openSettings) private var openSettings

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Volume Window") { openWindow(id: "volume", value: UUID()) }
                .keyboardShortcut("n")
            Button("Create Hidden Volume…") { openWindow(id: "create-hidden-volume") }
        }
        CommandMenu("Volumes") {
            Button("Create New Volume…") { delegate.showVolumeCreationWizard(using: openWindow) }
            Divider()
            Button("Mount Volume…") { volumeMenuActions?.mount?() }
                .disabled(volumeMenuActions?.mount == nil)
            Button("Eject Volume") { volumeMenuActions?.eject?() }
                .disabled(volumeMenuActions?.eject == nil)
            Button("Eject All") { delegate.ejectAllVolumes(using: openWindow) }
                .disabled(volumeManager.working || volumeManager.refreshing || volumeManager.isEjecting())
            Button("Mounted Volumes…") { openWindow(id: "mounted-volumes") }
                .keyboardShortcut("m", modifiers: [.command, .shift])
            Button("Auto-Mount Devices…") { openWindow(id: "auto-mount-devices") }
            Button("Change Volume Password…") { openHeaderTool(.change) }
                .disabled(selectedHeaderTarget == nil || headerTools.isRunning)
            ForEach([HeaderChangeMode.keyDerivation, .keyfiles, .removeAllKeyfiles], id: \.self) { mode in
                Button(mode.rawValue + "…") { openHeaderTool(.change, changeMode: mode) }
                    .disabled(selectedHeaderTarget == nil || headerTools.isRunning)
            }
            Button("Wipe Cached Passwords") { preferences.wipePasswords() }
                .disabled(!preferences.hasCachedPasswords)
            Divider()
            Button("Default Mount Parameters…") { showSettings(.mounting) }
            Button("Default Keyfiles…") { showSettings(.credentials) }
            Divider()
            Button("Volume Properties…") {
                if let target = volumeMenuActions?.propertiesTarget {
                    volumeManager.showVolumeProperties(for: target)
                    openWindow(id: "mounted-volumes")
                }
            }.disabled(volumeMenuActions?.propertiesTarget == nil || volumeManager.working)
        }
        FavoritesCommands(store: delegate.favorites, batch: delegate.favoriteMountBatch) {
            delegate.mountFavorites($0, using: openWindow, dismiss: dismissWindow)
        }
        CommandMenu("Tools") {
            Button("Volume Creation Wizard…") { delegate.showVolumeCreationWizard(using: openWindow) }
            Button("Volume Header Tools…") { openWindow(id: "volume-header-tools") }
            Button("Back Up Volume Header…") { openHeaderTool(.backup) }
                .disabled(selectedHeaderTarget == nil || headerTools.isRunning)
            Button("Restore Volume Header…") { openHeaderTool(.restore) }
                .disabled(selectedHeaderTarget == nil || headerTools.isRunning)
            Button("Keyfile Generator…") { openWindow(id: KeyfileTool.generator.rawValue) }
            Button("Security Token Keyfiles…") { delegate.showTokenKeyfiles(using: openWindow) }
            Button("Close All Security Token Sessions", action: delegate.mountTokenSessions.closeSessions)
            Divider()
            Button("Benchmark…") { openWindow(id: "benchmark") }
            Button("Test Vectors…") { openWindow(id: "test-vectors") }
        }
        CommandGroup(replacing: .help) {
            Button("CrabCrypt Help") { showHelp(.gettingStarted) }
            Button("Frequently Asked Questions") { showHelp(.questions) }
            Button("Troubleshooting") { showHelp(.troubleshooting) }
            Button("CrabCrypt Release Notes") { showHelp(.releaseNotes) }
            Divider()
            Button("VeraCrypt Compatibility") { showHelp(.compatibility) }
            Menu("VeraCrypt Resources") {
                ForEach(VeraCryptResource.allCases) { resource in
                    Button(resource.rawValue) { openURL(resource.url) }
                }
            }
        }
    }

    private func showHelp(_ topic: HelpTopic) {
        helpTopic = topic
        openWindow(id: "help")
    }

    private func showSettings(_ pane: SettingsPane) {
        settingsPane = pane
        openSettings()
    }

    private func openHeaderTool(_ action: HeaderAction, changeMode: HeaderChangeMode = .credentials) {
        guard let selectedHeaderTarget, !headerTools.isRunning else { return }
        headerTools.prepare(action, changeMode: changeMode) { try selectedHeaderTarget() }
        openWindow(id: "volume-header-tools")
    }
}

private struct HeaderToolTargetKey: FocusedValueKey { typealias Value = () throws -> HeaderTarget }

private extension FocusedValues {
    var selectedHeaderTarget: HeaderToolTargetKey.Value? {
        get { self[HeaderToolTargetKey.self] }
        set { self[HeaderToolTargetKey.self] = newValue }
    }
}

private enum VolumeSource {
    case file(URL)
    case disk(ExternalDiskChoice)
    case devicePath(URL)

    init(_ selection: FavoriteSelection) {
        switch selection {
        case .file(let url): self = .file(url)
        case .disk(let disk): self = .disk(disk)
        }
    }

    init(recent: FavoriteSource, inventory: () throws -> [ExternalDiskChoice] = ExternalDiskInventory.allDisks) throws {
        if case .file(let url) = recent { self = .file(url) }
        else { self.init(try recent.resolve(inventory: inventory)) }
    }

    var historySelection: FavoriteSelection? {
        switch self {
        case .file(let url): .file(url)
        case .disk(let disk): .disk(disk)
        case .devicePath: nil
        }
    }

    var name: String {
        switch self {
        case .file(let url), .devicePath(let url): return url.lastPathComponent
        case .disk(let choice): return choice.name
        }
    }

    var detail: String {
        switch self {
        case .file(let url): return (url.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath
        case .disk(let choice): return choice.detail
        case .devicePath(let url): return url.path
        }
    }

    var symbol: String {
        switch self {
        case .file: return "doc"
        case .disk, .devicePath: return "externaldrive"
        }
    }

    func resolve() throws -> URL {
        switch self {
        case .file(let url): return try FavoriteSource.resolveFile(url)
        case .devicePath(let url): return url
        case .disk(let choice): return try choice.validatedDeviceURL()
        }
    }

    var headerTarget: (() throws -> HeaderTarget)? {
        switch self {
        case .file(let url): { try .container(at: url) }
        case .disk(let disk): { .disk(disk) }
        case .devicePath: nil
        }
    }
}

private struct VolumeView: View {
    @ObservedObject var session: MountSession
    @ObservedObject var creation: DiskCreationSession
    @Binding var source: VolumeSource?
    @Binding var preferredSlot: Int?
    @Binding var exploreAfterMount: Bool
    @Binding var documentMountRequest: VolumeDocumentRequest?
    let mountingFavoriteBatch: Bool
    let tokenSessions: MountTokenSessions
    let missedFavoriteCache: Bool
    private let updateFavoriteTimestamps: Bool
    @ObservedObject var volumeManager: VolumeManager
    let stopFavoriteBatch: () -> Void
    let openDroppedContainer: (VolumeDocumentRequest) -> Void
    let closeCreationWizard: () -> Void
    let openHiddenCreation: ((CreationTarget) -> Void)?
    let prepareHiddenVolume: (NewHiddenOuterVolume) -> Bool
    @EnvironmentObject private var favorites: FavoritesStore
    @EnvironmentObject private var history: VolumeHistory
    @Environment(\.openWindow) private var openWindow
    @ObservedObject private var preferences = MountPreferences.shared
    @ObservedObject private var credentialDefaults = MountCredentialDefaults.shared
    @State private var slot: Int?
    @State private var mountPoint: URL?
    @State private var mountFolderPolicy: MountFolderPolicy?
    @State private var allowsSharedContainer: Bool
    @State private var systemScope: Bool
    @State private var noFilesystem: Bool
    @State private var picker: DiskAction?
    @State private var password = ""
    @State private var pim = ""
    @State private var showCredentials = false
    @State private var backup = false
    @State private var prfOverride: String?
    @State private var keyfileOverride: [KeyfileReference]?
    @State private var favoriteProfileOptions: MountProfileOptions?

    private var prf: String { prfOverride ?? credentialDefaults.prf }
    private var keyfiles: [KeyfileReference] { keyfileOverride ?? credentialDefaults.activeKeyfiles }
    private var profileOptions: MountProfileOptions? { documentMountRequest?.profileOptions ?? favoriteProfileOptions }
    private var hiddenCredentialDefaults: HiddenProtection {
        profileOptions == nil ? credentialDefaults.hiddenProtection : HiddenProtection()
    }
    private var tryCacheBeforeKeyfiles: Bool { keyfileOverride == nil && !(mountingFavoriteBatch && missedFavoriteCache) }
    @State private var cachePassword: Bool?
    @State private var readWrite: Bool
    @State private var protectHidden = false
    @State private var protectionPreset: HiddenMountPreset
    @State private var hiddenCredentials = HiddenProtection()
    @State private var showHiddenCredentials = false
    @State private var showOptions = false
    @State private var pendingFocus: Field?
    @State private var outerForHidden: NewHiddenOuterVolume?
    @State private var continuingAfterOuterEject = false

    private enum Field { case password, pim }

    private func credentialFocusRequest(for field: Field) -> Binding<Bool> {
        Binding(get: { pendingFocus == field }, set: { pending in
            if !pending && pendingFocus == field { pendingFocus = nil }
        })
    }

    init(session: MountSession, creation: DiskCreationSession, source: Binding<VolumeSource?>,
         initialFavorite: FavoriteVolume? = nil, favoritePreset: MountPreset = MountPreset(), preferredSlot: Binding<Int?>,
         exploreAfterMount: Binding<Bool>,
         documentMountRequest: Binding<VolumeDocumentRequest?>,
         mountingFavoriteBatch: Bool, tokenSessions: MountTokenSessions, missedFavoriteCache: Bool,
         volumeManager: VolumeManager,
         stopFavoriteBatch: @escaping () -> Void,
         openDroppedContainer: @escaping (VolumeDocumentRequest) -> Void, closeCreationWizard: @escaping () -> Void,
         openHiddenCreation: ((CreationTarget) -> Void)? = nil,
         prepareHiddenVolume: @escaping (NewHiddenOuterVolume) -> Bool) {
        self.session = session
        self.creation = creation
        _source = source
        _preferredSlot = preferredSlot
        _exploreAfterMount = exploreAfterMount
        _documentMountRequest = documentMountRequest
        self.mountingFavoriteBatch = mountingFavoriteBatch
        self.tokenSessions = tokenSessions
        self.missedFavoriteCache = missedFavoriteCache
        updateFavoriteTimestamps = favoritePreset.updateTimestamps
        self.volumeManager = volumeManager
        self.stopFavoriteBatch = stopFavoriteBatch
        self.openDroppedContainer = openDroppedContainer
        self.closeCreationWizard = closeCreationWizard
        self.openHiddenCreation = openHiddenCreation
        self.prepareHiddenVolume = prepareHiddenVolume
        let requestedMount = documentMountRequest.wrappedValue
        let usesProfile = requestedMount?.usesProfile ?? favoritePreset.usesProfile
        let writable = MountPreferences.shared.initialReadWrite(favoriteReadOnly: initialFavorite?.readOnly, usesProfile: usesProfile)
            && requestedMount?.readOnly != true
        let protection = if let requestedProtection = requestedMount?.protection, requestedProtection.hasOverrides {
            requestedProtection
        } else { favoritePreset.protection }
        let protected = protection.protectHidden == true
        let hiddenDefaults = usesProfile ? HiddenProtection() : MountCredentialDefaults.shared.hiddenProtection
        _readWrite = State(initialValue: writable)
        _protectHidden = State(initialValue: protected)
        _protectionPreset = State(initialValue: protection)
        _hiddenCredentials = State(initialValue: writable && protected
                                    ? hiddenDefaults.applyingMountPreset(protection) : HiddenProtection())
        _backup = State(initialValue: requestedMount?.backupHeader == true || favoritePreset.backupHeader)
        _slot = State(initialValue: requestedMount?.slot ?? initialFavorite?.mountSlot ?? preferredSlot.wrappedValue)
        _mountPoint = State(initialValue: requestedMount?.mountFolder ?? initialFavorite?.mountFolder)
        _mountFolderPolicy = State(initialValue: requestedMount?.mountFolderPolicy)
        _allowsSharedContainer = State(initialValue: requestedMount?.allowsSharedContainer
                                      ?? (mountingFavoriteBatch && favoritePreset.allowsSharedContainer))
        _systemScope = State(initialValue: requestedMount?.systemScope == true || initialFavorite?.systemScope == true)
        _noFilesystem = State(initialValue: requestedMount?.noFilesystem == true || initialFavorite?.noFilesystem == true)
        _prfOverride = State(initialValue: requestedMount?.prfOverride ?? favoritePreset.prfOverride)
        _cachePassword = State(initialValue: requestedMount?.cachePassword ?? favoritePreset.cachePasswordOverride)
        _favoriteProfileOptions = State(initialValue: favoritePreset.profileOptions)
        _password = State(initialValue: favoritePreset.password ?? "")
        _pim = State(initialValue: (requestedMount?.pim ?? favoritePreset.pim).map(String.init) ?? "")
        _keyfileOverride = State(initialValue: requestedMount?.preset.keyfileReferences ?? favoritePreset.keyfileReferences)
        _showOptions = State(initialValue: requestedMount?.pim != nil || requestedMount?.prf != nil || requestedMount?.keyfiles != nil || requestedMount?.protection.hasOverrides == true
                             || requestedMount?.systemScope == true || favoritePreset.hasUnlockOptions)
    }
    private enum DiskAction: Int, Identifiable {
        case open, create
        var id: Int { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            if let slot, creation.destinationStep == nil, creation.target == nil, session.phase == .idle {
                Text("Mount in slot \(slot)").font(.callout).foregroundStyle(.secondary)
            }
            if let mountPoint, !noFilesystem, !showOptions, creation.destinationStep == nil,
               creation.target == nil, session.phase == .idle {
                Text("Mount folder: \(mountPoint.path)").font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).help(mountPoint.path)
            }
            if let warning = session.ejectWarning {
                HStack(alignment: .top) {
                    Label(warning, systemImage: "exclamationmark.shield")
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    Button("Dismiss", action: session.dismissEjectWarning)
                }
            }
            if let step = creation.destinationStep {
                creationDestination(for: step)
            } else if let target = creation.target {
                CreateDiskView(target: target, session: creation, openHiddenCreation: openHiddenCreation,
                               onDone: {
                                   if creation.openedFromWizard {
                                       closeCreationWizard()
                                   } else {
                                       creation.select(nil)
                                   }
                               },
                               openOuterVolume: { options, password in
                                   mountNewOuterVolume(target, options: options, password: password)
                               }) { options in
                    selectCreatedVolume(target, options: options)
                }
            } else if let source {
                sourceHeader(source)
                Divider()
                if let mounted = session.volume, session.phase == .mounted || session.phase == .unmounting {
                    mountedContent(mounted)
                } else if session.phase == .idle {
                    unlockForm(source)
                    if outerForHidden != nil, !session.terminalEjectError {
                        Button("Continue to Hidden Volume…") { continueHiddenVolumeCreation() }
                    }
                } else {
                    progress
                }
            } else {
                VStack(alignment: .leading, spacing: 18) {
                    Text("Open a VeraCrypt volume")
                        .font(.title2.weight(.semibold))
                    Text("Drop a container file here, or choose a file or disk to unlock.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button { chooseFile() } label: { Label("Choose File…", systemImage: "doc") }
                            .keyboardShortcut(.defaultAction)
                        Button { picker = .open } label: { Label("Choose Disk…", systemImage: "externaldrive") }
                        if !history.entries.isEmpty { RecentVolumesMenu(history: history, select: chooseRecent) }
                    }
                    .controlSize(.large)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Divider()
                HStack {
                    Button("Create Container File…", action: creation.chooseContainerDestination)
                    Button("Create Encrypted Disk…") { picker = .create }
                    if !history.entries.isEmpty {
                        RecentVolumesMenu(history: history, title: "Recent Destinations", select: chooseRecentDestination)
                    }
                }
                feedback
            }
            if mountingFavoriteBatch && session.phase == .idle {
                Button("Stop Mounting Favorites", action: stopFavoriteBatch).keyboardShortcut(.cancelAction)
            }
        }
        .padding(24)
        .frame(width: 500, alignment: .leading)
        .contentShape(Rectangle())
        .dropDestination(for: URL.self, isEnabled: acceptsContainerDrop) { urls, _ in selectDroppedContainer(urls) }
        .focusedSceneValue(\.volumeMenuActions, VolumeMenuActions(
            mount: canMountFromMenu ? mountCurrentVolume : nil,
            eject: currentEjectAction,
            propertiesTarget: session.phase == .mounted ? session.volume?.reference : nil))
        .focusedSceneValue(\.addFavorite, favoriteAddAction)
        .focusedSceneValue(\.selectedHeaderTarget,
                           creation.destinationStep != nil || creation.target != nil ? nil : source?.headerTarget)
        .sheet(item: $picker) { action in
            switch action {
            case .open:
                ExternalDiskPicker(onSelect: { select(.disk($0)) }, onSelectPath: { choosePath($0, otherwise: .devicePath($0)) },
                                   showsAllDisks: true)
            case .create:
                ExternalDiskPicker(onSelect: { selectCreationTarget(.disk($0)) },
                                   rememberRecentVolumes: $history.enabled)
            }
        }
        .onChange(of: session.phase) { _, phase in
            if phase == .mounted {
                cachePassword = nil
                pim = ""
                hiddenCredentials.pim = ""
            }
            if phase == .idle && session.credentialError { pendingFocus = .password }
            if phase == .idle && session.slotUnavailable { showOptions = true }
            if phase == .idle && continuingAfterOuterEject {
                continuingAfterOuterEject = false
                if session.message == nil { continueHiddenVolumeCreation() }
            }
        }
        .onChange(of: session.hasMountCommand) { _, active in
            if !active && documentMountRequest?.mountReply != nil { clearMountProfile() }
        }
        .onChange(of: documentMountRequest, initial: true) { _, request in
            guard let request, !request.optionsApplied else { return }
            if request.mountReply != nil {
                slot = nil
                resetUnlockOptions()
            }
            if let suppliedPassword = request.password { password = suppliedPassword }
            if let requestedSlot = request.slot { slot = requestedSlot }
            if request.noFilesystem { noFilesystem = true }
            if let folder = request.mountFolder {
                mountPoint = folder
                mountFolderPolicy = request.mountFolderPolicy
                noFilesystem = false
            }
            if request.usesProfile {
                readWrite = !request.readOnly
                cachePassword = request.cachePassword
            } else if request.readOnly { readWrite = false }
            allowsSharedContainer = request.allowsSharedContainer
            if request.backupHeader { backup = true }
            if request.systemScope { systemScope = true }
            if let multiplier = request.pim { pim = String(multiplier) }
            if request.protection.hasOverrides {
                var requested = request.protection
                requested.preserveCredentials(from: protectionPreset)
                protectionPreset = requested
                if let protection = request.protectHidden { protectHidden = protection }
            }
            if request.usesProfile { hiddenCredentials = hiddenCredentialDefaults.applyingMountPreset(protectionPreset) }
            else if request.protection.hasOverrides {
                hiddenCredentials = hiddenCredentials.applyingMountPreset(request.protection)
            }
            if let prf = request.prfOverride { prfOverride = prf }
            if let files = request.preset.keyfileReferences { keyfileOverride = files }
            if request.pim != nil || request.prf != nil || request.keyfiles != nil || request.systemScope || request.protection.hasOverrides { showOptions = true }
            documentMountRequest = request.markingOptionsApplied()
            let triesCachedOuter = request.protection.password != nil && password.isEmpty && keyfiles.isEmpty && preferences.hasCachedPasswords
            if request.password != nil || triesCachedOuter, let source, canSubmitUnlock {
                mount(source, recoverBackupHeader: false)
            }
        }
        .onChange(of: protectHidden) { _, enabled in
            hiddenCredentials = enabled ? hiddenCredentialDefaults.applyingMountPreset(protectionPreset) : HiddenProtection()
        }
        .onChange(of: readWrite) { _, writable in
            showHiddenCredentials = false
            hiddenCredentials = writable && protectHidden
                ? hiddenCredentialDefaults.applyingMountPreset(protectionPreset) : HiddenProtection()
        }
        .onChange(of: session.message) { _, message in
            guard let message else { return }
            NSAccessibility.post(element: NSApplication.shared, notification: .announcementRequested,
                                 userInfo: [.announcement: message, .priority: NSAccessibilityPriorityLevel.medium.rawValue])
        }
    }

    @ViewBuilder
    private func creationDestination(for step: DiskCreationSession.DestinationStep) -> some View {
        switch step {
        case .chooseKind:
            VStack(alignment: .leading, spacing: 12) {
                Text("Create a volume").font(.headline)
                Button("Create Container File…", action: creation.chooseContainerDestination)
                Button("Create Encrypted Disk…") { picker = .create }
                Button("Create Hidden Volume in an Existing Volume…") {
                    openWindow(id: "create-hidden-volume")
                    closeCreationWizard()
                }
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel, action: closeCreationWizard).keyboardShortcut(.cancelAction)
                }
            }
        case .container:
            ContainerDestinationView(path: $creation.containerPath, rememberRecentVolumes: $history.enabled,
                                     onCancel: creation.cancelContainerDestination,
                                     onContinue: selectCreationTarget)
        }
    }

    private func sourceHeader(_ source: VolumeSource) -> some View {
        HStack(spacing: 12) {
            Image(systemName: source.symbol)
                .font(.title).foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(source.name).font(.title3.weight(.semibold))
                    .lineLimit(2).truncationMode(.middle)
                Text(source.detail).font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).help(source.detail)
            }
            Spacer()
            if session.phase == .idle && !mountingFavoriteBatch {
                Menu("Change…") {
                    Button("Choose File…") { chooseFile() }
                    Button("Choose Disk…") { picker = .open }
                    if !history.entries.isEmpty { RecentVolumesMenu(history: history, select: chooseRecent) }
                    Button("Deselect Volume") { select(nil) }
                    Divider()
                    Button("Create Container File…", action: creation.chooseContainerDestination)
                    Button("Create Encrypted Disk…") { picker = .create }
                    if !history.entries.isEmpty {
                        RecentVolumesMenu(history: history, title: "Recent Destinations", select: chooseRecentDestination)
                    }
                }
                .fixedSize().accessibilityLabel("Change volume")
            }
        }
    }

    private var favoriteAddAction: FavoriteAddAction? {
        guard let source, creation.target == nil,
              session.phase == .idle || (session.phase == .mounted && session.volumeAvailable) else {
            return nil
        }
        return FavoriteAddAction {
            let readOnly = session.volume?.readOnly ?? !readWrite
            let savedSlot = session.volume?.slot ?? slot
            let folder = session.volume != nil ? session.requestedFolder : mountPoint
            let noFS = session.volume?.mountPoint.isEmpty ?? noFilesystem
            let system = session.volume != nil ? session.requestedSystemScope : systemScope
            switch source {
            case .file(let url):
                try favorites.save(file: url, readOnly: readOnly, slot: savedSlot, mountPoint: folder,
                                   systemScope: system, noFilesystem: noFS)
            case .devicePath(let url):
                guard FavoriteSource.deviceName(for: url) == nil else { throw FavoritesError.diskChanged }
                try favorites.save(file: url, readOnly: readOnly, slot: savedSlot, mountPoint: folder,
                                   systemScope: system, noFilesystem: noFS)
            case .disk(let choice):
                try favorites.save(disk: choice, readOnly: readOnly, slot: savedSlot, mountPoint: folder,
                                   systemScope: system, noFilesystem: noFS)
            }
        }
    }

    private var canSubmitUnlock: Bool {
        session.phase == .idle && (!password.isEmpty || !keyfiles.isEmpty || preferences.hasCachedPasswords)
            && (!readWrite || !protectHidden || !hiddenCredentials.password.isEmpty || !hiddenCredentials.keyfiles.isEmpty)
    }

    private var canMountFromMenu: Bool {
        session.phase == .idle && creation.destinationStep == nil && creation.target == nil && picker == nil
    }

    private func mountCurrentVolume() {
        guard canMountFromMenu, let selected = source ?? chooseFile() else { return }
        if canSubmitUnlock { mount(selected) }
        else { pendingFocus = .password }
    }

    @ViewBuilder
    private func unlockForm(_ source: VolumeSource) -> some View {
        let submitUnlock = {
            if canSubmitUnlock { mount(source) }
        }
        VStack(alignment: .leading, spacing: 6) {
            Text("VeraCrypt volume password")
            CredentialField(preferences.hasCachedPasswords && (tryCacheBeforeKeyfiles || keyfiles.isEmpty)
                            ? String(localized: "Leave blank to try cached passwords") : String(localized: "Enter password"),
                            text: $password, isVisible: showCredentials, focusRequest: credentialFocusRequest(for: .password),
                            onSubmit: submitUnlock)
                .accessibilityLabel("VeraCrypt volume password")
                .onAppear { pendingFocus = .password }
            Toggle("Show password and PIM", isOn: $showCredentials)
        }
        VStack(alignment: .leading, spacing: 6) {
            Picker("Access", selection: $readWrite) {
                Text("Read & Write").tag(true)
                Text("Read Only").tag(false)
            }
            .pickerStyle(.segmented)
            if readWrite {
                HiddenProtectionFields(enabled: $protectHidden, credentials: $hiddenCredentials,
                                       showCredentials: $showHiddenCredentials, onSubmit: submitUnlock)
            }
        }
        DisclosureGroup("Unlock options", isExpanded: $showOptions) { unlockOptions(onSubmit: submitUnlock) }
        if !showOptions && keyfileOverride == nil && !keyfiles.isEmpty {
            Text("Using default keyfiles").font(.caption).foregroundStyle(.secondary)
        }
        feedback
        HStack {
            Spacer()
            if session.hasMountCommand {
                Button("Cancel", role: .cancel) { select(nil) }.keyboardShortcut(.cancelAction)
            }
            Button((exploreAfterMount || (profileOptions == nil && preferences.openFinderAfterMount)) && !noFilesystem
                   ? String(localized: "Unlock and Open in Finder") : String(localized: "Unlock and Mount"),
                   action: submitUnlock)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSubmitUnlock)
        }
    }

    private func unlockOptions(onSubmit: @escaping () -> Void) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
            GridRow {
                Text("Custom PIM")
                CredentialField(String(localized: "Leave blank for default"), text: $pim, isVisible: showCredentials,
                                focusRequest: credentialFocusRequest(for: .pim), onSubmit: onSubmit)
                    .accessibilityLabel("Custom PIM")
                    .help("Use the Personal Iterations Multiplier you set when creating this volume.")
            }
            GridRow {
                let selectedKeyfiles = Binding(get: { keyfiles }, set: { keyfileOverride = $0 })
                Text("Keyfiles")
                    .keyfileDropDestination(for: selectedKeyfiles)
                KeyfilePicker(keyfiles: selectedKeyfiles)
            }
            GridRow {
                Text("Key derivation")
                Picker("Key derivation", selection: Binding(get: { prf }, set: { prfOverride = $0 })) {
                    Text("Automatic").tag("")
                    KeyDerivationOptions()
                }.labelsHidden()
            }
            GridRow {
                Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                Toggle("Use embedded backup header", isOn: $backup)
            }
            GridRow {
                Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                Toggle("Cache these credentials in memory", isOn: Binding(
                    get: { cachePassword ?? preferences.cachePasswords }, set: { cachePassword = $0 }
                ))
            }
            FavoriteMountFields(slot: $slot, mountPoint: Binding(
                get: { mountPoint },
                set: { folder in
                    if folder != mountPoint && mountFolderPolicy == .allowUserPath { mountFolderPolicy = .restricted }
                    mountPoint = folder
                }
            ), noFilesystem: $noFilesystem, systemScope: $systemScope)
        }
        .textFieldStyle(.roundedBorder)
        .padding(.top, 8)
    }

    @ViewBuilder
    private func mountedContent(_ mounted: MountedVolume) -> some View {
        let hasFolder = session.volumeAvailable && !mounted.mountPoint.isEmpty
        let canAdd = hasFolder && mounted.allowsFilesystemWrites && !session.hiddenProtectionTriggered && mounted.filesystemID != nil
        if session.volumeAvailable {
            mountedDetails(mounted, hasFolder: hasFolder, canAdd: canAdd)
        }
        feedback
        if session.phase == .unmounting {
            progress
        } else {
            HStack {
                Button(ejectButtonTitle) { ejectCurrentVolume(expectedID: mounted.id) }
                    .disabled(!canEjectVolume(mounted))
                Spacer()
                if canAdd {
                    Button("Copy Files…") {
                        let panel = NSOpenPanel()
                        panel.title = String(localized: "Copy files to the encrypted volume")
                        panel.prompt = String(localized: "Copy")
                        panel.allowsMultipleSelection = true
                        panel.treatsFilePackagesAsDirectories = true
                        if panel.runModal() == .OK {
                            let files = panel.urls
                            Task { await session.addFiles(files, to: mounted) }
                        }
                    }.disabled(session.addingFiles)
                }
                if hasFolder {
                    Button("Open in Finder", action: session.showInFinder)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                }
            }
        }
    }

    private var ejectButtonTitle: LocalizedStringKey {
        if !session.volumeAvailable { return "Retry Eject" }
        return outerForHidden == nil ? "Eject Volume" : "Eject and Continue…"
    }

    @ViewBuilder
    private func mountedDetails(_ mounted: MountedVolume, hasFolder: Bool, canAdd: Bool) -> some View {
        if mounted.recoveredBackupHeader {
            Label("Mounted using the embedded backup header", systemImage: "exclamationmark.shield").font(.headline)
            Text("You can restore the primary header in Volume Header Tools.").font(.callout)
        }
        if session.hiddenProtectionTriggered {
            Label("Writes blocked to protect the hidden volume", systemImage: "lock.shield").font(.headline)
            Text("A write reached the hidden volume. The outer volume will reject further writes until you eject it.")
        } else {
            let status: LocalizedStringKey = if mounted.readOnly {
                "Mounted read-only"
            } else if mounted.filesystemReadOnly == true {
                "Filesystem mounted read-only"
            } else {
                "Mounted for reading and writing"
            }
            Label(status, systemImage: "lock.open")
                .font(.headline)
            if mounted.readOnlyFallback {
                Text("The encrypted source did not allow write access.")
                    .font(.callout)
            }
            if mounted.hiddenProtected {
                Label("Hidden volume protection is active", systemImage: "lock.shield").font(.callout)
            }
        }
        if hasFolder {
            if outerForHidden != nil, canAdd {
                Text("Add the files you want visible with the outer credentials, then eject to set up the hidden volume.")
            }
            DisclosureGroup("Volume details") {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                    GridRow { Text("Virtual device").foregroundStyle(.secondary); Text(mounted.device) }
                    GridRow { Text("Mount point").foregroundStyle(.secondary); Text(mounted.mountPoint) }
                }
                .font(.callout).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 6)
            }
        } else {
            LabeledContent("Virtual device", value: mounted.device).textSelection(.enabled)
        }
    }

    private var progress: some View {
        HStack {
            ProgressView().controlSize(.small)
            Text(progressLabel)
            Spacer()
            if session.phase == .unlocking || session.phase == .attaching {
                Button("Cancel", action: mountingFavoriteBatch ? stopFavoriteBatch : session.unmount).keyboardShortcut(.cancelAction)
            }
        }
    }

    private var progressLabel: LocalizedStringKey {
        switch session.phase {
        case .unlocking: return "Unlocking volume…"
        case .attaching: return "Opening filesystem…"
        case .cancelling: return "Cancelling…"
        case .unmounting: return session.publicDiskDetached ? "Closing encrypted volume…" : "Ejecting volume…"
        case .idle, .mounted: return ""
        }
    }

    @ViewBuilder private var feedback: some View {
        if session.addingFiles {
            ProgressView("Adding files…").controlSize(.small)
        } else if let report = session.importReport {
            if report.added.count == 1, let name = report.added.first {
                Label("Added “\(name)”.", systemImage: "checkmark").textSelection(.enabled)
            } else if !report.added.isEmpty {
                DisclosureGroup("Added \(report.added.count) files") {
                    ScrollView {
                        Text(report.added.joined(separator: "\n")).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }.frame(maxHeight: 100)
                }
            }
            if let failure = report.failure {
                Label(failure, systemImage: "exclamationmark.circle").foregroundStyle(.red).textSelection(.enabled)
            }
        }
        if let message = session.message {
            VStack(alignment: .leading, spacing: 7) {
                Label(message, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                if let detail = session.detail {
                    DisclosureGroup("Technical details") {
                        Text(detail).font(.callout).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    private var acceptsContainerDrop: Bool {
        creation.destinationStep == nil && creation.target == nil && picker == nil && !mountingFavoriteBatch
            && (session.phase == .idle || session.phase == .mounted)
    }

    private func selectDroppedContainer(_ urls: [URL]) {
        guard acceptsContainerDrop, let first = urls.first, first.isFileURL,
              let request = VolumeDocumentRequest(first) else { return }
        if session.phase == .mounted {
            openDroppedContainer(request)
        } else {
            select(.file(request.sourceURL))
        }
    }

    @discardableResult
    private func chooseFile() -> VolumeSource? {
        let panel = NSOpenPanel.volumeFilePicker(remembersRecentVolumes: history.enabled)
        guard panel.runModal() == .OK, let url = panel.url, session.phase == .idle else { return nil }
        return choosePath(url, otherwise: .file(url))
    }

    @discardableResult
    private func choosePath(_ url: URL, otherwise fallback: VolumeSource) -> VolumeSource {
        let selected = (try? FavoriteSource.disk(at: url)).map(VolumeSource.disk) ?? fallback
        select(selected)
        return selected
    }

    private func chooseRecent(_ entry: FavoriteSource) {
        do { select(try VolumeSource(recent: entry)) }
        catch FavoritesError.diskChanged {
            session.showError("Reconnect the disk and choose it again so CrabCrypt can verify its identity.")
        } catch {
            session.showError(error.localizedDescription)
        }
    }

    private func chooseRecentDestination(_ entry: FavoriteSource) {
        do {
            switch try VolumeSource(recent: entry, inventory: ExternalDiskInventory.load) {
            case .file(let url): selectCreationTarget(try .container(at: url))
            case .disk(let disk): selectCreationTarget(.disk(disk))
            case .devicePath: break
            }
        } catch FavoritesError.diskChanged {
            session.showError("Choose a connected external disk from the disk picker.")
        } catch {
            session.showError(error.localizedDescription)
        }
    }

    private func selectCreationTarget(_ target: CreationTarget) {
        session.clearError()
        showCredentials = false
        showHiddenCredentials = false
        creation.select(target)
        switch target {
        case .disk(let disk): history.record(.disk(disk))
        case .file(let url), .replacement(let url, _): history.recordCreationDestination(url)
        }
    }

    @discardableResult
    private func selectCreatedVolume(_ target: CreationTarget, options: CreationOptions) -> VolumeSource {
        creation.select(nil)
        let selected: VolumeSource = switch target {
        case .disk(let disk): .disk(disk)
        case .file(let url), .replacement(let url, _): .file(url)
        }
        select(selected)
        prfOverride = options.prf
        pim = options.pim
        keyfileOverride = options.keyfiles
        noFilesystem = options.filesystem == "none"
        return selected
    }

    private func mountNewOuterVolume(_ target: CreationTarget, options: CreationOptions, password: String) {
        let selected = selectCreatedVolume(target, options: options)
        guard let headerTarget = selected.headerTarget else { return }
        do {
            outerForHidden = NewHiddenOuterVolume(target: try headerTarget(), credentials: HeaderCredentials(
                password: password, pim: options.pim, prf: options.prf, keyfiles: options.keyfiles))
            readWrite = true
            self.password = password
            mount(selected)
        } catch { session.showError(error.localizedDescription) }
    }

    private func continueHiddenVolumeCreation() {
        guard let outerForHidden, session.phase == .idle, !session.terminalEjectError else { return }
        if prepareHiddenVolume(outerForHidden) {
            self.outerForHidden = nil
            password = ""
        } else {
            session.showError("Finish or close the open hidden volume setup, then continue here.")
        }
    }

    private var currentEjectAction: (@MainActor () -> Void)? {
        guard let volume = session.volume, canEjectVolume(volume) else { return nil }
        return { ejectCurrentVolume(expectedID: volume.id) }
    }

    private func canEjectVolume(_ volume: MountedVolume) -> Bool {
        let alreadyEjecting = volume.sessionID.map { volumeManager.isEjecting(sessionID: $0) } ?? false
        return session.phase == .mounted && !session.addingFiles && !alreadyEjecting
    }

    private func ejectCurrentVolume(expectedID: UUID) {
        Task {
            guard let volume = session.volume, volume.id == expectedID, canEjectVolume(volume) else { return }
            continuingAfterOuterEject = outerForHidden != nil
            await session.eject(using: volumeManager.ejectVolume)
            if session.phase == .mounted { continuingAfterOuterEject = false }
        }
    }

    private func select(_ selected: VolumeSource?) {
        session.cancelMountCommand()
        slot = source == nil && selected != nil ? preferredSlot : nil
        preferredSlot = nil
        source = selected
        resetUnlockOptions()
    }

    private func resetUnlockOptions() {
        outerForHidden = nil
        continuingAfterOuterEject = false
        password = ""
        pim = ""
        showCredentials = false
        keyfileOverride = nil
        favoriteProfileOptions = nil
        cachePassword = nil
        backup = false
        showHiddenCredentials = false
        readWrite = preferences.readWriteByDefault
        mountPoint = nil
        mountFolderPolicy = nil
        allowsSharedContainer = false
        systemScope = false
        noFilesystem = false
        protectHidden = false
        protectionPreset = HiddenMountPreset()
        hiddenCredentials = HiddenProtection()
        prfOverride = nil
        showOptions = false
        session.clearImport()
        session.resetHeaderRecovery()
        session.clearError()
        pendingFocus = .password
    }

    private func clearMountProfile() {
        guard profileOptions != nil else { return }
        documentMountRequest = nil
        favoriteProfileOptions = nil
        exploreAfterMount = false
        cachePassword = nil
        readWrite = preferences.readWriteByDefault
        prfOverride = nil
        keyfileOverride = nil
        protectHidden = false
        protectionPreset = HiddenMountPreset()
        hiddenCredentials = HiddenProtection()
    }

    private func mount(_ source: VolumeSource, recoverBackupHeader: Bool = true) {
        guard session.confirmMountCaller() else {
            select(nil)
            return
        }
        if !pim.isEmpty && UInt32(pim) == nil {
            showOptions = true
            pendingFocus = .pim
            session.showError("Enter a whole number for the PIM, or leave it blank.")
            return
        }
        guard let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") else {
            session.showError("The CrabCrypt app is missing its mount helper.")
            session.completeMountCommand(.failed)
            return
        }
        do {
            let url = try source.resolve()
            let deviceID: UInt64?
            if case .disk(let disk) = source { deviceID = disk.id } else { deviceID = nil }
            let history = history
            let recentSelection = source.historySelection
            let explore = $exploreAfterMount
            let mountRequest = $documentMountRequest
            let sharedContainer = $allowsSharedContainer
            session.mount(helper: helper, path: url.path, password: password, pim: pim, backup: backup,
                          prf: prf.isEmpty ? nil : prf, keyfiles: keyfiles, readWrite: readWrite, deviceID: deviceID,
                          hiddenProtection: readWrite && protectHidden ? hiddenCredentials : nil,
                          slot: slot, mountPoint: mountPoint, noFilesystem: noFilesystem, systemScope: systemScope,
                          mountFolderPolicy: mountFolderPolicy,
                          updateTimestamps: documentMountRequest?.updateTimestamps == true
                              || (mountingFavoriteBatch && updateFavoriteTimestamps),
                          allowReadOnlyFallback: outerForHidden == nil, allowSharedContainer: allowsSharedContainer,
                          cachePassword: cachePassword,
                          keyfilesAreDefault: tryCacheBeforeKeyfiles,
                          recoverBackupHeader: recoverBackupHeader, profileOptions: profileOptions,
                          tokenSessions: tokenSessions,
                          exploreAfterMount: { explore.wrappedValue },
                          onMounted: {
                              if let recentSelection { history.record(recentSelection) }
                              clearMountProfile()
                              if mountRequest.wrappedValue != nil { mountRequest.wrappedValue = nil }
                              sharedContainer.wrappedValue = false
                              explore.wrappedValue = false
                          })
            if session.phase == .unlocking {
                showCredentials = false
                showHiddenCredentials = false
                password = ""
                hiddenCredentials.password = ""
                protectionPreset.discardPassword()
            } else if documentMountRequest?.mountReply != nil && !session.hasMountCommand {
                clearMountProfile()
            }
        } catch {
            session.showError(error.localizedDescription)
            session.completeMountCommand(.failed)
        }
    }
}
