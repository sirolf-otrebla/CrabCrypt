import AppKit
import Darwin
import SwiftUI

struct ListedVolume: Decodable, Identifiable, Sendable {
    let slot: Int
    let id: String
    let source: String
    let device: String
    let mountPoint: String
    let filesystemID: UInt64?
    let filesystemReadOnly: Bool?
    let customMountPoint: String?
    let sourceDeviceID: UInt64?
    let systemScope: Bool?
    let readOnly: Bool
    let publicDetached: Bool?
    let sourceDisconnected: Bool?
    let ejecting: Bool?
    let cipher: String?
    let kdf: String?
    let mode: String?
    let volumeType: String?
    let bytes: UInt64?
    let sectorSize: UInt32?
    let keySizeBits: UInt32?
    let secondaryKeySizeBits: UInt32?
    let blockSizeBits: UInt32?
    let hiddenProtection: String?
    let formatVersion: UInt32?
    let dynamicPIM: Bool?
    let backupHeaderAvailable: Bool?
    let headerUsed: String?
    let bytesRead: UInt64?
    let bytesWritten: UInt64?

    enum CodingKeys: String, CodingKey {
        case slot, source, device, cipher, kdf, mode, bytes
        case id = "session_id", mountPoint = "mount_point", readOnly = "read_only"
        case customMountPoint = "custom_mount_point", sourceDeviceID = "source_device_id", systemScope = "system_scope"
        case filesystemID = "filesystem_id"
        case filesystemReadOnly = "filesystem_read_only"
        case sourceDisconnected = "source_disconnected"
        case publicDetached = "public_detached", ejecting
        case volumeType = "volume_type", sectorSize = "sector_size", keySizeBits = "key_size_bits"
        case secondaryKeySizeBits = "secondary_key_size_bits", blockSizeBits = "block_size_bits"
        case hiddenProtection = "hidden_protection", formatVersion = "format_version", dynamicPIM = "dynamic_pim"
        case backupHeaderAvailable = "backup_header_available", headerUsed = "header_used"
        case bytesRead = "bytes_read", bytesWritten = "bytes_written"
    }

    var volumeAvailable: Bool { publicDetached != true && sourceDisconnected != true }

    var allowsVolumeWrites: Bool {
        !readOnly && hiddenProtection != "triggered"
    }

    var accessLabel: String {
        if hiddenProtection == "triggered" { return String(localized: "Writes blocked to protect the hidden volume") }
        return readOnly ? String(localized: "Read Only") : String(localized: "Read & Write")
    }

    var statusLabel: String {
        if sourceDisconnected == true { return "Drive disconnected" }
        if ejecting == true {
            return publicDetached == true ? String(localized: "Closing encrypted volume…") : String(localized: "Ejecting…")
        }
        if publicDetached == true { return String(localized: "Eject incomplete") }
        if filesystemReadOnly == true && allowsVolumeWrites { return String(localized: "Filesystem mounted read-only") }
        return accessLabel
    }

    var canOpenInFinder: Bool {
        volumeAvailable && !mountPoint.isEmpty
    }

    var reference: MountedVolumeReference { MountedVolumeReference(slot: slot, id: id) }
}

@MainActor
final class VolumeManager: ObservableObject {
    enum ForceEjectSelection: Equatable {
        case volume(slot: Int)
        case selectedVolume
        case busyVolumes
    }

    enum EjectOutcome {
        case skipped
        case noVolumes
        case finished
    }

    @Published private(set) var volumes = [ListedVolume]()
    @Published private(set) var selectedVolumeID: ListedVolume.ID?
    private var mountedVolumeReports = [UUID: MountedVolumeReport]()
    @Published private(set) var propertiesTarget: MountedVolumeReference?
    @Published private var performingAction = false
    @Published private(set) var hasSnapshot = false
    @Published private(set) var refreshing = false
    @Published private var pendingSlots = Set<Int>()
    @Published private(set) var listError: String?
    @Published private(set) var actionError: String?
    @Published private(set) var backgroundEjectErrors = [String]()
    @Published private(set) var protectionWarnings = [String]()
    @Published private var ejecting = Set<ListedVolume.ID>()
    @Published private var ejectingAll = false
    var working: Bool { performingAction || ejectingAll }
    var onProtectionWarning: (() -> Void)?
    var error: String? { actionError ?? listError }
    @Published private(set) var maintaining = false
    @Published var maintenanceReport: String?
    let preferences: MountPreferences
    private let helper: URL?
    private let openFolder: MountSession.FinderOpen
    private let confirmForceEject: @MainActor (ForceEjectSelection) -> Bool
    private var needsRefresh = false
    private var inventoryProcess: Process?
    private var ejectedDuringRefresh = Set<ListedVolume.ID>()
    private var protectedMounts = Set<ListedVolume.ID>()

    init(helper: URL? = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt"),
         preferences: MountPreferences = .shared,
         openFolder: @escaping MountSession.FinderOpen = MountSession.openFolder,
         confirmForceEject: @escaping @MainActor (ForceEjectSelection) -> Bool = VolumeManager.confirmForceEject) {
        self.helper = helper
        self.preferences = preferences
        self.openFolder = openFolder
        self.confirmForceEject = confirmForceEject
    }

    var freeSlots: [Int] {
        guard inventoryComplete else { return [] }
        let occupied = Set(volumes.map(\.slot))
        return MountPreferences.volumeSlots.filter { !occupied.contains($0) }
    }

    var inventoryComplete: Bool { hasSnapshot && !refreshing && listError == nil }

    func isWaitingForSlot(_ volume: ListedVolume) -> Bool { pendingSlots.contains(volume.slot) }

    func selectMountedVolume(_ id: ListedVolume.ID?) {
        if let id {
            guard let volume = volumes.first(where: { $0.id == id }) else { return }
            preferences.rememberSlot(volume.slot)
        } else {
            preferences.rememberSlot(nil)
        }
        selectedVolumeID = id
    }

    var hasMountedVolumeReports: Bool { !mountedVolumeReports.isEmpty }

    func retainMountedVolumeReport(_ report: MountedVolumeReport) -> UUID {
        let id = UUID()
        mountedVolumeReports[id] = report
        return id
    }

    func mountedVolumeReport(for id: UUID) -> MountedVolumeReport? { mountedVolumeReports[id] }

    func dismissMountedVolumeReport(_ id: UUID) { mountedVolumeReports.removeValue(forKey: id) }

    func showVolumeProperties(for target: MountedVolumeReference) {
        propertiesTarget = target
    }

    func dismissVolumeProperties() { propertiesTarget = nil }

    func selectFreeSlot(_ slot: Int) -> Bool {
        guard freeSlots.contains(slot) else { return false }
        selectedVolumeID = nil
        preferences.rememberSlot(slot)
        return true
    }

    func refresh(clearActionError: Bool = false) async {
        if clearActionError { actionError = nil }
        if performingAction {
            needsRefresh = true
            return
        }
        await readVolumes()
    }

    func isEjecting(_ volume: ListedVolume? = nil) -> Bool {
        volume.map { isEjecting(sessionID: $0.id) } ?? (ejectingAll || !ejecting.isEmpty)
    }

    func isEjecting(sessionID: String) -> Bool {
        ejectingAll || ejecting.contains(sessionID)
    }

    @discardableResult
    func eject(_ volume: ListedVolume?) async -> EjectOutcome {
        guard !working, !isEjecting(volume) else { return .skipped }
        if let volume, isWaitingForSlot(volume) { return .skipped }
        if volume == nil && refreshing { return .skipped }
        if let volume { ejecting.insert(volume.id) }
        else { ejectingAll = true }
        actionError = nil
        var outcome = EjectOutcome.finished
        do {
            let report = try await ejectInteractively(target: Self.ejectTarget(volume))
            if report.emptySelection == true { outcome = .noVolumes }
            if let volume { removeEjectedVolume(volume.id) }
        } catch is CancellationError {
        } catch {
            appendActionError(error)
        }
        if let volume { ejecting.remove(volume.id) }
        else { ejectingAll = false }
        await refresh()
        return outcome
    }

    func ejectVolume(slot: Int, sessionID: String) async throws {
        guard !isEjecting(sessionID: sessionID) else {
            throw CommandError("This volume is already being ejected.")
        }
        ejecting.insert(sessionID)
        defer { ejecting.remove(sessionID) }
        _ = try await ejectInteractively(target: Self.ejectTarget(slot: slot, id: sessionID), workspaceOwnsReports: true)
        removeEjectedVolume(sessionID)
    }

    private func removeEjectedVolume(_ id: ListedVolume.ID) {
        if refreshing { ejectedDuringRefresh.insert(id) }
        volumes.removeAll { $0.id == id }
        if selectedVolumeID == id { selectedVolumeID = nil }
    }

    func showInFinder(_ volume: ListedVolume) async {
        guard !working, !isEjecting(volume), !isWaitingForSlot(volume), volume.canOpenInFinder else { return }
        performingAction = true
        actionError = nil
        do {
            try await openVerifiedInFinder(volume)
        } catch {
            appendActionError(error)
            needsRefresh = true
        }
        performingAction = false
        if needsRefresh { await readVolumes() }
    }

    func openVerifiedInFinder(_ volume: ListedVolume) async throws {
        let current = try await snapshot(verbose: false, slot: volume.slot)
        guard let match = current.first(where: { $0.slot == volume.slot && $0.id == volume.id }),
              match.canOpenInFinder, !isEjecting(match) else {
            throw CommandError("This volume is no longer mounted for use in Finder.")
        }
        try await openCurrentFolder(match)
    }

    private func appendActionError(_ error: Error) {
        let message = error.localizedDescription
        actionError = actionError.map { "\($0)\n\(message)" } ?? message
    }

    private func openCurrentFolder(_ volume: ListedVolume) async throws {
        let handle = try volume.filesystemID.map { try MountedFolder.openVerified(volume.mountPoint, filesystemID: $0) }
        defer { if let handle { close(handle) } }
        let folder = URL(fileURLWithPath: volume.mountPoint, isDirectory: true)
        try await withCheckedThrowingContinuation { (reply: CheckedContinuation<Void, Error>) in
            openFolder(folder) { failure in
                if let failure { reply.resume(throwing: failure) }
                else { reply.resume() }
            }
        }
    }

    func maintain(_ operation: FilesystemOperation, volume: ListedVolume) async {
        guard !working, !isEjecting(volume), !isWaitingForSlot(volume), operation.available(for: volume) else { return }
        performingAction = true
        maintaining = true
        maintenanceReport = nil
        do {
            let data = try await run(["filesystem", operation.rawValue, "--slot", String(volume.slot),
                                      "--session-id", volume.id])
            let output = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            maintenanceReport = output.isEmpty ? "\(operation.title) completed." : output
        } catch {
            maintenanceReport = error.localizedDescription
        }
        performingAction = false
        maintaining = false
        await readVolumes()
    }

    private func readVolumes() async {
        if refreshing {
            needsRefresh = true
            return
        }
        refreshing = true
        pendingSlots = Set(volumes.map(\.slot))
        let refresh = Task { await refreshInventory() }
        await refresh.value
    }

    private func refreshInventory() async {
        defer {
            refreshing = false
            ejectedDuringRefresh.removeAll()
        }
        repeat {
            needsRefresh = false
            ejectedDuringRefresh.removeAll()
            pendingSlots = Set(volumes.map(\.slot))
            listError = nil
            do {
                try await readInventory()
                if listError == nil { hasSnapshot = true }
            } catch {
                listError = error.localizedDescription
            }
        } while needsRefresh
    }

    private struct InventoryEvent: Decodable {
        let slots: [Int]?
        let slot: Int?
        let record: ListedVolume?
        let error: String?
    }

    private func receiveInventoryEvent(_ event: InventoryEvent) {
        if let slots = event.slots {
            pendingSlots = Set(slots)
            volumes.removeAll { !pendingSlots.contains($0.slot) }
        } else if let slot = event.slot {
            if let error = event.error {
                let diagnostic = "Slot \(slot): \(error)"
                listError = listError.map { "\($0)\n\(diagnostic)" } ?? diagnostic
                return
            }
            pendingSlots.remove(slot)
            volumes.removeAll { $0.slot == slot }
            if let record = event.record, !ejectedDuringRefresh.contains(record.id) {
                volumes.append(record)
                volumes.sort { $0.slot < $1.slot }
                if !hasSnapshot && selectedVolumeID == nil && slot == preferences.lastSelectedSlot {
                    selectedVolumeID = record.id
                }
            }
        }
        if let selectedVolumeID, !volumes.contains(where: { $0.id == selectedVolumeID }) {
            self.selectedVolumeID = nil
        }
    }

    func cancelInventoryRefresh() {
        needsRefresh = false
        if let inventoryProcess, inventoryProcess.isRunning { inventoryProcess.terminate() }
    }

    private func readInventory() async throws {
        defer { inventoryProcess = nil }
        var receivedManifest = false
        try await streamInventory(["list", "--verbose", "--app-events"], onLaunch: { inventoryProcess = $0 }) { event in
            if event.slots != nil { receivedManifest = true }
            receiveInventoryEvent(event)
            return true
        }
        guard receivedManifest, pendingSlots.isEmpty || listError != nil else {
            throw CommandError("The volume helper returned an incomplete inventory.")
        }
    }

    func findMountedDocument(_ request: VolumeDocumentRequest) async throws -> ListedVolume? {
        let source = request.sourceURL.resolvingSymlinksInPath().path
        let target = if let disk = request.disk {
            ["--app-source-device-id", String(disk.id)]
        } else {
            ["--app-source", source]
        }
        var pending: Set<Int>?
        var error: String?
        var match: ListedVolume?
        try await streamInventory(["list", "--app-events"] + target) { event in
            if let slots = event.slots { pending = Set(slots) }
            if let slot = event.slot, event.error == nil { pending?.remove(slot) }
            if let detail = event.error, error == nil { error = detail }
            if let volume = event.record, volume.volumeAvailable,
               request.mountReply != nil || volume.canOpenInFinder {
                let matchesSource = if let disk = request.disk {
                    volume.sourceDeviceID == disk.id
                } else {
                    URL(fileURLWithPath: volume.source).resolvingSymlinksInPath().path == source
                }
                if matchesSource && match.map({ volume.slot < $0.slot }) != false { match = volume }
            }
            guard let match, let pending else { return true }
            return pending.contains { $0 < match.slot }
        }
        if let match, pending?.contains(where: { $0 < match.slot }) == false { return match }
        if let error { throw CommandError(error) }
        guard pending?.isEmpty == true else {
            throw CommandError("The volume helper returned an incomplete inventory.")
        }
        return nil
    }

    private func streamInventory(_ arguments: [String], onLaunch: (Process) -> Void = { _ in },
                                 receiveEvent: (InventoryEvent) -> Bool) async throws {
        guard let helper else { throw CommandError("The CrabCrypt app is missing its volume helper.") }
        let process = Process()
        let input = Pipe(), output = Pipe(), errors = Pipe()
        process.executableURL = helper
        process.arguments = preferences.workerArguments(arguments)
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        try Task.checkCancellation()
        let statuses = try WorkerExitStatus.launch(process)
        onLaunch(process)
        defer { try? input.fileHandleForWriting.close() }
        try await withTaskCancellationHandler {
            async let diagnostics = Task.detached { errors.fileHandleForReading.readDataToEndOfFile() }.value
            do {
                for await line in output.fileHandleForReading.workerLines {
                    let event = try JSONDecoder().decode(InventoryEvent.self, from: Data(line.utf8))
                    if !receiveEvent(event) {
                        try? input.fileHandleForWriting.close()
                        break
                    }
                }
            } catch {
                if process.isRunning { process.terminate() }
                throw error
            }
            let detail = await diagnostics
            var status = statuses.makeAsyncIterator()
            let code = await status.next()
            try Task.checkCancellation()
            guard code == 0 else {
                let message = String(decoding: detail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                throw CommandError(message.isEmpty ? "The volume helper stopped unexpectedly." : message)
            }
        } onCancel: {
            if process.isRunning { process.terminate() }
        }
    }

    func snapshot(verbose: Bool = true, slot: Int? = nil) async throws -> [ListedVolume] {
        var arguments = verbose ? ["list", "--verbose"] : ["list"]
        if let slot { arguments += ["--slot", String(slot)] }
        let data = try await run(arguments, cancelsRead: true)
        return try JSONDecoder().decode([ListedVolume].self, from: data).sorted { $0.slot < $1.slot }
    }

    func loadVolumeProperties(for target: MountedVolumeReference) async throws -> ListedVolume {
        let current = try await snapshot(slot: target.slot)
        guard let volume = current.first(where: { $0.reference == target }) else {
            throw CommandError("This volume is no longer mounted.")
        }
        return volume
    }

    func dismount(_ volume: ListedVolume?, force: Bool = false) async throws {
        let report = try await ejectReport(target: Self.ejectTarget(volume), force: force)
        if !report.errors.isEmpty { throw CommandError(report.errors.joined(separator: "\n")) }
    }

    private static func ejectTarget(_ volume: ListedVolume?) -> [String] {
        volume.map { ejectTarget(slot: $0.slot, id: $0.id) } ?? ["--all"]
    }

    private static func ejectTarget(slot: Int, id: String) -> [String] {
        ["--slot", String(slot), "--session-id", id]
    }

    private func ejectInteractively(target: [String], workspaceOwnsReports: Bool = false) async throws -> DismountReport {
        let report = try await ejectReport(target: target, force: false, reportProtection: !workspaceOwnsReports)
        var errors = report.errors
        var detachedWithError = report.detachedWithError == true
        if let busy = report.busyMounts, let first = busy.first {
            let busyErrors = Set(busy.map(\.error))
            errors.removeAll { busyErrors.contains($0) }
            let selection: ForceEjectSelection = busy.count == 1 ? .volume(slot: first.slot) : .busyVolumes
            guard confirmForceEject(selection) else {
                if !errors.isEmpty { throw CommandError(errors.joined(separator: "\n")) }
                throw CancellationError()
            }
            var completed = Set<String>()
            for mount in busy {
                if mount.blockedBy?.contains(where: { !completed.contains($0) }) == true {
                    errors.append(String(localized: "Slot \(mount.slot): A nested volume is still mounted."))
                    continue
                }
                do {
                    let retry = try await ejectReport(target: Self.ejectTarget(slot: mount.slot, id: mount.id), force: true,
                                                      reportProtection: !workspaceOwnsReports)
                    errors.append(contentsOf: retry.errors)
                    detachedWithError = detachedWithError || retry.detachedWithError == true
                    if retry.errors.isEmpty || retry.detachedWithError == true {
                        completed.insert(mount.id)
                    }
                } catch {
                    errors.append(error.localizedDescription)
                }
            }
        }
        if !errors.isEmpty && !(workspaceOwnsReports && detachedWithError) {
            throw CommandError(errors.joined(separator: "\n"))
        }
        return report
    }

    private func ejectReport(target: [String], force: Bool, reportProtection: Bool = true) async throws -> DismountReport {
        let data = try await run(["dismount", "--app-events"] + target + (force ? ["--force"] : []))
        let report = try JSONDecoder().decode(DismountReport.self, from: data)
        if reportProtection {
            reportProtectionWarnings(report.protectedSources.map { HiddenProtection.warning(source: $0) })
        }
        return report
    }

    static func confirmForceEject(_ selection: ForceEjectSelection) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .warning
        switch selection {
        case .volume(let slot):
            alert.messageText = String(localized: "Force eject the volume in slot \(slot)?")
        case .selectedVolume:
            alert.messageText = String(localized: "Force eject the selected volume?")
        case .busyVolumes:
            alert.messageText = String(localized: "Force eject the volumes that are in use?")
        }
        alert.informativeText = String(localized: "Unsaved changes in open files may be lost. To eject normally, cancel and close the open files.")
        alert.addButton(withTitle: String(localized: "Force Eject"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert.runModal() == .alertFirstButtonReturn
    }

    func reportActiveProtection(_ volumes: [ListedVolume]) {
        let triggered = volumes.filter { $0.hiddenProtection == "triggered" }
        let newMounts = triggered.filter { !protectedMounts.contains($0.id) }
        protectedMounts = Set(triggered.map(\.id))
        guard !newMounts.isEmpty else { return }
        reportProtectionWarnings(newMounts.map { HiddenProtection.warning(source: $0.source) }, newMountTriggered: true)
    }

    func reportProtectionWarning(_ warning: String) {
        reportProtectionWarnings([warning])
    }

    private func reportProtectionWarnings(_ warnings: [String], newMountTriggered: Bool = false) {
        var known = Set(protectionWarnings)
        let newWarnings = warnings.filter { known.insert($0).inserted }
        if !newWarnings.isEmpty { protectionWarnings.append(contentsOf: newWarnings) }
        if !newWarnings.isEmpty || newMountTriggered { onProtectionWarning?() }
    }

    func dismissProtectionWarnings() { protectionWarnings.removeAll() }

    @discardableResult
    func reportBackgroundEjectError(_ message: String) -> Bool {
        guard !backgroundEjectErrors.contains(message) else { return false }
        backgroundEjectErrors.append(message)
        return true
    }

    func dismissBackgroundEjectErrors() { backgroundEjectErrors.removeAll() }

    func reportActionError(_ message: String) { actionError = message }
    func reportListError(_ message: String) { listError = message }

    private func run(_ arguments: [String], cancelsRead: Bool = false) async throws -> Data {
        guard let helper else { throw CommandError("The CrabCrypt app is missing its volume helper.") }
        let process = Process()
        let pipe = Pipe()
        process.executableURL = helper
        process.arguments = preferences.workerArguments(arguments)
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        if cancelsRead { try Task.checkCancellation() }
        let exit = try WorkerExitStatus.launch(process)
        let output = pipe.fileHandleForReading
        defer { try? output.close() }
        return try await withTaskCancellationHandler {
            var data = Data()
            while true {
                let chunk: DispatchData = try await withCheckedThrowingContinuation { reply in
                    DispatchIO.read(fromFileDescriptor: output.fileDescriptor, maxLength: Int.max,
                                    runningHandlerOn: .global()) { @Sendable bytes, error in
                        if error == 0 { reply.resume(returning: bytes) }
                        else { reply.resume(throwing: NSError(domain: NSPOSIXErrorDomain, code: Int(error))) }
                    }
                }
                if chunk.isEmpty { break }
                data.append(contentsOf: chunk)
            }
            let status = await Task {
                var events = exit.makeAsyncIterator()
                return await events.next()
            }.value
            if cancelsRead { try Task.checkCancellation() }
            guard status == 0 else {
                let diagnostic = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                throw CommandError(diagnostic.isEmpty ? "The volume helper stopped unexpectedly." : diagnostic)
            }
            return data
        } onCancel: {
            if cancelsRead && process.isRunning { process.terminate() }
        }
    }

    private struct CommandError: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    private struct DismountReport: Decodable {
        let protectedSources: [String]
        let errors: [String]
        let busyMounts: [BusyMount]?
        let detachedWithError: Bool?
        let emptySelection: Bool?

        enum CodingKeys: String, CodingKey {
            case protectedSources = "protected_sources"
            case busyMounts = "busy_mounts"
            case detachedWithError = "detached_with_error"
            case emptySelection = "empty_selection"
            case errors
        }
    }

    private struct BusyMount: Decodable {
        let slot: Int
        let id: String
        let error: String
        let blockedBy: [String]?

        enum CodingKeys: String, CodingKey {
            case slot, error
            case id = "session_id"
            case blockedBy = "blocked_by"
        }
    }
}

enum FilesystemOperation: String {
    case check, repair

    var title: String { self == .check ? "Check Filesystem" : "Repair Filesystem" }

    func available(for volume: ListedVolume) -> Bool {
        volume.volumeAvailable && (self == .check || volume.allowsVolumeWrites)
    }
}

struct VolumeMenuActions {
    var mount: (@MainActor () -> Void)?
    var eject: (@MainActor () -> Void)?
    var propertiesTarget: MountedVolumeReference?
}

private struct VolumeMenuActionsKey: FocusedValueKey { typealias Value = VolumeMenuActions }

extension FocusedValues {
    var volumeMenuActions: VolumeMenuActions? {
        get { self[VolumeMenuActionsKey.self] }
        set { self[VolumeMenuActionsKey.self] = newValue }
    }
}

struct MountedVolumeReportView: View {
    let report: MountedVolumeReport

    var body: some View {
        ScrollView {
            Text(report.text)
                .font(.body.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(20)
        }
        .frame(minWidth: 480, idealWidth: 640, minHeight: 140, idealHeight: 360)
        .navigationTitle(report.kind.title)
    }
}

struct VolumeManagerView: View {
    @ObservedObject var manager: VolumeManager
    @ObservedObject private var preferences: MountPreferences
    let addFavorite: (ListedVolume) throws -> Void
    let mountInSlot: (Int) -> Void
    @State private var requestedRepair: ListedVolume?
    let revision: Int

    init(manager: VolumeManager, addFavorite: @escaping (ListedVolume) throws -> Void,
         mountInSlot: @escaping (Int) -> Void, revision: Int) {
        self.manager = manager
        preferences = manager.preferences
        self.addFavorite = addFavorite
        self.mountInSlot = mountInSlot
        self.revision = revision
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            List(manager.volumes, selection: Binding(get: { manager.selectedVolumeID },
                                                     set: { id in
                if id != manager.selectedVolumeID { manager.selectMountedVolume(id) }
            })) { volume in
                HStack(spacing: 12) {
                    Image(systemName: "externaldrive")
                    VStack(alignment: .leading) {
                        Text(URL(fileURLWithPath: volume.source).lastPathComponent)
                        Text(volume.source).foregroundStyle(.secondary).font(.caption)
                            .lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text("Slot \(volume.slot)")
                        Group {
                            if manager.isWaitingForSlot(volume) {
                                Text(manager.refreshing ? "Status pending" : "Status unavailable")
                            } else if manager.isEjecting(volume), volume.ejecting != true {
                                Text("Ejecting…")
                            } else {
                                Text(volume.statusLabel)
                            }
                        }.foregroundStyle(.secondary).font(.caption)
                    }
                }
            }
            .contextMenu(forSelectionType: ListedVolume.ID.self) { ids in
                if let volume = volume(for: ids), !manager.working, !manager.isWaitingForSlot(volume) {
                    Button("Open in Finder") { Task { await manager.showInFinder(volume) } }
                        .disabled(!volume.canOpenInFinder || manager.isEjecting(volume))
                    Button("Eject") { Task { await manager.eject(volume) } }
                        .disabled(manager.isEjecting(volume))
                    Button("Deselect") { manager.selectMountedVolume(nil) }
                    Divider()
                    Button("Add to Favorites") {
                        do { try addFavorite(volume) }
                        catch { manager.reportActionError(error.localizedDescription) }
                    }.disabled(!volume.volumeAvailable || manager.isEjecting(volume))
                    Divider()
                    filesystemActions(for: volume)
                    Button("Properties…") {
                        manager.selectMountedVolume(volume.id)
                        manager.showVolumeProperties(for: volume.reference)
                    }
                }
            } primaryAction: { ids in
                if let volume = volume(for: ids) { Task { await manager.showInFinder(volume) } }
            }
            .overlay {
                if manager.volumes.isEmpty && !manager.working && manager.inventoryComplete {
                    Text("No mounted volumes").foregroundStyle(.secondary)
                }
            }
            if let message = manager.error {
                Text(message).foregroundStyle(.red).textSelection(.enabled)
            }
            if !manager.protectionWarnings.isEmpty {
                HStack(alignment: .top) {
                    VStack(alignment: .leading) {
                        ForEach(manager.protectionWarnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.shield").textSelection(.enabled)
                        }
                    }
                    Button("Dismiss") { manager.dismissProtectionWarnings() }
                }
            }
            if !manager.backgroundEjectErrors.isEmpty {
                HStack {
                    Text(manager.backgroundEjectErrors.joined(separator: "\n")).foregroundStyle(.red).textSelection(.enabled)
                    Button("Dismiss") { manager.dismissBackgroundEjectErrors() }
                }
            }
            HStack {
                Button("Refresh") { Task { await manager.refresh(clearActionError: true) } }
                Group {
                    Button("Open in Finder") {
                        if let selected { Task { await manager.showInFinder(selected) } }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canUseSelection || selected?.canOpenInFinder != true || manager.isEjecting(selected))
                    Button("Properties…") {
                        if let selected { manager.showVolumeProperties(for: selected.reference) }
                    }.disabled(!canUseSelection || selected == nil)
                    Menu("Filesystem") {
                        if let selected { filesystemActions(for: selected) }
                    }.disabled(!canUseSelection || selected == nil)
                    Menu("Mount in Slot") {
                        if let rememberedFreeSlot {
                            Button("Last selected slot (\(rememberedFreeSlot))") { beginMount(in: rememberedFreeSlot) }
                            Divider()
                        }
                        ForEach(manager.freeSlots.filter { $0 != rememberedFreeSlot }, id: \.self) { slot in
                            Button("Slot \(slot)") { beginMount(in: slot) }
                        }
                    }.disabled(manager.freeSlots.isEmpty)
                    Spacer()
                    Button("Eject All") { Task { await manager.eject(nil) } }
                        .disabled(!manager.inventoryComplete || manager.volumes.isEmpty || manager.isEjecting())
                    Button("Eject") { selectedEjectAction?() }.disabled(selectedEjectAction == nil)
                }.disabled(manager.working)
            }
            if manager.refreshing {
                HStack { ProgressView().controlSize(.small); Text("Checking mounted volumes…") }
            }
            if manager.maintaining {
                HStack { ProgressView().controlSize(.small); Text("Waiting for Disk Utility…") }
            }
            if let report = manager.maintenanceReport {
                ScrollView { Text(report).font(.callout).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                    .frame(maxHeight: 130)
                Button("Dismiss Result") { manager.maintenanceReport = nil }
            }
        }
        .padding(18)
        .frame(minWidth: 520, minHeight: 240)
        .focusedSceneValue(\.volumeMenuActions, VolumeMenuActions(
            eject: selectedEjectAction,
            propertiesTarget: canUseSelection ? selected?.reference : nil
        ))
        .task(id: revision) { await manager.refresh() }
        .onDisappear(perform: manager.dismissVolumeProperties)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await manager.refresh() }
        }
        .alert("Repair this filesystem?", isPresented: Binding(
            get: { requestedRepair != nil }, set: { if !$0 { requestedRepair = nil } }
        ), presenting: requestedRepair) { volume in
            Button("Repair") { Task { await manager.maintain(.repair, volume: volume) } }
            Button("Cancel", role: .cancel) {}
        } message: { volume in
            Text("macOS may temporarily unmount \(volume.mountPoint.isEmpty ? volume.device : volume.mountPoint) to repair its filesystem. Close any files on the volume before continuing.")
        }
        .sheet(item: Binding(get: { manager.propertiesTarget }, set: { target in
            if target == nil { manager.dismissVolumeProperties() }
        })) { target in
            VolumePropertiesSheet(target: target, manager: manager, revision: revision)
        }
    }

    private var selected: ListedVolume? { manager.volumes.first { $0.id == manager.selectedVolumeID } }

    private var canUseSelection: Bool {
        manager.propertiesTarget == nil && requestedRepair == nil
            && selected.map(manager.isWaitingForSlot) != true
    }

    private var selectedEjectAction: (@MainActor () -> Void)? {
        guard let selected, !manager.working, !manager.isEjecting(selected), canUseSelection else { return nil }
        return {
            guard manager.selectedVolumeID == selected.id else { return }
            Task { await manager.eject(selected) }
        }
    }

    private var rememberedFreeSlot: Int? {
        preferences.lastSelectedSlot.flatMap { manager.freeSlots.contains($0) ? $0 : nil }
    }

    private func beginMount(in slot: Int) {
        if manager.selectFreeSlot(slot) { mountInSlot(slot) }
    }

    private func volume(for ids: Set<ListedVolume.ID>) -> ListedVolume? {
        guard let id = ids.first else { return nil }
        return manager.volumes.first { $0.id == id }
    }

    @ViewBuilder private func filesystemActions(for volume: ListedVolume) -> some View {
        Button("Check Filesystem") { Task { await manager.maintain(.check, volume: volume) } }
            .disabled(manager.isEjecting(volume) || !FilesystemOperation.check.available(for: volume))
        Button("Repair Filesystem…") { requestedRepair = volume }
            .disabled(manager.isEjecting(volume) || !FilesystemOperation.repair.available(for: volume))
    }
}

private struct VolumePropertiesSheet: View {
    let target: MountedVolumeReference
    let manager: VolumeManager
    let revision: Int
    @State private var volume: ListedVolume?
    @State private var error: String?
    @State private var loading = true
    @State private var refreshID = UUID()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Volume Properties").font(.headline)
            if let volume { VolumePropertiesView(volume: volume) }
            if loading { ProgressView("Reading volume properties…").controlSize(.small) }
            if let error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("Refresh") { refreshID = UUID() }.disabled(loading)
                Spacer()
                Button("Done", action: manager.dismissVolumeProperties).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(minWidth: 420)
        .task(id: refreshID) { await reloadVolumeProperties() }
        .onChange(of: revision) { _, _ in refreshID = UUID() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refreshID = UUID()
        }
    }

    private func reloadVolumeProperties() async {
        loading = true
        defer { if !Task.isCancelled { loading = false } }
        do {
            let current = try await manager.loadVolumeProperties(for: target)
            guard !Task.isCancelled else { return }
            volume = current
            error = nil
        } catch {
            guard !Task.isCancelled else { return }
            volume = nil
            self.error = error.localizedDescription
        }
    }
}

private struct VolumePropertiesView: View {
    let volume: ListedVolume

    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 15, verticalSpacing: 4) {
            property("Source", volume.source)
            property("Mount point", volume.canOpenInFinder ? volume.mountPoint : String(localized: "Filesystem not mounted"))
            property("Device", volume.device)
            property("Slot", String(volume.slot))
            let fileAccessDiffers = volume.filesystemReadOnly == true && volume.allowsVolumeWrites
            property(fileAccessDiffers ? "Volume access" : "Access", volume.accessLabel)
            if fileAccessDiffers {
                property("File access", String(localized: "Read Only"))
            }
            property("Volume type", volume.volumeType?.capitalized)
            property("Hidden-volume protection", volume.hiddenProtection?.replacingOccurrences(of: "_", with: " ").capitalized)
            property("Volume size", bytes(volume.bytes))
            property("Sector size", bytes(volume.sectorSize.map(UInt64.init)))
            property("Cipher", volume.cipher)
            property("Mode", volume.mode)
            property("Primary key", bits(volume.keySizeBits))
            property("Secondary key", bits(volume.secondaryKeySizeBits))
            property("Cipher block size", bits(volume.blockSizeBits))
            property("Key derivation", volume.kdf)
            property("Custom PIM", volume.dynamicPIM.map { $0 ? String(localized: "Yes") : String(localized: "No") })
            property("Format version", volume.formatVersion.map(String.init))
            property("Header used", volume.headerUsed?.capitalized)
            property("Embedded backup header", volume.backupHeaderAvailable.map {
                $0 ? String(localized: "Available") : String(localized: "Unavailable")
            })
            property("Data read", bytes(volume.bytesRead))
            property("Data written", bytes(volume.bytesWritten))
        }.textSelection(.enabled)
    }

    @ViewBuilder private func property(_ name: LocalizedStringKey, _ value: String?) -> some View {
        if let value { GridRow { Text(name).foregroundStyle(.secondary); Text(value) } }
    }

    private func bytes(_ value: UInt64?) -> String? { value.map { String(localized: "\($0.formatted()) bytes") } }
    private func bits(_ value: UInt32?) -> String? { value.map { String(localized: "\($0.formatted()) bits") } }
}
