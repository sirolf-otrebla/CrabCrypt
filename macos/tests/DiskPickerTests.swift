import CryptoKit
import Darwin
import Foundation

@main
struct DiskPickerTests {
    static func main() throws {
        let file = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("tests/fixtures/test.sha512.hc")
        let directory = file.deletingLastPathComponent()
        let web = URL(string: "https://example.invalid/encrypted.hc")!
        precondition(DroppedVolumeFiles.container([file, directory]) == file)
        precondition(DroppedVolumeFiles.container([directory, file]) == nil)
        precondition(DroppedVolumeFiles.container([web]) == nil)
        precondition(DroppedVolumeFiles.keyfiles([directory, web, file, file]) == [directory, file, file])
        precondition(VolumeDocumentRequest(file)?.explore == false)
        var explorer = URLComponents(string: "crabcrypt-mount://explore")!
        explorer.queryItems = [URLQueryItem(name: "path", value: file.path)]
        let request = VolumeDocumentRequest(explorer.url!)
        precondition(request?.sourceURL == file.resolvingSymlinksInPath() && request?.explore == true)
        explorer.queryItems = [URLQueryItem(name: "path", value: directory.path)]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        let temporary = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: temporary) }
        let link = temporary.appendingPathComponent("VeraCrypt & café.hc")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        precondition(VolumeDocumentRequest(link)?.sourceURL == file.resolvingSymlinksInPath())
        let alias = temporary.appendingPathComponent("Container alias")
        try URL.writeBookmarkData(file.bookmarkData(options: .suitableForBookmarkFile), to: alias)
        precondition(DroppedVolumeFiles.container([alias]) == file.resolvingSymlinksInPath())
        precondition(VolumeDocumentRequest(alias)?.sourceURL == file.resolvingSymlinksInPath())
        let aliasLink = temporary.appendingPathComponent("Link to container alias")
        try FileManager.default.createSymbolicLink(at: aliasLink, withDestinationURL: alias)
        precondition(VolumeDocumentRequest(aliasLink)?.sourceURL == file.resolvingSymlinksInPath())
        let directoryAlias = temporary.appendingPathComponent("Folder alias")
        try URL.writeBookmarkData(directory.bookmarkData(options: .suitableForBookmarkFile), to: directoryAlias)
        precondition(DroppedVolumeFiles.container([directoryAlias]) == nil)
        let dropped = DroppedVolumeFiles.keyfiles([link, alias, directoryAlias, aliasLink, web])
        precondition(dropped == [link, file.resolvingSymlinksInPath(),
                                 directory.resolvingSymlinksInPath(), file.resolvingSymlinksInPath()])
        let removedKeyfile = temporary.appendingPathComponent("Removed keyfile")
        try Data([1]).write(to: removedKeyfile)
        let brokenAlias = temporary.appendingPathComponent("Broken alias")
        try URL.writeBookmarkData(removedKeyfile.bookmarkData(options: .suitableForBookmarkFile), to: brokenAlias)
        try FileManager.default.removeItem(at: removedKeyfile)
        precondition(DroppedVolumeFiles.keyfiles([file, brokenAlias]).isEmpty)
        let danglingLink = temporary.appendingPathComponent("Dangling keyfile link")
        try FileManager.default.createSymbolicLink(at: danglingLink, withDestinationURL: removedKeyfile)
        precondition(DroppedVolumeFiles.keyfiles([file, danglingLink]) == [file, danglingLink])
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path)]
        precondition(VolumeDocumentRequest(explorer.url!)?.sourceURL == file.resolvingSymlinksInPath())
        explorer.host = "open"
        let options = explorer.queryItems! + [URLQueryItem(name: "filesystem", value: "none")]
        explorer.queryItems = options + [URLQueryItem(name: "slot", value: "23")]
        let deviceOnly = VolumeDocumentRequest(explorer.url!)
        precondition(deviceOnly?.explore == false && deviceOnly?.slot == 23 && deviceOnly?.noFilesystem == true)
        explorer.queryItems = options + [URLQueryItem(name: "slot", value: "65")]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        explorer.queryItems = options + ["readonly", "headerbak", "timestamp"].map { URLQueryItem(name: $0, value: "1") }
        let flags = VolumeDocumentRequest(explorer.url!)
        precondition(flags?.readOnly == true && flags?.backupHeader == true && flags?.updateTimestamps == true)
        let folder = temporary.appendingPathComponent("mount & café")
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "mountpoint", value: folder.path)]
        let custom = VolumeDocumentRequest(explorer.url!)
        precondition(custom?.hasMountOptions == true && custom?.mountFolder?.path == folder.path)
        precondition(custom?.mountFolderPolicy == .restricted)
        explorer.queryItems?.append(URLQueryItem(name: "allow-insecure-mount", value: "1"))
        precondition(VolumeDocumentRequest(explorer.url!)?.mountFolderPolicy == .allowUserPath)
        explorer.queryItems?.append(URLQueryItem(name: "filesystem", value: "none"))
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        let keyfile = temporary.appendingPathComponent("key, café.txt")
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "hash", value: "sha256"),
                               URLQueryItem(name: "keyfile", value: keyfile.path), URLQueryItem(name: "keyfile", value: folder.path)]
        let credentials = VolumeDocumentRequest(explorer.url!)
        precondition(credentials?.prf == .sha256 && credentials?.keyfiles?.compactMap(\.localPath?.path) == [keyfile.path, folder.path])
        precondition(credentials?.hasMountOptions == true)
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "keyfile", value: "")]
        let cleared = VolumeDocumentRequest(explorer.url!)
        precondition(cleared?.keyfiles == [] && cleared?.hasMountOptions == true)
        explorer.queryItems?.append(URLQueryItem(name: "keyfile", value: keyfile.path))
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "keyfile", value: "relative")]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "keyfile", value: keyfile.path + "\0suffix")]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        explorer.queryItems = [URLQueryItem(name: "path", value: "/dev/disk60s1"),
                               URLQueryItem(name: "device", value: "417"), URLQueryItem(name: "system", value: "1")]
        let system = VolumeDocumentRequest(explorer.url!)
        precondition(system?.disk?.id == 417 && system?.disk?.isPartition == true && system?.systemScope == true)
        precondition(system?.sourceURL.path == "/dev/disk60s1" && system?.hasMountOptions == true)
        let selected = try system?.disk?.validatedDeviceURL { _ in 417 }
        precondition(selected?.path == "/dev/disk60s1")
        precondition((try? system?.disk?.validatedDeviceURL { _ in 418 }) == nil)
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "device", value: "417")]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)
        explorer.queryItems = [URLQueryItem(name: "path", value: link.path), URLQueryItem(name: "system", value: "1")]
        precondition(VolumeDocumentRequest(explorer.url!) == nil)

        let scanURL = URL(string: "crabcrypt://auto-mount-devices")!
        precondition(DeviceScanRequest(scanURL)?.preset.hasMountOptions == false)
        var scan = URLComponents(url: scanURL, resolvingAgainstBaseURL: false)!
        scan.queryItems = [
            .init(name: "slot", value: "23"), .init(name: "hash", value: "sha256"),
            .init(name: "keyfile", value: keyfile.path), .init(name: "keyfile", value: folder.path),
            .init(name: "filesystem", value: "none"), .init(name: "readonly", value: "1"),
            .init(name: "headerbak", value: "1")
        ]
        let scanPreset = DeviceScanRequest(scan.url!)?.preset
        precondition(scanPreset?.slot == 23 && scanPreset?.prf == .sha256)
        precondition(scanPreset?.keyfiles?.compactMap(\.localPath?.path) == [keyfile.path, folder.path])
        precondition(scanPreset?.noFilesystem == true && scanPreset?.readOnly == true && scanPreset?.backupHeader == true)
        scan.queryItems?.append(.init(name: "slot", value: "24"))
        precondition(DeviceScanRequest(scan.url!) == nil)
        scan.queryItems = [.init(name: "keyfile", value: "")]
        precondition(DeviceScanRequest(scan.url!)?.preset.keyfiles == [])
        scan.queryItems = [.init(name: "timestamp", value: "1")]
        precondition(DeviceScanRequest(scan.url!)?.preset.updateTimestamps == true)
        scan.queryItems?.append(.init(name: "timestamp", value: "1"))
        precondition(DeviceScanRequest(scan.url!) == nil)
        for field in ["path", "mountpoint", "password", "pim", "system"] {
            scan.queryItems = [.init(name: field, value: "1")]
            precondition(DeviceScanRequest(scan.url!) == nil)
        }
        try checkProtectionTickets(document: explorer, scan: scan, source: file, registry: temporary)
        try checkPrivatePimTicket(in: temporary)
        try checkTokenModuleTicket(in: temporary)
        try checkExploreTicket(in: temporary)
        try checkSharedContainerTicket(for: file, in: temporary)
        try checkProfileTicket(for: file, in: temporary)
        try checkProfileTokenKeyfiles(for: file, in: temporary)
        try checkMountFileTicket(for: alias, in: temporary)
        try checkVolumeReportTicket(in: temporary)

        let disk: [String: Any] = [
            "DeviceIdentifier": "disk7", "Size": 2_000_000_000_000, "Content": "GUID_partition_scheme",
            "Partitions": [
                ["DeviceIdentifier": "disk7s1", "Size": 209_715_200, "Content": "EFI", "VolumeName": "EFI"],
                ["DeviceIdentifier": "disk7s2", "Size": 900_000_000_000, "Content": "Windows_NTFS",
                 "VolumeName": "Archive", "MountPoint": "/Volumes/Archive"],
                ["DeviceIdentifier": "disk7s3", "Size": 999_000_000_000, "Content": "Linux",
                 "DiskUUID": "8D9620D3-7DC1-46A6-BBDA-33EAC86D1A60"]
            ]
        ]
        let unformatted: [String: Any] = ["DeviceIdentifier": "disk10", "Size": 640_000_000_000, "Content": ""]
        let attached: [String: UInt64] = ["disk7": 111, "disk7s1": 112, "disk7s2": 113, "disk7s3": 114, "disk10": 133]
        func media(_ name: String) -> ExternalDiskInventory.Media? {
            attached[name].map { .init(id: $0, wholeID: name.hasPrefix("disk7") ? 111 : 133, model: name == "disk7" ? "Portable SSD T7" : nil, connection: "USB") }
        }
        let listed = try inventory([disk, unformatted])
        let choices = try ExternalDiskInventory.decode(listed, media: media)
        precondition(choices.map(\.id) == [111, 112, 113, 114, 133])
        precondition(choices.map(\.isPartition) == [false, true, true, true, false])
        precondition(choices.map(\.name) == ["Portable SSD T7", "EFI", "Archive", "Partition 3", "External drive"])
        let size = ByteCountFormatter.string(fromByteCount: 2_000_000_000_000, countStyle: .decimal)
        precondition(choices[0].detail.contains(size) && choices[0].detail.contains("USB"))
        precondition(choices[2].detail.contains("Portable SSD T7"))
        let unnamed = choices[3]
        let url = try unnamed.validatedDeviceURL { attached[$0] }
        precondition(url.path == "/dev/disk7s3")
        for replacement in [nil, UInt64(999)] {
            do {
                _ = try unnamed.validatedDeviceURL { _ in replacement }
                preconditionFailure("Removed or replaced media retained its selection")
            } catch {
                precondition(error.localizedDescription.contains("disconnected or changed"))
            }
        }

        var listCalls = 0
        let swapped = try ExternalDiskInventory.load(list: {
            listCalls += 1
            return listed
        }, media: media, currentID: { name in
            precondition(listCalls == 2)
            return name == "disk7" ? 900 : attached[name]
        })
        precondition(swapped.map(\.id) == [133], "A recycled whole-disk path exposed stale confirmation details")
        var replacement = disk
        replacement["Size"] = 500_000_000_000
        replacement["Partitions"] = [["DeviceIdentifier": "disk7s2", "VolumeName": "Replacement", "Size": 400_000_000_000]]
        var lists = [listed, try inventory([replacement])]
        let replacedBeforeSnapshot = try ExternalDiskInventory.load(list: { lists.removeFirst() }, media: { name in
            .init(id: name == "disk7" ? 900 : 901, wholeID: 900, model: "New drive", connection: "USB")
        }, currentID: { $0 == "disk7" ? 900 : 901 })
        precondition(replacedBeforeSnapshot.map(\.name) == ["New drive", "Replacement"])
        let replacementSize = ByteCountFormatter.string(fromByteCount: 400_000_000_000, countStyle: .decimal)
        precondition(replacedBeforeSnapshot[1].detail.contains(replacementSize))
        let swappedSlice = try ExternalDiskInventory.load(list: { listed }, media: media, currentID: {
            $0 == "disk7s2" ? 901 : attached[$0]
        })
        precondition(swappedSlice.map(\.id) == [111, 112, 114, 133])
        let differentParent = try ExternalDiskInventory.load(list: { listed }, media: { name in
            name == "disk7s2" ? .init(id: 113, wholeID: 133, model: nil, connection: nil) : media(name)
        }, currentID: { attached[$0] })
        precondition(differentParent.map(\.id) == [111, 112, 114, 133], "A partition appeared under the wrong drive")
        let missingParent = try ExternalDiskInventory.decode(listed) { $0 == "disk7" ? nil : media($0) }
        precondition(missingParent.map(\.id) == [133])
        let missingChild = try ExternalDiskInventory.decode(listed) { $0 == "disk7s2" ? nil : media($0) }
        precondition(missingChild.map(\.id) == [111, 112, 114, 133])
        let images = try ExternalDiskInventory.decode(listed) { name in
            var image = media(name)
            image?.isDiskImage = true
            return image
        }
        precondition(images.map(\.id) == [112, 113, 114, 133],
                     "A partitioned image offered the entire disk as an erase target")
        let empty = try ExternalDiskInventory.decode(inventory([]), media: media)
        precondition(empty.isEmpty)
        try diskPrivacyConsent()
        print("Disk picker inventory, identity, and read-only access checks passed.")
    }

    private static func checkProtectionTickets(document: URLComponents, scan: URLComponents, source: URL, registry: URL) throws {
        var document = document
        var scan = scan
        let token = "0123456789abcdef0123456789abcdef"
        document.queryItems = [.init(name: "path", value: source.path), .init(name: "protect-hidden", value: "0"),
                               .init(name: "readonly", value: "1")]
        scan.queryItems = [.init(name: "protect-hidden", value: "1")]
        precondition(VolumeDocumentRequest(document.url!, registry: registry) == nil)
        precondition(DeviceScanRequest(scan.url!, registry: registry) == nil)
        document.path = "/document-request-" + token
        scan.path = "/device-request-" + token
        for request in [document, scan] {
            let query = request.percentEncodedQuery!
            let digest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
            let marker = registry.appendingPathComponent(String(request.path.dropFirst()) + "-" + digest)
            try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        }
        var altered = document
        altered.queryItems?[1].value = "1"
        precondition(VolumeDocumentRequest(altered.url!, registry: registry) == nil)
        altered = document
        altered.host = "explore"
        precondition(VolumeDocumentRequest(altered.url!, registry: registry) == nil)
        let authorized = VolumeDocumentRequest(document.url!, registry: registry)
        precondition(authorized?.protectHidden == false)
        precondition(VolumeDocumentRequest(document.url!, registry: registry) == nil)
        var ordinary = document
        ordinary.path = ""
        ordinary.queryItems = [.init(name: "path", value: source.path), .init(name: "slot", value: "23")]
        let merged = VolumeDocumentRequest(ordinary.url!)?.preservingProtectedAccess(from: authorized)
        precondition(merged?.protectHidden == false && merged?.readOnly == true && merged?.slot == 23)
        let applied = authorized?.markingOptionsApplied()
        let liveUpdate = VolumeDocumentRequest(ordinary.url!)?.preservingProtectedAccess(from: applied)
        precondition(liveUpdate?.protectHidden == nil && liveUpdate?.readOnly == false && liveUpdate?.slot == 23)
        precondition(DeviceScanRequest(scan.url!, registry: registry)?.preset.protectHidden == true)
        precondition(DeviceScanRequest(scan.url!, registry: registry) == nil)
        let credentialsOnly = URLComponents(string: "crabcrypt://auto-mount-devices?protection-hash=sha256")!
        precondition(MountPreset(components: credentialsOnly)?.protectHidden == nil)
        precondition(DeviceScanRequest(credentialsOnly.url!, registry: registry) == nil)
        var credentials = credentialsOnly
        credentials.queryItems?.append(.init(name: "protect-hidden", value: "0"))
        credentials.queryItems?.append(.init(name: "protection-keyfile", value: source.path))
        let selected = MountPreset(components: credentials)!
        precondition(selected.protectHidden == true && selected.protection.prf == .sha256)
        precondition(selected.protection.keyfiles == [source])
        let laterSlot = MountPreset(components: URLComponents(string: "crabcrypt://auto-mount-devices?slot=23")!)!
        let mergedScan = DeviceScanRequest(preset: laterSlot).preservingProtectedAccess(from: DeviceScanRequest(preset: selected))
        precondition(mergedScan.preset.protectHidden == true && mergedScan.preset.protection == selected.protection)
        var partial = MountPreset(components: credentialsOnly)!.protection
        partial.preserveCredentials(from: selected.protection)
        precondition(partial.protectHidden == true && partial.keyfiles == [source])
        credentials.queryItems?[2].value = ""
        let cleared = MountPreset(components: credentials)
        precondition(cleared?.protectHidden == true && cleared?.protection.keyfiles == [])
        partial = MountPreset(components: credentialsOnly)!.protection
        partial.preserveCredentials(from: cleared!.protection)
        precondition(partial.protectHidden == true && partial.keyfiles == [])
        credentials.queryItems?.append(.init(name: "protection-keyfile", value: source.path))
        precondition(MountPreset(components: credentials) == nil)
    }

    private static func checkVolumeReportTicket(in registry: URL) throws {
        let name = "volume-report-request-0123456789abcdef0123456789abcdef"
        let address = "crabcrypt://volume-report/\(name)"
        let url = URL(string: address)!
        precondition(MountedVolumeReport.consumeLaunchRequest(url, registry: registry) == nil)
        let marker = registry.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        let record = Data(#"{"kind":"properties","text":"Volume: Archive café.hc\nRead-Only: Yes\n"}"#.utf8)
        try record.write(to: marker.appendingPathComponent("report"))
        let changed = URL(string: address + "?kind=list")!
        precondition(MountedVolumeReport.consumeLaunchRequest(changed, registry: registry) == nil)
        let report = MountedVolumeReport.consumeLaunchRequest(url, registry: registry)
        precondition(report?.kind == .properties && report?.text == "Volume: Archive café.hc\nRead-Only: Yes\n")
        precondition(!FileManager.default.fileExists(atPath: marker.path))
        precondition(MountedVolumeReport.consumeLaunchRequest(url, registry: registry) == nil)
    }

    private static func checkExploreTicket(in registry: URL) throws {
        let endpoint = "crabcrypt://auto-mount-devices"
        let query = "explore=1&readonly=1"
        let name = "device-request-0123456789abcdef0123456789abcdef"
        let url = URL(string: "\(endpoint)/\(name)?\(query)")!
        precondition(DeviceScanRequest(URL(string: "\(endpoint)?\(query)")!, registry: registry) == nil)
        let digest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(at: registry.appendingPathComponent("\(name)-\(digest)"),
                                                withIntermediateDirectories: false)
        precondition(DeviceScanRequest(URL(string: "\(endpoint)/\(name)?readonly=1")!, registry: registry) == nil)
        let preset = DeviceScanRequest(url, registry: registry)?.preset
        precondition(preset?.exploreAfterMount == true && preset?.readOnly == true)
        precondition(DeviceScanRequest(url, registry: registry) == nil)
    }

    private static func checkSharedContainerTicket(for source: URL, in registry: URL) throws {
        let name = "document-request-0123456789abcdef0123456789abcdef"
        var request = URLComponents(string: "crabcrypt-mount://open/\(name)")!
        request.queryItems = [.init(name: "path", value: source.path), .init(name: "allow-shared-container", value: "1")]
        let url = request.url!
        var bare = request
        bare.path = ""
        precondition(VolumeDocumentRequest(bare.url!, registry: registry) == nil)
        let digest = SHA256.hash(data: Data(request.percentEncodedQuery!.utf8)).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(at: registry.appendingPathComponent("\(name)-\(digest)"),
                                                withIntermediateDirectories: false)
        let other = registry.appendingPathComponent("another.hc")
        try FileManager.default.copyItem(at: source, to: other)
        request.queryItems?[0].value = other.path
        precondition(VolumeDocumentRequest(request.url!, registry: registry) == nil)
        guard let accepted = VolumeDocumentRequest(url, registry: registry) else {
            preconditionFailure("The authenticated shared-container request was refused")
        }
        precondition(accepted.allowsSharedContainer && accepted.hasMountOptions)
        precondition(VolumeDocumentRequest(url, registry: registry) == nil)
        let ordinary = VolumeDocumentRequest(source)!.preservingProtectedAccess(from: accepted)
        precondition(!ordinary.allowsSharedContainer)
    }

    private static func checkProfileTicket(for source: URL, in registry: URL) throws {
        let name = "document-request-0123456789abcdef0123456789abcdef"
        var request = URLComponents(string: "crabcrypt-mount://open/\(name)")!
        request.queryItems = [.init(name: "path", value: source.path), .init(name: "keyfile", value: ""),
                              .init(name: "profile", value: "1"), .init(name: "no-hardware-crypto", value: "1")]
        let url = request.url!
        var bare = request
        bare.path = ""
        precondition(VolumeDocumentRequest(bare.url!, registry: registry) == nil)
        let digest = SHA256.hash(data: Data(request.percentEncodedQuery!.utf8)).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(at: registry.appendingPathComponent("\(name)-\(digest)"),
                                                withIntermediateDirectories: false)
        request.queryItems?.append(.init(name: "cache-password", value: "1"))
        precondition(VolumeDocumentRequest(request.url!, registry: registry) == nil)
        guard let accepted = VolumeDocumentRequest(url, registry: registry) else {
            preconditionFailure("The authenticated profile request was refused")
        }
        precondition(accepted.usesProfile && accepted.hasMountOptions && !accepted.readOnly && !accepted.explore)
        precondition(accepted.prfOverride == "" && accepted.keyfiles == [] && accepted.cachePassword == false)
        precondition(accepted.profileOptions?.updateTimestamps == false && accepted.profileOptions?.useHardwareAcceleration == false)
        precondition(VolumeDocumentRequest(url, registry: registry) == nil)
    }

    private static func checkProfileTokenKeyfiles(for source: URL, in registry: URL) throws {
        let name = "document-request-0123456789abcdef0123456789abcdef"
        var request = URLComponents(string: "crabcrypt-mount://open/\(name)")!
        let uri = "token://slot/24/file/cafe\u{301} /%&"
        let provider = registry.appendingPathComponent("Token provider.dylib")
        request.queryItems = [.init(name: "path", value: source.path), .init(name: "keyfile", value: uri),
                              .init(name: "keyfile", value: source.path), .init(name: "keyfile", value: "emv://slot/1"),
                              .init(name: "profile", value: "1"), .init(name: "profile-provider", value: provider.path),
                              .init(name: "profile-emv", value: "1"), .init(name: "close-token-sessions", value: "1")]
        let url = request.url!
        var bare = request
        bare.path = ""
        precondition(VolumeDocumentRequest(bare.url!, registry: registry) == nil)
        let digest = SHA256.hash(data: Data(request.percentEncodedQuery!.utf8)).map { String(format: "%02x", $0) }.joined()
        try FileManager.default.createDirectory(at: registry.appendingPathComponent("\(name)-\(digest)"),
                                                withIntermediateDirectories: false)
        request.queryItems?[5].value = "/another/provider"
        precondition(VolumeDocumentRequest(request.url!, registry: registry) == nil)
        guard let accepted = VolumeDocumentRequest(url, registry: registry),
              case .token(let slot, let label) = accepted.keyfiles?.first else {
            preconditionFailure("The authenticated token keyfile was refused")
        }
        precondition(slot == 24 && label.utf8.elementsEqual(uri.utf8) && accepted.preset.profileProvider?.path == provider.path)
        precondition(accepted.keyfiles?.count == 3 && accepted.keyfiles?[1].localPath?.path == source.path
                     && accepted.keyfiles?[2] == .emv("emv://slot/1"))
        precondition(accepted.profileOptions?.emvEnabled == true && accepted.profileOptions?.closeTokenSessions == true)
        precondition(VolumeDocumentRequest(url, registry: registry) == nil)
    }

    private static func checkMountFileTicket(for alias: URL, in registry: URL) throws {
        let name = "choose-file-request-0123456789abcdef0123456789abcdef"
        let endpoint = "crabcrypt-mount://choose/\(name)"
        let bare = URL(string: endpoint)!
        precondition(MountFileRequest(bare, registry: registry) == nil)
        let emptyMarker = registry.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: emptyMarker, withIntermediateDirectories: false)
        let cancellation = openMountResultReader(in: emptyMarker)
        defer { close(cancellation) }
        let cancelled = MountFileRequest(bare, registry: registry)
        precondition(cancelled != nil)
        cancelled?.completeMount(.cancelled)
        var response: UInt8 = 0xff
        precondition(read(cancellation, &response, 1) == 1 && response == 0)
        precondition(MountFileRequest(bare, registry: registry) == nil)

        let query = "explore=1&slot=25&allow-shared-container=1&headerbak=1&pims=1"
        let digest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        let marker = registry.appendingPathComponent("\(name)-\(digest)")
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        let selection = openMountResultReader(in: marker)
        defer { close(selection) }
        try Data([0, 0, 0, 2, 255, 255, 255, 255]).write(to: marker.appendingPathComponent("pims"))
        let changed = URL(string: "\(endpoint)?\(query.replacingOccurrences(of: "slot=25", with: "slot=26"))")!
        precondition(MountFileRequest(changed, registry: registry) == nil)
        let url = URL(string: "\(endpoint)?\(query)")!
        guard let request = MountFileRequest(url, registry: registry),
              let document = request.documentRequest(for: alias), let reply = document.mountReply else {
            preconditionFailure("The authenticated chooser request did not accept the Finder alias")
        }
        precondition(document.sourceURL == DroppedVolumeFiles.container([alias]))
        precondition(document.explore && document.slot == 25 && document.allowsSharedContainer && document.backupHeader && document.pim == 2)
        precondition(!document.optionsApplied)
        precondition(read(selection, &response, 1) == 1 && response == 3)
        precondition(reply.completeMount(.mounted))
        precondition(read(selection, &response, 1) == 1 && response == 1)
        precondition(MountFileRequest(url, registry: registry) == nil)

        try FileManager.default.createDirectory(at: emptyMarker, withIntermediateDirectories: false)
        let abandoned = openMountResultReader(in: emptyMarker)
        let disconnected = MountFileRequest(bare, registry: registry)
        close(abandoned)
        precondition(disconnected != nil && disconnected?.documentRequest(for: alias) == nil)

        var direct = URLComponents(string: "crabcrypt-mount://open/mount-document-request-0123456789abcdef0123456789abcdef")!
        direct.queryItems = [.init(name: "path", value: alias.path)]
        let directDigest = SHA256.hash(data: Data(direct.percentEncodedQuery!.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let directMarker = registry.appendingPathComponent(String(direct.path.dropFirst()) + "-" + directDigest)
        try FileManager.default.createDirectory(at: directMarker, withIntermediateDirectories: false)
        let directResult = openMountResultReader(in: directMarker)
        defer { close(directResult) }
        let resolved = VolumeDocumentRequest(direct.url!, registry: registry)
        precondition(resolved?.sourceURL == document.sourceURL && resolved?.hasMountOptions == false)
        precondition(resolved?.mountReply?.completeMount(.alreadyMounted) == true)
        precondition(read(directResult, &response, 1) == 1 && response == 4)
        precondition(VolumeDocumentRequest(direct.url!, registry: registry) == nil)
    }

    private static func openMountResultReader(in marker: URL) -> Int32 {
        let path = marker.appendingPathComponent("mount-result").path
        precondition(mkfifo(path, 0o600) == 0)
        let reader = open(path, O_RDONLY | O_NONBLOCK)
        precondition(reader >= 0)
        return reader
    }

    private static func checkTokenModuleTicket(in registry: URL) throws {
        let name = "token-module-request-0123456789abcdef0123456789abcdef"
        let module = registry.appendingPathComponent("Provider & café.dylib")
        var request = URLComponents(string: "crabcrypt://security-token-keyfiles/\(name)")!
        for path in [module.path, ""] {
            request.queryItems = [.init(name: "module", value: path)]
            let url = request.url!
            let digest = SHA256.hash(data: Data(request.percentEncodedQuery!.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let marker = registry.appendingPathComponent("\(name)-\(digest)")
            precondition(TokenToolLaunchRequest(url, registry: registry) == nil)
            try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
            var changed = request
            changed.queryItems = [.init(name: "module", value: "/different.dylib")]
            precondition(TokenToolLaunchRequest(changed.url!, registry: registry) == nil)
            let accepted = TokenToolLaunchRequest(url, registry: registry)
            precondition(accepted?.provider == .supplied(path.isEmpty ? nil : module))
            precondition(TokenToolLaunchRequest(url, registry: registry) == nil)
        }
    }

    private static func checkPrivatePimTicket(in registry: URL) throws {
        let name = "device-request-0123456789abcdef0123456789abcdef"
        let query = "pims=1&slot=25"
        let digest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        let marker = registry.appendingPathComponent(name + "-" + digest)
        let endpoint = "crabcrypt://auto-mount-devices/" + name
        let request = URL(string: endpoint + "?" + query)!
        let record = marker.appendingPathComponent("pims")
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        precondition(DeviceScanRequest(request, registry: registry) == nil)
        try Data([0, 0, 0, 23, 0, 0, 0, 0]).write(to: record)
        let changed = URL(string: endpoint + "?pims=1&slot=26")!
        precondition(DeviceScanRequest(changed, registry: registry) == nil)
        let accepted = DeviceScanRequest(request, registry: registry)
        precondition(accepted?.preset.pim == 23 && accepted?.preset.protection.pim == 0)
        precondition(accepted?.preset.protectHidden == true && accepted?.preset.slot == 25)
        precondition(DeviceScanRequest(request, registry: registry) == nil)
        precondition(!FileManager.default.fileExists(atPath: marker.path))

        var missingSource = URLComponents(string: "crabcrypt-mount://open/document-request-0123456789abcdef0123456789abcdef")!
        missingSource.queryItems = [.init(name: "pims", value: "1"), .init(name: "path", value: registry.appendingPathComponent("missing.hc").path)]
        let queryBytes = Data(missingSource.percentEncodedQuery!.utf8)
        let missingDigest = SHA256.hash(data: queryBytes).map { String(format: "%02x", $0) }.joined()
        let missingMarker = registry.appendingPathComponent(String(missingSource.path.dropFirst()) + "-" + missingDigest)
        try FileManager.default.createDirectory(at: missingMarker, withIntermediateDirectories: false)
        try Data([0, 0, 0, 23, 255, 255, 255, 255]).write(to: missingMarker.appendingPathComponent("pims"))
        precondition(VolumeDocumentRequest(missingSource.url!, registry: registry) == nil)
        precondition(!FileManager.default.fileExists(atPath: missingMarker.path))
        try checkPrivatePasswordTicket(in: registry)
    }

    private static func checkPrivatePasswordTicket(in registry: URL) throws {
        var document = URLComponents(string: "crabcrypt-mount://open/document-request-0123456789abcdef0123456789abcdef")!
        let fixture = URL(fileURLWithPath: "tests/fixtures/test.sha512.hc").standardizedFileURL
        document.queryItems = [.init(name: "pims", value: "1"), .init(name: "passwords", value: "1"),
                               .init(name: "path", value: fixture.path)]
        let query = document.percentEncodedQuery!
        let digest = SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined()
        let marker = registry.appendingPathComponent(String(document.path.dropFirst()) + "-" + digest)
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: false)
        try Data([0, 0, 0, 23, 255, 255, 255, 255]).write(to: marker.appendingPathComponent("pims"))
        let pipe = marker.appendingPathComponent("passwords").path
        precondition(mkfifo(pipe, 0o600) == 0)
        let reader = open(pipe, O_RDONLY | O_NONBLOCK)
        let writer = open(pipe, O_WRONLY | O_NONBLOCK)
        precondition(reader >= 0 && writer >= 0)
        defer { close(reader) }
        let bytes = Data([0, 0, 0, 3]) + Data(" a\n".utf8)
        precondition(bytes.withUnsafeBytes { write(writer, $0.baseAddress, $0.count) } == bytes.count)
        close(writer)

        guard let accepted = VolumeDocumentRequest(document.url!, registry: registry) else {
            preconditionFailure("The authenticated pipe-backed launch was refused")
        }
        precondition(accepted.pim == 23 && accepted.password == "" && accepted.protection.password == " a\n")
        precondition(accepted.protectHidden == true)
        let applied = accepted.markingOptionsApplied()
        precondition(applied.password == nil && applied.protection.password == nil && applied.protectHidden == true)
        precondition(VolumeDocumentRequest(document.url!, registry: registry) == nil)
        precondition(!FileManager.default.fileExists(atPath: marker.path))
    }

    private static func diskPrivacyConsent() throws {
        let fixture = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data([1]).write(to: fixture)
        defer { try? FileManager.default.removeItem(at: fixture) }

        for path in ["/dev/disk8", "/dev/rdisk8s2", "/dev/disk8s2s1"] {
            var fd: Int32 = -1
            ExternalDiskPicker.requestDiskPrivacyConsent(URL(fileURLWithPath: path)) { requested, flags in
                precondition(requested == path && flags == O_RDONLY | O_NONBLOCK | O_CLOEXEC)
                fd = Darwin.open(fixture.path, flags)
                return fd
            }
            precondition(fd >= 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF)
        }
        for path in [fixture.path, "/dev/null", "/dev/disk8s"] {
            ExternalDiskPicker.requestDiskPrivacyConsent(URL(fileURLWithPath: path)) { _, _ in
                preconditionFailure("Unexpected device access request for " + path)
            }
        }
    }

    private static func inventory(_ disks: [[String: Any]]) throws -> Data {
        let whole = disks.compactMap { $0["DeviceIdentifier"] as? String }
        let all = disks.flatMap { disk in
            [disk["DeviceIdentifier"] as! String] + (disk["Partitions"] as? [[String: Any]] ?? [])
                .compactMap { $0["DeviceIdentifier"] as? String }
        }
        return try PropertyListSerialization.data(fromPropertyList: [
            "AllDisks": all, "AllDisksAndPartitions": disks,
            "WholeDisks": whole, "VolumesFromDisks": disks.isEmpty ? [] : ["Archive"]
        ], format: .xml, options: 0)
    }
}
