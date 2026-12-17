import Darwin
import Foundation

struct FileImportReport: Sendable {
    var added: [String] = []
    var failure: String?
}

enum MountedFolder {
    static func openVerified(_ mountPoint: String, filesystemID: UInt64) throws -> Int32 {
        let root = open(mountPoint, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard root >= 0 else {
            throw FolderError("The encrypted volume is no longer available.")
        }
        var status = stat()
        var filesystem = statfs()
        guard fstat(root, &status) == 0, UInt64(truncatingIfNeeded: status.st_dev) == filesystemID,
              fstatfs(root, &filesystem) == 0,
              withUnsafeBytes(of: &filesystem.f_mntonname, { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }) == mountPoint else {
            close(root)
            throw FolderError("The selected volume was ejected or its mount point changed.")
        }
        return root
    }

    private struct FolderError: LocalizedError {
        let errorDescription: String?
        init(_ text: String) { errorDescription = text }
    }
}

enum VolumeFileImporter {
    static func add(_ files: [URL], to mountPoint: String, filesystemID: UInt64) -> FileImportReport {
        do {
            let root = try MountedFolder.openVerified(mountPoint, filesystemID: filesystemID)
            defer { close(root) }
            // Keep all destination operations relative to the verified mount even if Finder ejects it.
            return add(files, intoDirectory: root)
        } catch {
            return FileImportReport(failure: error.localizedDescription)
        }
    }

    static func add(_ files: [URL], intoDirectory root: Int32) -> FileImportReport {
        var report = FileImportReport()
        let stage = supportsExclusiveRename(root)
        for file in files {
            do {
                try copy(file, into: root, stage: stage)
                report.added.append(file.lastPathComponent)
            } catch {
                report.failure = "Couldn’t add “\(file.lastPathComponent)”. \(error.localizedDescription)"
                break
            }
        }
        return report
    }

    private static func supportsExclusiveRename(_ root: Int32) -> Bool {
        var attributes = attrlist()
        attributes.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        attributes.volattr = ATTR_VOL_INFO | attrgroup_t(ATTR_VOL_CAPABILITIES)
        struct Reply {
            var length: UInt32 = 0
            var volume = vol_capabilities_attr_t()
        }
        var reply = Reply()
        return fgetattrlist(root, &attributes, &reply, MemoryLayout<Reply>.size, 0) == 0
            && reply.volume.capabilities.1 & reply.volume.valid.1 & UInt32(VOL_CAP_INT_RENAME_EXCL) != 0
    }

    private static func copy(_ source: URL, into root: Int32, stage: Bool) throws {
        let input = open(source.path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
        guard input >= 0 else { throw posixError() }
        defer { close(input) }
        var metadata = stat()
        guard fstat(input, &metadata) == 0 else { throw posixError() }
        guard metadata.st_mode & S_IFMT == S_IFREG else { throw ImportError.regularFilesOnly }
        let name = source.lastPathComponent
        var existing = stat()
        if fstatat(root, name, &existing, AT_SYMLINK_NOFOLLOW) == 0 { throw ImportError.alreadyExists }
        guard errno == ENOENT else { throw posixError() }

        // exFAT lacks exclusive rename. Claim its final name atomically before copying any bytes.
        let entry = stage ? ".CrabCrypt-\(UUID().uuidString).tmp" : name
        let output = openat(root, entry, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard output >= 0 else {
            if errno == EEXIST { throw ImportError.alreadyExists }
            throw posixError()
        }
        defer { close(output) }
        do {
            // A Finder lock or deletion-denying ACL would also prevent publishing or removing the copy.
            guard fcopyfile(input, output, nil, copyfile_flags_t(COPYFILE_DATA | COPYFILE_XATTR)) == 0,
                  fchmod(output, metadata.st_mode & 0o777) == 0,
                  fsync(output) == 0 else { throw posixError() }
            if stage && renameatx_np(root, entry, root, name, UInt32(RENAME_EXCL)) != 0 {
                if errno == EEXIST { throw ImportError.alreadyExists }
                throw posixError()
            }
        } catch {
            var opened = stat(), named = stat()
            let found = fstatat(root, entry, &named, AT_SYMLINK_NOFOLLOW)
            if found != 0 && errno == ENOENT { throw error }
            guard found == 0, fstat(output, &opened) == 0,
                  opened.st_dev == named.st_dev, opened.st_ino == named.st_ino,
                  unlinkat(root, entry, 0) == 0 else {
                throw ImportError.incomplete(entry, error.localizedDescription)
            }
            throw error
        }
    }

    private static func posixError() -> NSError { NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }

    private enum ImportError: LocalizedError {
        case alreadyExists, regularFilesOnly
        case incomplete(String, String)
        var errorDescription: String? {
            switch self {
            case .alreadyExists: "An item with that name already exists on the volume."
            case .regularFilesOnly: "Choose a regular file to copy."
            case let .incomplete(entry, reason): "\(reason) A partial copy may remain on the volume as “\(entry)”."
            }
        }
    }
}
