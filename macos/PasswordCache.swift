import Darwin
import Foundation

private func socketError() -> POSIXError {
    POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
}

/// The worker's stdin is a private socket pair when an in-memory cache exchange is requested.
final class MountCacheExchange {
    let child: FileHandle
    let parent: FileHandle
    let generation: UUID
    let reuse: Bool

    init(generation: UUID, reuse: Bool) throws {
        (parent, child) = try makeWorkerSocketPair()
        self.generation = generation
        self.reuse = reuse
    }

    func finishWriting() throws {
        guard shutdown(parent.fileDescriptor, SHUT_WR) == 0 else { throw socketError() }
    }

    func send(_ bytes: UnsafeRawBufferPointer) throws {
        var offset = 0
        while offset < bytes.count {
            let written = Darwin.send(parent.fileDescriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
            if written < 0 && errno == EINTR { continue }
            guard written > 0 else { throw socketError() }
            offset += written
        }
    }

    func sendByte(_ value: UInt8) throws {
        try withUnsafeBytes(of: value, send)
    }

    func receive(_ bytes: UnsafeMutableRawBufferPointer) throws {
        var offset = 0
        while offset < bytes.count {
            // The complete cache response precedes the worker's mounted event.
            let count = recv(parent.fileDescriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, MSG_DONTWAIT)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else {
                throw count == 0 ? POSIXError(.ECONNRESET) : socketError()
            }
            offset += count
        }
    }
}

/// Four VeraCrypt effective passwords and one incoming frame share a private locked page.
private final class LockedPasswords {
    static let slots = 4
    static let maximum = 128
    private let size = Int(getpagesize())
    private let page: UnsafeMutableRawPointer
    private var entries: [(slot: Int, length: Int)] = []
    var count: Int { entries.count }

    init() throws {
        guard let region = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
              region != MAP_FAILED else { throw socketError() }
        guard mlock(region, size) == 0 else {
            let error = socketError()
            munmap(region, size)
            throw error
        }
        page = region
    }

    deinit {
        memset_s(page, size, 0, size)
        munlock(page, size)
        munmap(page, size)
    }

    private func slot(_ index: Int) -> UnsafeMutableRawPointer { page.advanced(by: index * Self.maximum) }

    func sendEntries(to exchange: MountCacheExchange) throws {
        try exchange.sendByte(UInt8(entries.count))
        for entry in entries {
            try exchange.sendByte(UInt8(entry.length))
            try exchange.send(UnsafeRawBufferPointer(start: slot(entry.slot), count: entry.length))
        }
    }

    func receiveEntry(from exchange: MountCacheExchange, length: Int) throws {
        guard (1...Self.maximum).contains(length) else { throw POSIXError(.EPROTO) }
        let incoming = slot(Self.slots)
        defer { memset_s(incoming, Self.maximum, 0, Self.maximum) }
        try exchange.receive(UnsafeMutableRawBufferPointer(start: incoming, count: length))
        if let index = entries.firstIndex(where: {
            $0.length == length && timingsafe_bcmp(slot($0.slot), incoming, length) == 0
        }) {
            let entry = entries.remove(at: index)
            entries.insert(entry, at: 0)
            return
        }
        let destination = entries.count < Self.slots ? entries.count : entries.removeLast().slot
        memset_s(slot(destination), Self.maximum, 0, Self.maximum)
        memcpy(slot(destination), incoming, length)
        entries.insert((destination, length), at: 0)
    }
}

@MainActor
final class MountPasswordCache {
    private var storage: LockedPasswords?
    private var generation = UUID()
    var hasEntries: Bool { (storage?.count ?? 0) > 0 }

    func begin(store: Bool, emptyCredentials: Bool, after previous: MountCacheExchange? = nil) throws -> MountCacheExchange? {
        let reuse = emptyCredentials && hasEntries
        let mayStore = previous.map { $0.generation == generation } ?? true
        guard reuse || (store && !emptyCredentials && mayStore) else { return nil }
        if storage == nil { storage = try LockedPasswords() }
        return try MountCacheExchange(generation: generation, reuse: reuse)
    }

    func sendCandidates(to exchange: MountCacheExchange) throws {
        if exchange.reuse, exchange.generation == generation, let storage {
            try storage.sendEntries(to: exchange)
        } else {
            try exchange.sendByte(0)
        }
    }

    func acceptMounted(_ exchange: MountCacheExchange) throws {
        defer { try? exchange.parent.close() }
        guard exchange.generation == generation, let storage else { return }
        var length: UInt8 = 0
        try withUnsafeMutableBytes(of: &length, exchange.receive)
        if length > 0 {
            guard !exchange.reuse else { throw POSIXError(.EPROTO) }
            try storage.receiveEntry(from: exchange, length: Int(length))
        }
    }

    func wipe() {
        generation = UUID()
        storage = nil
    }
}
