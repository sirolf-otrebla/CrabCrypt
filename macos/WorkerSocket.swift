import Darwin
import Foundation

func makeWorkerSocketPair() throws -> (parent: FileHandle, child: FileHandle) {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    let parent = FileHandle(fileDescriptor: sockets[0], closeOnDealloc: true)
    let child = FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true)
    guard fcntl(parent.fileDescriptor, F_SETFD, FD_CLOEXEC) != -1,
          fcntl(child.fileDescriptor, F_SETFD, FD_CLOEXEC) != -1,
          fcntl(parent.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    return (parent, child)
}

/// Every prepared worker observes the same byte when the app commits to quitting.
struct MountQuitDecision {
    private let sockets: (parent: FileHandle, child: FileHandle)

    init() throws { sockets = try makeWorkerSocketPair() }

    func send(to worker: FileHandle) throws {
        // Darwin CMSG_LEN for SCM_RIGHTS is the 32-bit-aligned header followed by one descriptor.
        let length = MemoryLayout<cmsghdr>.stride + MemoryLayout<Int32>.size
        let header = cmsghdr(cmsg_len: socklen_t(length), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS)
        var rights = (header, sockets.child.fileDescriptor)
        var command = UInt8(ascii: "L")
        let sent = withUnsafeMutableBytes(of: &rights) { control in
            withUnsafeMutablePointer(to: &command) { byte in
                var payload = iovec(iov_base: UnsafeMutableRawPointer(byte), iov_len: 1)
                return withUnsafeMutablePointer(to: &payload) { vector in
                    var message = msghdr()
                    message.msg_iov = vector
                    message.msg_iovlen = 1
                    message.msg_control = control.baseAddress
                    message.msg_controllen = socklen_t(length)
                    return sendmsg(worker.fileDescriptor, &message, 0)
                }
            }
        }
        if sent != 1 { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    func commit() throws { try sockets.parent.write(contentsOf: Data([UInt8(ascii: "Q")])) }
}
