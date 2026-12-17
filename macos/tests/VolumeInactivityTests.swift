import Foundation

@main
struct VolumeInactivityTests {
    static func main() throws {
        try independentActivity()
        try missingCounters()
        try mountReplacement()
        print("Volume inactivity timing, counter availability and session identity checks passed.")
    }

    private static func volume(_ id: String, slot: Int = 1, read: UInt64?, written: UInt64?) throws -> ListedVolume {
        var row: [String: Any] = ["session_id": id, "slot": slot, "source": "/test",
                                  "device": "/dev/test", "mount_point": "", "read_only": false]
        if let read { row["bytes_read"] = read }
        if let written { row["bytes_written"] = written }
        return try JSONDecoder().decode(ListedVolume.self, from: JSONSerialization.data(withJSONObject: row))
    }

    private static func independentActivity() throws {
        var monitor = VolumeInactivity()
        let quiet = try volume("quiet", read: 7, written: 15)
        var busy = try volume("busy", slot: 2, read: 10, written: 0)
        precondition(monitor.idleVolumes(in: [quiet, busy], now: 100, idleMinutes: 2).isEmpty)
        busy = try volume("busy", slot: 2, read: 11, written: 0)
        precondition(monitor.idleVolumes(in: [quiet, busy], now: 220, idleMinutes: 2).isEmpty)
        precondition(monitor.idleVolumes(in: [quiet, busy], now: 221, idleMinutes: 2).map(\.id) == ["quiet"])
        busy = try volume("busy", slot: 2, read: 11, written: 9)
        precondition(monitor.idleVolumes(in: [busy, quiet], now: 349, idleMinutes: 2).map(\.id) == ["quiet"])
        precondition(monitor.idleVolumes(in: [busy, quiet], now: 469, idleMinutes: 2).map(\.id) == ["quiet"])
        precondition(monitor.idleVolumes(in: [busy, quiet], now: 469.5, idleMinutes: 2).map(\.id) == ["busy", "quiet"])
    }

    private static func missingCounters() throws {
        var monitor = VolumeInactivity()
        let partial = try volume("session", read: nil, written: 5)
        let first = try volume("session", read: 20, written: 5)
        let missingWrites = try volume("session", read: 20, written: nil)
        precondition(monitor.idleVolumes(in: [partial], now: 0, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [first], now: 70, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [missingWrites], now: 150, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [first], now: 160, idleMinutes: 1).map(\.id) == ["session"])
        precondition(monitor.idleVolumes(in: [partial], now: 170, idleMinutes: 1).isEmpty)
        let changed = try volume("session", read: 21, written: 5)
        precondition(monitor.idleVolumes(in: [changed], now: 180, idleMinutes: 1).isEmpty)
    }

    private static func mountReplacement() throws {
        var monitor = VolumeInactivity()
        let original = try volume("first", read: 0, written: 0)
        let replacement = try volume("second", read: 0, written: 0)
        precondition(monitor.idleVolumes(in: [original], now: 0, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [replacement], now: 100, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [replacement], now: 161, idleMinutes: 1).map(\.id) == ["second"])
        precondition(monitor.idleVolumes(in: [], now: 162, idleMinutes: 1).isEmpty)
        precondition(monitor.idleVolumes(in: [replacement], now: 163, idleMinutes: 1).isEmpty)
    }
}
