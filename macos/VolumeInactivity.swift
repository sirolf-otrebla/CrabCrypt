import Foundation

struct VolumeInactivity {
    private struct Activity {
        let read: UInt64
        let written: UInt64
        let since: TimeInterval
    }

    private var activity = [ListedVolume.ID: Activity]()

    mutating func idleVolumes(in volumes: [ListedVolume], now: TimeInterval, idleMinutes: Int) -> [ListedVolume] {
        var current = [ListedVolume.ID: Activity]()
        var idle = [ListedVolume]()
        for volume in volumes {
            let previous = activity[volume.id]
            guard let read = volume.bytesRead, let written = volume.bytesWritten else {
                // The next complete sample can still be compared with the last one.
                current[volume.id] = previous
                continue
            }
            if let previous, previous.read == read, previous.written == written {
                current[volume.id] = previous
                if now - previous.since > TimeInterval(idleMinutes) * 60 {
                    idle.append(volume)
                }
            } else {
                current[volume.id] = Activity(read: read, written: written, since: now)
            }
        }
        activity = current
        return idle
    }
}
