import Foundation

@MainActor
enum TokenVolumeInterop {
    static func verify(selection: TokenKeyfileSelection, pin: String, helper: URL, fixture: URL) async throws {
        let key = KeyfileReference.token(selection)
        let enter: VolumeKeyfiles.PIN = { slot in
            guard slot.id == selection.slot.id else { throw WorkerRequestError("Requested the wrong token PIN.") }
            return pin
        }
        let original = HeaderCredentials(pim: "1", prf: "sha512", keyfiles: [key])
        for backup in [false, true] {
            let geometry = try await inspect(fixture, with: original, backup: backup, helper: helper, enter: enter)
            guard !geometry.hidden && geometry.bytes == 262_144 else {
                throw WorkerRequestError("The token did not unlock the VeraCrypt fixture with the expected geometry.")
            }
        }

        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: directory) }
        let copy = directory.appendingPathComponent("credential-maintenance.hc")
        try files.copyItem(at: fixture, to: copy)
        let target = try HeaderTarget.container(at: copy)
        let backup = directory.appendingPathComponent("headers")
        let save = HeaderToolForm(target: target, backupDestination: try HeaderBackupDestination(selecting: backup), current: original)
        _ = try await save.request(tokenPIN: enter).execute(with: helper)
        guard try Data(contentsOf: backup).count == 131_072 else { throw WorkerRequestError("Invalid header backup length.") }

        var hidden = HiddenVolumeForm()
        hidden.outer = original
        let inspection = try await hidden.request(for: target, tokenPIN: enter).execute(with: helper)
        let capacity = try JSONDecoder().decode(HiddenCapacity.self, from: inspection)
        hidden.hidden = HeaderCredentials(password: "fixture private volume", pim: "2", prf: "sha256", keyfiles: [key])
        hidden.confirmation = hidden.hidden.password
        hidden.unit = .kib
        hidden.size = "64"
        hidden.filesystem = "none"
        _ = try await hidden.request(for: target, capacity: capacity, tokenPIN: enter).execute(with: helper)
        let inner = try await inspect(copy, with: hidden.hidden, backup: true, helper: helper, enter: enter)
        guard inner.hidden && inner.bytes == 60 * 1024 else { throw WorkerRequestError("Hidden token volume geometry differs.") }

        var change = HeaderToolForm(action: .change, target: target, current: original)
        change.keyfileChange = .remove
        change.replacement.password = "fixture volume with new credentials"
        change.replacement.pim = "1"
        change.replacement.prf = "sha512"
        change.confirmPassword = change.replacement.password
        change.wipePasses = "1"
        _ = try await change.request(tokenPIN: enter).execute(with: helper)
        let reopened = try await inspect(copy, with: change.replacement, backup: false, helper: helper, enter: enter)
        guard !reopened.hidden && reopened.bytes == 262_144 else { throw WorkerRequestError("Failed to change token credentials.") }

        let new = directory.appendingPathComponent("new-token-volume.hc")
        let creation = DiskCreationSession()
        creation.select(.file(new))
        let options = CreationOptions(prf: "sha512", pim: "1", keyfiles: [key], filesystem: "none")
        creation.create(helper: helper, password: "", options: options, size: 1 << 20, tokenPIN: enter)
        while creation.phase == .creating { try await Task.sleep(for: .milliseconds(20)) }
        guard creation.phase == .created else { throw WorkerRequestError(creation.failure ?? "Token volume creation failed.") }
        let created = try await inspect(new, with: original, backup: true, helper: helper, enter: enter)
        guard created.bytes == (1 << 20) - 262_144 else { throw WorkerRequestError("New token volume geometry differs.") }
    }

    private struct Geometry: Decodable { let bytes: UInt64; let hidden: Bool }

    private static func inspect(_ volume: URL, with credentials: HeaderCredentials, backup: Bool, helper: URL,
                                enter: @escaping VolumeKeyfiles.PIN) async throws -> Geometry {
        let arguments = ["inspect", volume.path, "--pim-stdin", "--password-stdin"] + credentials.options() + (backup ? ["--backup"] : [])
        let request = WorkerRequest(arguments: arguments, input: Data("\(credentials.pim)\n\(credentials.password)".utf8)) {
            try VolumeKeyfiles.authorization(for: credentials.keyfiles, pin: enter)
        }
        let output = try await request.execute(with: helper)
        return try JSONDecoder().decode(Geometry.self, from: output)
    }
}
