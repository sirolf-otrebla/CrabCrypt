import Foundation
import SwiftUI

struct HiddenProtection {
    var password = ""
    var pim = ""
    var prf = ""
    var keyfiles: [KeyfileReference] = []

    static var notificationName: String { "user.uid.\(geteuid()).local.crabcrypt.hidden-protection" }

    static func warning(source: String) -> String {
        "Warning: Hidden volume damage was prevented in \(source). The outer filesystem may have been affected by the refused writes."
    }

    func applyingMountPreset(_ preset: HiddenMountPreset) -> Self {
        var credentials = self
        if let password = preset.password { credentials.password = password }
        if let prf = preset.prf { credentials.prf = prf.rawValue }
        if let pim = preset.pim { credentials.pim = String(pim) }
        if let keyfiles = preset.keyfiles { credentials.keyfiles = keyfiles.map(KeyfileReference.local) }
        return credentials
    }

    func credentialFrame(outerPassword: String, outerPIM: String) throws -> Data {
        guard !password.isEmpty || !keyfiles.isEmpty else {
            throw CredentialError("Enter the hidden volume password or choose its keyfiles.")
        }
        let limit = VolumePasswordLimit.bytes
        guard outerPassword.utf8.count <= limit && password.utf8.count <= limit else {
            throw CredentialError("Each VeraCrypt password can contain up to \(limit) UTF-8 bytes.")
        }
        guard let outer = UInt32(outerPIM.isEmpty ? "0" : outerPIM) else {
            throw CredentialError("Enter a whole number for the outer volume PIM, or leave it blank.")
        }
        guard let hidden = UInt32(pim.isEmpty ? "0" : pim) else {
            throw CredentialError("Enter a whole number for the hidden volume PIM, or leave it blank.")
        }

        var frame = Data()
        for field in [outer, hidden, UInt32(outerPassword.utf8.count)] {
            withUnsafeBytes(of: field.bigEndian) { frame.append(contentsOf: $0) }
        }
        frame.append(contentsOf: outerPassword.utf8)
        frame.append(contentsOf: password.utf8)
        return frame
    }

    private struct CredentialError: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }
}

struct HiddenProtectionFields: View {
    @Binding var enabled: Bool
    @Binding var credentials: HiddenProtection
    @Binding var showCredentials: Bool
    let onSubmit: () -> Void
    @State private var showOptions = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Protect a hidden volume inside this outer volume", isOn: $enabled)
            if enabled {
                Text("CrabCrypt will block writes that could overwrite the hidden volume.")
                    .font(.caption).foregroundStyle(.secondary)
                CredentialField("Hidden volume password", text: $credentials.password, isVisible: showCredentials,
                                onSubmit: onSubmit)
                    .textFieldStyle(.roundedBorder).accessibilityLabel("Hidden volume password")
                Toggle("Show hidden password and PIM", isOn: $showCredentials)
                DisclosureGroup("Hidden volume options", isExpanded: $showOptions) {
                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                        GridRow {
                            Text("Hidden PIM")
                            CredentialField("Leave blank for default", text: $credentials.pim, isVisible: showCredentials,
                                            onSubmit: onSubmit)
                                .accessibilityLabel("Hidden volume PIM")
                        }
                        GridRow {
                            Text("Hidden keyfiles")
                                .keyfileDropDestination(for: $credentials.keyfiles)
                            KeyfilePicker(keyfiles: $credentials.keyfiles)
                        }
                        GridRow {
                            Text("Hidden key derivation")
                            Picker("Hidden key derivation", selection: $credentials.prf) {
                                Text("Automatic").tag("")
                                KeyDerivationOptions()
                            }.labelsHidden()
                        }
                    }.textFieldStyle(.roundedBorder).padding(.top, 6)
                }
            } else {
                Text("If this outer volume contains a hidden volume, writing here can overwrite it.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .onChange(of: enabled) { _, enabled in
            if !enabled { showCredentials = false }
        }
    }
}
