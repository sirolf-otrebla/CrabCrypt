import SwiftUI

struct EMVKeyfile: Codable, Hashable, Sendable {
    let uri: String
    let label: String

    var title: String {
        let slot = uri.split(separator: "/").last ?? ""
        return "\(label) · Slot \(slot)"
    }
}

struct EMVKeyfilePicker: View {
    var onSelect: ((EMVKeyfile) -> Void)?
    @Environment(\.dismiss) private var dismiss
    @State private var keyfiles: [EMVKeyfile] = []
    @State private var selectedURI: String?
    @State private var loading = true
    @State private var exporting = false
    @State private var error: String?
    @State private var refresh = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if onSelect != nil { Text("Choose an EMV card").font(.title2.bold()) }
            if loading {
                ProgressView("Looking for smart cards…")
            } else if keyfiles.isEmpty {
                if error == nil {
                    Text("Insert a supported card into a connected smart card reader, then choose Refresh.")
                        .foregroundStyle(.secondary)
                }
            } else {
                List(keyfiles, id: \.uri, selection: $selectedURI) { keyfile in
                    Text(keyfile.title).tag(keyfile.uri)
                }
                .accessibilityLabel("EMV cards")
            }
            if let error {
                Text(error).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Spacer(minLength: 0)
            HStack {
                Button("Refresh") { refresh.toggle() }.disabled(loading || exporting)
                Button("Export…", action: export).disabled(selection == nil || loading || exporting)
                Spacer()
                if let onSelect {
                    Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(exporting)
                    Button("Use Keyfile") {
                        if let keyfile = selection {
                            onSelect(keyfile)
                            dismiss()
                        }
                    }
                    .disabled(selection == nil || loading || exporting)
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20)
        .frame(width: onSelect == nil ? nil : 440, height: onSelect == nil ? nil : 245)
        .task(id: refresh) { await reload() }
    }

    private var selection: EMVKeyfile? { keyfiles.first { $0.uri == selectedURI } }

    private func export() {
        guard let keyfile = selection,
              let destination = NewContainerDestination.choose(title: "Export EMV keyfile", suggestedName: "EMV Certificates")
        else { return }
        exporting = true
        error = nil
        Task {
            defer { exporting = false }
            do {
                _ = try await request(["emv-export", keyfile.uri, destination.path])
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func reload() async {
        loading = true
        defer { loading = false }
        error = nil
        keyfiles = []
        selectedURI = nil
        do {
            let output = try await request(["emv-list", "--json"])
            keyfiles = try JSONDecoder().decode([EMVKeyfile].self, from: output)
            if keyfiles.count == 1 { selectedURI = keyfiles[0].uri }
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func request(_ arguments: [String]) async throws -> Data {
        guard MountPreferences.shared.emvKeyfilesEnabled else { throw CancellationError() }
        guard let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") else {
            throw WorkerRequestError("CrabCrypt is missing its smart card helper.")
        }
        return try await WorkerRequest(arguments: ["token"] + arguments, input: Data()).execute(with: helper)
    }
}
