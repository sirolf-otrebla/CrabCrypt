import SwiftUI

struct CreationEntropyControl: View {
    @ObservedObject var pool: CreationEntropy
    var defaultPRF = "sha512"
    @State private var presented = false

    var body: some View {
        HStack {
            Button("Randomness…") {
                if !pool.collecting && !pool.prepared {
                    pool.setHash(defaultPRF == "argon2id" ? .blake2b : EntropyHash(rawValue: defaultPRF) ?? .sha512)
                    pool.start()
                }
                presented = true
            }
            if pool.events > 0 { Text("\(pool.events.formatted()) samples").foregroundStyle(.secondary) }
        }
        .sheet(isPresented: $presented) { EntropyPanel(pool: pool) }
    }
}

private struct EntropyPanel: View {
    @ObservedObject var pool: CreationEntropy
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add randomness").font(.title2.bold())
            Text(pool.prepared ? "Your collected input is ready for another attempt."
                 : "CrabCrypt uses the system random generator for every key. Move your pointer inside the area below to add your own samples.")
            Picker("Pool mixing hash", selection: Binding(get: { pool.hash }, set: { pool.setHash($0) })) {
                ForEach(EntropyHash.allCases, id: \.self) { Text($0.title).tag($0) }
            }.disabled(pool.prepared)
            RoundedRectangle(cornerRadius: 8)
                .fill(.quaternary)
                .overlay { Text("Move pointer here").foregroundStyle(.secondary).allowsHitTesting(false) }
                .frame(height: 100)
                .onContinuousHover { phase in
                    if case .active(let point) = phase {
                        pool.record(x: point.x, y: point.y, timestamp: DispatchTime.now().uptimeNanoseconds)
                    }
                }.accessibilityHidden(true)
            Button("Add timing sample") {
                pool.record(x: 0, y: 0, timestamp: DispatchTime.now().uptimeNanoseconds)
            }.help("Press repeatedly at irregular intervals to add samples using the keyboard.").disabled(pool.prepared)
            ProgressView(value: Double(pool.events), total: Double(CreationEntropy.eventGoal)) {
                Text("Collected input")
            } currentValueLabel: {
                Text("\(pool.events.formatted()) of \(CreationEntropy.eventGoal.formatted())")
            }
            Toggle("Show pool sample", isOn: Binding(get: { pool.previewEnabled }, set: { pool.setPreview($0) }))
                .disabled(pool.prepared)
            Text(pool.preview ?? "•••• •••• •••• ••••")
                .font(.system(.caption, design: .monospaced))
                .privacySensitive().accessibilityLabel("Pool sample")
                .accessibilityValue(pool.preview ?? "Hidden")
            if let error = pool.error { Text(error).foregroundStyle(.red) }
            HStack {
                Button("Discard Input") { pool.reset(); dismiss() }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .frame(width: 420).padding(20)
        .onDisappear { pool.setPreview(false) }
    }
}
