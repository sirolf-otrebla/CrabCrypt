import AppKit
import SwiftUI

struct KeyfileGeneratorInput: Equatable {
    var name = "keyfile"
    var count = "1"
    var size = "64"
    var randomSize = false
    var base: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }

    var problem: String? {
        if base.isEmpty || base == "." || base == ".." || base.contains("/") || base.contains("\0") {
            return "Enter a filename without a folder path."
        }
        guard let number = Int(count), (1...9_999_999).contains(number) else {
            return "Choose between 1 and 9,999,999 keyfiles."
        }
        if !randomSize && !(64...1_048_576).contains(Int(size) ?? 0) {
            return "Choose a size between 64 and 1,048,576 bytes."
        }
        return nil
    }

    func arguments(in folder: URL) -> [String] {
        ["create-keyfile", folder.appendingPathComponent(base).path, "--count", count,
         "--parent-pid", String(ProcessInfo.processInfo.processIdentifier)]
            + (randomSize ? ["--random-size"] : ["--size", size])
    }

    @MainActor
    func start(in folder: URL, helper: URL, entropy: CreationEntropy, errors: Pipe) throws -> Process {
        let process = Process()
        process.executableURL = helper
        var args = arguments(in: folder)
        if let contribution = try entropy.prepareSubmission() {
            args += contribution.arguments
            var bytes = Data()
            defer { bytes.resetBytes(in: bytes.indices) }
            contribution.append(to: &bytes)
            let pipe = Pipe()
            try pipe.fileHandleForWriting.write(contentsOf: bytes)
            try pipe.fileHandleForWriting.close()
            process.standardInput = pipe.fileHandleForReading
        }
        process.arguments = MountPreferences.shared.workerArguments(args)
        process.standardOutput = FileHandle.nullDevice
        process.standardError = errors
        try process.run()
        return process
    }
}

struct KeyfileGeneratorView: View {
    @State private var input = KeyfileGeneratorInput()
    @State private var folder: URL?
    @State private var running = false
    @State private var worker: Process?
    @State private var result: String?
    @State private var failure = false
    @StateObject private var entropy = CreationEntropy()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                TextField("Base filename", text: $input.name)
                TextField("Number of keyfiles", text: $input.count)
                Toggle("Random size for each keyfile", isOn: $input.randomSize)
                if !input.randomSize { TextField("Size in bytes", text: $input.size) }
                CreationEntropyControl(pool: entropy)
                LabeledContent("Save in") {
                    HStack {
                        if let folder {
                            Text(folder.path).lineLimit(1).truncationMode(.middle).help(folder.path)
                        }
                        Button(folder == nil ? "Choose Folder…" : "Change…", action: chooseFolder)
                    }
                }
            }
            .disabled(running)
            if let problem = input.problem {
                Text(problem).font(.callout).foregroundStyle(.secondary)
            } else if let result {
                Text(result).foregroundStyle(failure ? Color.red : Color.primary).textSelection(.enabled)
            }
            HStack {
                if running {
                    ProgressView().controlSize(.small)
                    Button("Stop", action: stop)
                }
                Spacer()
                Button("Generate Keyfiles", action: generate)
                    .keyboardShortcut(.defaultAction)
                    .disabled(running || folder == nil || input.problem != nil)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onDisappear { stop(); entropy.reset() }
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.prompt = "Choose Folder"
        if panel.runModal() == .OK { folder = panel.url }
    }

    private func generate() {
        guard let folder, input.problem == nil, !running else { return }
        guard let helper = Bundle.main.url(forAuxiliaryExecutable: "crabcrypt") else {
            failure = true
            result = "The keyfile generator is missing from the app bundle."
            return
        }
        let process: Process
        let errors = Pipe()
        do {
            process = try input.start(in: folder, helper: helper, entropy: entropy, errors: errors)
        } catch {
            failure = true
            result = error.localizedDescription
            return
        }
        worker = process
        running = true
        result = nil
        Task {
            do {
                try await Task.detached { try Self.waitForCompletion(process, errors: errors) }.value
                entropy.reset()
                failure = false
                result = Int(input.count) == 1 ? "Created \(input.base)." : "Created \(input.count) keyfiles in \(folder.lastPathComponent)."
            } catch {
                failure = true
                result = error.localizedDescription
            }
            worker = nil
            running = false
        }
    }

    private func stop() {
        if let worker, worker.isRunning { worker.terminate() }
    }

    private nonisolated static func waitForCompletion(_ process: Process, errors: Pipe) throws {
        let detail = errors.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        if process.terminationStatus != 0 {
            let message = String(decoding: detail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw NSError(domain: "CrabCrypt.KeyfileGenerator", code: Int(process.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: message.isEmpty ? "Keyfile generation stopped." : message])
        }
    }
}
