import AppKit
import SwiftUI

@MainActor
private final class Fixture: ObservableObject {
    @Published var prompt = "Fixture password"
    @Published var shown = false
    @Published var focusRequest = true
    var value = ""
    var submissions: [String] = []
}

private struct TestForm: View {
    @ObservedObject var fixture: Fixture
    @State private var value = ""
    @State private var pim = ""

    var body: some View {
        let state = $value
        let text = Binding(get: { state.wrappedValue }, set: {
            state.wrappedValue = $0
            fixture.value = state.wrappedValue
        })
        VStack {
            CredentialField(fixture.prompt, text: text, isVisible: fixture.shown, focusRequest: $fixture.focusRequest,
                            onSubmit: submitCredential)
            CredentialField("Fixture PIM", text: $pim, isVisible: fixture.shown)
            Button("Unlock", action: submitCredential)
                .keyboardShortcut(.defaultAction)
                .disabled(value.isEmpty)
        }.padding()
    }

    private func submitCredential() {
        guard !value.isEmpty else { return }
        fixture.submissions.append(value)
    }
}

@main
@MainActor
struct CredentialFieldTests {
    private struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        Task {
            do {
                try await verifyCredentialEditor()
                print("Offscreen credential editors preserved exact bytes, handled Return, and kept active composition.")
                exit(0)
            } catch {
                FileHandle.standardError.write(Data("\(error)\n".utf8))
                exit(1)
            }
        }
        app.run()
    }

    private static func verifyCredentialEditor() async throws {
        let fixture = Fixture()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 380, height: 110),
                              styleMask: [.titled], backing: .buffered, defer: false)
        let content = NSHostingView(rootView: TestForm(fixture: fixture))
        window.isReleasedWhenClosed = false
        window.contentView = content
        content.layoutSubtreeIfNeeded()
        defer { window.close() }

        try await wait("default masking") { field(in: content) is NSSecureTextField }
        try await wait("the masked editor to consume its focus request") {
            guard let editor = field(in: content)?.currentEditor() else { return false }
            return !fixture.focusRequest && window.firstResponder === editor
        }
        try pressReturn(in: window)
        guard fixture.submissions.isEmpty else { throw Failure(description: "Return submitted an empty credential.") }
        let initial = "Fixture cafe\u{0301}\n\"-- end "
        replaceText(in: try editField(in: content, window: window), with: initial)
        try await wait("exact masked input") { fixture.value.utf8.elementsEqual(initial.utf8) }
        try pressReturn(in: window)
        try await wait("one masked submission") { fixture.submissions.count == 1 }
        guard fixture.submissions[0].utf8.elementsEqual(initial.utf8) else {
            throw Failure(description: "Return submitted different masked credential bytes.")
        }
        window.recalculateKeyViewLoop()
        try pressKey("\t", code: 48, in: window)
        guard let pimEditor = field(in: content, prompt: "Fixture PIM")?.currentEditor(),
              window.firstResponder === pimEditor, field(in: content)?.currentEditor() == nil,
              fixture.submissions.count == 1 else {
            throw Failure(description: "Tab did not move from the password to the PIM field.")
        }
        let composed = initial.precomposedStringWithCanonicalMapping
        replaceText(in: try editField(in: content, window: window), with: composed)
        try await wait("composed replacement in the masked field") { fixture.value.utf8.elementsEqual(composed.utf8) }
        fixture.shown = true
        try await wait("exact visible text") {
            guard let field = field(in: content), !(field is NSSecureTextField) else { return false }
            return field.stringValue.utf8.elementsEqual(composed.utf8)
        }
        fixture.focusRequest = true
        try await wait("the revealed editor to consume its focus request") {
            guard let editor = field(in: content)?.currentEditor() else { return false }
            return !fixture.focusRequest && window.firstResponder === editor
        }

        let visible = try editField(in: content, window: window)
        replaceText(in: visible, with: initial)
        try await wait("decomposed replacement in the revealed field") { fixture.value.utf8.elementsEqual(initial.utf8) }
        guard !visible.isAutomaticQuoteSubstitutionEnabled, !visible.isAutomaticDashSubstitutionEnabled,
              !visible.isAutomaticTextReplacementEnabled, !visible.isAutomaticSpellingCorrectionEnabled,
              !visible.isAutomaticTextCompletionEnabled, !visible.smartInsertDeleteEnabled,
              visible.writingToolsBehavior == .none else {
            throw Failure(description: "The visible credential editor transforms input.")
        }

        visible.setMarkedText("入力", selectedRange: NSRange(location: 2, length: 0),
                              replacementRange: visible.selectedRange())
        guard visible.hasMarkedText() else { throw Failure(description: "The editor did not start composition.") }
        fixture.focusRequest = true
        try await wait("an active editor to consume a focus request") { !fixture.focusRequest }
        fixture.prompt = "Updated credential prompt"
        try await wait("prompt update during composition") {
            field(in: content)?.placeholderString == fixture.prompt
        }
        guard visible.hasMarkedText(), field(in: content)?.currentEditor() === visible else {
            throw Failure(description: "An unrelated view update interrupted text composition.")
        }
        guard let native = field(in: content),
              native.delegate?.control?(native, textView: visible,
                                        doCommandBy: #selector(NSResponder.insertNewline(_:))) == false else {
            throw Failure(description: "Return consumed an active input composition.")
        }
        visible.unmarkText()

        let edited = "Edited fixture a\u{0308}\n'-- ending "
        replaceText(in: visible, with: edited)
        try await wait("exact visible input") { fixture.value.utf8.elementsEqual(edited.utf8) }
        try pressReturn(in: window)
        try await wait("one revealed submission") { fixture.submissions.count == 2 }
        guard fixture.submissions[1].utf8.elementsEqual(edited.utf8) else {
            throw Failure(description: "Return submitted different revealed credential bytes.")
        }
        fixture.shown = false
        try await wait("remasking without changing the credential") {
            field(in: content) is NSSecureTextField && fixture.value.utf8.elementsEqual(edited.utf8)
        }
        guard !window.isVisible, !window.isKeyWindow, !NSApp.isActive else {
            throw Failure(description: "The credential test must stay offscreen.")
        }
    }

    private static func field(in view: NSView, prompt: String? = nil) -> NSTextField? {
        if let field = view as? NSTextField, prompt == nil || field.placeholderString == prompt { return field }
        return view.subviews.lazy.compactMap { field(in: $0, prompt: prompt) }.first
    }

    private static func editField(in view: NSView, window: NSWindow) throws -> NSTextView {
        guard let field = field(in: view), window.makeFirstResponder(field),
              let editor = field.currentEditor() as? NSTextView else {
            throw Failure(description: "The native credential field could not start editing.")
        }
        return editor
    }

    private static func replaceText(in editor: NSTextView, with value: String) {
        editor.selectAll(nil)
        editor.insertText(value, replacementRange: editor.selectedRange())
    }

    private static func pressReturn(in window: NSWindow) throws {
        try pressKey("\r", code: 36, in: window)
    }

    private static func pressKey(_ value: String, code: UInt16, in window: NSWindow) throws {
        guard let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                                           timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                                           context: nil, characters: value, charactersIgnoringModifiers: value,
                                           isARepeat: false, keyCode: code) else {
            throw Failure(description: "Could not send a key to the test window.")
        }
        window.sendEvent(event)
    }

    private static func wait(_ stage: String, until condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !condition() {
            guard ContinuousClock.now < deadline else { throw Failure(description: "Timed out waiting for \(stage).") }
            try await Task.sleep(for: .milliseconds(20))
        }
    }
}
