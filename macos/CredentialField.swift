import AppKit
import SwiftUI

enum VolumePasswordLimit {
    static let legacy = CommandLine.arguments.dropFirst().prefix(while: { $0 != "--" })
        .contains("--legacy-password-maxlength")
    static let bytes = legacy ? 64 : 128
}

struct CredentialField: View {
    let prompt: String
    @Binding var text: String
    let isVisible: Bool
    let focusRequest: Binding<Bool>?
    let onSubmit: (() -> Void)?

    init(_ prompt: String, text: Binding<String>, isVisible: Bool, focusRequest: Binding<Bool>? = nil,
         onSubmit: (() -> Void)? = nil) {
        self.prompt = prompt
        _text = text
        self.isVisible = isVisible
        self.focusRequest = focusRequest
        self.onSubmit = onSubmit
    }

    var body: some View {
        NativeCredentialField(prompt: prompt, text: $text, isVisible: isVisible, focusRequest: focusRequest,
                              onSubmit: onSubmit)
            .id(isVisible)
    }
}

private struct NativeCredentialField: NSViewRepresentable {
    let prompt: String
    @Binding var text: String
    let isVisible: Bool
    let focusRequest: Binding<Bool>?
    let onSubmit: (() -> Void)?
    @Environment(\.isEnabled) private var isEnabled

    func makeNSView(context: Context) -> NSTextField {
        let field = isVisible ? NSTextField() : NSSecureTextField()
        if isVisible { field.cell = CredentialCell(textCell: "") }
        field.cell?.isScrollable = true
        field.isBezeled = true
        field.bezelStyle = .roundedBezel
        field.drawsBackground = true
        field.isEditable = true
        field.isSelectable = true
        field.font = .systemFont(ofSize: NSFont.systemFontSize)
        field.delegate = context.coordinator
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        context.coordinator.text = $text
        context.coordinator.onSubmit = onSubmit
        field.isEnabled = isEnabled
        field.placeholderString = prompt
        if !context.coordinator.synchronizedText.utf8.elementsEqual(text.utf8) {
            context.coordinator.synchronizedText = text
            field.stringValue = text
        }
        if let focusRequest, focusRequest.wrappedValue {
            Task { @MainActor [weak field] in
                guard focusRequest.wrappedValue, let field, let window = field.window else { return }
                if field.currentEditor() == nil || window.firstResponder !== field.currentEditor() {
                    window.makeFirstResponder(field)
                }
                guard let editor = field.currentEditor(), window.firstResponder === editor else { return }
                focusRequest.wrappedValue = false
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var text: Binding<String>
        var synchronizedText = ""
        var onSubmit: (() -> Void)?

        init(text: Binding<String>) { self.text = text }

        func controlTextDidChange(_ notification: Notification) {
            guard let field = notification.object as? NSTextField else { return }
            // Canonically equivalent strings can have different password bytes.
            synchronizedText = field.currentEditor()?.string ?? field.stringValue
            text.wrappedValue = synchronizedText
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            guard control.isEnabled, commandSelector == #selector(NSResponder.insertNewline(_:)),
                  !textView.hasMarkedText(), let onSubmit else { return false }
            onSubmit()
            return true
        }
    }
}

private final class CredentialCell: NSTextFieldCell {
    private let editor = NSTextView()

    override func fieldEditor(for controlView: NSView) -> NSTextView? {
        editor.isFieldEditor = true
        return editor
    }

    override func setUpFieldEditorAttributes(_ textObject: NSText) -> NSText {
        let fieldEditor = super.setUpFieldEditorAttributes(textObject)
        // A revealed credential still needs verbatim input.
        editor.isAutomaticQuoteSubstitutionEnabled = false
        editor.isAutomaticDashSubstitutionEnabled = false
        editor.isAutomaticTextReplacementEnabled = false
        editor.isAutomaticSpellingCorrectionEnabled = false
        editor.isAutomaticTextCompletionEnabled = false
        editor.smartInsertDeleteEnabled = false
        editor.allowsUndo = false
        editor.writingToolsBehavior = .none
        return fieldEditor
    }
}
