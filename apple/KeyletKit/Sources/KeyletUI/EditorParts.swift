import SwiftUI
import KeyletKit

// Pieces every editor is made of, so the five forms look and behave alike.

/// A caption over a styled field, with an optional line under it.
enum EditorFooterTone { case hint, warn, error }

struct EditorFormField<Content: View>: View {
    let title: String
    var focused = false
    var footer: String?
    var footerTone = EditorFooterTone.hint
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            content
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .keyletField(focused: focused, minHeight: KeyletMetrics.fieldShort)
                .accessibilityLabel(title)
            EditorFooterLine(text: footer, tone: footerTone)
        }
    }
}

struct EditorFooterLine: View {
    let text: String?
    var tone = EditorFooterTone.hint

    var body: some View {
        if let text {
            Text(text)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(style)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var style: AnyShapeStyle {
        switch tone {
        case .hint: AnyShapeStyle(KeyletInk2())
        case .warn: AnyShapeStyle(KeyletTokens.Colors.warn)
        case .error: AnyShapeStyle(KeyletTokens.Colors.danger)
        }
    }
}

/// A masked field with an eye to reveal it (card number, security code, ID numbers, passphrases).
struct EditorSecretField: View {
    let title: String
    let prompt: String
    @Binding var text: String
    var monospaced = true
    var footer: String?
    var footerTone = EditorFooterTone.hint
    @State private var revealed = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            HStack(spacing: 2) {
                Group {
                    if revealed { TextField(prompt, text: $text) } else { SecureField(prompt, text: $text) }
                }
                .textFieldStyle(.plain)
                .monospaced(monospaced)
                .focused($isFocused)
                .autocorrectionDisabled().keyletNoAutocapitalization()
                .accessibilityLabel(title)
                Button { revealed.toggle(); Haptics.play(.toggle) } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
                    .help(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
            }
            .keyletType(KeyletTokens.Typography.input)
            .padding(.trailing, -8)
            .keyletField(focused: isFocused)
            EditorFooterLine(text: footer, tone: footerTone)
        }
    }
}

/// A multi-line notes box.
struct EditorNotesField: View {
    let title: String
    @Binding var text: String
    var footer: String?
    var footerTone = EditorFooterTone.hint
    @FocusState private var isFocused: Bool
    var minHeight: CGFloat = 64
    var maxHeight: CGFloat = 120

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            TextEditor(text: $text)
                .keyletType(KeyletTokens.Typography.body)
                .scrollContentBackground(.hidden)
                .frame(minHeight: minHeight, maxHeight: maxHeight)
                .padding(6)
                .focused($isFocused)
                .keyletField(focused: isFocused, minHeight: 0)
                .accessibilityLabel(title)
            EditorFooterLine(text: footer, tone: footerTone)
        }
    }
}

/// Scroll area plus the Cancel and Save row every editor ends with.
struct EditorScaffold<Content: View>: View {
    let canSave: Bool
    let saving: Bool
    var error: String?
    var saveTitle = "Save"
    let onCancel: () -> Void
    let onSave: () -> Void
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                    content
                    if let error {
                        Text(error).foregroundStyle(KeyletTokens.Colors.danger).keyletType(KeyletTokens.Typography.body)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("editor.error")
                    }
                }
                .padding(.horizontal, KeyletTokens.Spacing.lg)
                .padding(.bottom, KeyletTokens.Spacing.md)
            }
            HStack {
                Button("Cancel", action: onCancel)
                    .buttonStyle(KeyletButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Spacer()
                Button(saving ? "Saving…" : saveTitle, action: onSave)
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave || saving)
                    .accessibilityIdentifier("editor.save")
            }
            .padding(KeyletTokens.Spacing.lg)
        }
    }
}

/// A "Move to Trash" button with its confirmation, for the editors of existing items.
struct EditorTrashButton: View {
    let model: AppModel
    let id: String
    let kind: ItemKind
    let onDone: () -> Void
    @State private var confirm = false

    var body: some View {
        Button("Move to Trash", systemImage: "trash", role: .destructive) { confirm = true }
            .buttonStyle(KeyletButtonStyle())
            .foregroundStyle(KeyletTokens.Colors.danger)
            .confirmationDialog("Move this \(kind.singular.lowercased()) to the Trash?", isPresented: $confirm) {
                Button("Move to Trash", role: .destructive) { Task { await model.trash(id: id); onDone() } }
            } message: {
                Text("You can restore it from the Trash later.")
            }
    }
}
