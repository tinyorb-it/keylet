import SwiftUI
import TuckKit
import UniformTypeIdentifiers

/// Settings > Import & Export > Import. Choose a file, enter an archive password if it needs one,
/// review what was found, then add it to the vault.
struct ImportView: View {
    let model: AppModel
    let close: () -> Void

    @State private var chosenURL: URL?
    @State private var archivePassword = ""
    @State private var preview: ImportPreview?
    @State private var result: ImportResult?
    @State private var committed = false
    @State private var opening = false
    @State private var committing = false
    @State private var picking = false
    @FocusState private var passwordFocused: Bool

    private static let pickerTypes: [UTType] = [.commaSeparatedText, .json, .data]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                Text("Import").tuckType(TuckTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                if let result, let preview {
                    done(result, format: preview.format)
                } else if let preview {
                    review(preview)
                } else if model.importNeedsPassword {
                    passwordStep
                } else {
                    choose
                }
            }
            .padding(TuckTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(TuckTokens.Colors.paper)
        .task { model.clearError() }
        .fileImporter(isPresented: $picking, allowedContentTypes: Self.pickerTypes, allowsMultipleSelection: false) { picked in
            if case .success(let urls) = picked, let url = urls.first { open(url, password: nil) }
        }
        .onChange(of: model.sessionID) { discard(); close() }
        .onDisappear { discard(); archivePassword = "" }
    }

    // MARK: Steps

    private var choose: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Choose a file exported from Bitwarden, Chrome, Edge, Brave, Firefox, Apple Passwords or Keylet. Keylet reads it on this device and doesn't keep a copy.")
                .tuckType(TuckTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            errorText
            if opening { openingRow }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(TuckButtonStyle()).fixedSize()
            } trailing: {
                Button("Choose a File…", action: choosePressed)
                    .tuckPrimaryButton()
                    .disabled(opening)
                    .accessibilityIdentifier("import.choose")
            }
        }
    }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("This file is encrypted. Enter the password it was exported with.")
                .tuckType(TuckTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Export password", text: $archivePassword)
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
                .focused($passwordFocused)
                .tuckField(focused: passwordFocused)
                .disabled(opening)
                .accessibilityLabel("Export password")
                .accessibilityIdentifier("import.archivePassword")
                .onSubmit(openArchive)
            errorText
            if opening { openingRow }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(TuckButtonStyle()).fixedSize()
            } trailing: {
                Button("Open", action: openArchive)
                    .tuckPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(archivePassword.isEmpty || opening)
                    .accessibilityIdentifier("import.open")
            }
        }
        .task { passwordFocused = true }
    }

    @ViewBuilder private func review(_ preview: ImportPreview) -> some View {
        let n = Int(preview.loginCount)
        let m = Int(preview.passkeyCount)
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Ready to import").tuckType(TuckTokens.Typography.headline)
            Text(preview.format.displayName)
                .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
            Text(Self.summary(logins: n, passkeys: m))
                .tuckType(TuckTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("import.summary")
            ForEach(Array(ImportSkipNotes.lines(preview.skipped).enumerated()), id: \.offset) { _, line in
                Text(line).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            errorText
            if n == 0 {
                Text("There are no logins in this file to import.")
                    .tuckType(TuckTokens.Typography.body)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Close", action: close).tuckPrimaryButton()
            } else {
                AdaptiveButtonRow {
                    Button("Cancel", action: close).buttonStyle(TuckButtonStyle()).fixedSize()
                } trailing: {
                    Button { commit(preview) } label: {
                        if committing {
                            HStack(spacing: TuckTokens.Spacing.sm) { ProgressView().controlSize(.small); Text("Importing…") }
                        } else {
                            Text(n == 1 ? "Import 1 Login" : "Import \(n) Logins")
                        }
                    }
                    .tuckPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(committing)
                    .accessibilityIdentifier("import.confirm")
                }
            }
        }
    }

    private func done(_ result: ImportResult, format: ImportFormat) -> some View {
        let added = Int(result.added)
        let present = Int(result.passkeysAlreadyPresent)
        return VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text(added == 1 ? "Added 1 login." : "Added \(added) logins.")
                .tuckType(TuckTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("import.result")
            if present > 0 {
                Text(present == 1
                     ? "1 passkey was already in your vault, so that login came in without it."
                     : "\(present) passkeys were already in your vault, so those logins came in without them.")
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            if format != .tuckArchive && format != .bitwardenJsonProtected {
                Text("That file isn't encrypted. Delete it now that your logins are in Keylet.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("import.deleteReminder")
            }
            Button("Done", action: close)
                .tuckPrimaryButton()
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("import.done")
        }
    }

    @ViewBuilder private var errorText: some View {
        if let message = model.errorMessage {
            Text(message)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckTokens.Colors.warn)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var openingRow: some View {
        HStack(spacing: TuckTokens.Spacing.sm) {
            ProgressView().controlSize(.small)
            Text("Opening…").tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
        }
    }

    // MARK: Actions

    static func summary(logins n: Int, passkeys m: Int) -> String {
        var text = n == 1 ? "1 login" : "\(n) logins"
        if m > 0 { text += m == 1 ? ", including 1 passkey" : ", including \(m) passkeys" }
        return text
    }

    private func choosePressed() {
        #if DEBUG
        if let url = model.debugImportURL { open(url, password: nil); return }
        #endif
        picking = true
    }

    private func openArchive() {
        guard let url = chosenURL, !archivePassword.isEmpty, !opening else { return }
        open(url, password: archivePassword)
    }

    private func open(_ url: URL, password: String?) {
        guard !opening else { return }
        chosenURL = url
        opening = true
        Task {
            let found = await model.readImport(from: url, password: password)
            opening = false
            archivePassword = ""
            preview = found
        }
    }

    private func commit(_ preview: ImportPreview) {
        guard !committing else { return }
        committing = true
        Task {
            if let added = await model.commitImport(preview) {
                committed = true
                result = added
            }
            committing = false
        }
    }

    private func discard() {
        if !committed { model.cancelImport() }
    }
}
