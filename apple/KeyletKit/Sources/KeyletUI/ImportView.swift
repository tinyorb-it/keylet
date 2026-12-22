import SwiftUI
import KeyletKit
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
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text("Import").keyletType(KeyletTokens.Typography.headline)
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
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError() }
        .fileImporter(isPresented: $picking, allowedContentTypes: Self.pickerTypes, allowsMultipleSelection: false) { picked in
            if case .success(let urls) = picked, let url = urls.first { open(url, password: nil) }
        }
        .onChange(of: model.sessionID) { discard(); close() }
        .onDisappear { discard(); archivePassword = "" }
    }

    // MARK: Steps

    private var choose: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Choose a file exported from Bitwarden, Chrome, Edge, Brave, Firefox, Apple Passwords or Keylet. Keylet reads it on this device and doesn't keep a copy.")
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            errorText
            if opening { openingRow }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Choose a File…", action: choosePressed)
                    .keyletPrimaryButton()
                    .disabled(opening)
                    .accessibilityIdentifier("import.choose")
            }
        }
    }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("This file is encrypted. Enter the password it was exported with.")
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Export password", text: $archivePassword)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($passwordFocused)
                .keyletField(focused: passwordFocused)
                .disabled(opening)
                .accessibilityLabel("Export password")
                .accessibilityIdentifier("import.archivePassword")
                .onSubmit(openArchive)
            errorText
            if opening { openingRow }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Open", action: openArchive)
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(archivePassword.isEmpty || opening)
                    .accessibilityIdentifier("import.open")
            }
        }
        .task { passwordFocused = true }
    }

    @ViewBuilder private func review(_ preview: ImportPreview) -> some View {
        let counts = preview.counts
        let n = counts.items
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Ready to import").keyletType(KeyletTokens.Typography.headline)
            Text(preview.format.displayName)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            Text("Found \(counts.sentence).")
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("import.summary")
            ForEach(Array(ImportSkipNotes.lines(preview.skipped).enumerated()), id: \.offset) { _, line in
                Text(line).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            errorText
            if n == 0 {
                Text("There is nothing in this file that Keylet can import.")
                    .keyletType(KeyletTokens.Typography.body)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Close", action: close).keyletPrimaryButton()
            } else {
                AdaptiveButtonRow {
                    Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                } trailing: {
                    Button { commit(preview) } label: {
                        if committing {
                            HStack(spacing: KeyletTokens.Spacing.sm) { ProgressView().controlSize(.small); Text("Importing…") }
                        } else {
                            Text(Self.importTitle(counts))
                        }
                    }
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(committing)
                    .accessibilityIdentifier("import.confirm")
                }
            }
        }
    }

    private func done(_ result: ImportResult, format: ImportFormat) -> some View {
        let present = Int(result.passkeysAlreadyPresent)
        return VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(TransferSentences.added(result, file: fileCounts))
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("import.result")
            ForEach(Array(TransferSentences.addedNotes(result).enumerated()), id: \.offset) { _, line in
                Text(line).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            if present > 0 {
                Text(present == 1
                     ? "1 passkey was already in your vault, so that login came in without it."
                     : "\(present) passkeys were already in your vault, so those logins came in without them.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            if format != .keyletArchive && format != .bitwardenJsonProtected {
                Text("That file isn't encrypted. Delete it now that your items are in Keylet.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("import.deleteReminder")
            }
            Button("Done", action: close)
                .keyletPrimaryButton()
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("import.done")
        }
    }

    @ViewBuilder private var errorText: some View {
        if let message = model.errorMessage {
            Text(message)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var openingRow: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            ProgressView().controlSize(.small)
            Text("Opening…").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
        }
    }

    // MARK: Actions

    /// "Import 1 Login", "Import 12 Logins", "Import 15 Items" (a file with more than logins in it).
    static func importTitle(_ counts: TransferCounts) -> String {
        let n = counts.items
        if counts.otherItems > 0 { return n == 1 ? "Import 1 Item" : "Import \(n) Items" }
        return n == 1 ? "Import 1 Login" : "Import \(n) Logins"
    }

    private var fileCounts: TransferCounts { preview?.counts ?? TransferCounts() }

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
