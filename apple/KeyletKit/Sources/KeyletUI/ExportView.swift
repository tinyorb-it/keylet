import SwiftUI
import KeyletKit
import UniformTypeIdentifiers

/// Settings > Import & Export > Export. Picks a format, re-checks the master password, writes the
/// file to a private temp folder, then hands it to the system file mover so the person chooses where it goes.
struct ExportView: View {
    let model: AppModel
    let close: () -> Void

    @State private var format: ExportFormat = .keyletArchive
    @State private var master = ""
    @State private var exportPassword = ""
    @State private var confirmation = ""
    @State private var outcome: ExportOutcome?
    @State private var moving = false
    @State private var finished = false
    @State private var notice: String?
    @FocusState private var focused: Field?
    private enum Field { case master, export, confirm }

    private var check: MasterPasswordCheck { MasterPasswordCheck(password: exportPassword, confirmation: confirmation) }
    private var sameAsMaster: Bool { !exportPassword.isEmpty && exportPassword == master }
    private var canSubmit: Bool {
        guard !master.isEmpty, !model.isWorking, model.phase == .unlocked else { return false }
        if format == .keyletArchive { return check.isAcceptable && !sameAsMaster }
        return true
    }

    private var strengthLabel: String {
        switch check.score {
        case 0, 1: "Weak"
        case 2: "Fair"
        case 3: "Good"
        default: "Excellent"
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text("Export").keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                if finished, let outcome {
                    done(outcome)
                } else {
                    form
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError() }
        .fileMover(isPresented: $moving, file: outcome?.isTemporary == true ? outcome?.fileURL : nil) { moved in
            model.finishExport()
            if case .success = moved {
                finished = true
            } else {
                outcome = nil
                notice = "Export cancelled. Nothing was saved."
            }
        }
        .onChange(of: model.sessionID) { clearAll(); close() }
        .onDisappear { clearAll(); model.finishExport() }
    }

    // MARK: Form

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            formatRow(.keyletArchive, title: "Encrypted (.keylet)",
                      detail: "Protected by an export password. Only Keylet can open it.", id: "export.format.keylet")
            formatRow(.bitwardenJson, title: "Bitwarden (.json)",
                      detail: "Not encrypted. Includes your passkeys. Opens in Bitwarden and most password managers.",
                      id: "export.format.json")
            formatRow(.csv, title: "CSV (.csv)",
                      detail: "Not encrypted. Passkeys are left out. Opens in spreadsheets and most password managers.",
                      id: "export.format.csv")

            if format == .keyletArchive {
                field("Export password", text: $exportPassword, field: .export, id: "export.password")
                if !exportPassword.isEmpty {
                    StrengthMeter(level: Int(check.score), label: strengthLabel)
                    if let message = check.blockingMessage(confirming: false) { warn(message) }
                }
                field("Confirm export password", text: $confirmation, field: .confirm, id: "export.confirmPassword")
                if check.showsMismatch { warn("The two passwords don't match.") }
                if sameAsMaster { warn("Use a different password from your master password.") }
                Text("You'll need this password to open the file. Use a different one from your master password.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Label {
                    Text(format == .csv
                         ? "This file won't be encrypted. Anyone who gets it can read every password. Keep it somewhere safe and delete it when you're done."
                         : "This file won't be encrypted. Anyone who gets it can read every password and use your passkeys. Keep it somewhere safe and delete it when you're done.")
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "exclamationmark.triangle")
                }
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .accessibilityIdentifier("export.warning")
            }

            field("Master password", text: $master, field: .master, id: "export.masterPassword")
            Text("Enter your master password to export.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }
            if let notice {
                Text(notice).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }

            LockoutAware(model: model) { state in
                AdaptiveButtonRow {
                    Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                } trailing: {
                    Button(action: submit) {
                        if model.isWorking {
                            HStack(spacing: KeyletTokens.Spacing.sm) { ProgressView().controlSize(.small); Text("Exporting…") }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text("Export…")
                        }
                    }
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit || state.isWaiting)
                    .accessibilityIdentifier("export.confirm")
                }
            }
        }
    }

    private func formatRow(_ value: ExportFormat, title: String, detail: String, id: String) -> some View {
        let selected = format == value
        return Button {
            format = value
            exportPassword = ""
            confirmation = ""
            notice = nil
        } label: {
            HStack(alignment: .top, spacing: KeyletTokens.Spacing.md) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(selected ? AnyShapeStyle(KeyletTokens.Colors.lining) : AnyShapeStyle(KeyletInk2()))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).keyletType(KeyletTokens.Typography.title)
                    Text(detail).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(KeyletTokens.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(model.isWorking)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier(id)
    }

    private func done(_ outcome: ExportOutcome) -> some View {
        let s = outcome.summary
        let logins = Int(s.logins), passkeys = Int(s.passkeys), left = Int(s.passkeysLeftOut)
        var line = logins == 1 ? "Exported 1 login" : "Exported \(logins) logins"
        if passkeys > 0 { line += passkeys == 1 ? " and 1 passkey" : " and \(passkeys) passkeys" }
        line += "."
        return VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(line)
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("export.result")
            if format == .csv && left > 0 {
                Text(left == 1
                     ? "1 passkey was left out because CSV can't hold them."
                     : "\(left) passkeys were left out because CSV can't hold them.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            if format.isEncrypted {
                Text("Keep the export password safe. Without it, this file can't be opened.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Delete this file when you're done with it. It isn't encrypted, and Keylet can't delete it for you.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("export.deleteReminder")
            }
            Button("Done", action: close)
                .keyletPrimaryButton()
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("export.done")
        }
    }

    // MARK: Pieces

    private func warn(_ text: String) -> some View {
        Text(text)
            .keyletType(KeyletTokens.Typography.body)
            .foregroundStyle(KeyletTokens.Colors.warn)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func field(_ title: String, text: Binding<String>, field: Field, id: String) -> some View {
        SecureField(title, text: text)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .focused($focused, equals: field)
            .keyletField(focused: focused == field)
            .disabled(model.isWorking)
            .accessibilityLabel(title)
            .accessibilityIdentifier(id)
            .onSubmit {
                switch field {
                case .export: focused = .confirm
                case .confirm: focused = .master
                case .master: if canSubmit { submit() }
                }
            }
    }

    // MARK: Actions

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (m, p, f) = (master, exportPassword, format)
        notice = nil
        Task {
            #if DEBUG
            let destination = model.debugExportURL
            #else
            let destination: URL? = nil
            #endif
            let made = await model.export(
                format: f, masterPassword: m, exportPassword: f == .keyletArchive ? p : nil, to: destination)
            master = ""
            guard let made else { focused = .master; return }
            clearAll()
            outcome = made
            if made.isTemporary { moving = true } else { finished = true }
        }
    }

    private func clearAll() {
        master = ""
        exportPassword = ""
        confirmation = ""
    }
}
