import SwiftUI
import KeyletKit

// The master-password check for deleting for good (ADR 0010 C and D): one sheet for "Delete existing history…" and
// "Remove this and older values". It says what goes and what stays, asks for the
// master password and nothing else, and uses the same back-off as unlocking. Mirrors RemoveDeviceSheet.

/// What the sheet is confirming. Identifiable so a sheet can present it with `.sheet(item:)`.
struct PasswordConfirmRequest: Identifiable {
    enum Kind {
        /// Every replaced value of every login.
        case all
        /// One value and all older values of its field.
        case valueAndOlder(itemID: String, entry: HistoryValue, fieldTitle: String)
    }
    let id = UUID()
    let kind: Kind

    var title: String {
        switch kind {
        case .all: "Delete existing history?"
        case .valueAndOlder(_, _, let field): "Remove this \(field.lowercased()) and older ones?"
        }
    }
    var body: String {
        switch kind {
        case .all: AccountHistory.deleteAllBody
        case .valueAndOlder: AccountHistory.removeValueBody
        }
    }
    var confirmTitle: String {
        switch kind {
        case .all: "Delete History"
        case .valueAndOlder: "Remove"
        }
    }
}

struct PasswordConfirmSheet: View {
    let model: AppModel
    let request: PasswordConfirmRequest
    let cancel: () -> Void
    let done: () -> Void

    @State private var password = ""
    @FocusState private var focused: Bool

    private var canSubmit: Bool { !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(request.title)
                    .keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                Text(request.body)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("passwordConfirm.body")

                SecureField("Master password", text: $password)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($focused)
                    .keyletField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("Master password")
                    .accessibilityIdentifier("passwordConfirm.password")
                    .onSubmit { if canSubmit { submit() } }
                LockoutAware(model: model) { state in
                    LockoutNotice(state: state, error: model.errorMessage)
                }

                LockoutAware(model: model) { state in
                    AdaptiveButtonRow {
                        Button("Cancel", action: cancel).buttonStyle(KeyletButtonStyle()).fixedSize()
                    } trailing: {
                        Button(role: .destructive, action: submit) {
                            if model.isWorking {
                                HStack(spacing: KeyletTokens.Spacing.sm) {
                                    ProgressView().controlSize(.small)
                                    Text("Deleting…")
                                }
                            } else if case .waiting(let seconds) = state {
                                Text("Try again in \(seconds) s")
                            } else {
                                Text(request.confirmTitle)
                            }
                        }
                        .keyletPrimaryButton()
                        .disabled(!canSubmit || state.isWaiting)
                        .accessibilityIdentifier("passwordConfirm.submit")
                    }
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            #if os(macOS)
            .frame(minWidth: 420, idealWidth: 460)
            #endif
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .task { model.clearError(); focused = true }
        .adminSheet(model)
        .onChange(of: model.sessionID) { password = ""; cancel() }
        .onDisappear { password = "" }
        #if os(iOS)
        .background(KeyletTokens.Colors.paper)
        .presentationDetents([.medium, .large])
        #endif
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let pw = password
        Task {
            let ok: Bool
            switch request.kind {
            case .all:
                ok = await model.deleteAccountHistory(password: pw)
            case .valueAndOlder(let itemID, let entry, _):
                ok = await model.removeHistoryValueAndOlder(itemID: itemID, entry: entry, password: pw)
            }
            if ok {
                password = ""
                done()
            } else {
                focused = true
            }
        }
    }
}
