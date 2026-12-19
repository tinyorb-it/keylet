#if os(macOS)
import SwiftUI
import KeyletKit

/// Quick unlock (macOS): Touch ID, PIN and "unlock when I unlock my Mac" (ADR 0005). The rows live in Settings
/// (`MacSettings.swift`); this is the sheet that asks for the master password before a method is turned on.
enum QuickUnlockSection {
    enum Request: Identifiable {
        case touchID, pin, macLogin
        var id: Int { hashValue }
    }
}

/// Asks for the master password (and, for a PIN, the PIN twice) before a method is turned on.
struct QuickUnlockSheet: View {
    let model: AppModel
    let kind: QuickUnlockSection.Request
    let close: () -> Void

    @State private var password = ""
    @State private var pin = ""
    @State private var confirmation = ""
    @FocusState private var focused: Bool

    private var isPIN: Bool { kind == .pin }
    private var pinOK: Bool { !isPIN || (QuickUnlockPIN.isValid(pin) && pin == confirmation) }
    private var canSubmit: Bool { !password.isEmpty && pinOK && !model.isWorking }

    private var title: String {
        switch kind {
        case .touchID: "Turn on Touch ID"
        case .pin: model.quickUnlock.contains(.pin) ? "Change PIN" : "Set a PIN"
        case .macLogin: "Unlock when I unlock my Mac"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(title).keyletType(KeyletTokens.Typography.headline).accessibilityAddTraits(.isHeader)
            if kind == .macLogin {
                Text("Anyone who can use your Mac account can open Keylet without a password or PIN. Use this only on a Mac that's yours alone.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            secure("Master password", $password, id: "quickUnlock.password")
                .focused($focused)
            if isPIN {
                secure("PIN (4–8 digits)", $pin, id: "quickUnlock.pin")
                secure("Confirm PIN", $confirmation, id: "quickUnlock.pinConfirm")
                if !pin.isEmpty && !QuickUnlockPIN.isValid(pin) {
                    warn("A PIN is 4 to 8 digits.")
                } else if !confirmation.isEmpty && pin != confirmation {
                    warn("The two PINs don't match.")
                }
            }
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }
            LockoutAware(model: model) { state in
                AdaptiveButtonRow {
                    Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                } trailing: {
                    Button(action: submit) {
                        if model.isWorking {
                            HStack(spacing: KeyletTokens.Spacing.sm) {
                                ProgressView().controlSize(.small)
                                Text("Checking…")
                            }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text("Turn On")
                        }
                    }
                    .keyletPrimaryButton()
                    .disabled(!canSubmit || state.isWaiting)
                    .accessibilityIdentifier("quickUnlock.submit")
                }
            }
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(width: 380)
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); focused = true }
        .onDisappear { password = ""; pin = ""; confirmation = "" }
    }

    private func secure(_ title: String, _ text: Binding<String>, id: String) -> some View {
        SecureField(title, text: text)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .keyletField(focused: false)
            .disabled(model.isWorking)
            .accessibilityLabel(title)
            .accessibilityIdentifier(id)
            .onSubmit { if canSubmit { submit() } }
    }

    private func warn(_ text: String) -> some View {
        Text(text).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (pw, p) = (password, pin)
        let method: QuickUnlockMethod = switch kind {
        case .touchID: .touchID
        case .pin: .pin
        case .macLogin: .macLogin
        }
        Task {
            if await model.enableQuickUnlock(method, password: pw, pin: isPIN ? p : nil) { close() }
        }
    }
}
#endif
