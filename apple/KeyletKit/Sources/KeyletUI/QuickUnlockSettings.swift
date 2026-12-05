#if os(macOS)
import ServiceManagement
import SwiftUI
import KeyletKit

/// Settings > Unlock (macOS): Touch ID, PIN, "unlock when I unlock my Mac" and open at login (ADR 0005).
struct QuickUnlockSection: View {
    let model: AppModel

    enum Request: Identifiable {
        case touchID, pin, macLogin
        var id: Int { hashValue }
    }

    @State private var request: Request?
    @State private var loginStatus = SMAppService.mainApp.status
    @State private var loginError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Unlock").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            if model.quickUnlockNeedsReenable {
                Text("Your password changed, so quick unlock was turned off. Turn quick unlock back on below.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("settings.quickUnlock.reenable")
            }
            if QuickUnlockStore.isTouchIDAvailable {
                Toggle("Touch ID", isOn: binding(.touchID, .touchID))
                    .accessibilityIdentifier("settings.touchID")
            }
            HStack {
                Text(model.quickUnlock.contains(.pin) ? "PIN is on" : "PIN")
                Spacer()
                Button(model.quickUnlock.contains(.pin) ? "Change PIN…" : "Set PIN…") { request = .pin }
                    .buttonStyle(KeyletButtonStyle())
                    .accessibilityIdentifier("settings.pin.set")
                if model.quickUnlock.contains(.pin) {
                    Button("Remove") { model.disableQuickUnlock(.pin) }
                        .buttonStyle(KeyletButtonStyle())
                        .accessibilityIdentifier("settings.pin.remove")
                }
            }
            Toggle("Unlock when I unlock my Mac", isOn: binding(.macLogin, .macLogin))
                .accessibilityIdentifier("settings.macLogin")
            Toggle("Open Keylet at login", isOn: loginBinding)
                .accessibilityIdentifier("settings.openAtLogin")
            if let loginError {
                Text(loginError).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if loginStatus == .requiresApproval {
                Text("Approve Keylet in System Settings › General › Login Items.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                    .buttonStyle(KeyletButtonStyle())
            }
            Text("Keylet still asks for your master password every 14 days and to change security settings.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .accessibilityElement(children: .contain)
        .task { await model.refreshQuickUnlock(); loginStatus = SMAppService.mainApp.status }
        .sheet(item: $request) { r in
            QuickUnlockSheet(model: model, kind: r) { request = nil }
                .tint(KeyletTokens.Colors.lining)
        }
        .onChange(of: model.sessionID) { request = nil }
    }

    private func binding(_ method: QuickUnlockMethod, _ kind: Request) -> Binding<Bool> {
        Binding(
            get: { model.quickUnlock.contains(method) },
            set: { on in
                if on { request = kind } else { model.disableQuickUnlock(method) }
            })
    }

    private var loginBinding: Binding<Bool> {
        Binding(
            get: { loginStatus == .enabled || loginStatus == .requiresApproval },
            set: { on in
                loginError = nil
                do {
                    if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                } catch {
                    loginError = on ? "Couldn't turn on Open at login." : "Couldn't turn off Open at login."
                }
                loginStatus = SMAppService.mainApp.status
            })
    }
}

/// Asks for the master password (and, for a PIN, the PIN twice) before a method is turned on.
private struct QuickUnlockSheet: View {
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
