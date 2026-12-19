import SwiftUI
import KeyletKit

/// "Upgrade vault protection" / "Reset vault keys" (ADR 0013 3e): the device list to confirm, with "Needs an
/// update" rows that block it, then the master password and Start. Shared by the Mac and iPhone.
struct VaultProtectionSheet: View {
    let model: AppModel
    let close: () -> Void
    /// "Make a new Recovery Kit" on the done step.
    let makeKit: () -> Void

    @State private var flow: VaultProtectionFlow
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    init(model: AppModel, mode: VaultProtectionMode, close: @escaping () -> Void, makeKit: @escaping () -> Void) {
        self.model = model
        self.close = close
        self.makeKit = makeKit
        _flow = State(initialValue: VaultProtectionFlow(model: model, mode: mode))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(flow.mode.title).keyletType(KeyletTokens.Typography.headline)
                switch flow.stage {
                case .loading:
                    progress("Checking your devices…")
                case .review:
                    review
                case .working:
                    progress(flow.mode == .upgrade ? "Upgrading…" : "Resetting…")
                case .done:
                    Label(flow.doneMessage, systemImage: "checkmark.shield")
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletTokens.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                    if flow.offersNewKit {
                        Text(VaultProtectionText.newKitDetail)
                            .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                            .fixedSize(horizontal: false, vertical: true)
                        AdaptiveButtonRow {
                            Button("Later", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                        } trailing: {
                            Button(VaultProtectionText.newKitTitle, action: makeKit).keyletPrimaryButton()
                                .accessibilityIdentifier("protection.newKit")
                        }
                    } else {
                        Button("Done", action: close).keyletPrimaryButton()
                    }
                case .failed(let message):
                    Text(message)
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletTokens.Colors.danger)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Close", action: close).buttonStyle(KeyletButtonStyle())
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); await flow.load() }
        .onChange(of: model.sessionID) { close() }
        .onDisappear { password = "" }
        .accessibilityIdentifier("protection.sheet")
    }

    private func progress(_ text: String) -> some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            ProgressView().controlSize(.small)
            Text(text).keyletType(KeyletTokens.Typography.body)
        }
    }

    private var review: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(flow.mode == .upgrade ? VaultProtectionText.upgradeDetail : VaultProtectionText.resetDetail)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            if let notice = flow.notice {
                Label(notice, systemImage: "info.circle")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(spacing: 0) {
                ForEach(flow.rows) { row in
                    VaultProtectionRowView(row: row)
                    if row.id != flow.rows.last?.id { Divider() }
                }
            }
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
            .accessibilityIdentifier("protection.devices")
            if let blocked = flow.blockedMessage {
                Label(blocked, systemImage: "exclamationmark.triangle")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("protection.blocked")
                Button("Close", action: close).buttonStyle(KeyletButtonStyle())
            } else {
                Text("Enter your master password to start.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                SecureField("Master password", text: $password)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($passwordFocused)
                    .keyletField(focused: passwordFocused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("Master password")
                    .accessibilityIdentifier("protection.password")
                    .onSubmit(start)
                LockoutAware(model: model) { state in
                    VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                        LockoutNotice(state: state, error: model.errorMessage)
                        AdaptiveButtonRow {
                            Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                        } trailing: {
                            Button(action: start) {
                                if case .waiting(let seconds) = state { Text("Try again in \(seconds) s") } else {
                                    Text(flow.mode == .upgrade ? "Upgrade" : "Reset Keys")
                                }
                            }
                            .keyletPrimaryButton()
                            .disabled(password.isEmpty || model.isWorking || state.isWaiting)
                            .accessibilityIdentifier("protection.start")
                        }
                    }
                }
            }
        }
    }

    private func start() {
        guard !password.isEmpty, flow.canStart, !model.isWorking, model.remainingLockout() == 0 else { return }
        let pw = password
        Task {
            await flow.start(password: pw)
            if flow.stage == .review { passwordFocused = true } else { password = "" }
        }
    }
}

private struct VaultProtectionRowView: View {
    let row: VaultProtectionRow

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: row.note.blocks ? "exclamationmark.triangle" : row.note == .thisDevice ? "checkmark.circle" : "circle.dashed")
                .foregroundStyle(row.note.blocks ? AnyShapeStyle(KeyletTokens.Colors.warn) : AnyShapeStyle(KeyletInk2()))
                .accessibilityHidden(true)
            Text(row.name).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.ink)
                .lineLimit(1)
            Spacer(minLength: KeyletTokens.Spacing.sm)
            Text(row.note.text)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(row.note.blocks ? AnyShapeStyle(KeyletTokens.Colors.warn) : AnyShapeStyle(KeyletInk2()))
                .multilineTextAlignment(.trailing)
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.vertical, KeyletTokens.Spacing.sm)
        .accessibilityElement(children: .combine)
    }
}

/// The vault-protection rows as banner-style cards: icon, title, a line of help and one action. Used by the
/// iPhone Settings and the vault window; the Mac Settings draws the same items as settings rows.
struct VaultProtectionNotices: View {
    let model: AppModel
    let perform: (VaultProtectionItem.Action) -> Void
    /// Only the warnings (the vault window); Settings shows everything.
    var warningsOnly = false

    var body: some View {
        let items = model.protectionItems(names: model.deviceNames)
            .filter { !warningsOnly || $0.warn }
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
                ForEach(items) { item in
                    HStack(alignment: .top, spacing: KeyletTokens.Spacing.sm) {
                        Image(systemName: item.symbol)
                            .keyletType(KeyletTokens.Typography.title)
                            .foregroundStyle(item.warn ? AnyShapeStyle(KeyletTokens.Colors.warn) : AnyShapeStyle(KeyletInk2()))
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title).keyletType(KeyletTokens.Typography.title)
                                .foregroundStyle(KeyletTokens.Colors.ink)
                            if let detail = item.detail {
                                Text(detail).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                            }
                            HStack(spacing: KeyletTokens.Spacing.sm) {
                                if let action = item.action, let title = item.actionTitle {
                                    Button(title) { perform(action) }
                                        .buttonStyle(KeyletButtonStyle())
                                        .accessibilityIdentifier("protection.\(item.id)")
                                }
                                if let secondary = item.secondary, let title = item.secondaryTitle {
                                    Button(title) { perform(secondary) }
                                        .buttonStyle(.borderless)
                                        .accessibilityIdentifier("protection.\(item.id).dismiss")
                                }
                            }
                            .padding(.top, KeyletTokens.Spacing.xs)
                        }
                        .layoutPriority(1)
                        Spacer(minLength: 0)
                    }
                    .padding(KeyletTokens.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
                    .accessibilityElement(children: .contain)
                }
            }
        }
    }
}

#if DEBUG
#Preview("Vault protection notices") {
    let model = PreviewSupport.model()
    let a = Data(repeating: 1, count: 16), b = Data(repeating: 2, count: 16)
    model.debugSetProtection(
        VaultProtection(
            phase: .paused, pending: [.init(deviceID: a, deadline: .now.addingTimeInterval(86_400 * 37))],
            needsNewRecoveryKit: true,
            adminKeyWarning: .init(removedHolders: [b], addedByThem: []), hasAdminKey: true, paused: true),
        chain: [ChainDevice(id: a, name: "iPad"), ChainDevice(id: b, name: "Old Mac", status: .removed)])
    return VaultProtectionNotices(model: model, perform: { _ in })
        .padding()
        .frame(width: 360)
        .background(KeyletTokens.Colors.paper)
}
#endif

/// `VaultProtectionNotices` with the sheets its actions open: the upgrade or reset flow, and the upgraded
/// vault's Recovery Kit (offered again when the upgrade is done).
struct VaultProtectionPanel: View {
    let model: AppModel
    var warningsOnly = false

    @State private var mode: VaultProtectionMode?
    @State private var kit: RecoveryKitRequest?
    @State private var kitAfterFlow = false
    @State private var askingEarlier = false
    @State private var reviewingUnknown = false
    @State private var changingPassword = false

    var body: some View {
        VaultProtectionNotices(model: model, perform: perform, warningsOnly: warningsOnly)
            .sheet(isPresented: $askingEarlier) {
                EarlierPasswordSheet(model: model) { askingEarlier = false }
                    .tint(KeyletTokens.Colors.lining)
                    #if os(iOS)
                    .privacyCover()
                    #else
                    .frame(minWidth: 420, minHeight: 360)
                    #endif
            }
            .sheet(isPresented: $reviewingUnknown) {
                UnknownInviteesSheet(model: model) { reviewingUnknown = false }
                    .tint(KeyletTokens.Colors.lining)
                    #if os(iOS)
                    .privacyCover()
                    #else
                    .frame(minWidth: 420, minHeight: 360)
                    #endif
            }
            #if os(iOS)
            .sheet(isPresented: $changingPassword) {
                ChangePasswordView(model: model) { changingPassword = false }
                    .tint(KeyletTokens.Colors.lining)
                    .privacyCover()
            }
            #endif
            .sheet(item: $mode, onDismiss: {
                if kitAfterFlow { kitAfterFlow = false; kit = .chain }
            }) { m in
                VaultProtectionSheet(model: model, mode: m, close: { mode = nil }) {
                    kitAfterFlow = true
                    mode = nil
                }
                .tint(KeyletTokens.Colors.lining)
                #if os(iOS)
                .privacyCover()
                #else
                .frame(minWidth: 420, minHeight: 360)
                #endif
            }
            .sheet(item: $kit) { request in
                RecoveryKitSheet(model: model, request: request) { kit = nil }
                    .tint(KeyletTokens.Colors.lining)
                    #if os(iOS)
                    .privacyCover()
                    #endif
            }
            .onChange(of: model.sessionID) {
                mode = nil; kit = nil; kitAfterFlow = false; askingEarlier = false; changingPassword = false
                reviewingUnknown = false
            }
    }

    private func perform(_ action: VaultProtectionItem.Action) {
        switch action {
        case .upgrade: mode = .upgrade
        case .reset: mode = .reset
        case .newKit: kit = .chain
        case .dismissRemoved: model.dismissRemovedNotice()
        case .earlierPassword: askingEarlier = true
        case .dismissEarlier: model.dismissEarlierPassword()
        case .changePassword:
            model.dismissPasswordChangeSuggestion()
            #if os(macOS)
            model.changePasswordRequested = true
            #else
            changingPassword = true
            #endif
        case .dismissPasswordChange: model.dismissPasswordChangeSuggestion()
        case .unknownInvitees: reviewingUnknown = true
        }
    }
}

extension AppModel {
    /// A vault-protection warning is up (paused, admin key, a kit to make, …): the vault views show it.
    var hasProtectionWarnings: Bool {
        protectionItems(names: [:]).contains(where: \.warn)
    }

    /// The vault-protection rows for what this session has shown or dismissed.
    func protectionItems(names: [Data: String]) -> [VaultProtectionItem] {
        VaultProtectionItem.make(
            protection, names: names, now: .now, removedDismissed: removedNoticeDismissed,
            earlierDismissed: earlierPasswordDismissed, changeSuggested: passwordChangeSuggested)
    }
}
