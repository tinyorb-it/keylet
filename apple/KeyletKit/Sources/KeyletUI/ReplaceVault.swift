import SwiftUI
import KeyletKit

/// The words for moving this device to another device's vault.
enum ReplaceVaultCopy {
    static let entry = "Use another device's vault"
    static let doneTitle = "This device now uses your other vault"
    static let intro = "This device has its own vault, separate from the one on your other device. Here you can switch it to the other one."
    static let points = [
        "Everything here comes along: logins, passkeys, notes, cards, identities, SSH keys and collections.",
        "Changes travel between your devices only when Sync is set up on both, in Settings.",
        "The Trash and past passwords aren't copied.",
        "From then on, this device opens with the other vault's master password.",
        "This device keeps an encrypted backup file of its old vault.",
    ]
    static let passwordLabel = "This device's master password"

    static let syncOffNote = "Your other device doesn't have them yet: they reach it once Sync is set up on both devices, in Settings."

    static func done(_ result: ImportResult?, file: TransferCounts, syncOn: Bool) -> String {
        guard let result else {
            return "Your items from this device couldn't be added. They are still in the backup file of the old vault, so don't delete Keylet from this device."
        }
        var lines = [TransferSentences.added(result, file: file)] + TransferSentences.addedNotes(result)
        if !syncOn, result.added + result.otherItemsAdded > 0 { lines.append(syncOffNote) }
        return lines.joined(separator: " ")
    }
}

/// Runs `JoinDeviceModel` on a device that already has a vault. Before the pairing it writes an encrypted
/// copy of the vault's items under a random password that lives only here; after the join they go into the
/// vault that was joined.
@MainActor
final class ReplaceVaultHost: JoinerPairingHost {
    private let model: AppModel
    private let archivePassword: String
    private let outcome: ExportOutcome
    private var request: JoinRequest?
    private var newPassword: String?

    private init(model: AppModel, outcome: ExportOutcome, archivePassword: String) {
        self.model = model
        self.outcome = outcome
        self.archivePassword = archivePassword
    }

    /// Checks this vault's master password and sets its items aside. Nil on failure, with `model.errorMessage` set.
    /// `AppModel` deletes the file on lock, at the next launch, or in `discard()`.
    static func prepare(model: AppModel, password: String) async -> ReplaceVaultHost? {
        var random = SystemRandomNumberGenerator()
        let secret = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &random) }).base64EncodedString()
        guard let outcome = await model.export(format: .keyletArchive, masterPassword: password, exportPassword: secret)
        else { return nil }
        return ReplaceVaultHost(model: model, outcome: outcome, archivePassword: secret)
    }

    #if DEBUG
    /// Tests bring their own request, so they need no network.
    func useForTests(_ r: JoinRequest) { request = r }
    #endif

    func discard() { model.finishExport() }

    func startJoinerPairing(code: String) async throws -> any PairingSession {
        let request = try VaultService.makeJoinRequest(pqKeys: model.service.pqKeys)
        self.request = request
        return try await VaultService.startJoinerPairing(code: code, request: request)
    }

    func join(welcome: Data, password: String, export: Data) async throws {
        guard let request else { throw VaultError.pairing("Pairing stopped. Start again with a new code.") }
        let result: ImportResult?
        do {
            result = try await model.service.replaceByJoining(
                request, welcome: welcome, password: password, export: export,
                archive: outcome.fileURL, archivePassword: archivePassword)
        } catch {
            // Still open: nothing was changed, and the person can try again. Otherwise the old vault is back, locked.
            if await !model.service.isUnlocked {
                model.lockAfterFailedReplace((error as? VaultError)?.errorDescription ?? error.localizedDescription)
            }
            throw error
        }
        self.request = nil
        newPassword = password
        let s = outcome.summary
        model.vaultMoveMessage = ReplaceVaultCopy.done(result, file: TransferCounts(
            logins: Int(s.logins), passkeys: Int(s.passkeys), notes: Int(s.notes), cards: Int(s.cards),
            identities: Int(s.identities), sshKeys: Int(s.sshKeys), collections: Int(s.collections)),
            syncOn: model.syncServer != nil)
    }

    func vaultJoined() async {
        guard let password = newPassword else { return }
        newPassword = nil
        await model.reopenAfterReplacing(password: password)
    }
}

#if os(iOS)
/// "Use another device's vault": what happens, this vault's password, then the same steps as a new device.
struct ReplaceVaultSheet: View {
    let model: AppModel
    let close: () -> Void

    @State private var password = ""
    @State private var host: ReplaceVaultHost?
    @State private var flow: JoinDeviceModel?
    @FocusState private var focused: Bool

    private var canContinue: Bool { !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            Group {
                if let flow { JoinDeviceFlowView(model: model, flow: flow, close: close) } else { intro }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .interactiveDismissDisabled(flow != nil || model.isWorking)
        .onAppear { model.clearError() }
        .onDisappear {
            password = ""
            flow?.cancel()
            // Once the join has begun it still needs the file; it is deleted when the vault locks.
            if flow?.step != .joining { host?.discard() }
        }
    }

    private var intro: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(ReplaceVaultCopy.entry)
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("replaceVault.title")
            Text(ReplaceVaultCopy.intro)
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(ReplaceVaultCopy.points, id: \.self) { point in
                Text("• " + point)
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            SecureField(ReplaceVaultCopy.passwordLabel, text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused)
                .keyletField(focused: focused)
                .disabled(model.isWorking)
                .accessibilityLabel(ReplaceVaultCopy.passwordLabel)
                .accessibilityIdentifier("replaceVault.password")
                .onSubmit(proceed)
            LockoutAware(model: model) { state in LockoutNotice(state: state, error: model.errorMessage) }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Continue", action: proceed)
                    .keyletPrimaryButton()
                    .disabled(!canContinue)
                    .accessibilityIdentifier("replaceVault.continue")
            }
        }
    }

    private func proceed() {
        guard canContinue else { return }
        let typed = password
        Task {
            guard let ready = await ReplaceVaultHost.prepare(model: model, password: typed) else { return }
            password = ""
            host = ready
            flow = JoinDeviceModel(host: ready)
        }
    }
}
#endif
