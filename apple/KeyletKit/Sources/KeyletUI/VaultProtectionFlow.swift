import Foundation
import Observation
import KeyletKit

/// Which of the two vault-protection flows a sheet runs.
public enum VaultProtectionMode: String, Identifiable, Hashable, Sendable {
    /// "Upgrade vault protection" (ADR 0013 CU1).
    case upgrade
    /// "Reset vault keys": the same flow on a vault that is already upgraded.
    case reset
    public var id: String { rawValue }

    var title: String { self == .upgrade ? VaultProtectionText.upgradeTitle : VaultProtectionText.resetTitle }
}

/// One row of the device list the owner confirms.
struct VaultProtectionRow: Equatable, Identifiable {
    enum Note: Equatable {
        /// This device: on the new keys at once.
        case thisDevice
        /// Joins when it next unlocks with the master password.
        case joins
        /// Left out; pair it again afterwards.
        case mustRepair
        /// Runs an older Keylet; blocks the upgrade.
        case needsUpdate

        var text: String {
            switch self {
            case .thisDevice: "This device"
            case .joins: "Joins at its next unlock"
            case .mustRepair: "Pair it again afterwards"
            case .needsUpdate: VaultProtectionText.needsUpdate
            }
        }

        var blocks: Bool { self == .needsUpdate }
    }

    let id: Data
    let name: String
    let note: Note
}

/// The steps of "Upgrade vault protection" and "Reset vault keys", kept out of the views so they can be
/// tested: the preview → the device list to confirm (with "Needs an update" rows that block it) → the master
/// password → start → done.
@MainActor @Observable
final class VaultProtectionFlow {
    enum Stage: Equatable {
        case loading
        case review
        case working
        case done
        case failed(String)
    }

    let mode: VaultProtectionMode
    private(set) var stage: Stage = .loading
    private(set) var rows: [VaultProtectionRow] = []
    /// Why it can't start now; nil when it can.
    private(set) var blockedMessage: String?
    /// A one-off note above the list, such as "The device list changed".
    private(set) var notice: String?
    @ObservationIgnored private let model: AppModel
    @ObservationIgnored private var invitees: [Data] = []

    init(model: AppModel, mode: VaultProtectionMode) {
        self.model = model
        self.mode = mode
    }

    var canStart: Bool { stage == .review && blockedMessage == nil }

    var doneMessage: String { mode == .upgrade ? VaultProtectionText.upgradedDone : VaultProtectionText.resetDone }

    /// The upgraded vault has no kit of its own yet: offer one on the done step.
    var offersNewKit: Bool { model.protection?.needsNewRecoveryKit == true }

    /// Reads the preview. Safe to call again (after a refused start).
    func load() async {
        if stage != .review { stage = .loading }
        guard let preview = await model.protectionPreview(reset: mode == .reset) else {
            stage = .failed(model.errorMessage ?? "Something went wrong. Please try again.")
            return
        }
        apply(preview)
    }

    func apply(_ preview: VaultProtectionPreview) {
        invitees = preview.invitees
        rows = Self.rows(preview, thisDevice: model.thisDeviceID, names: model.deviceNames)
        blockedMessage = preview.blocked.map(VaultProtectionText.blocked)
        stage = .review
    }

    /// The list to confirm: this device, then the devices that need an update (so the blocking rows are seen),
    /// those that join and those to pair again. Each device once.
    static func rows(_ p: VaultProtectionPreview, thisDevice: Data?, names: [Data: String]) -> [VaultProtectionRow] {
        var out: [VaultProtectionRow] = []
        var seen = Set<Data>()
        func add(_ ids: [Data], _ note: VaultProtectionRow.Note) {
            for id in ids where seen.insert(id).inserted {
                out.append(VaultProtectionRow(id: id, name: VaultProtectionText.name(id, in: names), note: note))
            }
        }
        if let thisDevice { add([thisDevice], .thisDevice) }
        add(p.needsUpdate, .needsUpdate)
        add(p.invitees, .joins)
        add(p.mustRepair, .mustRepair)
        return out
    }

    /// Starts it with the master password. A refusal (the list changed) reloads the list with a note; a wrong
    /// password leaves the list up with the model's message.
    func start(password: String) async {
        guard canStart, !password.isEmpty else { return }
        stage = .working
        notice = nil
        let error = await model.startProtection(reset: mode == .reset, password: password, confirmed: invitees)
        switch error {
        case nil:
            stage = .done
        case .refused(let message):
            notice = message
            stage = .review
            await load()
        default:
            stage = .review
        }
    }
}

/// The vault-protection rows Settings shows (ADR 0013 3e): the O9 and O8 banners, "Make a new Recovery Kit",
/// "removed automatically", the 90-day countdown and the actions. Pure, so the mapping can be tested.
struct VaultProtectionItem: Equatable, Identifiable {
    enum Action: Equatable {
        case upgrade, reset, newKit, dismissRemoved
        /// ADR 0013 3g (O1): the previous-password prompt, and putting it off.
        case earlierPassword, dismissEarlier
        /// ADR 0013 3g (O3): change the master password after a removal, and dismissing that.
        case changePassword, dismissPasswordChange
        /// ADR 0013 F6: "Unknown device in this upgrade" (Continue or Don't join).
        case unknownInvitees
    }

    let id: String
    let symbol: String
    let title: String
    let detail: String?
    let warn: Bool
    let action: Action?
    /// A second, quieter button ("Not now").
    var secondary: Action? = nil

    var secondaryTitle: String? {
        switch secondary {
        case .dismissEarlier, .dismissPasswordChange: VaultProtectionText.notNow
        default: nil
        }
    }

    var actionTitle: String? {
        switch action {
        case .upgrade: "Upgrade…"
        case .reset: "Reset…"
        case .newKit: "Make Kit…"
        case .dismissRemoved: "OK"
        case .earlierPassword: VaultProtectionText.earlierAction
        case .changePassword: VaultProtectionText.changeAfterRemoveAction
        case .dismissEarlier, .dismissPasswordChange: VaultProtectionText.notNow
        case .unknownInvitees: VaultProtectionText.unknownAction
        case nil: nil
        }
    }

    static func make(
        _ p: VaultProtection?, names: [Data: String], now: Date, removedDismissed: Bool,
        earlierDismissed: Bool = false, changeSuggested: Bool = false
    ) -> [VaultProtectionItem] {
        guard let p else { return [] }
        var out: [VaultProtectionItem] = []
        func item(_ id: String, _ symbol: String, _ title: String, _ detail: String?, warn: Bool = false,
                  _ action: Action? = nil, secondary: Action? = nil) {
            out.append(VaultProtectionItem(
                id: id, symbol: symbol, title: title, detail: detail, warn: warn, action: action, secondary: secondary))
        }
        switch p.phase {
        case .notStarted:
            if p.upgradeAvailable || !p.needsUpdate.isEmpty {
                item("upgrade", "lock.shield", VaultProtectionText.upgradeTitle, VaultProtectionText.upgradeDetail, .upgrade)
            }
        case .joinPending:
            item("join", "hourglass", "Finish the upgrade",
                 "Lock Keylet, then unlock it with your master password to join the upgraded vault.", warn: true)
        case .upgraded:
            item("on", "checkmark.shield", "Post-quantum protection on", nil)
        case .paused:
            item("paused", "exclamationmark.shield", VaultProtectionText.pausedTitle, VaultProtectionText.pausedDetail,
                 warn: true, p.hasAdminKey ? .reset : nil)
        case .removed:
            item("removed", "xmark.shield", "Removed from the upgraded vault",
                 "Another device removed this one. Pair it again to keep using this vault.", warn: true)
        case .unreadable:
            item("unreadable", "exclamationmark.shield", "Upgrade off on this device",
                 "Its upgrade data can't be read. Your items are safe.", warn: true)
        }
        if p.unknownInvitees != nil {
            item("unknown-invitees", "questionmark.circle", VaultProtectionText.unknownTitle,
                 VaultProtectionText.unknownDetail, warn: true, .unknownInvitees)
        }
        if !p.earlierPasswordInvites.isEmpty && !earlierDismissed {
            item("earlier-password", "key.horizontal", VaultProtectionText.earlierTitle,
                 VaultProtectionText.earlierDetail, warn: true, .earlierPassword, secondary: .dismissEarlier)
        }
        if let w = p.adminKeyWarning {
            item("admin-key", "exclamationmark.triangle", VaultProtectionText.adminKeyTitle(w, names: names),
                 VaultProtectionText.adminKeyDetail(w, names: names), warn: true, p.hasAdminKey ? .reset : nil)
        }
        if p.needsNewRecoveryKit && p.isUpgraded {
            item("new-kit", "lifepreserver", VaultProtectionText.newKitTitle, VaultProtectionText.newKitDetail,
                 warn: true, .newKit)
        }
        if !p.expiredRemoved.isEmpty && !removedDismissed {
            item("removed-auto", "minus.circle", "Removed automatically",
                 VaultProtectionText.removedAutomatically(p.expiredRemoved, names: names), .dismissRemoved)
        }
        if changeSuggested {
            item("change-password", "key", VaultProtectionText.changeAfterRemoveTitle,
                 VaultProtectionText.changeAfterRemoveDetail, warn: true, .changePassword,
                 secondary: .dismissPasswordChange)
        }
        for pending in p.pending.sorted(by: { $0.deadline < $1.deadline }) {
            item("pending-" + pending.deviceID.map { String(format: "%02x", $0) }.joined(), "clock",
                 VaultProtectionText.name(pending.deviceID, in: names),
                 VaultProtectionText.countdown(until: pending.deadline, now: now))
        }
        if p.phase == .upgraded && p.hasAdminKey && p.adminKeyWarning == nil {
            item("reset", "arrow.triangle.2.circlepath", VaultProtectionText.resetTitle, VaultProtectionText.resetDetail,
                 .reset)
        }
        return out
    }
}
