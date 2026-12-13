import Foundation

// ADR 0013 clean cutover (step 3e): what the app shows about "Upgrade vault protection", as plain
// values built from the core's records, plus the sentences for people. No secrets.

private func date(_ ms: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(ms) / 1000) }

/// Where this device is in the move to post-quantum protection.
public struct VaultProtection: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
        case notStarted, joinPending, upgraded, paused, removed, unreadable
    }

    /// A device that has 90 days to join the upgrade.
    public struct Pending: Equatable, Sendable {
        public let deviceID: Data
        /// After this, the next master-password unlock on any device removes it.
        public let deadline: Date
        public init(deviceID: Data, deadline: Date) {
            self.deviceID = deviceID
            self.deadline = deadline
        }
    }

    /// A device added on the chain by a removed device that still holds the admin key.
    public struct AddedDevice: Equatable, Sendable {
        public let deviceID: Data
        public let sponsor: Data
        public let at: Date
        public let name: String?
        public init(deviceID: Data, sponsor: Data, at: Date, name: String?) {
            self.deviceID = deviceID
            self.sponsor = sponsor
            self.at = at
            self.name = name
        }
    }

    /// O8: removed devices still hold the admin key.
    public struct AdminKeyWarning: Equatable, Sendable {
        public let removedHolders: [Data]
        public let addedByThem: [AddedDevice]
        public init(removedHolders: [Data], addedByThem: [AddedDevice]) {
            self.removedHolders = removedHolders
            self.addedByThem = addedByThem
        }
    }

    /// ADR 0013 F6: a device the upgrade invites that this device doesn't know.
    public struct UnknownInvitee: Equatable, Sendable {
        public let deviceID: Data
        public let name: String?
        /// The device that added or invited it.
        public let addedBy: Data
        public let addedByName: String?
        public init(deviceID: Data, name: String?, addedBy: Data, addedByName: String?) {
            self.deviceID = deviceID
            self.name = name
            self.addedBy = addedBy
            self.addedByName = addedByName
        }
    }

    /// ADR 0013 F6: "Unknown device in this upgrade": the upgrade (chain) this device would join and the devices
    /// it invites that this device doesn't know.
    public struct UnknownInvitees: Equatable, Sendable {
        public let chainID: Data
        public let devices: [UnknownInvitee]
        /// ADR 0013 F6b: "Remove this device" is offered for each device (asks for the master password).
        public let canRemove: Bool
        public init(chainID: Data, devices: [UnknownInvitee], canRemove: Bool = false) {
            self.chainID = chainID
            self.devices = devices
            self.canRemove = canRemove
        }
    }

    public var phase: Phase
    public var upgradeAvailable: Bool
    public var needsUpdate: [Data]
    public var pending: [Pending]
    public var dueForRemoval: [Data]
    /// Removed at this device's last password unlock; tell the owner once.
    public var expiredRemoved: [Data]
    public var needsNewRecoveryKit: Bool
    public var adminKeyWarning: AdminKeyWarning?
    public var hasAdminKey: Bool
    /// O9.
    public var paused: Bool
    public var hasDeviceKeys: Bool
    /// ADR 0013 3g (O1): upgrade invites (chain ids) the current master password didn't open: ask once for the
    /// master password used before.
    public var earlierPasswordInvites: [Data]
    /// ADR 0013 F6: answer with "Continue" or "Don't join" before this device joins.
    public var unknownInvitees: UnknownInvitees?

    public init(
        phase: Phase = .notStarted, upgradeAvailable: Bool = false, needsUpdate: [Data] = [],
        pending: [Pending] = [], dueForRemoval: [Data] = [], expiredRemoved: [Data] = [],
        needsNewRecoveryKit: Bool = false, adminKeyWarning: AdminKeyWarning? = nil,
        hasAdminKey: Bool = false, paused: Bool = false, hasDeviceKeys: Bool = true,
        earlierPasswordInvites: [Data] = [], unknownInvitees: UnknownInvitees? = nil
    ) {
        self.phase = phase
        self.upgradeAvailable = upgradeAvailable
        self.needsUpdate = needsUpdate
        self.pending = pending
        self.dueForRemoval = dueForRemoval
        self.expiredRemoved = expiredRemoved
        self.needsNewRecoveryKit = needsNewRecoveryKit
        self.adminKeyWarning = adminKeyWarning
        self.hasAdminKey = hasAdminKey
        self.paused = paused
        self.hasDeviceKeys = hasDeviceKeys
        self.earlierPasswordInvites = earlierPasswordInvites
        self.unknownInvitees = unknownInvitees
    }

    init(_ r: CutoverStatusRecord) {
        let phase: Phase =
            switch r.phase {
            case .notStarted: .notStarted
            case .joinPending: .joinPending
            case .upgraded: .upgraded
            case .paused: .paused
            case .removed: .removed
            case .unreadable: .unreadable
            }
        self.init(
            phase: phase, upgradeAvailable: r.upgradeAvailable, needsUpdate: r.needsUpdate,
            pending: r.pending.map { Pending(deviceID: $0.deviceId, deadline: date($0.deadlineMs)) },
            dueForRemoval: r.dueForRemoval, expiredRemoved: r.expiredRemoved,
            needsNewRecoveryKit: r.needsNewRecoveryKit,
            adminKeyWarning: r.adminKeyWarning.map { w in
                AdminKeyWarning(
                    removedHolders: w.removedHolders,
                    addedByThem: w.addedByThem.map {
                        AddedDevice(deviceID: $0.deviceId, sponsor: $0.sponsor, at: date($0.atMs), name: $0.meta?.name)
                    })
            },
            hasAdminKey: r.hasAdminKey, paused: r.protectionPaused, hasDeviceKeys: r.hasDeviceKeys,
            earlierPasswordInvites: r.earlierPasswordInvites,
            unknownInvitees: r.unknownInvitees.map { q in
                UnknownInvitees(
                    chainID: q.chainId,
                    devices: q.devices.map {
                        UnknownInvitee(
                            deviceID: $0.deviceId, name: $0.meta?.name, addedBy: $0.addedBy,
                            addedByName: $0.addedByMeta?.name)
                    },
                    canRemove: q.canRemove)
            })
    }

    /// The vault is on a post-quantum chain (or paused on one), so "Reset vault keys" applies.
    public var isUpgraded: Bool { phase == .upgraded || phase == .paused }
}

/// What "Upgrade vault protection" or "Reset vault keys" would do.
public struct VaultProtectionPreview: Equatable, Sendable {
    public enum Block: Equatable, Sendable {
        case alreadyUpgraded, notUpgraded, joinPending, devicesNeedUpdate, readOnly, noKeys
    }

    public var blocked: Block?
    /// The other devices that will be invited. Pass them back to start.
    public var invitees: [Data]
    /// Devices left out that must be paired again afterwards.
    public var mustRepair: [Data]
    /// Devices that block it until Keylet is updated on them.
    public var needsUpdate: [Data]

    public init(blocked: Block? = nil, invitees: [Data] = [], mustRepair: [Data] = [], needsUpdate: [Data] = []) {
        self.blocked = blocked
        self.invitees = invitees
        self.mustRepair = mustRepair
        self.needsUpdate = needsUpdate
    }

    init(_ r: UpgradePreviewRecord) {
        let block: Block? = r.blocked.map {
            switch $0 {
            case .alreadyUpgraded: .alreadyUpgraded
            case .notUpgraded: .notUpgraded
            case .joinPending: .joinPending
            case .devicesNeedUpdate: .devicesNeedUpdate
            case .readOnly: .readOnly
            case .noKeys: .noKeys
            }
        }
        self.init(blocked: block, invitees: r.invitees, mustRepair: r.mustRepair, needsUpdate: r.needsUpdate)
    }
}

/// One row of the post-quantum device list.
public struct ChainDevice: Equatable, Sendable, Identifiable {
    public let id: Data
    public let isThisDevice: Bool
    public let name: String?
    public let status: DeviceStatus
    /// False: invited, not yet joined.
    public let joined: Bool
    public let addedBy: Data?
    public let addedAt: Date?

    public init(id: Data, isThisDevice: Bool = false, name: String? = nil, status: DeviceStatus = .active,
                joined: Bool = true, addedBy: Data? = nil, addedAt: Date? = nil) {
        self.id = id
        self.isThisDevice = isThisDevice
        self.name = name
        self.status = status
        self.joined = joined
        self.addedBy = addedBy
        self.addedAt = addedAt
    }

    init(_ r: ChainDeviceRecord) {
        let status: DeviceStatus =
            switch r.status {
            case .active: .active
            case .removed: .removed
            case .lost: .lost
            }
        self.init(
            id: r.id, isThisDevice: r.thisDevice, name: r.meta?.name, status: status,
            joined: r.joined, addedBy: r.addedBy, addedAt: r.addedAtMs.map(date))
    }
}

/// The words for the vault-protection screens and notices. Short and plain.
public enum VaultProtectionText {
    public static let upgradeTitle = "Upgrade vault protection"
    public static let resetTitle = "Reset vault keys"
    public static let upgradeDetail = "Adds post-quantum protection. Your other devices join when they next unlock with the master password."
    public static let resetDetail = "Makes new vault keys. Removed devices can no longer add devices."
    public static let needsUpdate = "Needs an update"
    public static let pausedTitle = "Post-quantum protection paused"
    public static let pausedDetail = "Unlock with your master password to resume. If that doesn't help, reset vault keys."
    public static let newKitTitle = "Make a new Recovery Kit"
    public static let newKitDetail = "Your upgraded vault needs its own Recovery Kit."
    public static let upgradedDone = "Vault protection upgraded. Your other devices join when they next unlock with the master password."
    public static let resetDone = "Vault keys reset. Your other devices join when they next unlock with the master password."

    // ADR 0013 3g: the same wording on every app (desktop: `web/desktop/src/protection.ts`).
    /// O1: an upgrade invite sealed under the master password used before.
    public static let earlierTitle = "Enter your previous master password"
    public static let earlierDetail = "An upgrade invite for this vault was sealed with the master password you used before. Enter it once to finish the upgrade on this device. It is used only for this invite and is never saved."
    public static let earlierAction = "Enter…"
    public static let earlierCurrentField = "Current master password"
    public static let earlierPreviousField = "Previous master password"
    public static let earlierSubmit = "Finish upgrade"
    public static let earlierWrong = "One of the passwords is wrong. Check both and try again."
    public static let earlierDone = "Upgrade finished on this device."
    /// O3: after a device is removed.
    public static let changeAfterRemoveTitle = "Change your master password"
    public static let changeAfterRemoveDetail = "You removed a device. If it may know your master password, change it now: the new password reaches every remaining device."
    public static let changeAfterRemoveAction = "Change…"
    public static let notNow = "Not now"
    /// F6: the upgrade this device would join invites a device it doesn't know.
    public static let unknownTitle = "Unknown device in this upgrade"
    public static let unknownDetail = "This upgrade invites a device this device doesn't know. Join only if you recognise it."
    public static let unknownAction = "Review…"
    public static let unknownContinue = "Continue"
    public static let unknownDontJoin = "Don't join"
    /// F6b owner answer: mixed answers across devices can split them.
    public static let unknownSameAnswer = "Answer the same way on every device that asks. If one device chooses Don't join and another continues or removes the device, they can stop syncing with each other."
    public static let unknownJoined = "This device joined the upgrade."
    public static let unknownRefused = "This device didn't join that upgrade. If you don't recognise the device, change your master password and reset vault keys."
    /// F6b: remove an unknown device from the question (asks for the master password).
    public static let unknownRemove = "Remove this device"
    public static let unknownRemoveDetail = "Enter your master password to remove this device from your vault. It won't receive anything written from now on."
    public static let unknownRemoveField = "Master password"
    public static let unknownRemoveSubmit = "Remove"
    public static let unknownRemoveCancel = "Cancel"
    public static let unknownRemoved = "The device was removed."
    /// "Added by <name>".
    public static func unknownAddedBy(_ d: VaultProtection.UnknownInvitee) -> String {
        "Added by " + (d.addedByName ?? "an unnamed device")
    }
    /// The device's name, or a stand-in.
    public static func unknownName(_ d: VaultProtection.UnknownInvitee) -> String {
        d.name ?? "Unnamed device"
    }

    /// A device's name, or a stand-in.
    public static func name(_ id: Data, in names: [Data: String]) -> String {
        names[id] ?? "Unnamed device"
    }

    /// "Mac", "Mac and iPad", "Mac, iPad and PC".
    public static func list(_ ids: [Data], names: [Data: String]) -> String {
        join(ids.map { name($0, in: names) })
    }

    /// "A", "A and B", "A, B and C".
    public static func join(_ n: [String]) -> String {
        switch n.count {
        case 0: return ""
        case 1: return n[0]
        default: return n.dropLast().joined(separator: ", ") + " and " + n[n.count - 1]
        }
    }

    /// Whole days until `deadline`, rounded up; 0 once it passed.
    public static func daysLeft(until deadline: Date, now: Date) -> Int {
        let s = deadline.timeIntervalSince(now)
        return s <= 0 ? 0 : Int((s / 86_400).rounded(.up))
    }

    /// The 90-day countdown line for a device that hasn't joined.
    public static func countdown(until deadline: Date, now: Date) -> String {
        let d = daysLeft(until: deadline, now: now)
        if d == 0 { return "Will be removed at the next unlock with the master password" }
        return "\(d) \(d == 1 ? "day" : "days") left to join"
    }

    /// The "removed automatically" notice.
    public static func removedAutomatically(_ ids: [Data], names: [Data: String]) -> String {
        let who = list(ids, names: names)
        let verb = ids.count == 1 ? "It" : "They"
        return "Removed automatically: \(who). \(verb) didn't join the upgrade within 90 days. Pair \(ids.count == 1 ? "it" : "them") again to use \(ids.count == 1 ? "it" : "them") with this vault."
    }

    /// O8's title: "Admin key held only by Old Mac".
    public static func adminKeyTitle(_ w: VaultProtection.AdminKeyWarning, names: [Data: String]) -> String {
        "Admin key held only by " + list(w.removedHolders, names: names)
    }

    /// O8's detail, ending with the remedy.
    public static func adminKeyDetail(_ w: VaultProtection.AdminKeyWarning, names: [Data: String]) -> String {
        let removed = w.removedHolders.count == 1 ? "This removed device still holds" : "These removed devices still hold"
        var s = "\(removed) the vault's admin key."
        if !w.addedByThem.isEmpty {
            let added = w.addedByThem.map { $0.name ?? names[$0.deviceID] ?? "Unnamed device" }
            s += " Added by \(w.removedHolders.count == 1 ? "it" : "them"): \(join(added))."
        }
        return s + " Reset vault keys to end this."
    }

    /// Why the upgrade or reset can't run now.
    public static func blocked(_ b: VaultProtectionPreview.Block) -> String {
        switch b {
        case .alreadyUpgraded: "This vault is already upgraded."
        case .notUpgraded: "Upgrade vault protection first."
        case .joinPending: "Unlock with your master password to finish joining the upgrade first."
        case .devicesNeedUpdate: "Update Keylet on the devices marked \u{201C}\(needsUpdate)\u{201D}, then try again."
        case .readOnly: "This device can't make changes to this vault."
        case .noKeys: "This device can't keep post-quantum keys in a secure keystore."
        }
    }
}
