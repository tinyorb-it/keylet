import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

private let a = Data(repeating: 1, count: 16)
private let b = Data(repeating: 2, count: 16)
private let c = Data(repeating: 3, count: 16)
private let names = [a: "Mac", b: "iPad", c: "Old PC"]
private let now = Date(timeIntervalSince1970: 1_800_000_000)

@Suite struct VaultProtectionTextTests {
    @Test func listsNamesPlainly() {
        #expect(VaultProtectionText.list([a], names: names) == "Mac")
        #expect(VaultProtectionText.list([a, b], names: names) == "Mac and iPad")
        #expect(VaultProtectionText.list([a, b, c], names: names) == "Mac, iPad and Old PC")
        #expect(VaultProtectionText.list([Data(repeating: 9, count: 16)], names: names) == "Unnamed device")
    }

    @Test func countdownRoundsUpAndEndsAtRemoval() {
        #expect(VaultProtectionText.daysLeft(until: now.addingTimeInterval(86_400 * 90), now: now) == 90)
        #expect(VaultProtectionText.daysLeft(until: now.addingTimeInterval(3_600), now: now) == 1)
        #expect(VaultProtectionText.countdown(until: now.addingTimeInterval(3_600), now: now) == "1 day left to join")
        #expect(VaultProtectionText.countdown(until: now.addingTimeInterval(86_400 * 37 - 10), now: now) == "37 days left to join")
        #expect(VaultProtectionText.countdown(until: now.addingTimeInterval(-1), now: now)
            == "Will be removed at the next unlock with the master password")
    }

    @Test func removedAutomaticallyNotice() {
        #expect(VaultProtectionText.removedAutomatically([c], names: names)
            == "Removed automatically: Old PC. It didn't join the upgrade within 90 days. Pair it again to use it with this vault.")
        #expect(VaultProtectionText.removedAutomatically([b, c], names: names).hasPrefix("Removed automatically: iPad and Old PC. They"))
    }

    @Test func adminKeyBannerNamesHoldersAndTheirDevices() {
        let w = VaultProtection.AdminKeyWarning(
            removedHolders: [c], addedByThem: [.init(deviceID: b, sponsor: c, at: now, name: "Spare iPad")])
        #expect(VaultProtectionText.adminKeyTitle(w, names: names) == "Admin key held only by Old PC")
        #expect(VaultProtectionText.adminKeyDetail(w, names: names)
            == "This removed device still holds the vault's admin key. Added by it: Spare iPad. Reset vault keys to end this.")
    }
}

@MainActor
@Suite struct VaultProtectionItemTests {
    private func ids(_ p: VaultProtection?, dismissed: Bool = false) -> [String] {
        VaultProtectionItem.make(p, names: names, now: now, removedDismissed: dismissed).map(\.id)
    }

    /// ADR 0013 3g (O1): an invite under the previous password asks once; "Not now" puts it off for the session.
    @Test func earlierPasswordPromptShowsOnceWithNotNow() {
        let p = VaultProtection(phase: .joinPending, earlierPasswordInvites: [Data(repeating: 7, count: 32)])
        let items = VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false)
        #expect(items.map(\.id) == ["join", "earlier-password"])
        #expect(items[1].title == "Enter your previous master password")
        #expect(items[1].detail == VaultProtectionText.earlierDetail)
        #expect(items[1].warn)
        #expect(items[1].action == .earlierPassword)
        #expect(items[1].secondary == .dismissEarlier)
        #expect(items[1].secondaryTitle == "Not now")
        #expect(VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false, earlierDismissed: true)
            .map(\.id) == ["join"])
    }

    /// ADR 0013 F6: an upgrade that invites a device this device doesn't know asks first; the row stays until
    /// the owner answers (no "Not now").
    @Test func unknownInviteeAsksBeforeJoining() {
        let d = VaultProtection.UnknownInvitee(
            deviceID: Data(repeating: 9, count: 16), name: nil, addedBy: Data(repeating: 1, count: 16),
            addedByName: "Mac")
        let p = VaultProtection(
            phase: .joinPending,
            unknownInvitees: .init(chainID: Data(repeating: 7, count: 32), devices: [d]))
        let items = VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false)
        #expect(items.map(\.id) == ["join", "unknown-invitees"])
        #expect(items[1].title == "Unknown device in this upgrade")
        #expect(items[1].warn)
        #expect(items[1].action == .unknownInvitees)
        #expect(items[1].actionTitle == "Review…")
        #expect(items[1].secondary == nil)
        #expect(VaultProtectionText.unknownName(d) == "Unnamed device")
        #expect(VaultProtectionText.unknownAddedBy(d) == "Added by Mac")
        #expect(VaultProtectionText.unknownContinue == "Continue")
        #expect(VaultProtectionText.unknownDontJoin == "Don't join")
        #expect(VaultProtectionText.unknownSameAnswer.hasPrefix("Answer the same way on every device"))
        #expect(p.unknownInvitees?.canRemove == false, "removal is offered only when the core says so")
    }

    /// ADR 0013 F6b: "Remove this device" on the question, with the master password; afterwards the row asks for
    /// a password change, as after any removal.
    @Test func unknownInviteeCanBeRemoved() {
        let d = VaultProtection.UnknownInvitee(
            deviceID: Data(repeating: 9, count: 16), name: "Phone", addedBy: Data(repeating: 1, count: 16),
            addedByName: nil)
        let p = VaultProtection(
            phase: .upgraded,
            unknownInvitees: .init(chainID: Data(repeating: 7, count: 32), devices: [d], canRemove: true))
        #expect(p.unknownInvitees?.canRemove == true)
        #expect(VaultProtectionText.unknownRemove == "Remove this device")
        #expect(VaultProtectionText.unknownRemoveSubmit == "Remove")
        #expect(VaultProtectionText.unknownRemoved == "The device was removed.")
        let after = VaultProtectionItem.make(
            VaultProtection(phase: .upgraded), names: names, now: now, removedDismissed: false, changeSuggested: true)
        #expect(after.map(\.title).contains("Change your master password"))
    }

    /// ADR 0013 3g (O3): after a removal the app suggests a password change, before or after the upgrade.
    @Test func passwordChangeSuggestedAfterRemoval() {
        let items = VaultProtectionItem.make(
            VaultProtection(phase: .upgraded), names: names, now: now, removedDismissed: false, changeSuggested: true)
        #expect(items.map(\.id) == ["on", "change-password"])
        #expect(items[1].title == "Change your master password")
        #expect(items[1].action == .changePassword)
        #expect(items[1].actionTitle == "Change…")
        #expect(items[1].secondary == .dismissPasswordChange)
        #expect(VaultProtectionItem.make(
            VaultProtection(phase: .notStarted), names: names, now: now, removedDismissed: false, changeSuggested: true)
            .map(\.id) == ["change-password"])
    }

    @Test func nothingWhileLockedOrNotOffered() {
        #expect(ids(nil).isEmpty)
        #expect(ids(VaultProtection(phase: .notStarted, upgradeAvailable: false)).isEmpty)
    }

    @Test func notStartedOffersTheUpgrade() {
        let items = VaultProtectionItem.make(
            VaultProtection(phase: .notStarted, upgradeAvailable: true), names: names, now: now, removedDismissed: false)
        #expect(items.map(\.id) == ["upgrade"])
        #expect(items[0].action == .upgrade)
        #expect(items[0].title == "Upgrade vault protection")
        // Devices that need an update still show the entry: the preview lists them.
        #expect(ids(VaultProtection(phase: .notStarted, upgradeAvailable: false, needsUpdate: [b])) == ["upgrade"])
    }

    @Test func upgradedWithAdminKeyShowsStatusCountdownAndReset() {
        let p = VaultProtection(
            phase: .upgraded,
            pending: [.init(deviceID: c, deadline: now.addingTimeInterval(86_400 * 80)),
                      .init(deviceID: b, deadline: now.addingTimeInterval(86_400 * 10))],
            hasAdminKey: true)
        let items = VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false)
        #expect(items.map(\.title) == ["Post-quantum protection on", "iPad", "Old PC", "Reset vault keys"])
        #expect(items[1].detail == "10 days left to join")
        #expect(items[3].action == .reset)
        // Without the admin key there is no reset.
        #expect(!ids(VaultProtection(phase: .upgraded)).contains("reset"))
    }

    @Test func pausedIsAWarningWithReset() {
        let items = VaultProtectionItem.make(
            VaultProtection(phase: .paused, hasAdminKey: true, paused: true), names: names, now: now, removedDismissed: false)
        #expect(items.first?.title == "Post-quantum protection paused")
        #expect(items.first?.warn == true)
        #expect(items.first?.action == .reset)
    }

    @Test func adminKeyWarningReplacesThePlainResetRow() {
        let p = VaultProtection(
            phase: .upgraded, adminKeyWarning: .init(removedHolders: [c], addedByThem: []), hasAdminKey: true)
        #expect(ids(p) == ["on", "admin-key"])
        let item = VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false)[1]
        #expect(item.title == "Admin key held only by Old PC")
        #expect(item.action == .reset)
        #expect(item.warn)
    }

    @Test func newKitPromptAndRemovedNotice() {
        let p = VaultProtection(phase: .upgraded, expiredRemoved: [c], needsNewRecoveryKit: true)
        #expect(ids(p) == ["on", "new-kit", "removed-auto"])
        #expect(ids(p, dismissed: true) == ["on", "new-kit"])
        let kit = VaultProtectionItem.make(p, names: names, now: now, removedDismissed: false)[1]
        #expect(kit.action == .newKit)
        #expect(kit.title == "Make a new Recovery Kit")
    }

    @Test func otherPhasesSayWhatToDo() {
        #expect(ids(VaultProtection(phase: .joinPending)) == ["join"])
        #expect(ids(VaultProtection(phase: .removed)) == ["removed"])
        #expect(ids(VaultProtection(phase: .unreadable)) == ["unreadable"])
    }
}

@MainActor
@Suite struct VaultProtectionRowsTests {
    @Test func thisDeviceFirstThenBlockingRowsEachDeviceOnce() {
        let p = VaultProtectionPreview(blocked: .devicesNeedUpdate, invitees: [b], mustRepair: [b], needsUpdate: [c])
        let rows = VaultProtectionFlow.rows(p, thisDevice: a, names: names)
        #expect(rows.map(\.name) == ["Mac", "Old PC", "iPad"])
        #expect(rows.map(\.note) == [.thisDevice, .needsUpdate, .joins])
        #expect(rows[1].note.text == "Needs an update")
        #expect(rows[1].note.blocks)
    }

    @Test func blockReasonsAreSentences() {
        #expect(VaultProtectionText.blocked(.devicesNeedUpdate)
            == "Update Keylet on the devices marked \u{201C}Needs an update\u{201D}, then try again.")
        #expect(VaultProtectionText.blocked(.noKeys) == "This device can't keep post-quantum keys in a secure keystore.")
    }
}

/// The flows on a real vault, seeds in memory.
@MainActor
@Suite(.serialized) struct VaultProtectionFlowTests {
    private let password = "correct horse battery staple"

    private func makeModel() throws -> (AppModel, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-pq-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-pq")
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults), clipboard: InMemoryClipboard(),
            syncSettings: SyncSettings(defaults: defaults))
        return (model, dir)
    }

    @Test func upgradeThenMakeTheChainKit() async throws {
        let (model, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        #expect(model.protection?.phase == .notStarted)
        #expect(model.protection?.upgradeAvailable == true)

        let flow = VaultProtectionFlow(model: model, mode: .upgrade)
        await flow.load()
        #expect(flow.stage == .review)
        #expect(flow.canStart)
        #expect(flow.rows.map(\.note) == [.thisDevice])

        await flow.start(password: "wrong password here")
        #expect(flow.stage == .review)
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)

        await flow.start(password: password)
        #expect(flow.stage == .done)
        #expect(model.protection?.phase == .upgraded)
        #expect(flow.offersNewKit)
        #expect(model.hasProtectionWarnings)

        let kit = RecoveryKitRotation(model: model, replacing: true, chain: true)
        #expect(kit.stage == .password)
        #expect(!kit.replacing)
        await kit.submitPassword(password)
        guard case .kit = kit.stage else { Issue.record("expected a kit"); return }
        await kit.confirmSaved()
        #expect(kit.stage == .done)
        #expect(model.protection?.needsNewRecoveryKit == false)
        #expect(!model.hasProtectionWarnings)

        // Upgraded: the upgrade is blocked, reset is offered.
        let again = VaultProtectionFlow(model: model, mode: .upgrade)
        await again.load()
        #expect(again.blockedMessage == "This vault is already upgraded.")
        #expect(!again.canStart)
        let reset = VaultProtectionFlow(model: model, mode: .reset)
        await reset.load()
        #expect(reset.canStart)
        await reset.start(password: password)
        #expect(reset.stage == .done)
        #expect(reset.doneMessage.hasPrefix("Vault keys reset."))
    }

    @Test func lockClearsTheStatus() async throws {
        let (model, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        #expect(model.protection != nil)
        model.lock()
        #expect(model.protection == nil)
        #expect(model.chainDevices.isEmpty)
    }
}
