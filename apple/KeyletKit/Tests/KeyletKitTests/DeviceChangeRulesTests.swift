import Foundation
import Testing
@testable import KeyletKit

/// ADR 0003 §9: what an error from the core means, from the two device lists read before and after it.
@Suite struct DeviceChangeRulesTests {
    private let me = Data([0]), a = Data([1]), b = Data([2])
    private let broken = VaultError.storage("busy")

    private func old(_ list: [Data: DeviceStatus]) -> DeviceReading { DeviceReading(old: list, chain: [:]) }

    @Test func anAddThatRefusedFirstStaysThatRefusal() {
        let r = old([me: .active])
        for e: VaultError in [.wrongPassword, .readOnly, .locked] {
            #expect(DeviceChangeRules.addFailed(e, before: r, after: r) as? VaultError == e)
        }
    }

    @Test func anAddThatFailedLaterNamesTheNewDeviceOrSaysMaybe() {
        let before = old([me: .active])
        #expect(DeviceChangeRules.addFailed(broken, before: before, after: old([me: .active, a: .active]))
            as? DeviceChangeError == .maybeAdded([a]))
        #expect(DeviceChangeRules.addFailed(broken, before: before, after: before) as? DeviceChangeError == .maybeAdded([]))
        #expect(DeviceChangeRules.addFailed(broken, before: before, after: nil) as? DeviceChangeError == .maybeAdded([]))
    }

    @Test func aNewDeviceIsFoundOnEitherList() {
        let before = DeviceReading(old: [me: .active], chain: [me: .active])
        let after = DeviceReading(old: [me: .active], chain: [me: .active, a: .active])
        #expect(DeviceChangeRules.addFailed(broken, before: before, after: after) as? DeviceChangeError == .maybeAdded([a]))
        // Even a refusal can't hide a device that is there.
        #expect(DeviceChangeRules.addFailed(.wrongPassword, before: before, after: after)
            as? DeviceChangeError == .maybeAdded([a]))
    }

    @Test func aRemovalIsUnfinishedOnlyForDevicesThatLeftTheList() {
        let before = old([me: .active, a: .active, b: .active])
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a, b], before: before, after: before) as? VaultError == broken)
        let half = old([me: .active, a: .lost, b: .active])
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a, b], before: before, after: half)
            as? DeviceChangeError == .removalUnfinished([a]))
        // Gone from the list altogether counts too.
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a], before: before, after: old([me: .active]))
            as? DeviceChangeError == .removalUnfinished([a]))
    }

    @Test func aRemovalThatCantBeReadBackIsUnfinishedUnlessItWasRefused() {
        let r = old([me: .active, a: .active])
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a], before: r, after: nil)
            as? DeviceChangeError == .removalUnfinished([a]))
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a], before: nil, after: r)
            as? DeviceChangeError == .removalUnfinished([a]))
        #expect(DeviceChangeRules.removalFailed(.wrongPassword, ids: [a], before: nil, after: nil)
            as? VaultError == .wrongPassword)
    }

    /// Before the upgrade's list counts, after it the old one doesn't.
    @Test func theChainDecidesWhenThereIsOne() {
        let before = DeviceReading(old: [a: .active], chain: [a: .active])
        let after = DeviceReading(old: [a: .active], chain: [a: .removed])
        #expect(DeviceChangeRules.removalFailed(broken, ids: [a], before: before, after: after)
            as? DeviceChangeError == .removalUnfinished([a]))
    }

    @Test func anUnknownDevicesRemovalIsReadFromTheListAfterwards() {
        for gone in [DeviceStatus.removed, .lost] {
            #expect(DeviceChangeRules.inviteeRemovalFailed(broken, id: a, after: old([a: gone]))
                as? DeviceChangeError == .removalUnfinished([a]))
            // Checked first, so it says nothing about the removal and has to count in the back-off.
            #expect(DeviceChangeRules.inviteeRemovalFailed(.wrongPassword, id: a, after: old([a: gone]))
                as? VaultError == .wrongPassword)
        }
        #expect(DeviceChangeRules.inviteeRemovalFailed(broken, id: a, after: old([a: .active])) as? VaultError == broken)
        #expect(DeviceChangeRules.inviteeRemovalFailed(broken, id: a, after: nil)
            as? DeviceChangeError == .removalUnfinished([a]))
        #expect(DeviceChangeRules.inviteeRemovalFailed(.locked, id: a, after: nil) as? VaultError == .locked)
    }
}
