import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct CodesSectionTests {
    private func item(_ id: String, totp: Bool, trashed: Bool = false) -> ItemSummary {
        ItemSummary(id: id, kind: .login, title: id, subtitle: "", username: "", primaryHost: nil,
                    hasTotp: totp, favorite: false, modifiedMs: 0, trashed: trashed, collections: [])
    }

    @Test func listsOnlyLiveLoginsWithACode() {
        let all = [item("a", totp: true), item("b", totp: false), item("c", totp: true, trashed: true), item("d", totp: true)]
        #expect(CodesSection.filter(all).map(\.id) == ["a", "d"])
    }

    @Test func emptyWhenNothingHasACode() {
        #expect(CodesSection.filter([item("a", totp: false)]).isEmpty)
    }
}
