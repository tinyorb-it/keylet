import Foundation
import Testing
@testable import KeyletKit

@Suite struct ItemKindsTests {
    private func item(_ id: String, _ kind: ItemKind, hasTotp: Bool = false, trashed: Bool = false,
                      collections: [String] = [], subtitle: String = "", username: String = "") -> ItemSummary {
        ItemSummary(id: id, kind: kind, title: id, subtitle: subtitle, username: username, primaryHost: nil,
                    hasTotp: hasTotp, favorite: false, modifiedMs: 0, trashed: trashed, collections: collections)
    }

    private var sample: [ItemSummary] {
        [item("l1", .login, hasTotp: true), item("l2", .login), item("n1", .note), item("c1", .card),
         item("c2", .card, collections: ["work"]), item("i1", .identity), item("s1", .sshKey, collections: ["work", "dev"])]
    }

    @Test func everyKindHasAFilterThatKeepsOnlyIt() {
        for kind in ItemKind.creatable {
            let filter = ItemFilter(kind)
            #expect(filter.kind == kind)
            #expect(filter.apply(to: sample).allSatisfy { $0.kind == kind })
        }
        #expect(ItemFilter.all.apply(to: sample).count == sample.count)
    }

    @Test func countsPerFilter() {
        let counts = Dictionary(uniqueKeysWithValues: ItemFilter.allCases.map { ($0, $0.count(in: sample)) })
        #expect(counts[.all] == 7)
        #expect(counts[.logins] == 2)
        #expect(counts[.notes] == 1)
        #expect(counts[.cards] == 2)
        #expect(counts[.identities] == 1)
        #expect(counts[.sshKeys] == 1)
    }

    @Test func filtersCoverEveryKindExactlyOnce() {
        let kinds = ItemFilter.allCases.compactMap(\.kind)
        #expect(Set(kinds.map(\.plural)).count == kinds.count)
        #expect(kinds.count == ItemKind.creatable.count)
    }

    @Test func scopesNarrowTheList() {
        let trashed = [item("t1", .note, trashed: true)]
        #expect(ListScope.filter(.cards).items(live: sample, trashed: trashed).map(\.id) == ["c1", "c2"])
        #expect(ListScope.codes.items(live: sample, trashed: trashed).map(\.id) == ["l1"])
        #expect(ListScope.collection("work").items(live: sample, trashed: trashed).map(\.id) == ["c2", "s1"])
        #expect(ListScope.collection("dev").items(live: sample, trashed: trashed).map(\.id) == ["s1"])
        #expect(ListScope.collection("nope").items(live: sample, trashed: trashed).isEmpty)
        #expect(ListScope.trash.items(live: sample, trashed: trashed).map(\.id) == ["t1"])
    }

    @Test func aSearchStaysInsideTheScope() {
        let hits = [item("c2", .card, collections: ["work"]), item("n1", .note), item("s1", .sshKey, collections: ["work"])]
        #expect(ListScope.filter(.all).items(live: sample, trashed: [], hits: hits).map(\.id) == ["c2", "n1", "s1"])
        #expect(ListScope.filter(.notes).items(live: sample, trashed: [], hits: hits).map(\.id) == ["n1"])
        #expect(ListScope.collection("work").items(live: sample, trashed: [], hits: hits).map(\.id) == ["c2", "s1"])
        #expect(ListScope.codes.items(live: sample, trashed: [], hits: hits).isEmpty)
    }

    @Test func rowSubtitleIsTheCoresLineThenTheUsername() {
        #expect(item("a", .card, subtitle: "Visa •••• 4242").rowSubtitle == "Visa •••• 4242")
        #expect(item("b", .login, username: "me@example.com").rowSubtitle == "me@example.com")
        #expect(item("c", .login, subtitle: "me@example.com", username: "me@example.com").rowSubtitle == "me@example.com")
        #expect(item("d", .note).rowSubtitle == "")
    }

    @Test func kindsHaveDistinctSymbolsAndNames() {
        let symbols = ItemKind.creatable.map(\.symbolName)
        #expect(Set(symbols).count == symbols.count)
        #expect(ItemKind.sshKey.singular == "SSH key")
        #expect(ItemKind.note.plural == "Secure notes")
    }
}
