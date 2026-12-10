import Foundation
import Testing
@testable import KeyletKit

@Suite struct CollectionsTests {
    private func item(_ id: String, in collections: [String] = []) -> ItemSummary {
        ItemSummary(id: id, kind: .login, title: id, subtitle: "", username: "", primaryHost: nil, hasTotp: false,
                    favorite: false, modifiedMs: 0, trashed: false, collections: collections)
    }

    @Test func membershipStateOfASelection() {
        let items = [item("a", in: ["x"]), item("b", in: ["x", "y"]), item("c")]
        #expect(CollectionMembership.state(of: "x", in: items) == .some)
        #expect(CollectionMembership.state(of: "y", in: items) == .some)
        #expect(CollectionMembership.state(of: "z", in: items) == .none)
        #expect(CollectionMembership.state(of: "x", in: [items[0], items[1]]) == .all)
        #expect(CollectionMembership.state(of: "x", in: []) == .none)
    }

    @Test func clickingACollectionAddsUnlessEveryItemIsAlreadyIn() {
        let items = [item("a", in: ["x"]), item("b")]
        let add = CollectionMembership.toggle("x", for: items)
        #expect(add.add == ["x"] && add.remove.isEmpty)
        let none = CollectionMembership.toggle("y", for: items)
        #expect(none.add == ["y"] && none.remove.isEmpty)
        let remove = CollectionMembership.toggle("x", for: [items[0]])
        #expect(remove.add.isEmpty && remove.remove == ["x"])
    }

    @Test func draggingOntoARowLandsWhereThatRowIs() {
        let order = ["a", "b", "c", "d"]
        #expect(CollectionOrder.move("a", onto: "c", in: order) == .after("c"))   // down: after the target
        #expect(CollectionOrder.move("d", onto: "b", in: order) == .after("a"))   // up: just before the target
        #expect(CollectionOrder.move("c", onto: "a", in: order) == .after(nil))   // to the top
        #expect(CollectionOrder.move("a", onto: "a", in: order) == .none)
        #expect(CollectionOrder.move("a", onto: "zz", in: order) == .none)
        #expect(CollectionOrder.move("zz", onto: "a", in: order) == .none)
    }

    @Test func stepsMoveOnePlaceAndStopAtTheEnds() {
        let order = ["a", "b", "c"]
        #expect(CollectionOrder.step("b", by: -1, in: order) == .after(nil))
        #expect(CollectionOrder.step("b", by: 1, in: order) == .after("c"))
        #expect(CollectionOrder.step("a", by: -1, in: order) == .none)
        #expect(CollectionOrder.step("c", by: 1, in: order) == .none)
    }

    @Test func unknownIconAndColourKeysShowTheDefaults() {
        #expect(CollectionStyle.icon(for: "no-such-icon").key == CollectionStyle.defaultIcon)
        #expect(CollectionStyle.icon(for: "").symbol == "folder")
        #expect(CollectionStyle.icon(for: "briefcase").symbol == "briefcase")
        #expect(CollectionStyle.colorKey(for: "nope") == CollectionStyle.defaultColor)
        #expect(CollectionStyle.colorKey(for: "blue") == "blue")
        #expect(Set(CollectionStyle.icons.map(\.key)).count == CollectionStyle.icons.count)
        #expect(CollectionStyle.icons.first?.key == CollectionStyle.defaultIcon)
        #expect(CollectionStyle.colors.first?.key == CollectionStyle.defaultColor)
    }

    @Test func namesAreOneToSixtyFourCharacters() {
        #expect(!CollectionName.isValid(""))
        #expect(!CollectionName.isValid("   "))
        #expect(CollectionName.isValid("Work"))
        #expect(CollectionName.isValid(String(repeating: "a", count: 64)))
        #expect(!CollectionName.isValid(String(repeating: "a", count: 65)))
    }
}
