import Testing
@testable import KeyletUI

@Suite struct BulkSelectionTests {
    private let order = ["a", "b", "c", "d", "e"]

    @Test func startsOff() {
        let s = BulkSelection()
        #expect(!s.isActive)
        #expect(s.count == 0)
    }

    @Test func firstIconClickTurnsItOnAndChecksThatRow() {
        var s = BulkSelection()
        s.toggle("c")
        #expect(s.isActive)
        #expect(s.ids == ["c"])
        #expect(s.anchor == "c")
    }

    @Test func iconClickFlipsARowAndStaysOnWhenEmpty() {
        var s = BulkSelection()
        s.toggle("a")
        s.toggle("b")
        #expect(s.ids == ["a", "b"])
        s.toggle("a")
        s.toggle("b")
        #expect(s.isActive)
        #expect(s.count == 0)
    }

    @Test func shiftClickChecksTheRangeInEitherDirection() {
        var s = BulkSelection()
        s.toggle("b")
        s.extend(to: "d", in: order)
        #expect(s.ids == ["b", "c", "d"])
        #expect(s.anchor == "b")
        s.extend(to: "a", in: order)
        #expect(s.ids == ["a", "b", "c", "d"])
    }

    @Test func shiftClickKeepsEarlierChecks() {
        var s = BulkSelection()
        s.toggle("a")
        s.toggle("d")
        s.extend(to: "e", in: order)
        #expect(s.ids == ["a", "d", "e"])
    }

    @Test func shiftClickWithoutAnAnchorIsAPlainClick() {
        var s = BulkSelection()
        s.extend(to: "c", in: order)
        #expect(s.isActive)
        #expect(s.ids == ["c"])
        // An anchor that left the list also falls back to a plain click.
        s.prune(keeping: ["a", "b"])
        s.extend(to: "b", in: ["a", "b"])
        #expect(s.ids == ["b"])
    }

    @Test func selectAllNeedsTheModeAndChecksEverything() {
        var s = BulkSelection()
        s.selectAll(order)
        #expect(!s.isActive)
        #expect(s.count == 0)
        s.toggle("b")
        s.selectAll(order)
        #expect(s.ids == Set(order))
        #expect(s.anchor == "b")
    }

    @Test func exitClearsEverything() {
        var s = BulkSelection()
        s.toggle("a")
        s.selectAll(order)
        s.exit()
        #expect(s == BulkSelection())
    }

    @Test func pruneDropsRowsThatAreGone() {
        var s = BulkSelection()
        s.toggle("a")
        s.extend(to: "d", in: order)
        s.prune(keeping: ["b", "c", "e"])
        #expect(s.ids == ["b", "c"])
        #expect(s.anchor == nil)
        var off = BulkSelection()
        off.prune(keeping: [])
        #expect(!off.isActive)
    }
}
