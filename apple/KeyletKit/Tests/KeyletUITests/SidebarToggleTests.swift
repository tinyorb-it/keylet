#if os(macOS)
import SwiftUI
import Testing
@testable import KeyletUI

@MainActor @Suite struct SidebarToggleTests {
    @Test func onlyAllThreeColumnsCountAsAShownSidebar() {
        #expect(NavigationSplitViewVisibility.all.showsSidebar)
        #expect(!NavigationSplitViewVisibility.doubleColumn.showsSidebar)
        #expect(!NavigationSplitViewVisibility.detailOnly.showsSidebar)
    }

    @Test func clicksWhileTheSidebarMovesAreCountedNotLost() {
        for clicks in 1...6 {
            var moves = SidebarMoves()
            var shown = true
            var running = moves.click(shown: shown)
            #expect(running == false)
            for _ in 1..<clicks { #expect(moves.click(shown: shown) == nil, "a move is already running") }
            while let target = running {
                shown = target
                running = moves.finished(reached: target)
            }
            #expect(shown == clicks.isMultiple(of: 2), "\(clicks) quick clicks")
            #expect(moves == SidebarMoves(), "at rest again")
        }
    }

    @Test func aClickAtRestStartsFromWhatIsOnScreen() {
        var moves = SidebarMoves()
        _ = moves.click(shown: true)
        #expect(moves.finished(reached: false) == nil)
        #expect(moves.click(shown: true) == false, "starts from what is on screen, not from the last click")
    }
}
#endif
