#if os(macOS)
import SwiftUI
import Testing
@testable import KeyletUI

@MainActor @Suite struct SidebarToggleTests {
    @Test func theButtonHidesAShownSidebarAndShowsAHiddenOne() {
        #expect(NavigationSplitViewVisibility.all.togglingSidebar == .doubleColumn)
        #expect(NavigationSplitViewVisibility.doubleColumn.togglingSidebar == .all)
    }

    @Test func aWindowShowingOnlyTheDetailGetsItsSidebarBack() {
        #expect(!NavigationSplitViewVisibility.detailOnly.showsSidebar)
        #expect(NavigationSplitViewVisibility.detailOnly.togglingSidebar == .all)
    }
}
#endif
