import CoreGraphics
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct PocketLayoutTests {
    private let screen = CGRect(x: 0, y: 0, width: 1440, height: 875)  // visibleFrame, menu bar already excluded
    private let size = CGSize(width: 360, height: 560)

    // MARK: Placement

    @Test func centresUnderTheStatusItemWithTheTopJustBelowTheMenuBar() {
        let f = PocketLayout.frame(size: size, anchorX: 900, visibleFrame: screen)
        #expect(f.midX == 900)
        #expect(f.maxY == screen.maxY - PocketLayout.topGap)
        #expect(f.size == size)
    }

    @Test func clampsToTheTrailingEdge() {
        let f = PocketLayout.frame(size: size, anchorX: 1435, visibleFrame: screen)
        #expect(f.maxX == screen.maxX - PocketLayout.edgeMargin)
    }

    @Test func clampsToTheLeadingEdge() {
        let f = PocketLayout.frame(size: size, anchorX: 20, visibleFrame: screen)
        #expect(f.minX == screen.minX + PocketLayout.edgeMargin)
    }

    @Test func respectsASecondScreenWithAnOffsetOrigin() {
        let second = CGRect(x: 1440, y: -200, width: 1920, height: 1055)
        let near = PocketLayout.frame(size: size, anchorX: 1450, visibleFrame: second)
        #expect(near.minX == second.minX + PocketLayout.edgeMargin)
        #expect(near.maxY == second.maxY - PocketLayout.topGap)
        let mid = PocketLayout.frame(size: size, anchorX: 2400, visibleFrame: second)
        #expect(mid.midX == 2400)
        let far = PocketLayout.frame(size: size, anchorX: 3400, visibleFrame: second)
        #expect(far.maxX == second.maxX - PocketLayout.edgeMargin)
    }

    @Test func aScreenNarrowerThanThePanelStaysAtTheLeadingMargin() {
        let tiny = CGRect(x: 0, y: 0, width: 300, height: 600)
        let f = PocketLayout.frame(size: size, anchorX: 150, visibleFrame: tiny)
        #expect(f.minX == tiny.minX + PocketLayout.edgeMargin)
    }

    @Test func resizingKeepsTheTopEdgeFixed() {
        let f = PocketLayout.frame(size: size, anchorX: 900, visibleFrame: screen)
        let smaller = PocketLayout.resized(f, toHeight: 300)
        #expect(smaller.maxY == f.maxY)
        #expect(smaller.minX == f.minX)
        #expect(smaller.height == 300)
    }

    // MARK: Opening and resizing (#12)

    @Test func openingFrameDependsOnlyOnTheStateAndTheScreen() {
        let a = PocketLayout.openingFrame(kind: .home(bodyHeight: 300), anchorX: 900, visibleFrame: screen)
        let b = PocketLayout.openingFrame(kind: .home(bodyHeight: 300), anchorX: 900, visibleFrame: screen)
        #expect(a == b)
        #expect(a.height == PocketLayout.height(for: .home(bodyHeight: 300), maxHeight: 560))
        #expect(a.width == KeyletTokens.Layout.panelWidth)
        #expect(a.maxY == screen.maxY - PocketLayout.topGap)
        // A state with no measured home yet opens at the full height (setup and unlock screens).
        #expect(PocketLayout.openingFrame(kind: .home(bodyHeight: nil), anchorX: 900, visibleFrame: screen).height == 560)
    }

    @Test func openingOnASmallScreenIsCappedToIt() {
        let small = CGRect(x: 0, y: 0, width: 1280, height: 500)
        let f = PocketLayout.openingFrame(kind: .sheet, anchorX: 600, visibleFrame: small)
        #expect(f.height == 500 - PocketLayout.screenReserve)
        #expect(f.maxY <= small.maxY)
    }

    @Test func aResizeToTheSizeItAlreadyHeadsForDoesNothing() {
        let target = PocketLayout.openingFrame(kind: .sheet, anchorX: 900, visibleFrame: screen)
        #expect(PocketLayout.fittedFrame(target: target, kind: .sheet, visibleFrame: screen) == nil)
        // Under a point of difference is noise.
        let almost = CGRect(x: target.minX, y: target.maxY - 559.5, width: target.width, height: 559.5)
        #expect(PocketLayout.fittedFrame(target: almost, kind: .sheet, visibleFrame: screen) == nil)
    }

    /// The race: a resize to 300 is running, the panel is mid-flight at 480; a request for 480 must still be honoured,
    /// because the panel is heading for 300. Comparing with the live frame skipped it and the panel ended at 300.
    @Test func resizeIsJudgedAgainstTheTargetNotTheMidAnimationFrame() throws {
        let full = PocketLayout.openingFrame(kind: .sheet, anchorX: 900, visibleFrame: screen)
        let toSmall = try #require(PocketLayout.fittedFrame(target: full, kind: .home(bodyHeight: 100), visibleFrame: screen))
        #expect(toSmall.height == 240)
        let midFlightHeight = PocketLayout.height(for: .results(count: 6), maxHeight: 560)
        let back = try #require(PocketLayout.fittedFrame(
            target: toSmall, kind: .results(count: 6), visibleFrame: screen))
        #expect(back.height == midFlightHeight)
        #expect(back.maxY == full.maxY)
        #expect(back.minX == full.minX)
    }

    @Test func resizeKeepsTheTopEdgeAndClampsToTheScreen() throws {
        let small = CGRect(x: 0, y: 0, width: 1280, height: 400)
        let open = PocketLayout.openingFrame(kind: .home(bodyHeight: 100), anchorX: 600, visibleFrame: small)
        let grown = try #require(PocketLayout.fittedFrame(target: open, kind: .sheet, visibleFrame: small))
        #expect(grown.maxY == open.maxY)
        #expect(grown.height == 400 - PocketLayout.screenReserve)
    }

    // MARK: Height

    @Test func maxHeightIsTheHomeHeightOnABigScreenAndShrinksOnASmallOne() {
        #expect(PocketLayout.maxHeight(visibleHeight: 875) == KeyletTokens.Layout.panelHeight)
        #expect(PocketLayout.maxHeight(visibleHeight: 500) == 500 - PocketLayout.screenReserve)
        #expect(PocketLayout.maxHeight(visibleHeight: 200) == KeyletTokens.Layout.panelMinHeight)
    }

    @Test func homeHugsItsMeasuredBodyWithinTheBounds() {
        let tall: CGFloat = 64 + 58
        #expect(PocketLayout.height(for: .home(bodyHeight: 400), maxHeight: 560) == tall + 400)
        #expect(PocketLayout.height(for: .home(bodyHeight: 100), maxHeight: 560) == 240)  // floor
        #expect(PocketLayout.height(for: .home(bodyHeight: 900), maxHeight: 560) == 560)  // ceiling
        #expect(PocketLayout.height(for: .home(bodyHeight: 400), maxHeight: 300) == 300)
    }

    @Test func theReadOnlyBannerGrowsTheHomeBodyAndTheFit() {
        #expect(PocketLayout.homeBody(content: 300, banner: nil) == 300)
        #expect(PocketLayout.homeBody(content: 300, banner: 90) == 390)
        #expect(PocketLayout.homeBody(content: nil, banner: 90) == nil)
        let plain = PocketLayout.height(for: .home(bodyHeight: 300), maxHeight: 560)
        let withBanner = PocketLayout.height(for: .home(bodyHeight: PocketLayout.homeBody(content: 300, banner: 90)), maxHeight: 560)
        #expect(withBanner == plain + 90)
    }

    @Test func homeWithoutAMeasurementUsesTheFullHeight() {
        #expect(PocketLayout.height(for: .home(bodyHeight: nil), maxHeight: 560) == 560)
    }

    @Test func sheetsKeepTheFullHeightEvenWhenHomeIsShort() {
        #expect(PocketLayout.height(for: .home(bodyHeight: 300), maxHeight: 560) < 560)
        #expect(PocketLayout.height(for: .sheet, maxHeight: 560) == 560)
        #expect(PocketLayout.height(for: .sheet, maxHeight: 400) == 400)
    }

    @Test func resultsHugTheirRowsWithinTheBounds() {
        // 64 (search) + 6 + n rows + gaps + 32 (keys) + 58 (footer)
        #expect(PocketLayout.height(for: .results(count: 1), maxHeight: 560) == 240)  // floor
        let expected: CGFloat = 64 + 6 + 138 + 4 + 32 + 58
        #expect(PocketLayout.height(for: .results(count: 3), maxHeight: 560) == expected)
        #expect(PocketLayout.height(for: .results(count: 12), maxHeight: 560) == 560)  // ceiling
    }

    @Test func resultsGrowOneRowAtATimeUntilTheCeiling() {
        let heights = (1...12).map { PocketLayout.height(for: .results(count: $0), maxHeight: 560) }
        #expect(heights == heights.sorted())
        #expect(heights.allSatisfy { (240...560).contains($0) })
        #expect(heights[5] - heights[4] == KeyletTokens.Layout.rowHeight + 2)
    }

    @Test func groupHeadingsAddTheirHeightToResults() {
        let plain = PocketLayout.height(for: .results(count: 3), maxHeight: 560)
        let grouped = PocketLayout.height(for: .results(count: 3, headings: 2), maxHeight: 560)
        #expect(grouped == plain + 2 * PocketLayout.headingHeight)
        #expect(PocketLayout.height(for: .results(count: 12, headings: 2), maxHeight: 560) == 560)
    }

    @Test func noResultsUseTheCompactEmptyState() {
        let empty = PocketLayout.height(for: .empty, maxHeight: 560)
        let expected: CGFloat = 64 + 170 + 58
        #expect(empty == expected)
        #expect(empty >= KeyletTokens.Layout.panelMinHeight)
        #expect(empty < 560)
    }

    @Test func nothingExceedsTheMax() {
        for kind in [PocketFitKind.home(bodyHeight: 700), .home(bodyHeight: nil), .sheet, .empty, .results(count: 1), .results(count: 50)] {
            #expect(PocketLayout.height(for: kind, maxHeight: 300) <= 300)
        }
    }

    // MARK: Motion

    @Test func keyboardNeverAnimates() {
        #expect(!PocketMotion.animates(.keyboard, reduceMotion: false))
        #expect(!PocketMotion.animates(.keyboard, reduceMotion: true))
    }

    @Test func pointerAnimatesUnlessReduceMotion() {
        #expect(PocketMotion.animates(.pointer, reduceMotion: false))
        #expect(!PocketMotion.animates(.pointer, reduceMotion: true))
    }

    @Test func fitDefaultsToAnInstantHome() {
        #expect(PocketFit() == PocketFit(kind: .home(bodyHeight: nil), trigger: .keyboard))
    }
}

@MainActor
@Suite struct LiveCodesTests {
    @Test func iosPausesWhenNotActive() {
        #expect(LiveCodes.shouldRun(visible: true, scenePhase: .active, pausesWhenInactive: true))
        #expect(!LiveCodes.shouldRun(visible: true, scenePhase: .inactive, pausesWhenInactive: true))
        #expect(!LiveCodes.shouldRun(visible: true, scenePhase: .background, pausesWhenInactive: true))
        #expect(!LiveCodes.shouldRun(visible: false, scenePhase: .active, pausesWhenInactive: true))
    }

    @Test func macKeepsTickingWhileInactive() {
        #expect(LiveCodes.shouldRun(visible: true, scenePhase: .inactive, pausesWhenInactive: false))
        #expect(!LiveCodes.shouldRun(visible: false, scenePhase: .inactive, pausesWhenInactive: false))
    }

    @Test func presentationTracksVisibility() {
        let p = PocketPresentation()
        #expect(!p.isVisible)
        p.willShow()
        #expect(p.isVisible)
        p.didHide()
        #expect(!p.isVisible)
    }
}

@MainActor
@Suite struct SidebarSnapTests {
    @Test func withinTwelvePointsSnapsToTheDefault() {
        #expect(SidebarSnap.snapTarget(for: 208) == 220)
        #expect(SidebarSnap.snapTarget(for: 232) == 220)
        #expect(SidebarSnap.snapTarget(for: 215.3) == 220)
    }

    @Test func beyondTwelveOrExactlyAtTheDefaultLeavesTheWidthAlone() {
        #expect(SidebarSnap.snapTarget(for: 207.9) == nil)
        #expect(SidebarSnap.snapTarget(for: 232.1) == nil)
        #expect(SidebarSnap.snapTarget(for: 220) == nil)
        #expect(SidebarSnap.snapTarget(for: 0) == nil)  // a hidden sidebar
        #expect(SidebarSnap.snapTarget(for: 300) == nil)
    }

    @Test func theDefaultIsInsideTheLimitsAndTheSnapWindowDoesNotReachThem() {
        #expect((SidebarSnap.minWidth...SidebarSnap.maxWidth).contains(SidebarSnap.defaultWidth))
        #expect(SidebarSnap.defaultWidth - SidebarSnap.threshold > SidebarSnap.minWidth)
        #expect(SidebarSnap.defaultWidth + SidebarSnap.threshold < SidebarSnap.maxWidth)
    }

    @Test func aClickNearTheDividerHitsIt() {
        #expect(SidebarSnap.isOnDivider(x: 223, dividerX: 220))
        #expect(SidebarSnap.isOnDivider(x: 212, dividerX: 220))
        #expect(!SidebarSnap.isOnDivider(x: 190, dividerX: 220))
    }
}
