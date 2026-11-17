import Testing
@testable import TuckKit

@Suite struct TuckKitTests {
    @Test func versionIsPlaceholder() {
        #expect(TuckKit.version == "0.0.0")
    }

    @Test func shapeTokens() {
        #expect(TuckTokens.Radii.row == 10)
        #expect(TuckTokens.Radii.card == 16)
        #expect(TuckTokens.Radii.sheet == 24)
        #expect(TuckTokens.Radii.field == 22)
        #expect(TuckTokens.Radii.button == 12)
        #expect(TuckTokens.Radii.buttonXl == 16)
        #expect(TuckTokens.Radii.chip == 10)
        #expect(TuckTokens.Radii.monogramHero == 26)
        #expect(TuckTokens.Monogram.radiusRatio == 0.3)
        #expect(TuckTokens.HitTargets.mobile == 44)
        #expect(TuckTokens.HitTargets.desktop == 28)
    }

    @Test func motionTokens() {
        #expect(TuckTokens.Motion.pressDuration == 0.16)
        #expect(TuckTokens.Motion.colorDuration == 0.12)
        #expect(TuckTokens.Motion.sheetOpenDuration == 0.28)
        #expect(TuckTokens.Motion.sheetCloseDuration == 0.24)
        #expect(TuckTokens.Motion.tuckDuration == 0.36)
        #expect(TuckTokens.Motion.drainDuration == 30)
        #expect(TuckTokens.Motion.easeOut == [0.23, 1, 0.32, 1])
    }

    @Test func layoutAndTypeTokens() {
        #expect(TuckTokens.Layout.panelWidth == 360)
        #expect(TuckTokens.Layout.panelHeight == 560)
        #expect(TuckTokens.Layout.footerHeight == 58)
        #expect(TuckTokens.Layout.monogramHero == 84)
        #expect(TuckTokens.Spacing.xl == 20)
        #expect(TuckTokens.Typography.display.size == 26)
        #expect(TuckTokens.Typography.code.tabular)
    }

    @Test func monogramHasEightHues() {
        #expect(TuckTokens.Monogram.all.count == 8)
    }
}
