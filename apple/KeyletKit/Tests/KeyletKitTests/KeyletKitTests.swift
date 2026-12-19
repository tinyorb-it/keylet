import Testing
@testable import KeyletKit

@Suite struct KeyletKitTests {
    @Test func versionIsPlaceholder() {
        #expect(KeyletKit.version == "0.0.0")
    }

    @Test func shapeTokens() {
        #expect(KeyletTokens.Radii.row == 10)
        #expect(KeyletTokens.Radii.card == 16)
        #expect(KeyletTokens.Radii.sheet == 24)
        #expect(KeyletTokens.Radii.field == 22)
        #expect(KeyletTokens.Radii.button == 12)
        #expect(KeyletTokens.Radii.buttonXl == 16)
        #expect(KeyletTokens.Radii.chip == 10)
        #expect(KeyletTokens.Radii.monogramHero == 26)
        #expect(KeyletTokens.Monogram.radiusRatio == 0.3)
        #expect(KeyletTokens.HitTargets.mobile == 44)
        #expect(KeyletTokens.HitTargets.desktop == 28)
    }

    @Test func motionTokens() {
        #expect(KeyletTokens.Motion.pressDuration == 0.16)
        #expect(KeyletTokens.Motion.colorDuration == 0.12)
        #expect(KeyletTokens.Motion.sheetOpenDuration == 0.28)
        #expect(KeyletTokens.Motion.sheetCloseDuration == 0.24)
        #expect(KeyletTokens.Motion.keyletDuration == 0.36)
        #expect(KeyletTokens.Motion.drainDuration == 30)
        #expect(KeyletTokens.Motion.easeOut == [0.23, 1, 0.32, 1])
    }

    @Test func layoutAndTypeTokens() {
        #expect(KeyletTokens.Layout.panelWidth == 360)
        #expect(KeyletTokens.Layout.panelHeight == 560)
        #expect(KeyletTokens.Layout.footerHeight == 58)
        #expect(KeyletTokens.Layout.monogramHero == 84)
        #expect(KeyletTokens.Spacing.xl == 20)
        #expect(KeyletTokens.Typography.display.size == 26)
        #expect(KeyletTokens.Typography.code.tabular)
    }

    @Test func monogramHasEightHues() {
        #expect(KeyletTokens.Monogram.all.count == 8)
    }
}
