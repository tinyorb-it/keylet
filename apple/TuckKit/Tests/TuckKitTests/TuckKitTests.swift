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
        #expect(TuckTokens.HitTargets.mobile == 44)
        #expect(TuckTokens.HitTargets.desktop == 28)
    }

    @Test func motionTokens() {
        #expect(TuckTokens.Motion.pressDuration == 0.12)
        #expect(TuckTokens.Motion.tuckDuration == 0.35)
        #expect(TuckTokens.Motion.easeOut == [0.23, 1, 0.32, 1])
    }

    @Test func monogramHasEightHues() {
        #expect(TuckTokens.Monogram.all.count == 8)
    }
}
