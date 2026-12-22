import AppKit
import SwiftUI
import Testing
import KeyletKit

/// The Swift tokens (generated from design/tokens.json) hold the WCAG AA contrast the design promises, resolved the
/// way the app resolves them: under the light and the dark appearance. `node tools/check-contrast.mjs` checks the
/// same source values plus the glass worst case; this catches a generator or palette change on the Apple side.
@MainActor
@Suite struct TokenContrastTests {
    private func rgb(_ color: Color, dark: Bool) -> (Double, Double, Double) {
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
        var out = (0.0, 0.0, 0.0)
        appearance.performAsCurrentDrawingAppearance {
            let c = NSColor(color).usingColorSpace(.sRGB) ?? .black
            out = (Double(c.redComponent), Double(c.greenComponent), Double(c.blueComponent))
        }
        return out
    }

    private func luminance(_ c: (Double, Double, Double)) -> Double {
        func f(_ v: Double) -> Double { v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4) }
        return 0.2126 * f(c.0) + 0.7152 * f(c.1) + 0.0722 * f(c.2)
    }

    private func ratio(_ a: Color, _ b: Color, dark: Bool) -> Double {
        let la = luminance(rgb(a, dark: dark)), lb = luminance(rgb(b, dark: dark))
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
    }

    private typealias C = KeyletTokens.Colors

    @Test(arguments: [false, true])
    func textMeetsAAOnPaper(dark: Bool) {
        let paper = C.paper
        for (name, color) in [("ink", C.ink), ("ink2", C.ink2), ("ink2Contrast", C.ink2Contrast), ("lining", C.lining),
                              ("liningInk", C.liningInk), ("ok", C.ok), ("warn", C.warn), ("danger", C.danger)] {
            #expect(ratio(color, paper, dark: dark) >= 4.5, "\(name) on paper, dark=\(dark)")
        }
    }

    @Test(arguments: [false, true])
    func labelsOnFilledControlsMeetAA(dark: Bool) {
        #expect(ratio(C.liningOn, C.lining, dark: dark) >= 4.5)
        #expect(ratio(C.dangerOn, C.danger, dark: dark) >= 4.5)
    }

    @Test(arguments: [false, true])
    func uiPartsMeetThreeToOneOnPaper(dark: Bool) {
        // Focus ring (ink), the code ring's arc (lining), status marks.
        for (name, color) in [("ink", C.ink), ("lining", C.lining), ("ok", C.ok), ("warn", C.warn), ("danger", C.danger)] {
            #expect(ratio(color, C.paper, dark: dark) >= 3, "\(name) on paper, dark=\(dark)")
        }
    }

    /// Guards the test itself: both appearances resolve, and to the values `check-contrast.mjs` prints.
    @Test func resolvesBothAppearances() {
        #expect(abs(ratio(C.ink, C.paper, dark: false) - 16.91) < 0.1)
        #expect(abs(ratio(C.ink, C.paper, dark: true) - 16.38) < 0.1)
        #expect(abs(ratio(C.liningOn, C.lining, dark: true) - 8.05) < 0.1, "dark lining after the ring fix")
    }

    @Test func monogramLetterMeetsAAOnEveryHue() {
        for (i, hue) in KeyletTokens.Monogram.all.enumerated() {
            #expect(ratio(KeyletTokens.Monogram.text, hue, dark: false) >= 4.5, "hue \(i)")
        }
    }
}
