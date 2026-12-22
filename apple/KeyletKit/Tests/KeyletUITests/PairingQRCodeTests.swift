import CoreImage
import SwiftUI
import Testing
@testable import KeyletUI

/// The styled code must still be a code: these read the drawing back the way a camera would.
@MainActor
@Suite struct PairingQRCodeTests {
    private func read(_ image: CGImage) -> [String] {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: CIImage(cgImage: image)) ?? []).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }

    private func render(_ text: String, dark: Bool, scale: CGFloat) -> CGImage? {
        let renderer = ImageRenderer(
            content: PairingQRCode(text: text).padding(20).background(dark ? Color.black : .white)
                .environment(\.colorScheme, dark ? .dark : .light))
        renderer.scale = scale
        return renderer.cgImage
    }

    @Test(arguments: [false, true]) func theStyledCodeCanBeRead(dark: Bool) throws {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        // Several payloads: which squares the mark covers differs each time.
        for seed in 0..<20 {
            let text = "KEYLET1:" + String((0..<31).map { alphabet[(seed * 37 + $0 * ($0 + seed + 7)) % 32] })
            for scale in [1.0, 2.0] {
                let image = try #require(render(text, dark: dark, scale: scale))
                #expect(read(image) == [text], "seed \(seed), scale \(scale), dark \(dark)")
            }
        }
    }

    @Test func theMatrixHasNoQuietZone() throws {
        let matrix = try #require(QRMatrix("KEYLET1:ABCDEFGHIJKLMNOPQRSTUVWXYZ23456"))
        #expect((matrix.size - 17) % 4 == 0, "a QR code is 17 + 4v squares wide")
        #expect(matrix[0, 0] && matrix[matrix.size - 1, 0] && matrix[0, matrix.size - 1])
        #expect(!matrix[7, 7])
    }

    /// Writes the drawing for a person to look at: `KEYLET_QR_SHOT=/path/to/file.png`.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYLET_QR_SHOT"] != nil)) func shot() throws {
        let path = try #require(ProcessInfo.processInfo.environment["KEYLET_QR_SHOT"])
        let image = try #require(render("KEYLET1:ABCDEFGHIJKLMNOPQRSTUVWXYZ23456", dark: true, scale: 3))
        let png = CIContext().pngRepresentation(
            of: CIImage(cgImage: image), format: .RGBA8, colorSpace: CGColorSpaceCreateDeviceRGB())
        try #require(png).write(to: URL(fileURLWithPath: path))
    }
}
