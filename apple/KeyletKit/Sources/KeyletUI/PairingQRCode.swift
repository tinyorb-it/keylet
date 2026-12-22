import CoreGraphics
import CoreImage.CIFilterBuiltins
import SwiftUI
import KeyletKit

/// The dark squares of a QR code, without its quiet zone.
struct QRMatrix: Equatable {
    let size: Int
    private let dark: [Bool]

    /// High error correction, so the mark in the middle doesn't stop a camera from reading it.
    init?(_ text: String) {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "H"
        guard let output = filter.outputImage,
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        let w = image.width, h = image.height
        var pixels = [UInt8](repeating: 255, count: w * h)
        let drawn = pixels.withUnsafeMutableBytes { buffer -> Bool in
            guard let context = CGContext(
                data: buffer.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w,
                space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return false }
            context.interpolationQuality = .none
            context.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        // The three finder squares touch every edge but one corner, so the dark area is the whole code.
        let set = pixels.indices.filter { pixels[$0] < 128 }
        guard drawn, let first = set.first,
              let left = set.map({ $0 % w }).min(), let right = set.map({ $0 % w }).max(),
              let last = set.last else { return nil }
        let top = first / w, bottom = last / w
        guard right - left == bottom - top, right - left >= 20 else { return nil }
        size = right - left + 1
        dark = (top...bottom).flatMap { y in (left...right).map { x in pixels[y * w + x] < 128 } }
    }

    subscript(x: Int, y: Int) -> Bool {
        x >= 0 && y >= 0 && x < size && y < size && dark[y * size + x]
    }

    /// One of the three 7x7 finder squares ("eyes"), which are drawn as whole shapes.
    func isFinder(_ x: Int, _ y: Int) -> Bool {
        (x < 7 && y < 7) || (x >= size - 7 && y < 7) || (x < 7 && y >= size - 7)
    }
}

/// The pairing code in Keylet's colours: joined, rounded squares and the key in the middle. Always dark
/// on white, in dark mode too, because cameras read that best.
struct PairingQRCode: View {
    let text: String
    var side: CGFloat = 232

    /// Fixed colours: the code never follows the theme.
    private static let ink = Color(red: 0x3D / 255, green: 0x2B / 255, blue: 0xB5 / 255)
    private static let brand = Color(red: 0x5B / 255, green: 0x45 / 255, blue: 0xE0 / 255)
    /// Light border a camera needs around the code, in modules (the standard asks for four).
    private static let quiet = 4
    /// Modules left free for the mark, and the mark itself.
    private static let hole = 9, mark = 7.6

    var body: some View {
        if let matrix = QRMatrix(text) {
            Canvas { context, canvas in
                Self.draw(matrix, in: &context, side: min(canvas.width, canvas.height))
            }
            .frame(width: side, height: side)
            .background(.white, in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet))
            .overlay {
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet)
                    .strokeBorder(KeyletHairline(), lineWidth: 1)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Pairing QR code")
            .accessibilityHint("Scan it with Keylet on your new device")
            .accessibilityAddTraits(.isImage)
        }
    }

    private static func draw(_ matrix: QRMatrix, in context: inout GraphicsContext, side: CGFloat) {
        let n = matrix.size
        let unit = side / CGFloat(n + 2 * quiet)
        context.translateBy(x: CGFloat(quiet) * unit, y: CGFloat(quiet) * unit)
        context.scaleBy(x: unit, y: unit)

        let from = (n - hole) / 2, to = from + hole
        func shown(_ x: Int, _ y: Int) -> Bool {
            matrix[x, y] && !matrix.isFinder(x, y) && !((from..<to).contains(x) && (from..<to).contains(y))
        }
        // One path, so neighbours join without a seam. A corner is round only where nothing touches it.
        var modules = Path()
        for y in 0..<n {
            for x in 0..<n where shown(x, y) {
                let up = shown(x, y - 1), down = shown(x, y + 1), left = shown(x - 1, y), right = shown(x + 1, y)
                let r = 0.46
                modules.addPath(UnevenRoundedRectangle(
                    topLeadingRadius: up || left ? 0 : r, bottomLeadingRadius: down || left ? 0 : r,
                    bottomTrailingRadius: down || right ? 0 : r, topTrailingRadius: up || right ? 0 : r
                ).path(in: CGRect(x: x, y: y, width: 1, height: 1)))
            }
        }
        context.fill(modules, with: .color(ink))

        for (x, y) in [(0, 0), (n - 7, 0), (0, n - 7)] {
            let eye = CGRect(x: x, y: y, width: 7, height: 7)
            context.stroke(
                RoundedRectangle(cornerRadius: 1.9).path(in: eye.insetBy(dx: 0.5, dy: 0.5)),
                with: .color(brand), lineWidth: 1)
            context.fill(RoundedRectangle(cornerRadius: 0.95).path(in: eye.insetBy(dx: 2, dy: 2)), with: .color(ink))
        }

        let inset = (Double(n) - mark) / 2
        let tile = CGRect(x: inset, y: inset, width: mark, height: mark)
        context.fill(RoundedRectangle(cornerRadius: mark * 0.24).path(in: tile), with: .color(brand))
        context.fill(KeyletMark().path(in: tile), with: .color(.white))
    }
}

/// The key from the app icon, on the icon's 128-point grid.
nonisolated struct KeyletMark: Shape {
    func path(in rect: CGRect) -> Path {
        // Drawn lying along the x axis from the middle of the ring, then turned 45° as in the icon.
        var blade = Path()
        blade.addLines([
            CGPoint(x: 21, y: -6), CGPoint(x: 79, y: -6), CGPoint(x: 79, y: 18), CGPoint(x: 69, y: 18),
            CGPoint(x: 69, y: 6), CGPoint(x: 62, y: 6), CGPoint(x: 62, y: 15), CGPoint(x: 52, y: 15),
            CGPoint(x: 52, y: 6), CGPoint(x: 21, y: 6),
        ])
        blade.closeSubpath()
        let key = Path(ellipseIn: CGRect(x: -22, y: -22, width: 44, height: 44))
            .union(blade)
            .subtracting(Path(ellipseIn: CGRect(x: -10, y: -10, width: 20, height: 20)))
        let scale = min(rect.width, rect.height) / 128
        return key.applying(
            CGAffineTransform(translationX: rect.midX, y: rect.midY)
                .scaledBy(x: scale, y: scale)
                .translatedBy(x: -16, y: -16)
                .rotated(by: .pi / 4))
    }
}

/// The four pictures both devices show.
struct PairingPictures: View {
    let pictures: [String]

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            ForEach(Array(pictures.enumerated()), id: \.offset) { _, emoji in
                Text(emoji).font(.system(size: 40))
            }
        }
        .frame(maxWidth: .infinity)
        .padding(KeyletTokens.Spacing.lg)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Four pictures to compare")
        .accessibilityValue(pictures.joined(separator: ", "))
    }
}
