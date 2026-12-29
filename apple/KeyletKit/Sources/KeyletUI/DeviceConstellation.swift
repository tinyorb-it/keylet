import SwiftUI
import KeyletKit

enum DeviceState: Equatable {
    case upToDate, waiting, warning
    /// Higher is more urgent.
    var severity: Int { switch self { case .warning: 2; case .waiting: 1; case .upToDate: 0 } }
}

extension DeviceCopy {
    /// Active devices only. A warning wins; this device always counts as up to date.
    static func state(_ d: DeviceSummary) -> DeviceState {
        if !warnings(d).isEmpty { return .warning }
        return d.isThisDevice || d.upToDate ? .upToDate : .waiting
    }

    /// Green and amber are left out: they sit next to the OK and Warn status colours and would read as a state.
    static let palette: [Color] = [
        KeyletTokens.Monogram.rose, KeyletTokens.Monogram.orange, KeyletTokens.Monogram.teal,
        KeyletTokens.Monogram.blue, KeyletTokens.Monogram.indigo, KeyletTokens.Monogram.purple,
    ]

    static func hueIndex(_ d: DeviceSummary) -> Int {
        MonogramHash.hueIndex(for: hex(d.id), count: palette.count)
    }

    /// One hue per active device, distinct while there are hues left: each takes its hashed hue or the next free one.
    /// Assigned in id order, so the result doesn't depend on how the list is sorted.
    static func hueIndices(_ devices: [DeviceSummary]) -> [Data: Int] {
        let count = palette.count
        var taken = Set<Int>(), out: [Data: Int] = [:]
        for d in devices.filter({ $0.status == .active }).sorted(by: { hex($0.id) < hex($1.id) }) {
            var i = hueIndex(d)
            if taken.count < count { while taken.contains(i) { i = (i + 1) % count } }
            taken.insert(i)
            out[d.id] = i
        }
        return out
    }

    private static func hex(_ id: Data) -> String { id.map { String(format: "%02x", $0) }.joined() }

    static func stateWords(_ d: DeviceSummary) -> String {
        switch state(d) {
        case .upToDate: return "up to date"
        case .waiting: return d.syncKnown ? "waiting to sync" : "sync status unknown"
        case .warning:
            guard let first = warnings(d).first else { return "needs attention" }
            return "needs attention: " + first.prefix(1).lowercased() + first.dropFirst()
        }
    }

    /// What VoiceOver says for the whole picture.
    static func constellationValue(this: DeviceSummary?, others: [DeviceSummary]) -> String {
        let intro: String
        if let this {
            if others.isEmpty { return "\(name(this)), this device. No other devices yet." }
            intro = "\(name(this)), this device, in the middle. Around it: "
        } else {
            intro = "Around this device: "
        }
        let (listed, hidden) = ConstellationLayout.pick(others)
        var parts = listed.map { "\(name($0)), \(stateWords($0))" }
        if !hidden.isEmpty {
            let k = hidden.filter { state($0) == .warning }.count
            parts.append("and \(hidden.count) more" + (k > 0 ? ", \(k) needing attention" : ""))
        }
        return intro + parts.joined(separator: "; ") + "."
    }
}

/// Where the nodes sit, pure so it can be tested.
enum ConstellationLayout {
    static let maxSatellites = 6

    static func slots(for count: Int) -> (shown: Int, overflow: Int) {
        count <= maxSatellites ? (max(count, 0), 0) : (maxSatellites - 1, count - (maxSatellites - 1))
    }

    /// Which devices get a node. Past the limit the least urgent are folded into "+N", so a warning is never hidden.
    static func pick(_ others: [DeviceSummary]) -> (shown: [DeviceSummary], hidden: [DeviceSummary]) {
        guard others.count > maxSatellites else { return (others, []) }
        func rank(_ d: DeviceSummary) -> Int {
            switch DeviceCopy.state(d) { case .warning: 0; case .waiting: 1; case .upToDate: 2 }
        }
        let keep = Set(others.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }
            .prefix(maxSatellites - 1).map(\.offset))
        let indexed = Array(others.enumerated())
        return (indexed.filter { keep.contains($0.offset) }.map(\.element),
                indexed.filter { !keep.contains($0.offset) }.map(\.element))
    }

    /// Clockwise from the top; one or two nodes sit east (and west) so the pair reads as a line through the centre.
    static func angles(count: Int) -> [Double] {
        switch count {
        case ..<1: return []
        case 1: return [0]
        case 2: return [0, .pi]
        default: return (0..<count).map { -Double.pi / 2 + Double($0) * 2 * .pi / Double(count) }
        }
    }

    static func point(angle: Double, in size: CGSize, rx: CGFloat, ry: CGFloat, rtl: Bool) -> CGPoint {
        let dx = rx * CGFloat(cos(angle))
        return CGPoint(x: size.width / 2 + (rtl ? -dx : dx), y: size.height / 2 + ry * CGFloat(sin(angle)))
    }
}

/// A device's hue circle with its platform glyph. Removed or lost devices stay neutral.
struct DeviceAvatar: View {
    let device: DeviceSummary
    let size: CGFloat
    var badge: CGFloat?
    /// From `DeviceCopy.hueIndices`, so devices on one screen don't share a colour.
    var hue: Int?

    var body: some View {
        let active = device.status == .active
        let glyph = Image(systemName: DeviceCopy.symbol(platform: DeviceCopy.platform(device)))
        Group {
            if active {
                glyph.font(.system(size: size * 0.42, weight: .medium))
                    // Monochrome: some device symbols default to two tones, which washes the glyph into the hue.
                    .symbolRenderingMode(.monochrome)
                    .foregroundStyle(KeyletTokens.Monogram.text)
                    .frame(width: size, height: size)
                    .background(Circle().fill(DeviceCopy.palette[hue ?? DeviceCopy.hueIndex(device)]))
                    .padding(2)
                    .background(Circle().fill(KeyletTokens.Fills.avatarRing))
            } else {
                glyph.font(.system(size: size * 0.46))
                    .foregroundStyle(KeyletTokens.Colors.ink)
                    .frame(width: size, height: size)
                    .background(Circle().fill(KeyletTokens.Fills.avatarRing))
                    .overlay(Circle().strokeBorder(KeyletHairline(), lineWidth: 1))
            }
        }
        .overlay(alignment: .bottomTrailing) {
            if active, let badge {
                DeviceStatusBadge(state: DeviceCopy.state(device), size: badge).offset(x: badge * 0.2, y: badge * 0.2)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Filled check = up to date, hollow ring = waiting, filled triangle or exclamation = warning.
struct DeviceStatusBadge: View {
    let state: DeviceState
    let size: CGFloat
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        shape
            .frame(width: size, height: size)
            .padding(2)
            .background(Circle().fill(KeyletTokens.Fills.avatarRing))
            .accessibilityHidden(true)
    }

    @ViewBuilder private var shape: some View {
        switch state {
        case .upToDate:
            Circle().fill(KeyletTokens.Colors.ok).overlay {
                if size >= 12 {
                    Image(systemName: "checkmark").font(.system(size: size * 0.55, weight: .bold))
                        .foregroundStyle(KeyletTokens.Colors.paper)
                }
            }
        case .waiting:
            Circle().fill(KeyletTokens.Colors.paper)
                .overlay(Circle().strokeBorder(KeyletTokens.Colors.ok, lineWidth: contrast == .increased ? max(size * 0.22, 2) : max(size * 0.17, 1.5)))
        case .warning:
            if size >= 12 {
                Circle().fill(KeyletTokens.Colors.warn).overlay {
                    Image(systemName: "exclamationmark").font(.system(size: size * 0.6, weight: .heavy))
                        .foregroundStyle(KeyletTokens.Colors.paper)
                }
            } else {
                TriangleShape().fill(KeyletTokens.Colors.warn)
            }
        }
    }
}

private struct TriangleShape: Shape {
    nonisolated func path(in r: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: r.midX, y: r.minY))
        p.addLine(to: CGPoint(x: r.maxX, y: r.maxY))
        p.addLine(to: CGPoint(x: r.minX, y: r.maxY))
        p.closeSubpath()
        return p
    }
}

/// This device in the middle, the other active devices on an orbit, one line each showing its state.
/// One VoiceOver element: the list below is the detailed, actionable view.
struct DeviceConstellation: View {
    let thisDevice: DeviceSummary?
    let others: [DeviceSummary]
    var hues: [Data: Int] = [:]
    var compact = false

    @Environment(\.layoutDirection) private var direction
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// With three or more others a node can sit straight above or below the centre, so the full height keeps a visible
    /// connector there (~13 pt; ry = height/2 − satellite/2 − 6 clears centre/2 + halo + satellite/2 + ~20).
    /// With up to two, the nodes sit east and west on the centre line, so the extra height would be dead space.
    private var height: CGFloat { (others.count <= 2 ? (compact ? 116 : 148) : (compact ? 164 : 212)) * scale }
    private var centre: CGFloat { (compact ? 40 : 56) * scale }
    private var satellite: CGFloat { (compact ? 30 : 44) * scale }
    private var badge: CGFloat { (compact ? 15 : 18) * scale }
    /// The halo ring's distance outside the centre avatar.
    private var halo: CGFloat { (compact ? 5 : 6) * scale }
    /// Follows Dynamic Type a little so the picture keeps pace with the text, but never grows past 1.25x.
    #if os(iOS)
    @ScaledMetric(relativeTo: .title) private var scaled: CGFloat = 1
    private var scale: CGFloat { min(max(scaled, 1), 1.25) }
    #else
    private var scale: CGFloat { 1 }
    #endif
    private var increased: Bool { contrast == .increased }

    var body: some View {
        let (shown, hidden) = ConstellationLayout.pick(others)
        let worst = hidden.map(DeviceCopy.state).min { $0.severity > $1.severity }
        GeometryReader { geo in
            let size = geo.size
            let rx = max(min(size.width / 2 - satellite / 2 - 10, 150), 0)
            let ry = max(size.height / 2 - satellite / 2 - 6, 0)
            let total = shown.count + (hidden.isEmpty ? 0 : 1)
            let angles = ConstellationLayout.angles(count: total)
            let mid = CGPoint(x: size.width / 2, y: size.height / 2)
            let rtl = direction == .rightToLeft
            let points = angles.map { ConstellationLayout.point(angle: $0, in: size, rx: rx, ry: ry, rtl: rtl) }

            ZStack {
                Ellipse()
                    .stroke(KeyletHairline(), lineWidth: increased ? 1.5 : 1)
                    .frame(width: rx * 2, height: ry * 2)
                    .position(mid)
                ForEach(Array(shown.enumerated()), id: \.element.id) { i, d in
                    connector(from: mid, to: points[i], radius: satellite / 2, state: DeviceCopy.state(d))
                        .transition(transition)
                }
                if let worst {
                    connector(from: mid, to: points[shown.count], radius: satellite / 2, state: worst)
                }
                ForEach(Array(shown.enumerated()), id: \.element.id) { i, d in
                    DeviceAvatar(device: d, size: satellite, badge: badge, hue: hues[d.id])
                        .position(points[i])
                        .transition(transition)
                }
                if let worst { overflowNode(hidden.count, worst: worst).position(points[shown.count]) }
                if let thisDevice {
                    Circle().stroke(KeyletHairline(), lineWidth: 1)
                        .frame(width: centre + 2 * halo, height: centre + 2 * halo)
                        .position(mid)
                    DeviceAvatar(device: thisDevice, size: centre, hue: hues[thisDevice.id]).position(mid)
                }
            }
        }
        .frame(height: height)
        // After the frame, so a removal that drops to two others shrinks the picture with the same spring.
        .animation(reduceMotion ? nil : .spring(duration: 0.4, bounce: 0.15), value: others.map(\.id))
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Device map")
        .accessibilityValue(DeviceCopy.constellationValue(this: thisDevice, others: others))
        .accessibilityAddTraits(.isImage)
        .accessibilityIdentifier("devices.constellation")
    }

    private var transition: AnyTransition {
        reduceMotion ? .identity : .opacity.combined(with: .scale(scale: 0.85))
    }

    private func overflowNode(_ n: Int, worst: DeviceState) -> some View {
        Text("+\(n)")
            .font(.system(size: max(satellite * 0.34, 11), weight: .semibold, design: .rounded))
            .foregroundStyle(KeyletInk2())
            .frame(width: satellite, height: satellite)
            .background(Circle().fill(KeyletTokens.Fills.avatarRing))
            .overlay(Circle().strokeBorder(KeyletHairline(), lineWidth: 1))
            .overlay(alignment: .bottomTrailing) {
                DeviceStatusBadge(state: worst, size: badge).offset(x: badge * 0.2, y: badge * 0.2)
            }
    }

    /// Line style carries the state without colour: solid = up to date, even dash = waiting, long-short dash = warning.
    private func connector(from a: CGPoint, to b: CGPoint, radius: CGFloat, state: DeviceState) -> some View {
        let dx = b.x - a.x, dy = b.y - a.y
        let len = max((dx * dx + dy * dy).squareRoot(), 1)
        let (ux, uy) = (dx / len, dy / len)
        let start = centre / 2 + halo + 3
        let end = radius + 2 + 3
        let path = Path { p in
            guard len > start + end else { return }
            p.move(to: CGPoint(x: a.x + ux * start, y: a.y + uy * start))
            p.addLine(to: CGPoint(x: b.x - ux * end, y: b.y - uy * end))
        }
        let width: CGFloat = increased ? 2.5 : 1.5
        return Group {
            switch state {
            case .upToDate:
                path.stroke(KeyletTokens.Colors.ok, style: StrokeStyle(lineWidth: width, lineCap: .round))
            case .warning:
                path.stroke(KeyletTokens.Colors.warn, style: StrokeStyle(lineWidth: width, lineCap: .round, dash: [10, 4, 2, 4]))
            case .waiting:
                path.stroke(KeyletInk2(), style: StrokeStyle(lineWidth: width, lineCap: .round, dash: [4, 4]))
            }
        }
    }
}
