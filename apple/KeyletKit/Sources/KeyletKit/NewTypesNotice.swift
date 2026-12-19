import Foundation

/// The one-time notice shown when the first non-login item or collection is made (ADR 0011 §7, owner decision:
/// warn and name the devices, never block).
///
/// The core does not publish what Keylet version a device runs (device records carry a name, platform and model
/// only), so every other active device is one that "may" run an older Keylet. The notice names them when it can.
public struct NewTypesNotice: Equatable, Sendable {
    /// Names of the other devices in the vault, in the order the core lists them.
    public let deviceNames: [String]

    public init(deviceNames: [String]) { self.deviceNames = deviceNames }

    /// Nil when there is nothing to warn about: no other active device.
    public static func make(devices: [DeviceSummary]) -> NewTypesNotice? {
        let others = devices.filter { !$0.isThisDevice && $0.status == .active }
        guard !others.isEmpty else { return nil }
        let names = others.map { d in
            let n = (d.name ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !n.isEmpty { return n }
            let p = (d.platform ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return p.isEmpty ? "Another device" : "A \(p) device"
        }
        return NewTypesNotice(deviceNames: names)
    }

    public static let title = "Other devices may not show this yet"

    /// Plain words: names the devices, then says what an old one does.
    public var message: String {
        let list = Self.joined(deviceNames)
        return "\(list) may not have updated Keylet. Devices that haven't updated Keylet won't show notes, cards, identities, SSH keys or collections yet. Nothing is lost: they appear once the device is updated."
    }

    /// "A", "A and B", "A, B and C".
    static func joined(_ names: [String]) -> String {
        switch names.count {
        case 0: ""
        case 1: names[0]
        case 2: "\(names[0]) and \(names[1])"
        default: names.dropLast().joined(separator: ", ") + " and " + names[names.count - 1]
        }
    }
}
