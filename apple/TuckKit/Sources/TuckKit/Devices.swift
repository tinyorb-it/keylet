import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// What this device tells the vault about itself (name, platform, hardware model). It is
/// sealed under the vault key before it reaches the sync log.
public struct DeviceMeta: Equatable, Sendable {
    public var name: String
    public var platform: String
    public var model: String

    public init(name: String, platform: String, model: String) {
        self.name = name
        self.platform = platform
        self.model = model
    }

    /// This device, as the OS describes it.
    public static var current: DeviceMeta {
        #if os(macOS)
        return DeviceMeta(
            name: Host.current().localizedName ?? "Mac", platform: "macOS",
            model: sysctlString("hw.model") ?? "Mac")
        #else
        let platform = UIDevice.current.userInterfaceIdiom == .pad ? "iPadOS" : "iOS"
        return DeviceMeta(name: UIDevice.current.name, platform: platform, model: machineIdentifier())
        #endif
    }

    var record: DeviceMetaRecord { DeviceMetaRecord(name: name, platform: platform, model: model) }
}

#if os(macOS)
private func sysctlString(_ key: String) -> String? {
    var size = 0
    guard sysctlbyname(key, nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var buf = [CChar](repeating: 0, count: size)
    guard sysctlbyname(key, &buf, &size, nil, 0) == 0 else { return nil }
    return String(cString: buf)
}
#else
private func machineIdentifier() -> String {
    var info = utsname()
    uname(&info)
    return withUnsafeBytes(of: &info.machine) { raw in
        String(cString: raw.bindMemory(to: CChar.self).baseAddress!)
    }
}
#endif

/// A device's standing in the vault.
public enum DeviceStatus: Equatable, Sendable {
    case active, removed, lost
}

/// One row of the device list.
public struct DeviceSummary: Equatable, Sendable, Identifiable {
    /// The 16-byte device id.
    public let id: Data
    public let isThisDevice: Bool
    public let status: DeviceStatus
    public let trusted: Bool
    public let name: String?
    public let platform: String?
    public let model: String?
    /// The device sent a clock more than 24 hours ahead of this one.
    public let clockDrift: Bool
    /// The device signed two different records for one position; it may be compromised.
    public let equivocation: Bool
    /// This device holds everything the other device has acknowledged.
    public let upToDate: Bool

    init(_ r: DeviceSummaryRecord) {
        id = r.id
        isThisDevice = r.thisDevice
        status = switch r.status {
        case .active: .active
        case .removed: .removed
        case .lost: .lost
        }
        trusted = r.trusted
        name = r.meta?.name
        platform = r.meta?.platform
        model = r.meta?.model
        clockDrift = r.clockDrift
        equivocation = r.equivocation
        upToDate = r.upToDate
    }
}
