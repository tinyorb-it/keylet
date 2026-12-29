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

    init(_ r: DeviceStatusRecord) {
        self = switch r {
        case .active: .active
        case .removed: .removed
        case .lost: .lost
        }
    }
}

/// Where a removed device's remote wipe stands (ADR 0008 §3).
public enum DeviceWipeStatus: Equatable, Sendable {
    /// No wipe was ordered.
    case none
    /// "Removed — wipe pending": ordered, no report yet.
    case pending(since: Date)
    /// "Device reported wiped on <date>". A report, not proof.
    case reported(at: Date)

    init(_ r: DeviceWipeRecord) {
        func date(_ ms: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(ms) / 1000) }
        self = switch r {
        case .none: .none
        case .pending(let ms): .pending(since: date(ms))
        case .reported(let ms): .reported(at: date(ms))
        }
    }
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
    /// Whether `upToDate` can be told at all. Not for a device added after the upgrade: the core reports no
    /// acknowledgements for it.
    public let syncKnown: Bool
    /// Its remote wipe, if one was ordered.
    public let wipe: DeviceWipeStatus
    /// It can receive "Lock all devices"; false shows "Can't receive Lock all yet".
    public let receivesLockAll: Bool

    /// For building values directly, e.g. in tests.
    public init(id: Data, isThisDevice: Bool = false, status: DeviceStatus = .active, trusted: Bool = true,
                name: String? = nil, platform: String? = nil, model: String? = nil,
                clockDrift: Bool = false, equivocation: Bool = false, upToDate: Bool = false, syncKnown: Bool = true,
                wipe: DeviceWipeStatus = .none, receivesLockAll: Bool = true) {
        self.id = id
        self.isThisDevice = isThisDevice
        self.status = status
        self.trusted = trusted
        self.name = name
        self.platform = platform
        self.model = model
        self.clockDrift = clockDrift
        self.equivocation = equivocation
        self.upToDate = upToDate
        self.syncKnown = syncKnown
        self.wipe = wipe
        self.receivesLockAll = receivesLockAll
    }

    init(_ r: DeviceSummaryRecord) {
        id = r.id
        isThisDevice = r.thisDevice
        status = DeviceStatus(r.status)
        trusted = r.trusted
        name = r.meta?.name
        platform = r.meta?.platform
        model = r.meta?.model
        clockDrift = r.clockDrift
        equivocation = r.equivocation
        upToDate = r.upToDate
        syncKnown = true
        wipe = DeviceWipeStatus(r.wipe)
        receivesLockAll = r.receivesLockAll
    }

    /// A device on the post-quantum list, with what the sync engine's list knows about it. A device that
    /// is only on the chain was added after the upgrade: "Lock all devices" goes to every active device there.
    init(_ r: ChainDeviceRecord, known: DeviceSummary?) {
        self.init(
            id: r.id, isThisDevice: r.thisDevice, status: DeviceStatus(r.status), trusted: known?.trusted ?? true,
            name: r.meta?.name ?? known?.name, platform: r.meta?.platform ?? known?.platform,
            model: r.meta?.model ?? known?.model, clockDrift: known?.clockDrift ?? false,
            equivocation: known?.equivocation ?? false, upToDate: known?.upToDate ?? false,
            syncKnown: known != nil || r.thisDevice, wipe: DeviceWipeStatus(r.wipe),
            receivesLockAll: known?.receivesLockAll ?? true)
    }
}
