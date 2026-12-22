import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// When the Mac last started, from the kernel (`kern.boottime`). Survives sleep and app restarts, changes on reboot.
public enum BootClock {
    /// Nil when the kernel doesn't say.
    public static func current() -> Date? {
        #if canImport(Darwin)
        var tv = timeval()
        var size = MemoryLayout<timeval>.stride
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, 2, &tv, &size, nil, 0) == 0, tv.tv_sec > 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000)
        #else
        return nil
        #endif
    }
}

/// "Require master password after restart" (ADR 0005, amendment 2026-12-05): quick unlock is not offered in a boot
/// session in which the master password hasn't been typed once.
public enum RestartPolicy {
    /// The kernel's boot time can move by a second or two when the clock is corrected; a real restart moves it by
    /// at least the time the Mac was off.
    public static let tolerance: TimeInterval = 60

    /// True when the Mac restarted since `stored`, the boot time recorded at the last master-password unlock.
    /// Fails closed: no record, or no current boot time, counts as a restart.
    public static func restarted(since stored: Date?, current: Date?) -> Bool {
        guard let stored, let current else { return true }
        return abs(current.timeIntervalSince(stored)) > tolerance
    }

    /// Whether quick unlock (Touch ID, PIN, unlock-with-Mac) may be offered now.
    public static func allowsQuickUnlock(required: Bool, stored: Date?, current: Date?) -> Bool {
        !required || !restarted(since: stored, current: current)
    }
}
