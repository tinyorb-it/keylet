#if os(macOS)
import Darwin
#endif

/// Strict mode (ADR 0009 v1, ADR 0012 §6 phase 1): does the browser that started the native-messaging host
/// run under automation? The Swift copy of `core/keylet-agent-host/src/strict.rs`; both are checked against
/// `core/vectors/automation-flags.json`. KeyletNM compiles this file into its own binary.
///
/// Signals only take trust away: a missing switch proves nothing.
public enum BrowserAutomation {
    /// CDP over a port or a pipe, WebDriver's flag, headless, or an unpacked extension from the command line.
    public static let switches: Set<String> = [
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--enable-automation",
        "--headless",
        "--load-extension",
    ]

    /// True when any argument after the program is one of `switches`, bare or with `=value`. Names match
    /// exactly (Chromium is case-sensitive); `--` ends switches.
    public static func isAutomated(_ args: [String]) -> Bool {
        for a in args.dropFirst() {
            if a == "--" { break }
            let name = a.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? a
            if switches.contains(name) { return true }
        }
        return false
    }

    /// The arguments in a `KERN_PROCARGS2` buffer: a native-endian `Int32` argc, the executable path, NUL
    /// padding, then argc NUL-terminated strings (the environment follows and is ignored). Nil when malformed.
    public static func parseProcArgs2(_ buf: [UInt8]) -> [String]? {
        guard buf.count >= 4 else { return nil }
        let argc = buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        guard argc >= 0, argc <= 4096 else { return nil }
        var i = 4
        while i < buf.count, buf[i] != 0 { i += 1 }
        guard i < buf.count else { return nil }
        while i < buf.count, buf[i] == 0 { i += 1 }
        var args: [String] = []
        for _ in 0..<argc {
            guard let end = buf[i...].firstIndex(of: 0) else { return nil }
            args.append(String(decoding: buf[i..<end], as: UTF8.self))
            i = end + 1
        }
        return args
    }

    #if os(macOS)
    /// Another process's arguments through `sysctl(KERN_PROCARGS2)`. Nil when the kernel refuses (another
    /// user's process, or a sandbox that denies it) or the buffer is malformed.
    public static func arguments(pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        var argmax: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctl(&mib, 2, &argmax, &size, nil, 0) == 0, argmax > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(argmax))
        mib = [CTL_KERN, KERN_PROCARGS2, pid]
        size = buf.count
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return nil }
        return parseProcArgs2(Array(buf.prefix(size)))
    }
    #endif
}
