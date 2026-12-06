// keylet-nm: native-messaging relay between a Chromium extension (stdio) and Keylet.app (Unix socket).
// A dumb relay: it never sees plaintext vault data (ADR 0006). Plain Foundation + BSD sockets.
// Strict mode (ADR 0009): the first frame on every app connection is the relay's own
// {"t":"host","v":1,"automation":bool}, whether the browser that started it runs under automation
// (BrowserAutomation.swift, shared with KeyletKit). A `host` message from the browser is dropped.
import AppKit
import Darwin
import Foundation

let bundleID = "app.keylet.Keylet"
let maxFromBrowser = 64 * 1024
let maxToBrowser = 1024 * 1024

/// The browser starts this host directly, so the parent's command line is the browser's.
let hostFrame: [UInt8] = {
    let automated = BrowserAutomation.arguments(pid: getppid()).map(BrowserAutomation.isAutomated) ?? false
    return Array(#"{"t":"host","v":1,"automation":\#(automated)}"#.utf8)
}()

// MARK: low-level IO

func readExact(_ fd: Int32, _ count: Int) -> [UInt8]? {
    var buf = [UInt8](repeating: 0, count: count)
    var got = 0
    while got < count {
        let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, count - got) }
        if n > 0 { got += n } else if n < 0 && errno == EINTR { continue } else { return nil }
    }
    return buf
}

func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
    var sent = 0
    while sent < bytes.count {
        let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + sent, bytes.count - sent) }
        if n > 0 { sent += n } else if n < 0 && errno == EINTR { continue } else { return false }
    }
    return true
}

func frame(_ payload: [UInt8], bigEndian: Bool) -> [UInt8] {
    let len = UInt32(payload.count)
    let head = bigEndian ? len.bigEndian : len
    return withUnsafeBytes(of: head) { Array($0) } + payload
}

func readFrame(_ fd: Int32, bigEndian: Bool, max: Int) -> [UInt8]? {
    guard let h = readExact(fd, 4) else { return nil }
    let raw = h.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
    let len = Int(bigEndian ? UInt32(bigEndian: raw) : raw)
    if len > max { return nil }
    if len == 0 { return [] }
    return readExact(fd, len)
}

// MARK: state

final class Relay: @unchecked Sendable {
    private let lock = NSLock()
    private let outLock = NSLock()
    private var sock: Int32 = -1
    private var gen = 0

    static let socketPath: String? = {
        guard let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        var name = "kx.sock"
        #if DEBUG
        // DEBUG builds only (end-to-end tests): KEYLET_NM_NAMESPACE=NAME selects NAME-kx.sock. Release ignores it.
        if let ns = ProcessInfo.processInfo.environment["KEYLET_NM_NAMESPACE"],
            ns.range(of: "^[a-z0-9-]{1,12}$", options: .regularExpression) != nil { name = ns + "-kx.sock" }
        #endif
        let p = dir.appendingPathComponent(name).path
        return p.utf8.count <= 103 ? p : nil
    }()

    func toBrowser(_ payload: [UInt8]) {
        guard payload.count <= maxToBrowser else { return }
        outLock.lock(); defer { outLock.unlock() }
        _ = writeAll(1, frame(payload, bigEndian: false))
    }

    func toBrowser(_ json: String) { toBrowser(Array(json.utf8)) }

    /// Connects if needed. Returns the socket fd, or nil when the app is not reachable.
    func connected() -> Int32? {
        lock.lock(); defer { lock.unlock() }
        if sock >= 0 { return sock }
        guard let path = Relay.socketPath else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        if fd < 0 { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            for (i, b) in bytes.enumerated() { dst[i] = b }
            dst[bytes.count] = 0
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 || !writeAll(fd, frame(hostFrame, bigEndian: true)) { close(fd); return nil }
        sock = fd
        gen += 1
        let myGen = gen
        let t = Thread { [self] in pump(fd: fd, gen: myGen) }
        t.start()
        return fd
    }

    /// socket -> stdout. Messages from the app are forwarded verbatim.
    private func pump(fd: Int32, gen myGen: Int) {
        while let msg = readFrame(fd, bigEndian: true, max: maxToBrowser) {
            toBrowser(msg)
        }
        lock.lock()
        let current = gen == myGen && sock == fd
        if current { sock = -1 }
        lock.unlock()
        close(fd)
        // The app ended this connection (it locked, quit or restarted): the session is gone, so say so. Without
        // this the extension keeps a dead session and the next app instance silently drops its frames.
        if current { toBrowser(#"{"t":"closed"}"#) }
    }

    func disconnect(_ fd: Int32) {
        lock.lock()
        if sock == fd { sock = -1 }
        lock.unlock()
        shutdown(fd, SHUT_RDWR)
    }

    func forward(_ payload: [UInt8]) {
        guard let fd = connected() else { toBrowser(#"{"t":"noapp"}"#); return }
        if !writeAll(fd, frame(payload, bigEndian: true)) {
            disconnect(fd)
            toBrowser(#"{"t":"noapp"}"#)
        }
    }
}

func messageType(_ payload: [UInt8]) -> String? {
    guard let obj = try? JSONSerialization.jsonObject(with: Data(payload)) as? [String: Any] else { return nil }
    return obj["t"] as? String
}

func launchApp() {
    #if DEBUG
    // A namespaced test run must never launch or activate the installed app.
    if ProcessInfo.processInfo.environment["KEYLET_NM_NAMESPACE"] != nil { return }
    #endif
    guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else { return }
    let cfg = NSWorkspace.OpenConfiguration()
    let sem = DispatchSemaphore(value: 0)
    NSWorkspace.shared.openApplication(at: url, configuration: cfg) { _, _ in sem.signal() }
    _ = sem.wait(timeout: .now() + 10)
}

// MARK: main

let args = CommandLine.arguments
guard args.count >= 2, args[1] == "chrome-extension://\(extensionID)/" else { exit(1) }

let relay = Relay()
while let msg = readFrame(0, bigEndian: false, max: maxFromBrowser) {
    switch messageType(msg) {
    case "ping":
        let up = relay.connected() != nil
        relay.toBrowser(#"{"t":"pong","app":\#(up)}"#)
    case "launch":
        launchApp()
        relay.toBrowser(#"{"t":"launched"}"#)
    case "host":
        break  // Only this relay speaks for the host.
    default:
        relay.forward(msg)
    }
}
exit(0)
