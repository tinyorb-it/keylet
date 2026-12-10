#if os(macOS)
import Darwin
import Dispatch
import Foundation
import os

/// Who is on the other end of an accepted socket. Always the same user; `codeVerified` when the peer's code
/// signature also passed the server's check (the Agent Bridge's `keylet-agent`, ADR 0009).
public struct SocketPeer: Sendable, Equatable {
    public var pid: pid_t?
    public var codeVerified: Bool
    public init(pid: pid_t?, codeVerified: Bool) {
        self.pid = pid
        self.codeVerified = codeVerified
    }
}

/// What a socket server hands its connections to.
protocol SocketEndpoint: Sendable {
    /// A new connection. Nil refuses it (the server closes the socket).
    func open(_ sink: any ExtensionConnection, peer: SocketPeer) async -> Int?
    func receive(_ id: Int, frame: Data) async
    func disconnect(_ id: Int) async
}

extension ExtensionBridgeCore: SocketEndpoint {
    func open(_ sink: any ExtensionConnection, peer: SocketPeer) async -> Int? { connect(sink) }
}

/// The Unix-socket transport for `ExtensionBridgeCore` (ADR 0006 §1) and the Agent Bridge (ADR 0009): u32
/// big-endian length, then JSON. One reader thread per connection (a handful at most).
final class ExtensionSocketServer: @unchecked Sendable {
    static let maxInboundFrame = 64 * 1024
    static let maxConnections = 32
    /// `sun_path` holds 104 bytes including the terminator.
    static let maxPathBytes = 103

    enum StartError: Error, Equatable {
        case pathTooLong
        case alreadyRunning
        case socket(String)
    }

    private let endpoint: any SocketEndpoint
    private let path: String
    /// Decides on a same-user peer (its descriptor): nil refuses it.
    private let admit: @Sendable (Int32) -> SocketPeer?
    private let log = Logger(subsystem: "app.keylet.Keylet", category: "extension")
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var live: [ObjectIdentifier: SocketConnection] = [:]

    convenience init(core: ExtensionBridgeCore, path: String) {
        self.init(endpoint: core, path: path, admit: { SocketPeer(pid: Self.peerPID($0), codeVerified: false) })
    }

    init(endpoint: any SocketEndpoint, path: String, admit: @escaping @Sendable (Int32) -> SocketPeer?) {
        self.endpoint = endpoint
        self.path = path
        self.admit = admit
    }

    /// The peer's process id (`LOCAL_PEERPID`).
    static func peerPID(_ fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        return getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 ? pid : nil
    }

    func start() throws {
        guard path.utf8.count <= Self.maxPathBytes else {
            log.error("browser bridge off: socket path is longer than \(Self.maxPathBytes) bytes")
            throw StartError.pathTooLong
        }
        // A file may be left over from a crash. It is only removed when nobody answers on it.
        if FileManager.default.fileExists(atPath: path) {
            if Self.connects(to: path) { throw StartError.alreadyRunning }
            unlink(path)
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw StartError.socket("socket") }
        var addr = Self.address(path)
        let old = umask(0o177)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        umask(old)
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 8) == 0 else {
            close(fd)
            unlink(path)
            throw StartError.socket("bind")
        }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue(label: "app.keylet.ext.accept"))
        src.setEventHandler { [weak self] in self?.acceptAll(fd) }
        lock.withLock {
            listenFD = fd
            source = src
        }
        src.resume()
    }

    func stop() {
        let (fd, src, conns) = lock.withLock { () -> (Int32, DispatchSourceRead?, [SocketConnection]) in
            let r = (listenFD, source, Array(live.values))
            listenFD = -1
            source = nil
            return r
        }
        src?.cancel()
        if fd >= 0 {
            close(fd)
            unlink(path)
        }
        for c in conns { c.close() }
    }

    // MARK: Accept

    private func acceptAll(_ listener: Int32) {
        while true {
            let fd = accept(listener, nil, nil)
            if fd < 0 { return }
            var uid: uid_t = 0
            var gid: gid_t = 0
            guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid(),
                lock.withLock({ live.count }) < Self.maxConnections, let peer = admit(fd)
            else {
                close(fd)
                continue
            }
            // Accepted sockets inherit the listener's O_NONBLOCK; the reader thread wants blocking reads.
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            var timeout = timeval(tv_sec: 5, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            serve(SocketConnection(fd: fd), peer: peer)
        }
    }

    private func serve(_ conn: SocketConnection, peer: SocketPeer) {
        lock.withLock { live[ObjectIdentifier(conn)] = conn }
        let (frames, continuation) = AsyncStream.makeStream(of: Data.self)
        let endpoint = endpoint
        Task {
            guard let id = await endpoint.open(conn, peer: peer) else {
                conn.close()
                for await _ in frames {}
                return
            }
            for await frame in frames { await endpoint.receive(id, frame: frame) }
            await endpoint.disconnect(id)
            conn.close()
        }
        let thread = Thread { [weak self] in
            conn.readFrames { continuation.yield($0) }
            continuation.finish()
            self?.lock.withLock { _ = self?.live.removeValue(forKey: ObjectIdentifier(conn)) }
        }
        thread.name = "app.keylet.ext.read"
        thread.start()
    }

    // MARK: Helpers

    private static func address(_ path: String) -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in path.utf8.enumerated() { raw[i] = b }
        }
        return addr
    }

    /// True if something is listening on `path`.
    static func connects(to path: String) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = address(path)
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        } == 0
    }
}

/// One accepted socket. Writes are serialised; `close` unblocks the reader.
final class SocketConnection: ExtensionConnection, @unchecked Sendable {
    private let fd: Int32
    private let lock = NSLock()
    private var closed = false

    init(fd: Int32) { self.fd = fd }

    func send(_ json: Data) {
        var frame = Data()
        let n = UInt32(json.count)
        frame.append(contentsOf: [UInt8(n >> 24), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)])
        frame.append(json)
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        var failed = false
        frame.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let w = write(fd, raw.baseAddress! + off, raw.count - off)
                if w <= 0 { failed = true; return }
                off += w
            }
        }
        if failed { shutdownLocked() }
    }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        shutdownLocked()
    }

    private func shutdownLocked() {
        guard !closed else { return }
        closed = true
        shutdown(fd, SHUT_RDWR)
    }

    /// Reads frames until EOF, an error or an oversized frame (which closes the connection), then
    /// releases the descriptor.
    func readFrames(_ deliver: (Data) -> Void) {
        defer {
            lock.lock()
            closed = true
            lock.unlock()
            Darwin.close(fd)
        }
        while let header = readExactly(4) {
            let len = header.reduce(0) { Int($0) << 8 | Int($1) }
            guard len <= ExtensionSocketServer.maxInboundFrame else {
                shutdown(fd, SHUT_RDWR)
                return
            }
            guard let body = readExactly(len) else { return }
            deliver(body)
        }
    }

    private func readExactly(_ count: Int) -> Data? {
        var buf = Data(count: count)
        var off = 0
        while off < count {
            let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + off, count - off) }
            if r <= 0 { return nil }
            off += r
        }
        return buf
    }
}
#endif
