import Foundation
import SQLite3
import Testing
@testable import KeyletKit

/// Answers like a fresh mailbox server: GETs 404, first segment POST 403 until proof of work is
/// attached, `GET /v1/pow` a 24-byte challenge, uploads 200 + 8-byte id, acks 204.
private final class StubTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [String] = []
    var requests: [String] { lock.withLock { seen } }

    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        lock.withLock { seen.append("\(request.method) \(request.url)") }
        func r(_ status: UInt16, _ body: Data = Data()) -> HttpResponseRecord {
            HttpResponseRecord(status: status, headers: [], body: body)
        }
        if request.method == "GET" {
            if request.url.hasSuffix("/v1/pow") { return r(200, Data(repeating: 7, count: 24)) }
            return r(404)
        }
        if request.url.hasSuffix("/ack") { return r(204) }
        if request.url.hasSuffix("/segments") {
            let hasPow = request.headers.contains { $0.name.lowercased() == "keylet-pow" }
            return hasPow ? r(200, Data(repeating: 1, count: 8)) : r(403)
        }
        return r(404)
    }
}

private struct FailingTransport: HTTPTransport {
    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        HttpResponseRecord(status: 500, headers: [], body: Data())
    }
}

private let server = URL(string: "http://sync.test")!

/// Holds its first request until `open()`; counts every request.
private final class GateTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    private var gate: CheckedContinuation<Void, Never>?
    private var isOpen = false
    var calls: Int { lock.withLock { count } }

    func open() {
        let g = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            isOpen = true
            defer { gate = nil }
            return gate
        }
        g?.resume()
    }

    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        lock.withLock { count += 1 }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let go = lock.withLock { () -> Bool in
                if isOpen { return true }
                gate = c
                return false
            }
            if go { c.resume() }
        }
        return HttpResponseRecord(status: 404, headers: [], body: Data())
    }
}

private func tempDir() -> URL {
    FileManager.default.temporaryDirectory
        .appending(path: "keylet-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
}

private func service(_ dir: URL) throws -> VaultService {
    try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
}

private func login(_ title: String) -> LoginInput {
    LoginInput(
        title: title, username: "me", password: "pw-pw-pw", urls: [], notes: "", totp: nil,
        favorite: false)
}

/// A and B in two temp dirs, B joined through the real pairing calls.
private func pairedServices() async throws -> (VaultService, VaultService, [URL]) {
    let dirA = tempDir(), dirB = tempDir()
    let a = try service(dirA), b = try service(dirB)
    _ = try await a.create(password: "pw-one")
    try await a.add(login("Shared"))
    let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained)
    let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
    try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)
    return (a, b, [dirA, dirB])
}

@Suite struct SyncAndPairingTests {
    @Test func syncRunsToCompletion() async throws {
        let (a, _, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let stub = StubTransport()
        let report = try await a.sync(server: server, transport: stub)
        #expect(report.finished)
        #expect(!stub.requests.isEmpty)
    }

    @Test func serverErrorFailsSync() async throws {
        let (a, _, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        await #expect(throws: (any Error).self) {
            _ = try await a.sync(server: server, transport: FailingTransport())
        }
    }

    @Test func syncWhileLockedThrowsLocked() async throws {
        let (a, _, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        await a.lock()
        await #expect(throws: VaultError.locked) {
            _ = try await a.sync(server: server, transport: StubTransport())
        }
    }

    @Test func joinerSeesSponsorItems() async throws {
        let (_, b, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        #expect(await b.isUnlocked)
        #expect(try await b.items().map(\.title) == ["Shared"])
    }

    @Test func wrongPasswordLeavesNoKeys() async throws {
        let dirA = tempDir(), dirB = tempDir()
        defer { [dirA, dirB].forEach { try? FileManager.default.removeItem(at: $0) } }
        let a = try service(dirA), b = try service(dirB)
        _ = try await a.create(password: "pw-one")
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        await #expect(throws: VaultError.wrongPassword) {
            try await b.join(req, welcome: bundle.welcome, password: "nope", export: bundle.export)
        }
        #expect(await !b.vaultExists)
        let leftovers = (try? FileManager.default.contentsOfDirectory(atPath: dirB.path)) ?? []
        #expect(!leftovers.contains { $0.hasSuffix(".keys") })
    }

    @Test func corruptedExportLeavesNoKeys() async throws {
        let dirA = tempDir(), dirB = tempDir()
        defer { [dirA, dirB].forEach { try? FileManager.default.removeItem(at: $0) } }
        let a = try service(dirA), b = try service(dirB)
        _ = try await a.create(password: "pw-one")
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        var bad = bundle.export
        for i in bad.indices { bad[i] ^= 0xA5 }
        await #expect(throws: (any Error).self) {
            try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bad)
        }
        #expect(await !b.vaultExists)
        #expect(await !b.isUnlocked)
        let leftovers = (try? FileManager.default.contentsOfDirectory(atPath: dirB.path)) ?? []
        #expect(!leftovers.contains { $0.hasSuffix(".keys") })
    }

    @Test func relockDuringTheNetworkAwaitEndsTheRound() async throws {
        let (a, _, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let gate = GateTransport()
        let task = Task { try await a.sync(server: server, transport: gate) }
        for _ in 0..<200 where gate.calls == 0 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(gate.calls == 1)
        await a.lock()
        try await a.unlock(password: "pw-one")
        gate.open()
        await #expect(throws: (any Error).self) { _ = try await task.value }
        #expect(gate.calls == 1, "the stale round sent nothing more")
    }

    /// ADR 0003 §9: the waiting round would send an unsaved removal, so it ends. A wrong password ends nothing.
    @Test(arguments: [true, false])
    func aRemovalThatCouldntBeSavedEndsTheWaitingRound(broken: Bool) async throws {
        let (a, b, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let other = try #require(try await b.devices().first(where: \.isThisDevice)).id
        let gate = GateTransport()
        let task = Task { try await a.sync(server: server, transport: gate) }
        for _ in 0..<500 where gate.calls == 0 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(gate.calls == 1)
        if broken {
            var db: OpaquePointer?
            #expect(sqlite3_open_v2(dirs[0].appending(path: "vault.keyletdb").path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
            #expect(sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK)
            await #expect(throws: DeviceChangeError.removalUnfinished([other])) {
                try await a.removeDevice(id: other, password: "pw-one", lost: false)
            }
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            sqlite3_close(db)
        } else {
            await #expect(throws: VaultError.wrongPassword) {
                try await a.removeDevice(id: other, password: "nope", lost: false)
            }
        }
        gate.open()
        let result = await task.result
        if broken {
            #expect(throws: CancellationError.self) { _ = try result.get() }
            #expect(gate.calls == 1, "the stale round sent nothing more")
        } else {
            if case .failure(let e) = result { #expect(!(e is CancellationError)) }
        }
    }

    @Test func joinWhereVaultExistsFails() async throws {
        let (a, _, dirs) = try await pairedServices()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        await #expect(throws: VaultError.vaultAlreadyExists) {
            try await a.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)
        }
    }

    @Test func joinRequestRedactsKeys() throws {
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained)
        #expect(!"\(req)".contains(req.deviceKeys.base64EncodedString()))
        #expect(String(describing: req).contains("redacted"))
    }
}

/// Registered per-session so parallel suites never share state.
private final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var captured: URLRequest?
    nonisolated(unsafe) static var capturedBody: Data?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.captured = request
        if let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buf = [UInt8](repeating: 0, count: 1024)
            while stream.hasBytesAvailable {
                let n = stream.read(&buf, maxLength: buf.count)
                if n <= 0 { break }
                data.append(buf, count: n)
            }
            stream.close()
            Self.capturedBody = data
        } else {
            Self.capturedBody = request.httpBody
        }
        let resp = HTTPURLResponse(
            url: request.url!, statusCode: 201, httpVersion: nil,
            headerFields: ["Content-Type": "application/octet-stream", "X-Custom": "Yes"])!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data([9, 8, 7]))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Suite(.serialized) struct URLSessionTransportTests {
    @Test func mapsRequestAndResponse() async throws {
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let req = HttpRequestRecord(
            method: "POST", url: "http://sync.test/v1/x",
            headers: [HttpHeader(name: "Keylet-Pow", value: "abc")], body: Data([1, 2, 3]))
        let rsp = try await transport.send(req)
        #expect(rsp.status == 201)
        #expect(rsp.body == Data([9, 8, 7]))
        #expect(rsp.headers.contains { $0.name == "x-custom" && $0.value == "Yes" })
        #expect(rsp.headers.allSatisfy { $0.name == $0.name.lowercased() })
        #expect(StubURLProtocol.captured?.httpMethod == "POST")
        #expect(StubURLProtocol.captured?.value(forHTTPHeaderField: "Keylet-Pow") == "abc")
        #expect(StubURLProtocol.capturedBody == Data([1, 2, 3]))
    }
}

/// Answers `/redirect` with a 302 to `/final` the way the network would, and `/final` with 200.
private final class RedirectStubProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var paths: [String] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!
        Self.paths.append(url.path)
        if url.path == "/redirect" {
            let to = URL(string: "http://sync.test/final")!
            let resp = HTTPURLResponse(
                url: url, statusCode: 302, httpVersion: nil, headerFields: ["Location": to.absoluteString])!
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: to), redirectResponse: resp)
            // If the client declines the redirect, the 3xx is the answer.
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
        } else {
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: [:])!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
        }
    }
    override func stopLoading() {}
}

@Suite(.serialized) struct RedirectTests {
    @Test func aRedirectIsNotFollowed() async throws {
        RedirectStubProtocol.paths = []
        let transport = URLSessionTransport(protocolClasses: [RedirectStubProtocol.self])
        let rsp = try await transport.send(
            HttpRequestRecord(method: "GET", url: "http://sync.test/redirect", headers: [], body: Data()))
        #expect(rsp.status == 302)
        #expect(RedirectStubProtocol.paths == ["/redirect"])
    }
}

@Suite(.serialized) struct SyncSettingsTests {
    @Test func urlPolicy() {
        let ok = [
            "https://x.example", "https://x.example:8443/base", "http://localhost:8787", "http://mac.local",
            "http://192.168.1.5", "http://10.0.0.7:8787", "http://172.16.0.1", "http://172.31.255.255",
            "http://127.0.0.1:8787", "http://[::1]:8787", "http://169.254.10.1", "http://[fe80::1]",
            "http://[fd12:3456::1]",
        ]
        let bad = [
            "http://203.0.113.5", "http://example.com", "https://u:p@x.example", "https://u@x.example",
            "https://x.example?a=1", "https://x.example#f", "ftp://x", "http://172.32.0.1",
            "http://192.169.1.1", "http://[2001:db8::1]", "http://notlocal", "http://evil.local.example.com",
            "http://10.0.0.1.example.com",
        ]
        for s in ok { #expect(SyncSettings.isAllowed(URL(string: s)!), "\(s)") }
        for s in bad { #expect(!SyncSettings.isAllowed(URL(string: s)!), "\(s)") }
    }

    @Test func roundTripAndRejection() throws {
        let suite = "keylet-test-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let settings = SyncSettings(defaults: defaults)
        #expect(settings.serverURL == nil)
        let url = URL(string: "https://sync.example.com")!
        try settings.setServerURL(url)
        #expect(settings.serverURL == url)
        #expect(throws: VaultError.self) { try settings.setServerURL(URL(string: "ftp://x.example")!) }
        #expect(settings.serverURL == url)
        try settings.setServerURL(nil)
        #expect(settings.serverURL == nil)
    }
}

@Suite struct DeviceListTests {
    private let phone = DeviceMeta(name: "Sam's iPhone", platform: "iOS", model: "iPhone15,2")

    private func pair() async throws -> (VaultService, VaultService, [URL]) {
        let dirA = tempDir(), dirB = tempDir()
        let a = try service(dirA), b = try service(dirB)
        _ = try await a.create(password: "pw-one")
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(), kdfClass: .constrained, meta: phone)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)
        return (a, b, [dirA, dirB])
    }

    @Test func createdVaultListsThisDevice() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let a = try service(dir)
        _ = try await a.create(password: "pw-one")
        let list = try await a.devices()
        #expect(list.count == 1)
        #expect(list[0].isThisDevice && list[0].status == .active)
        #expect(list[0].platform == DeviceMeta.current.platform)
        #expect(list[0].name == DeviceMeta.current.name.trimmingCharacters(in: .whitespaces))
    }

    @Test func pairedDevicesListEachOther() async throws {
        let (a, b, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        for svc in [a, b] {
            let list = try await svc.devices()
            #expect(list.count == 2)
            #expect(list.contains { $0.name == "Sam's iPhone" && $0.model == "iPhone15,2" })
        }
        #expect(try await b.devices().first { $0.isThisDevice }?.name == "Sam's iPhone")
    }

    @Test func removeDeviceChecksPasswordAndMarksPeer() async throws {
        let (a, _, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let peer = try #require(try await a.devices().first { !$0.isThisDevice })
        await #expect(throws: VaultError.wrongPassword) {
            try await a.removeDevice(id: peer.id, password: "nope", lost: false)
        }
        try await a.removeDevice(id: peer.id, password: "pw-one", lost: true)
        let after = try #require(try await a.devices().first { $0.id == peer.id })
        #expect(after.status == .lost)
    }

    @Test func removingThisDeviceThrows() async throws {
        let (a, _, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let me = try #require(try await a.devices().first { $0.isThisDevice })
        await #expect(throws: VaultError.self) {
            try await a.removeDevice(id: me.id, password: "pw-one", lost: false)
        }
    }
}
