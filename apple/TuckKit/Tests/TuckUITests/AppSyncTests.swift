import Foundation
import Testing
import TuckKit
@testable import TuckUI

/// Answers like a fresh mailbox server (see TuckKit's SyncAndPairingTests); optionally waits at a gate.
private final class StubTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    private var gate: CheckedContinuation<Void, Never>?
    private var gateOpen: Bool
    private let fail: Bool

    init(gated: Bool = false, fail: Bool = false) { gateOpen = !gated; self.fail = fail }
    var calls: Int { lock.withLock { count } }

    func open() {
        let g: CheckedContinuation<Void, Never>? = lock.withLock {
            gateOpen = true
            defer { gate = nil }
            return gate
        }
        g?.resume()
    }

    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        lock.withLock { count += 1 }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let resume = lock.withLock { () -> Bool in
                if gateOpen { return true }
                gate = c
                return false
            }
            if resume { c.resume() }
        }
        func r(_ status: UInt16, _ body: Data = Data()) -> HttpResponseRecord {
            HttpResponseRecord(status: status, headers: [], body: body)
        }
        if fail { return r(500) }
        if request.method == "GET" {
            if request.url.hasSuffix("/v1/pow") { return r(200, Data(repeating: 7, count: 24)) }
            return r(404)
        }
        if request.url.hasSuffix("/ack") { return r(204) }
        if request.url.hasSuffix("/segments") {
            let hasPow = request.headers.contains { $0.name.lowercased() == "tuck-pow" }
            return hasPow ? r(200, Data(repeating: 1, count: 8)) : r(403)
        }
        return r(404)
    }
}

@MainActor
@Suite struct AppSyncTests {
    private let password = "correct horse battery staple"
    private let server = URL(string: "http://localhost:8787")!

    private func makeModel(
        _ transport: StubTransport,
        suite: UserDefaults = UserDefaults(suiteName: "tuckui-sync-\(UUID().uuidString)")!
    ) throws -> (AppModel, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "tuckui-sync-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(url: dir.appending(path: "v.tuckdb"), kdfClass: .constrained)
        let model = AppModel(
            service: service, settings: TuckSettings(defaults: suite), clipboard: InMemoryClipboard(),
            syncTransport: transport, syncSettings: SyncSettings(defaults: suite))
        return (model, dir)
    }

    private func wait(_ model: AppModel, until done: (SyncStatus) -> Bool) async -> Bool {
        for _ in 0..<200 {
            if done(model.syncStatus) { return true }
            try? await Task.sleep(for: .milliseconds(25))
        }
        return false
    }

    @Test func goesIdleThenSyncingThenSynced() async throws {
        let transport = StubTransport(gated: true)
        let (model, dir) = try makeModel(transport)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        #expect(model.syncStatus == .off)
        model.syncServer = server
        #expect(model.syncStatus == .idle || model.syncStatus == .syncing)
        #expect(await wait(model) { $0 == .syncing })
        transport.open()
        #expect(await wait(model) { if case .synced = $0 { true } else { false } })
        #expect(model.errorMessage == nil)
        model.lock()
    }

    @Test func failingTransportSetsFailedWithoutAnError() async throws {
        let transport = StubTransport(fail: true)
        let (model, dir) = try makeModel(transport)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.syncServer = server
        #expect(await wait(model) { if case .failed = $0 { true } else { false } })
        #expect(model.errorMessage == nil)
        model.lock()
    }

    @Test func lockingDuringASyncLeavesNoFailure() async throws {
        let transport = StubTransport(gated: true)
        let (model, dir) = try makeModel(transport)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.syncServer = server
        #expect(await wait(model) { $0 == .syncing })
        model.lock()
        transport.open()
        try? await Task.sleep(for: .milliseconds(300))
        if case .failed = model.syncStatus { Issue.record("a lock must not show a sync failure") }
        #expect(model.syncStatus == .idle)
    }

    @Test func aDebugServerOverrideIsNotPersisted() async throws {
        let transport = StubTransport()
        let suite = UserDefaults(suiteName: "tuckui-sync-\(UUID().uuidString)")!
        let (model, dir) = try makeModel(transport, suite: suite)
        defer { try? FileManager.default.removeItem(at: dir) }
        let override = URL(string: "http://127.0.0.1:9999")!
        model.syncServerOverride = override
        #expect(model.syncServer == override)
        #expect(model.syncStatus == .idle)
        #expect(suite.string(forKey: "tuck.syncServer") == nil)
        #expect(SyncSettings(defaults: suite).serverURL == nil)
        let persisted = URL(string: "https://sync.example.com")!
        model.syncServerOverride = nil
        model.syncServer = persisted
        #expect(model.syncServer == persisted)
        #expect(suite.string(forKey: "tuck.syncServer") == persisted.absoluteString)
    }

    @Test func noServerMeansOffAndNoCalls() async throws {
        let transport = StubTransport()
        let (model, dir) = try makeModel(transport)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        await model.syncNow()
        #expect(model.syncStatus == .off)
        #expect(transport.calls == 0)
        model.lock()
    }

    @Test func lockedMeansNoCalls() async throws {
        let transport = StubTransport()
        let (model, dir) = try makeModel(transport)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        model.syncServer = server
        await model.syncNow()
        #expect(transport.calls == 0)
        #expect(model.syncStatus == .idle)
    }
}
