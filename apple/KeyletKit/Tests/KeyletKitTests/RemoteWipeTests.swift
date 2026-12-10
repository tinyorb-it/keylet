import Foundation
import Testing
@testable import KeyletKit

/// A stateful in-memory Keylet Sync server (ADR 0003 §14): no proof of work, one id counter.
/// Shared by every device in a test, so segments really travel between them.
final class MemoryMailbox: HTTPTransport, @unchecked Sendable {
    private struct Segment {
        let id: UInt64
        var readers: Set<Data>
        let writer: Data
        let bytes: Data
    }

    private let lock = NSLock()
    private var boxes: [String: [Segment]] = [:]
    private var next: UInt64 = 0

    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        lock.withLock { answer(request) }
    }

    private func answer(_ q: HttpRequestRecord) -> HttpResponseRecord {
        func r(_ status: UInt16, _ body: Data = Data()) -> HttpResponseRecord {
            HttpResponseRecord(status: status, headers: [], body: body)
        }
        guard let url = URLComponents(string: q.url) else { return r(400) }
        let parts = url.path.split(separator: "/").map(String.init)
        // v1 / mb / <mbid> / segments | ack
        guard parts.count >= 4, parts[0] == "v1", parts[1] == "mb" else { return r(404) }
        let mbid = parts[2]
        if q.method == "GET" {
            let items = url.queryItems ?? []
            let rid = Data(hex: items.first { $0.name == "rid" }?.value ?? "")
            let after = UInt64(items.first { $0.name == "after" }?.value ?? "0") ?? 0
            let segs = boxes[mbid] ?? []
            var body = Data()
            let held = segs.filter { $0.writer == rid }.map(\.id)
            body.appendBE(UInt32(held.count))
            for h in held { body.appendBE(h) }
            for s in segs where s.id > after && s.readers.contains(rid) {
                body.appendBE(s.id)
                body.appendBE(UInt32(s.bytes.count))
                body.append(s.bytes)
            }
            return r(200, body)
        }
        if parts[3] == "ack" {
            guard q.body.count == 24 else { return r(400) }
            let rid = q.body.prefix(16)
            let upto = q.body.suffix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            if var segs = boxes[mbid] {
                for i in segs.indices where segs[i].id <= upto { segs[i].readers.remove(Data(rid)) }
                boxes[mbid] = segs.filter { !$0.readers.isEmpty }
            }
            return r(204)
        }
        // Upload: u8 n ‖ n × reader ‖ writer ‖ segment.
        let body = [UInt8](q.body)
        guard let n = body.first.map(Int.init), n > 0, body.count > 1 + 16 * (n + 1) else { return r(400) }
        var readers = Set<Data>()
        for i in 0..<n { readers.insert(Data(body[(1 + 16 * i)..<(1 + 16 * (i + 1))])) }
        let writer = Data(body[(1 + 16 * n)..<(1 + 16 * (n + 1))])
        next += 1
        boxes[mbid, default: []].append(
            Segment(id: next, readers: readers, writer: writer, bytes: Data(body[(1 + 16 * (n + 1))...])))
        var out = Data()
        out.appendBE(next)
        return r(200, out)
    }
}

private extension Data {
    init(hex: String) {
        var out = Data()
        var it = hex.makeIterator()
        while let a = it.next(), let b = it.next(), let byte = UInt8(String([a, b]), radix: 16) { out.append(byte) }
        self = out
    }

    mutating func appendBE<T: FixedWidthInteger>(_ v: T) {
        Swift.withUnsafeBytes(of: v.bigEndian) { append(contentsOf: $0) }
    }
}

private let syncServer = URL(string: "http://sync.test/")!

private func tempDir() -> URL {
    FileManager.default.temporaryDirectory
        .appending(path: "keylet-wipe-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
}

/// A ("Office Mac") and B ("Old laptop") in two throwaway directories, paired, with a few rounds through the
/// shared mailbox so each knows the other understands "Lock all devices".
private func network() async throws -> (a: VaultService, b: VaultService, dirs: [URL], mailbox: MemoryMailbox) {
    let dirA = tempDir(), dirB = tempDir()
    let a = try VaultService(pqKeys: .memory(), url: dirA.appending(path: "vault.keyletdb"), kdfClass: .constrained)
    let b = try VaultService(pqKeys: .memory(), url: dirB.appending(path: "vault.keyletdb"), kdfClass: .constrained)
    _ = try await a.create(password: "pw-one", meta: DeviceMeta(name: "Office Mac", platform: "macOS", model: "Mac"))
    let req = try VaultService.makeJoinRequest(pqKeys: .memory(),
        kdfClass: .constrained, meta: DeviceMeta(name: "Old laptop", platform: "macOS", model: "Mac"))
    let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
    try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)
    let mailbox = MemoryMailbox()
    for _ in 0..<3 {
        _ = try await a.sync(server: syncServer, transport: mailbox)
        _ = try await b.sync(server: syncServer, transport: mailbox)
    }
    return (a, b, [dirA, dirB], mailbox)
}

@Suite struct LocalWipeExecutorTests {
    private let x = String(repeating: "ab", count: 16)
    private let y = String(repeating: "cd", count: 16)

    @Test func deletesThisVaultsFilesAndNothingOfAnotherVault() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let keys = FileDeviceKeyStore(directory: dir)
        try keys.save(Data(repeating: 1, count: 96), vaultID: x)
        try keys.save(Data(repeating: 2, count: 96), vaultID: y)
        let quick = QuickUnlockStore(directory: dir)
        for url in quick.files(vaultID: x) + quick.files(vaultID: y) { try Data([1]).write(to: url) }
        let icons = LocalWipeExecutor.siteIconDirectory(in: dir)
        try FileManager.default.createDirectory(at: icons, withIntermediateDirectories: true)
        try Data([1]).write(to: icons.appending(path: "a.icon"))
        let pairing = dir.appending(path: "ext-paired.json")
        try Data("[]".utf8).write(to: pairing)

        let exec = LocalWipeExecutor(deviceKeys: keys, directory: dir)
        exec.addFiles([pairing])
        try exec.wipe(vaultId: x, vaultPath: dir.appending(path: "vault.keyletdb").path)

        #expect(try keys.load(vaultID: x) == nil)
        for url in quick.files(vaultID: x) { #expect(!FileManager.default.fileExists(atPath: url.path)) }
        #expect(!FileManager.default.fileExists(atPath: icons.path))
        #expect(!FileManager.default.fileExists(atPath: pairing.path))
        // Another vault in the same folder keeps its keys and quick-unlock files.
        #expect(try keys.load(vaultID: y) != nil)
        for url in quick.files(vaultID: y) { #expect(FileManager.default.fileExists(atPath: url.path)) }
        // Idempotent: the core retries a failed run.
        try exec.wipe(vaultId: x, vaultPath: "")
    }

    @Test func aFailureIsReportedSoTheCoreRetries() throws {
        struct Stuck: DeviceKeyStore {
            func load(vaultID: String) throws -> Data? { nil }
            func save(_ keys: Data, vaultID: String) throws {}
            func delete(vaultID: String) throws { throw CocoaError(.fileWriteNoPermission) }
        }
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let exec = LocalWipeExecutor(deviceKeys: Stuck(), directory: dir)
        #expect(throws: KeyletError.self) { try exec.wipe(vaultId: x, vaultPath: "") }
    }
}

@Suite struct RemoteLockAndWipeTests {
    @Test func lockAllLocksTheOtherDeviceOnceAndSaysWho() async throws {
        let (a, b, dirs, mailbox) = try await network()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let other = try #require(try await a.devices().first { !$0.isThisDevice })
        #expect(other.receivesLockAll)
        let queued = try await a.lockAllDevices(includeSelf: false)
        #expect(queued.recipients == 1 && queued.unconfirmed == 0)
        await #expect(throws: VaultError.self) { try await a.lockAllDevices(includeSelf: false) }
        _ = try await a.sync(server: syncServer, transport: mailbox)
        #expect(await a.isUnlocked)
        let report = try await b.sync(server: syncServer, transport: mailbox)
        #expect(report.lockedFrom?.deviceName == "Office Mac")
        #expect(!(await b.isUnlocked))
        #expect(await b.takeRemoteLock()?.deviceName == "Office Mac")
        #expect(await b.takeRemoteLock() == nil)
        // A replay of the same segment after the next unlock does nothing.
        try await b.unlock(password: "pw-one")
        let again = try await b.sync(server: syncServer, transport: mailbox)
        #expect(again.lockedFrom == nil)
        #expect(await b.isUnlocked)
    }

    @Test func anOpenAdminSheetDefersTheRemoteLock() async throws {
        let (a, b, dirs, mailbox) = try await network()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        try await a.lockAllDevices(includeSelf: false)
        _ = try await a.sync(server: syncServer, transport: mailbox)
        #expect(await b.setAdminSheetOpen(true) == nil)
        let report = try await b.sync(server: syncServer, transport: mailbox)
        #expect(report.lockedFrom != nil)
        #expect(await b.isUnlocked)
        let applied = await b.setAdminSheetOpen(false)
        #expect(applied?.deviceName == "Office Mac")
        #expect(!(await b.isUnlocked))
    }

    @Test func aWipedDeviceErasesItsFilesAndReportsBack() async throws {
        let (a, b, dirs, mailbox) = try await network()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let target = try #require(try await a.devices().first { !$0.isThisDevice })
        let bVaultID = try await b.vaultID()
        await #expect(throws: VaultError.wrongPassword) { try await a.wipeDevices(ids: [target.id], password: "nope") }
        try await a.wipeDevices(ids: [target.id], password: "pw-one")
        let pending = try #require(try await a.devices().first { $0.id == target.id })
        #expect(pending.status == .removed)
        guard case .pending = pending.wipe else { Issue.record("expected wipe pending"); return }
        _ = try await a.sync(server: syncServer, transport: mailbox)

        let report = try await b.sync(server: syncServer, transport: mailbox)
        #expect(report.wipeOrdered && report.wipedSelf)
        #expect(await b.isWiped)
        #expect(!(await b.vaultExists))
        let bDir = dirs[1]
        #expect(try FileDeviceKeyStore(directory: bDir).load(vaultID: bVaultID) == nil)
        let left = try FileManager.default.contentsOfDirectory(atPath: bDir.path)
        #expect(!left.contains { $0.hasPrefix("vault.keyletdb") }, "database and side files are gone: \(left)")

        // The service posted the signed report in that round; A shows it.
        let back = try await a.sync(server: syncServer, transport: mailbox)
        #expect(back.wipedReports == 1)
        let reported = try #require(try await a.devices().first { $0.id == target.id })
        guard case .reported = reported.wipe else { Issue.record("expected reported wiped"); return }
    }
}
