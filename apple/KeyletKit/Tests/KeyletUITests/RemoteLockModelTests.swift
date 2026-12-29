import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

/// A stateful in-memory Keylet Sync server (ADR 0003 §14): no proof of work, one id counter.
/// Shared by every device in a test, so segments really travel between them.
private final class MemoryMailbox: HTTPTransport, @unchecked Sendable {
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

@MainActor
@Suite struct RemoteLockModelTests {
    private let password = "correct horse battery staple"
    private let server = URL(string: "http://localhost:8787")!

    private func dir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keyletui-remote-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    private func model(_ service: VaultService, _ mailbox: MemoryMailbox, clipboard: InMemoryClipboard = InMemoryClipboard())
        throws -> AppModel {
        let suite = TestDefaults.make("keyletui-remote")
        let sync = SyncSettings(defaults: suite)
        try sync.setServerURL(server)
        return AppModel(
            service: service, settings: KeyletSettings(defaults: suite), clipboard: clipboard,
            syncTransport: mailbox, syncSettings: sync)
    }

    /// A ("Office Mac") and B ("Old laptop") paired through their services, then each opened in a model and
    /// unlocked, with a few rounds so they know each other.
    private func pair(clipboardB: InMemoryClipboard = InMemoryClipboard())
        async throws -> (a: AppModel, b: AppModel, dirs: [URL]) {
        let dirA = dir(), dirB = dir()
        let sa = try VaultService(pqKeys: .memory(), url: dirA.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let sb = try VaultService(pqKeys: .memory(), url: dirB.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await sa.create(password: password, meta: DeviceMeta(name: "Office Mac", platform: "macOS", model: "Mac"))
        try await sa.add(LoginInput(
            title: "Bank", username: "me", password: "secret-pw", urls: [], notes: "", totp: nil, favorite: false))
        let req = try VaultService.makeJoinRequest(pqKeys: .memory(),
            kdfClass: .constrained, meta: DeviceMeta(name: "Old laptop", platform: "macOS", model: "Mac"))
        let bundle = try await sa.sponsor(password: password, joinerRecord: req.record)
        try await sb.join(req, welcome: bundle.welcome, password: password, export: bundle.export)
        await sa.lock()
        await sb.lock()
        let mailbox = MemoryMailbox()
        let a = try model(sa, mailbox), b = try model(sb, mailbox, clipboard: clipboardB)
        for m in [a, b] {
            await m.start()
            await m.unlock(password: password)
            #expect(m.phase == .unlocked)
        }
        for _ in 0..<3 { await round(a); await round(b) }
        return (a, b, [dirA, dirB])
    }

    /// One sync round of its own, after any round the sync loop started.
    private func round(_ m: AppModel) async {
        for _ in 0..<200 where m.syncStatus == .syncing { try? await Task.sleep(for: .milliseconds(10)) }
        await m.syncNow()
    }

    @Test func lockAllLocksBothAndTheOtherShowsWhoAndLosesItsClipboard() async throws {
        let clipboard = InMemoryClipboard()
        let (a, b, dirs) = try await pair(clipboardB: clipboard)
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        var pocketClosed = false
        b.onRemoteLock = { pocketClosed = true }
        let item = try #require(b.items.first)
        await b.copy(.password, itemID: item.id)
        #expect(clipboard.contents == "secret-pw")

        await a.lockAllDevices(includeSelf: true)
        #expect(a.phase == .locked, "Lock this device too")
        #expect(a.remoteLockNotice == nil)
        await round(b)
        #expect(b.phase == .locked)
        #expect(b.remoteLockNotice?.deviceName == "Office Mac")
        #expect(clipboard.contents == nil)
        #expect(pocketClosed)
        #expect(UnlockView.remoteLockText(try #require(b.remoteLockNotice)).hasPrefix("Locked from Office Mac at "))
        await b.unlock(password: password)
        #expect(b.phase == .unlocked)
        #expect(b.remoteLockNotice == nil)
    }

    @Test func lockAllIsLimitedToOncePer30Seconds() async throws {
        let (a, _, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        await a.lockAllDevices(includeSelf: false)
        #expect(a.phase == .unlocked)
        #expect(a.lockAllMessage?.hasPrefix("Lock sent.") == true)
        await a.lockAllDevices(includeSelf: false)
        #expect(a.lockAllMessage?.hasPrefix("You just locked all devices. Try again in") == true)
        #expect(a.lockedOutUntil == nil, "not the unlock back-off")
    }

    @Test func anAdminSheetHoldsTheRemoteLockUntilItCloses() async throws {
        let (a, b, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        await b.adminSheetChanged(open: true)
        await a.lockAllDevices(includeSelf: false)
        await round(b)
        #expect(b.phase == .unlocked)
        await b.adminSheetChanged(open: false)
        #expect(b.phase == .locked)
        #expect(b.remoteLockNotice?.deviceName == "Office Mac")
    }

    @Test func aWipedDeviceShowsTheRemovedScreen() async throws {
        let (a, b, dirs) = try await pair()
        defer { dirs.forEach { try? FileManager.default.removeItem(at: $0) } }
        let target = try #require(a.devices.first { !$0.isThisDevice })
        #expect(await a.wipeDevices(ids: [target.id], password: "wrong") == .refused)
        #expect(await a.wipeDevices(ids: [target.id], password: password) == .removed)
        #expect(DeviceCopy.status(try #require(a.devices.first { $0.id == target.id })) == "Removed \u{2014} wipe pending")
        await round(a)
        await round(b)
        #expect(b.phase == .removed)
        #expect(b.items.isEmpty)
        await round(a)
        let row = try #require(a.devices.first { $0.id == target.id })
        #expect(DeviceCopy.status(row).hasPrefix("Device reported wiped on "))
        b.acknowledgeRemoval()
        #expect(b.phase == .noVault)
    }
}

@MainActor
@Suite struct RemoteWipeCopyTests {
    private let laptop = DeviceSummary(id: Data(repeating: 1, count: 16), name: "Old laptop", platform: "macOS")
    private let phone = DeviceSummary(id: Data(repeating: 2, count: 16), name: "Phone", platform: "iOS")

    @Test func typingTheNameOrWipeConfirms() {
        #expect(DeviceCopy.wipeConfirmed("wipe", devices: [laptop]))
        #expect(DeviceCopy.wipeConfirmed("  WIPE ", devices: [laptop, phone]))
        #expect(DeviceCopy.wipeConfirmed("old laptop", devices: [laptop]))
        #expect(!DeviceCopy.wipeConfirmed("Old laptop", devices: [laptop, phone]), "several devices need \"wipe\"")
        #expect(!DeviceCopy.wipeConfirmed("", devices: [laptop]))
        #expect(!DeviceCopy.wipeConfirmed("wip", devices: [laptop]))
        #expect(DeviceCopy.wipePrompt([laptop]).contains("Old laptop"))
        #expect(DeviceCopy.wipeTitle([laptop, phone]) == "Remove and wipe 2 devices?")
    }

    @Test func theOfflineLimitIsSaidPlainly() {
        #expect(DeviceCopy.wipeBody.contains("the next time it is unlocked online"))
    }

    @Test func statusAndNotes() {
        let pending = DeviceSummary(id: laptop.id, status: .removed, name: "Old laptop", wipe: .pending(since: .now))
        #expect(DeviceCopy.status(pending) == "Removed \u{2014} wipe pending")
        let old = DeviceSummary(id: phone.id, name: "Phone", receivesLockAll: false)
        #expect(DeviceCopy.notes(old, syncOn: true) == [DeviceCopy.cantReceiveLockAll])
        #expect(DeviceCopy.notes(old, syncOn: false).isEmpty, "without sync no device can, so no note")
        #expect(DeviceCopy.notes(laptop, syncOn: true).isEmpty)
    }

    @Test func lockAllSummary() {
        let r = LockAllReport(recipients: 1, unconfirmed: 2)
        #expect(AppModel.lockAllSummary(r, sent: true, syncOn: true).hasSuffix("2 devices can't receive it yet."))
        #expect(AppModel.lockAllSummary(LockAllReport(recipients: 0, unconfirmed: 0), sent: true, syncOn: true)
            == "There are no other devices to lock.")
        #expect(AppModel.lockAllSummary(r, sent: false, syncOn: false) == "Turn on sync to lock your other devices.")
    }
}
