import CryptoKit
import Foundation
import Testing
@testable import KeyletKit

// MARK: - A tiny initiator (ADR 0006 §2-§3, ADR 0013 §4.2), written against CryptoKit only

/// The extension's side of the handshake and the sealed channel. It does not use the Rust core, so it
/// doubles as an independent cross-check of `keylet-ext` (CryptoKit's own X25519 and ML-KEM-768).
final class TestInitiator {
    /// The `open` version this stand-in speaks: 2 as the current extension, 1 as one that has not updated.
    var version = 2
    private(set) var kem: MLKEM768.PrivateKey?
    let staticKey: Curve25519.KeyAgreement.PrivateKey
    var pub: Data { staticKey.publicKey.rawRepresentation }
    private(set) var appPub = Data()
    private var ephemeral = Curve25519.KeyAgreement.PrivateKey()
    private var nonce = Data()
    private var nE = Data()
    private var kE2A = SymmetricKey(size: .bits256)
    private var kA2E = SymmetricKey(size: .bits256)
    private var sendCounter: UInt64 = 0
    private var recvCounter: UInt64 = 0

    init(staticKey: Curve25519.KeyAgreement.PrivateKey = .init()) { self.staticKey = staticKey }

    static func b64(_ d: some DataProtocol) -> String {
        Data(d).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func unb64(_ s: String) -> Data {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        t += String(repeating: "=", count: (4 - t.count % 4) % 4)
        return Data(base64Encoded: t)!
    }

    static func random(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }

    static func raw(_ s: SharedSecret) -> Data { s.withUnsafeBytes { Data($0) } }

    // Pairing

    func pair1(name: String) -> Data {
        nE = Self.random(16)
        return Self.json(["t": "pair1", "v": 1, "ext_pk": Self.b64(pub), "n_e": Self.b64(nE), "name": name])
    }

    /// The six-digit number both sides show, from the app's `pair2`.
    func sas(pair2: [String: Any]) throws -> UInt32 {
        let aPub = Self.unb64(pair2["app_pk"] as! String)
        let nA = Self.unb64(pair2["n_a"] as! String)
        appPub = aPub
        let ss = Self.raw(try staticKey.sharedSecretFromKeyAgreement(
            with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: aPub)))
        return Self.sas(ss: ss, extPub: pub, appPub: aPub, nE: nE, nA: nA)
    }

    static func sas(ss: Data, extPub: Data, appPub: Data, nE: Data, nA: Data) -> UInt32 {
        let okm = SharedVectorTests.hkdf(
            ikm: ss + extPub + appPub + nE + nA, salt: Data("keylet/v1/ext/pair".utf8),
            info: Data("keylet/v1/ext/sas".utf8), count: 4)
        return (UInt32(okm[0]) << 24 | UInt32(okm[1]) << 16 | UInt32(okm[2]) << 8 | UInt32(okm[3])) % 1_000_000
    }

    // Session

    func openValue() -> [String: Any] {
        ephemeral = Curve25519.KeyAgreement.PrivateKey()
        nonce = Self.random(16)
        var m: [String: Any] = [
            "t": "open", "v": version, "ext_pk": Self.b64(pub), "eph": Self.b64(ephemeral.publicKey.rawRepresentation),
            "n": Self.b64(nonce),
        ]
        if version == 2 {
            let k = try! MLKEM768.PrivateKey()
            kem = k
            m["kem_pk"] = Self.b64(k.publicKey.rawRepresentation)
        }
        return m
    }

    func openMessage() -> Data { Self.json(openValue()) }

    struct HandshakeFailed: Error {}

    /// Derives the keys from the app's `open2` and checks its confirmation. A v2 initiator never falls
    /// back: an `open2` without `kem_ct` fails.
    func finishOpen(open2: [String: Any]) throws {
        let aE = Self.unb64(open2["eph"] as! String)
        let aEKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: aE)
        let aSKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: appPub)
        var ikm = Self.raw(try ephemeral.sharedSecretFromKeyAgreement(with: aEKey))
            + Self.raw(try ephemeral.sharedSecretFromKeyAgreement(with: aSKey))
            + Self.raw(try staticKey.sharedSecretFromKeyAgreement(with: aEKey))
        var kemPk = Data()
        var kemCt = Data()
        if version == 2 {
            guard let s = open2["kem_ct"] as? String, let kem else { throw HandshakeFailed() }
            kemCt = Self.unb64(s)
            guard kemCt.count == 1088 else { throw HandshakeFailed() }
            kemPk = kem.publicKey.rawRepresentation
            ikm += try kem.decapsulate(kemCt).withUnsafeBytes { Data($0) }
        } else {
            #expect(open2["kem_ct"] == nil)
        }
        (kE2A, kA2E) = Self.keys(
            ikm: ikm, extPub: pub, appPub: appPub, ephPub: ephemeral.publicKey.rawRepresentation, appEph: aE, n: nonce,
            version: version, kemPk: kemPk, kemCt: kemCt)
        sendCounter = 0
        recvCounter = 0
        // conf is the app's counter 0 over the empty plaintext.
        let conf = try Self.open(
            Self.unb64(open2["conf"] as! String), key: kA2E, counter: 0, dir: 2, version: version)
        guard conf.isEmpty else { throw HandshakeFailed() }
        recvCounter = 1
    }

    static func keys(
        ikm: Data, extPub: Data, appPub: Data, ephPub: Data, appEph: Data, n: Data, version: Int = 1,
        kemPk: Data = Data(), kemCt: Data = Data()
    ) -> (SymmetricKey, SymmetricKey) {
        let th = Data(SHA256.hash(
            data: Data("keylet/v\(version)/ext/session".utf8) + extPub + appPub + ephPub + appEph + n + kemPk + kemCt))
        let okm = SharedVectorTests.hkdf(ikm: ikm, salt: th, info: Data("keylet/v\(version)/ext/keys".utf8), count: 64)
        return (SymmetricKey(data: okm.prefix(32)), SymmetricKey(data: okm.suffix(32)))
    }

    static func nonce(_ counter: UInt64) throws -> AES.GCM.Nonce {
        var d = Data(repeating: 0, count: 4)
        for i in (0..<8).reversed() { d.append(UInt8((counter >> (UInt64(i) * 8)) & 0xff)) }
        return try AES.GCM.Nonce(data: d)
    }

    static func aad(dir: UInt8, version: Int = 1) -> Data { Data("keylet/v\(version)/ext/m".utf8) + Data([dir]) }

    static func seal(_ pt: Data, key: SymmetricKey, counter: UInt64, dir: UInt8, version: Int = 1) throws -> Data {
        let box = try AES.GCM.seal(pt, using: key, nonce: nonce(counter), authenticating: aad(dir: dir, version: version))
        return box.ciphertext + box.tag
    }

    static func open(_ ct: Data, key: SymmetricKey, counter: UInt64, dir: UInt8, version: Int = 1) throws -> Data {
        let box = try AES.GCM.SealedBox(
            nonce: nonce(counter), ciphertext: ct.dropLast(16), tag: ct.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: aad(dir: dir, version: version))
    }

    /// A sealed `m` frame carrying `obj`, advancing the e2a counter.
    func frame(_ obj: [String: Any]) throws -> Data {
        let ct = try Self.seal(Self.json(obj), key: kE2A, counter: sendCounter, dir: 1, version: version)
        sendCounter += 1
        return Self.json(["t": "m", "d": Self.b64(ct)])
    }

    /// Opens an `m` frame from the app, advancing the a2e counter.
    func unframe(_ data: Data) throws -> [String: Any] {
        let m = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(m["t"] as? String == "m")
        let pt = try Self.open(
            Self.unb64(m["d"] as! String), key: kA2E, counter: recvCounter, dir: 2, version: version)
        recvCounter += 1
        return try JSONSerialization.jsonObject(with: pt) as! [String: Any]
    }

    static func json(_ o: [String: Any]) -> Data { try! JSONSerialization.data(withJSONObject: o) }
}

// MARK: - Test doubles

final class TestHost: ExtensionHost, @unchecked Sendable {
    private let lock = NSLock()
    private var _allow = true
    private var _hold = false
    private var _codes: [String] = []
    private var _names: [String] = []
    private var _copies: [String] = []
    private var _unlocks = 0
    private var waiter: CheckedContinuation<Bool, Never>?

    var allow: Bool { get { lock.withLock { _allow } } set { lock.withLock { _allow = newValue } } }
    var hold: Bool { get { lock.withLock { _hold } } set { lock.withLock { _hold = newValue } } }
    var codes: [String] { lock.withLock { _codes } }
    var names: [String] { lock.withLock { _names } }
    var copies: [String] { lock.withLock { _copies } }
    var unlocks: Int { lock.withLock { _unlocks } }
    var isWaiting: Bool { lock.withLock { waiter != nil } }

    func confirmPairing(name: String, code: String) async -> Bool {
        let (h, a) = lock.withLock { () -> (Bool, Bool) in
            _codes.append(code)
            _names.append(name)
            return (_hold, _allow)
        }
        if !h { return a }
        return await withCheckedContinuation { c in lock.withLock { waiter = c } }
    }

    func release(_ answer: Bool) {
        let w = lock.withLock { () -> CheckedContinuation<Bool, Never>? in
            defer { waiter = nil }
            return waiter
        }
        w?.resume(returning: answer)
    }

    func copy(_ field: ExtensionCopyField, itemID: String) async {
        lock.withLock { _copies.append("\(field.rawValue):\(itemID)") }
    }

    func showUnlock() async { lock.withLock { _unlocks += 1 } }
}

final class TestSink: ExtensionConnection, @unchecked Sendable {
    private let lock = NSLock()
    private var _messages: [Data] = []
    private var _closed = false
    private var cursor = 0
    var messages: [Data] { lock.withLock { _messages } }
    var closed: Bool { lock.withLock { _closed } }
    func send(_ json: Data) { lock.withLock { _messages.append(json) } }
    func close() { lock.withLock { _closed = true } }
    /// The next message not yet read.
    func next() -> Data? {
        lock.withLock {
            guard cursor < _messages.count else { return nil }
            defer { cursor += 1 }
            return _messages[cursor]
        }
    }
    func nextJSON() -> [String: Any]? {
        next().flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }
}

/// A clock the tests move by hand.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var t = Date()
    var now: Date { lock.withLock { t } }
    func advance(_ seconds: TimeInterval) { lock.withLock { t = t.addingTimeInterval(seconds) } }
}

/// A vault, a core over it, and a way to open sessions as a paired browser.
final class Rig {
    let service: VaultService
    let core: ExtensionBridgeCore
    let host = TestHost()
    let dir: URL
    let clock = TestClock()
    let usage = ItemUsageStore()

    init(unlocked: Bool = true) async throws {
        dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-ext-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        _ = try await service.create(password: "correct horse")
        if !unlocked { await service.lock() }
        core = ExtensionBridgeCore(
            service: service, store: ExtensionStore(directory: dir.appending(path: "bridge")), host: host,
            appVersion: "1.2.3", usage: usage, now: { [clock] in clock.now })
        if unlocked { await core.lockChanged(locked: false) }
    }

    deinit { try? FileManager.default.removeItem(at: dir) }

    @discardableResult
    func add(
        _ title: String, user: String = "me@example.com", password: String = "pw-\(UUID().uuidString.prefix(8))",
        url: String = "https://example.com/login", totp: String? = nil
    ) async throws -> String {
        try await service.add(LoginInput(
            title: title, username: user, password: password, urls: [url], notes: "", totp: totp, favorite: false))
    }

    /// Pairs a fresh browser (the host allows) and returns its initiator.
    func pairedBrowser(name: String = "Yab") async throws -> TestInitiator {
        let ini = TestInitiator()
        let sink = TestSink()
        let id = await core.connect(sink)
        await core.receive(id, frame: ini.pair1(name: name))
        let p2 = try #require(sink.nextJSON())
        #expect(p2["t"] as? String == "pair2")
        _ = try ini.sas(pair2: p2)
        let p3 = try #require(sink.nextJSON())
        #expect(p3["ok"] as? Bool == true)
        await core.disconnect(id)
        return ini
    }

    func session(_ ini: TestInitiator) async throws -> Client {
        let sink = TestSink()
        let id = await core.connect(sink)
        await core.receive(id, frame: ini.openMessage())
        let o2 = try #require(sink.nextJSON())
        #expect(o2["t"] as? String == "open2")
        try ini.finishOpen(open2: o2)
        return Client(rig: self, ini: ini, sink: sink, id: id)
    }

    func client() async throws -> Client { try await session(try await pairedBrowser()) }

    /// One frame on a new connection; returns its sink.
    func raw(_ frame: Data) async throws -> TestSink {
        let sink = TestSink()
        let id = await core.connect(sink)
        await core.receive(id, frame: frame)
        return sink
    }

    func raw(_ m: [String: Any]) async throws -> TestSink { try await raw(TestInitiator.json(m)) }
}

final class Client {
    let rig: Rig
    let ini: TestInitiator
    let sink: TestSink
    let id: Int
    private var counter = 0

    init(rig: Rig, ini: TestInitiator, sink: TestSink, id: Int) {
        self.rig = rig
        self.ini = ini
        self.sink = sink
        self.id = id
    }

    /// Sends one request and returns the response. Echoes the request id back for you to check.
    @discardableResult
    func call(_ op: String, _ args: [String: Any] = [:]) async throws -> [String: Any] {
        counter += 1
        var req = args
        req["id"] = counter
        req["op"] = op
        await rig.core.receive(id, frame: try ini.frame(req))
        let data = try #require(sink.next())
        let resp = try ini.unframe(data)
        #expect(resp["id"] as? Int == counter)
        return resp
    }

    func err(_ op: String, _ args: [String: Any] = [:]) async throws -> String? {
        let r = try await call(op, args)
        #expect(r["ok"] as? Bool == false)
        return r["err"] as? String
    }
}

// MARK: - Tests

@Suite struct ExtensionBridgeTests {
    // Vectors

    @Test func sharedVectorMatchesCryptoKit() throws {
        let v = try SharedVectorTests.load("ext-channel.json")
        func hex(_ k: String) -> Data { SharedVectorTests.hex(v[k] as! String) }
        let aS = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("a_s"))
        let eS = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("e_s"))
        let aE = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("a_e"))
        let eE = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("e_e"))
        #expect(aS.publicKey.rawRepresentation == hex("A_s"))
        #expect(eS.publicKey.rawRepresentation == hex("E_s"))
        #expect(aE.publicKey.rawRepresentation == hex("A_e"))
        #expect(eE.publicKey.rawRepresentation == hex("E_e"))

        let ss = TestInitiator.raw(try aS.sharedSecretFromKeyAgreement(with: eS.publicKey))
        let sas = TestInitiator.sas(ss: ss, extPub: hex("E_s"), appPub: hex("A_s"), nE: hex("n_e"), nA: hex("n_a"))
        #expect(Int(sas) == v["sas"] as? Int)
        // The Rust core agrees.
        #expect(try extPairSas(appSecret: hex("a_s"), extPub: hex("E_s"), nE: hex("n_e"), nA: hex("n_a")) == sas)
        #expect(try extStaticPublic(secret: hex("a_s")) == hex("A_s"))

        // Both sides derive the same ikm; the vector's keys and th follow from it.
        let appIkm = TestInitiator.raw(try aE.sharedSecretFromKeyAgreement(with: eE.publicKey))
            + TestInitiator.raw(try aS.sharedSecretFromKeyAgreement(with: eE.publicKey))
            + TestInitiator.raw(try aE.sharedSecretFromKeyAgreement(with: eS.publicKey))
        let extIkm = TestInitiator.raw(try eE.sharedSecretFromKeyAgreement(with: aE.publicKey))
            + TestInitiator.raw(try eE.sharedSecretFromKeyAgreement(with: aS.publicKey))
            + TestInitiator.raw(try eS.sharedSecretFromKeyAgreement(with: aE.publicKey))
        #expect(appIkm == extIkm)
        let th = Data(SHA256.hash(data: Data("keylet/v1/ext/session".utf8) + hex("E_s") + hex("A_s") + hex("E_e") + hex("A_e") + hex("n")))
        #expect(th == hex("th"))
        let (kE2A, kA2E) = TestInitiator.keys(
            ikm: appIkm, extPub: hex("E_s"), appPub: hex("A_s"), ephPub: hex("E_e"), appEph: hex("A_e"), n: hex("n"))
        #expect(kE2A.withUnsafeBytes { Data($0) } == hex("k_e2a"))
        #expect(kA2E.withUnsafeBytes { Data($0) } == hex("k_a2e"))
        #expect(try TestInitiator.seal(Data(), key: kA2E, counter: 0, dir: 2) == hex("conf"))

        for f in v["frames"] as! [[String: Any]] {
            let e2a = f["dir"] as? String == "e2a"
            let key = e2a ? kE2A : kA2E
            let counter = UInt64(f["counter"] as! Int)
            let pt = SharedVectorTests.hex(f["plaintext"] as! String)
            let ct = SharedVectorTests.hex(f["ciphertext"] as! String)
            #expect(try TestInitiator.seal(pt, key: key, counter: counter, dir: e2a ? 1 : 2) == ct)
            #expect(try TestInitiator.open(ct, key: key, counter: counter, dir: e2a ? 1 : 2) == pt)
        }
    }

    /// ADR 0013 §4.2: the v2 vector (written by keylet-ext), reproduced with CryptoKit's own
    /// X25519 and ML-KEM-768.
    @Test func sharedVectorV2MatchesCryptoKit() throws {
        let v = try SharedVectorTests.load("ext-channel-v2.json")
        func hex(_ k: String) -> Data { SharedVectorTests.hex(v[k] as! String) }
        let aS = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("a_s"))
        let eS = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("e_s"))
        let aE = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("a_e"))
        let eE = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("e_e"))
        let kem = try MLKEM768.PrivateKey(seedRepresentation: hex("kem_seed"), publicKey: nil)
        #expect(kem.publicKey.rawRepresentation == hex("kem_pk"))
        let ss = try kem.decapsulate(hex("kem_ct")).withUnsafeBytes { Data($0) }
        #expect(ss == hex("ss_mlkem"))
        let ikm = TestInitiator.raw(try eE.sharedSecretFromKeyAgreement(with: aE.publicKey))
            + TestInitiator.raw(try eE.sharedSecretFromKeyAgreement(with: aS.publicKey))
            + TestInitiator.raw(try eS.sharedSecretFromKeyAgreement(with: aE.publicKey)) + ss
        let th = Data(SHA256.hash(data: Data("keylet/v2/ext/session".utf8) + hex("E_s") + hex("A_s") + hex("E_e")
            + hex("A_e") + hex("n") + hex("kem_pk") + hex("kem_ct")))
        #expect(th == hex("th"))
        let (kE2A, kA2E) = TestInitiator.keys(
            ikm: ikm, extPub: hex("E_s"), appPub: hex("A_s"), ephPub: hex("E_e"), appEph: hex("A_e"), n: hex("n"),
            version: 2, kemPk: hex("kem_pk"), kemCt: hex("kem_ct"))
        #expect(kE2A.withUnsafeBytes { Data($0) } == hex("k_e2a"))
        #expect(kA2E.withUnsafeBytes { Data($0) } == hex("k_a2e"))
        #expect(try TestInitiator.seal(Data(), key: kA2E, counter: 0, dir: 2, version: 2) == hex("conf"))
        for f in v["frames"] as! [[String: Any]] {
            let e2a = f["dir"] as? String == "e2a"
            let key = e2a ? kE2A : kA2E
            let counter = UInt64(f["counter"] as! Int)
            let pt = SharedVectorTests.hex(f["plaintext"] as! String)
            let ct = SharedVectorTests.hex(f["ciphertext"] as! String)
            #expect(try TestInitiator.seal(pt, key: key, counter: counter, dir: e2a ? 1 : 2, version: 2) == ct)
        }
    }

    // Session versions (ADR 0013 §4.2)

    @Test func v2OpenCarriesKemCtAndWorks() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        #expect(ini.version == 2)
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: ini.openMessage())
        let o2 = try #require(sink.nextJSON())
        #expect(TestInitiator.unb64(try #require(o2["kem_ct"] as? String)).count == 1088)
        try ini.finishOpen(open2: o2)
        let c = Client(rig: rig, ini: ini, sink: sink, id: id)
        #expect(try await c.call("status")["ok"] as? Bool == true)
    }

    /// v1 from an unpinned pairing: a session while the window is open, refused with the update note once it
    /// closes. Covers both states of `V1_ACCEPTED`, so closing the window is a one-line change in the core.
    @Test func v1FromAnUnpinnedPairingFollowsTheWindow() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let key = TestInitiator.b64(ini.pub)
        ini.version = 1
        if extVersionAccepted(v: 1) {
            let c = try await rig.session(ini)
            #expect(try await c.call("status")["ok"] as? Bool == true)
            #expect(await rig.core.pairedBrowsers().first?.v2 == false, "a v1 session never pins")
            #expect(await rig.core.browsersNeedingUpdate().isEmpty)
        } else {
            let sink = try await rig.raw(ini.openMessage())
            #expect(sink.closed)
            #expect(sink.next() == nil)
            #expect(await rig.core.browsersNeedingUpdate() == [key])
        }
    }

    @Test func v1IsRefusedOnceTheWindowCloses() async throws {
        let rig = try await Rig()
        await rig.core.refuseV1Now()
        let ini = try await rig.pairedBrowser()
        let key = TestInitiator.b64(ini.pub)
        ini.version = 1
        let sink = try await rig.raw(ini.openMessage())
        #expect(sink.closed)
        #expect(sink.next() == nil)
        #expect(await rig.core.browsersNeedingUpdate() == [key], "Settings asks for an update")
        // An unpaired v1 extension gets no note (there is no row to put it on).
        let stranger = TestInitiator()
        stranger.version = 1
        let s2 = try await rig.raw(stranger.openMessage())
        #expect(s2.closed && s2.next() == nil)
        #expect(await rig.core.browsersNeedingUpdate() == [key])
        // v2 is unaffected, and its session clears the note.
        ini.version = 2
        let c = try await rig.session(ini)
        #expect(try await c.call("status")["ok"] as? Bool == true)
        #expect(await rig.core.browsersNeedingUpdate().isEmpty)
    }

    @Test func v2PinIsSetOnlyAfterTheFirstValidV2Frame() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        #expect(await rig.core.pairedBrowsers().first?.v2 == false, "a new pairing starts unpinned")
        let c = try await rig.session(ini)
        // open2 went out, but the extension has not proven its keys yet.
        #expect(await rig.core.pairedBrowsers().first?.v2 == false)
        #expect(try await c.call("status")["ok"] as? Bool == true)
        #expect(await rig.core.pairedBrowsers().first?.v2 == true)
        // The pin is on disk: a fresh bridge on the same files refuses v1 too.
        let again = ExtensionBridgeCore(
            service: rig.service, store: ExtensionStore(directory: rig.dir.appending(path: "bridge")), host: rig.host,
            appVersion: "1.2.3")
        ini.version = 1
        let sink = TestSink()
        let id = await again.connect(sink)
        await again.receive(id, frame: ini.openMessage())
        #expect(sink.closed && sink.next() == nil)
        #expect(await again.browsersNeedingUpdate() == [TestInitiator.b64(ini.pub)])
    }

    @Test func v1IsRefusedFromAPinnedPairingInsideTheWindow() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let key = TestInitiator.b64(ini.pub)
        let c = try await rig.session(ini)
        #expect(try await c.call("status")["ok"] as? Bool == true)
        ini.version = 1
        let sink = try await rig.raw(ini.openMessage())
        #expect(sink.closed)
        #expect(sink.next() == nil, "no open2, no unpaired")
        #expect(await rig.core.browsersNeedingUpdate() == [key])
        // Another, unpinned pairing still gets v1 while the window is open.
        let other = try await rig.pairedBrowser(name: "Ice")
        other.version = 1
        if extVersionAccepted(v: 1) {
            let o = try await rig.session(other)
            #expect(try await o.call("status")["ok"] as? Bool == true)
        }
        // A v2 session clears the note; the pin stays.
        ini.version = 2
        let c2 = try await rig.session(ini)
        #expect(try await c2.call("status")["ok"] as? Bool == true)
        #expect(await rig.core.browsersNeedingUpdate().isEmpty)
        #expect(await rig.core.pairedBrowsers().contains { $0.pub == key && $0.v2 })
        // Unpairing removes the pin with the pairing.
        await rig.core.removePaired(pub: key)
        #expect(await !rig.core.pairedBrowsers().contains { $0.pub == key })
    }

    @Test func aFailedV2HandshakeNeverPins() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        func pinned() async -> Bool { await rig.core.pairedBrowsers().first?.v2 ?? true }
        // open2 and then nothing (the extension's conf check failed, or it went away).
        let s1 = try await rig.raw(ini.openMessage())
        #expect(s1.nextJSON()?["t"] as? String == "open2")
        #expect(await !pinned())
        // A first frame that fails to open (tampered ciphertext) closes without pinning.
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: ini.openMessage())
        try ini.finishOpen(open2: try #require(sink.nextJSON()))
        var f = try #require(try JSONSerialization.jsonObject(with: ini.frame(["id": 1, "op": "status"])) as? [String: Any])
        var d = TestInitiator.unb64(f["d"] as! String)
        d[d.count - 1] ^= 1
        f["d"] = TestInitiator.b64(d)
        await rig.core.receive(id, frame: TestInitiator.json(f))
        #expect(sink.closed)
        #expect(await !pinned())
        // A man in the middle who downgrades to v1 gets a v1 session at most, which never pins.
        ini.version = 1
        if extVersionAccepted(v: 1) {
            let c = try await rig.session(ini)
            #expect(try await c.call("status")["ok"] as? Bool == true)
        }
        #expect(await !pinned())
        // An unpaired key speaking v2 gets `unpaired` and no record at all.
        let stranger = TestInitiator()
        let s2 = try await rig.raw(stranger.openMessage())
        #expect(s2.nextJSON()?["t"] as? String == "unpaired")
        #expect(await rig.core.pairedBrowsers().count == 1)
        #expect(await !pinned())
    }

    @Test func v2PinIsStoredOnThePairingAndOldFilesLoadUnpinned() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "keylet-pin-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = ExtensionStore(directory: dir)
        let k7 = Data(repeating: 7, count: 32)
        let k8 = Data(repeating: 8, count: 32)
        // A file written before Phase 5b (no "v2" key): loads unpinned.
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("[{\"name\":\"Yab\",\"pairedMs\":5,\"pub\":\"\(Base64URL.encode(k7))\"}]".utf8).write(to: store.pairedURL)
        #expect(store.find(pub: k7)?.v2 == false)
        // Saving an unpinned list keeps the old bytes (the desktop reads the same format).
        try store.add(pub: k8, name: "Ice", at: Date(timeIntervalSince1970: 6))
        #expect(!(try String(contentsOf: store.pairedURL, encoding: .utf8)).contains("v2"))
        try store.pinV2(pub: Base64URL.encode(k7))
        #expect(store.find(pub: k7)?.v2 == true)
        #expect(store.find(pub: k8)?.v2 == false)
        #expect(try String(contentsOf: store.pairedURL, encoding: .utf8).contains(#","v2":true}"#))
        // Pinning an unknown key adds nothing.
        try store.pinV2(pub: Base64URL.encode(Data(repeating: 9, count: 32)))
        #expect(store.paired().count == 2)
        // Unpairing removes the pin with the pairing; pairing again starts unpinned.
        try store.remove(pub: Base64URL.encode(k7))
        #expect(store.find(pub: k7) == nil)
        try store.add(pub: k7, name: "Yab", at: Date())
        #expect(store.find(pub: k7)?.v2 == false)
    }

    @Test func updateNoteWording() {
        let b = PairedBrowser(pub: "k", name: "Yab", pairedMs: 0)
        let note = PairedBrowserCopy.detail(b, needsUpdate: true)
        #expect(note.text == "Update the Keylet extension in this browser.")
        #expect(note.warn)
        let plain = PairedBrowserCopy.detail(b, needsUpdate: false)
        #expect(plain.text.hasPrefix("Connected "))
        #expect(!plain.warn)
    }

    @Test func malformedOpenVersionsClose() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let kemPk = TestInitiator.b64(try MLKEM768.PrivateKey().publicKey.rawRepresentation)
        var cases: [[String: Any]] = []
        ini.version = 1
        var m = ini.openValue()
        m["kem_pk"] = kemPk
        cases.append(m)
        ini.version = 2
        m = ini.openValue()
        m["kem_pk"] = nil
        cases.append(m)
        for len in [1183, 1185, 0] {
            m = ini.openValue()
            m["kem_pk"] = TestInitiator.b64(Data(repeating: 7, count: len))
            cases.append(m)
        }
        for v: Any in [0, 3, "2", true, 2.5] {
            m = ini.openValue()
            m["v"] = v
            cases.append(m)
        }
        // First coefficient 0xFFF >= q: fails the FIPS 203 check in the core.
        m = ini.openValue()
        var bad = TestInitiator.unb64(m["kem_pk"] as! String)
        bad[0] = 0xff
        bad[1] |= 0x0f
        m["kem_pk"] = TestInitiator.b64(bad)
        cases.append(m)
        for m in cases {
            let sink = TestSink()
            let id = await rig.core.connect(sink)
            await rig.core.receive(id, frame: TestInitiator.json(m))
            #expect(sink.closed, "\(m["v"] ?? "nil")")
            #expect(sink.next() == nil)
        }
    }

    @Test func v2DowngradeAndTamperFailAtTheExtension() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        func open2(_ m: [String: Any]) async throws -> [String: Any] {
            let sink = TestSink()
            let id = await rig.core.connect(sink)
            await rig.core.receive(id, frame: TestInitiator.json(m))
            return try #require(sink.nextJSON())
        }
        // open2 without kem_ct.
        var o2 = try await open2(ini.openValue())
        o2["kem_ct"] = nil
        #expect(throws: (any Error).self) { try ini.finishOpen(open2: o2) }
        // kem_pk stripped and the open relabelled v1: the v1 conf fails under v2 keys, whatever kem_ct.
        var m = ini.openValue()
        let kemPk = try MLKEM768.PublicKey(rawRepresentation: TestInitiator.unb64(m["kem_pk"] as! String))
        m["kem_pk"] = nil
        m["v"] = 1
        if extVersionAccepted(v: 1) {
            o2 = try await open2(m)
            #expect(o2["kem_ct"] == nil)
            o2["kem_ct"] = TestInitiator.b64(try kemPk.encapsulate().encapsulated)
            #expect(throws: (any Error).self) { try ini.finishOpen(open2: o2) }
        } else {
            // Once the window closes there is no v1 answer to downgrade to.
            let sink = try await rig.raw(m)
            #expect(sink.closed && sink.next() == nil)
        }
        // A flipped bit in kem_ct.
        o2 = try await open2(ini.openValue())
        var ct = TestInitiator.unb64(o2["kem_ct"] as! String)
        ct[17] ^= 1
        o2["kem_ct"] = TestInitiator.b64(ct)
        #expect(throws: (any Error).self) { try ini.finishOpen(open2: o2) }
    }

    @Test func sasFormat() {
        #expect(ExtensionBridgeCore.format(sas: 123_456) == "123 456")
        #expect(ExtensionBridgeCore.format(sas: 42) == "000 042")
        #expect(ExtensionBridgeCore.format(sas: 0) == "000 000")
    }

    @Test func originParsing() {
        #expect(ExtensionOrigin("https://Example.COM/path?q=1")?.string == "https://example.com")
        #expect(ExtensionOrigin("http://192.168.1.1:8080")?.string == "http://192.168.1.1:8080")
        #expect(ExtensionOrigin("https://example.com:443")?.string == "https://example.com")
        #expect(ExtensionOrigin("ftp://example.com") == nil)
        #expect(ExtensionOrigin("chrome-extension://abc") == nil)
        #expect(ExtensionOrigin("javascript:alert(1)") == nil)
        #expect(ExtensionOrigin("https://u:p@example.com") == nil)
        #expect(ExtensionOrigin("example.com") == nil)
        #expect(ExtensionOrigin("") == nil)
    }

    // Pairing

    @Test func pairingShowsTheSameNumberAndStores() async throws {
        let rig = try await Rig(unlocked: false)  // pairing works while locked
        let ini = TestInitiator()
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: ini.pair1(name: "Yab\u{7}\n"))
        let p2 = try #require(sink.nextJSON())
        #expect(p2["t"] as? String == "pair2")
        let sas = try ini.sas(pair2: p2)
        #expect(rig.host.codes == [ExtensionBridgeCore.format(sas: sas)])
        #expect(rig.host.names == ["Yab"])
        #expect(sink.nextJSON()?["ok"] as? Bool == true)
        let list = await rig.core.pairedBrowsers()
        #expect(list.count == 1)
        #expect(list.first?.pub == TestInitiator.b64(ini.pub))
        #expect(list.first?.name == "Yab")
        // Both key files are 0600.
        for name in ["ext-key.bin", "ext-paired.json"] {
            let attrs = try FileManager.default.attributesOfItem(atPath: rig.dir.appending(path: "bridge/\(name)").path)
            #expect((attrs[.posixPermissions] as? Int) == 0o600)
        }
    }

    @Test func pairingDeniedStoresNothingAndOpenIsUnpaired() async throws {
        let rig = try await Rig()
        rig.host.allow = false
        let ini = TestInitiator()
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: ini.pair1(name: "Yab"))
        _ = sink.nextJSON()
        #expect(sink.nextJSON()?["ok"] as? Bool == false)
        #expect(await rig.core.pairedBrowsers().isEmpty)

        let s2 = TestSink()
        let id2 = await rig.core.connect(s2)
        await rig.core.receive(id2, frame: ini.openMessage())
        #expect(s2.nextJSON()?["t"] as? String == "unpaired")
        #expect(s2.closed)
    }

    @Test func secondPairingWhilePendingIsBusy() async throws {
        let rig = try await Rig()
        rig.host.hold = true
        let first = TestInitiator()
        let s1 = TestSink()
        let id1 = await rig.core.connect(s1)
        let core = rig.core
        let msg = first.pair1(name: "A")
        let task = Task { await core.receive(id1, frame: msg) }
        while !rig.host.isWaiting { try await Task.sleep(for: .milliseconds(5)) }

        let s2 = TestSink()
        let id2 = await rig.core.connect(s2)
        await rig.core.receive(id2, frame: TestInitiator().pair1(name: "B"))
        #expect(s2.nextJSON()?["t"] as? String == "busy")
        #expect(s2.closed)

        rig.host.release(true)
        await task.value
        #expect(s1.nextJSON()?["t"] as? String == "pair2")
        #expect(s1.nextJSON()?["ok"] as? Bool == true)
        #expect(await rig.core.pairedBrowsers().count == 1)
    }

    @Test func malformedPair1Closes() async throws {
        let rig = try await Rig()
        for bad: [String: Any] in [
            ["t": "pair1", "v": 2, "ext_pk": TestInitiator.b64(Data(count: 32)), "n_e": TestInitiator.b64(Data(count: 16))],
            ["t": "pair1", "v": 1, "ext_pk": TestInitiator.b64(Data(count: 31)), "n_e": TestInitiator.b64(Data(count: 16))],
            ["t": "pair1", "v": 1, "ext_pk": TestInitiator.b64(Data(count: 32)), "n_e": "AAAA"],
        ] {
            let sink = TestSink()
            let id = await rig.core.connect(sink)
            await rig.core.receive(id, frame: TestInitiator.json(bad))
            #expect(sink.closed)
            #expect(sink.messages.isEmpty)
        }
    }

    // Handshake

    @Test func handshakeConfirmsAndSaysNothingElse() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let c = try await rig.session(ini)  // finishOpen verified conf
        #expect(c.sink.messages.count == 1)  // only open2, nothing before the first valid frame
        let r = try await c.call("status")
        #expect(r["ok"] as? Bool == true)
        #expect(r["locked"] as? Bool == false)
        #expect(r["app_version"] as? String == "1.2.3")
        // Counters keep going both ways.
        let r2 = try await c.call("status")
        #expect(r2["ok"] as? Bool == true)
    }

    @Test func wrongStaticKeyCannotOpenOrGetFrames() async throws {
        let rig = try await Rig()
        let real = try await rig.pairedBrowser()
        // Same public key claimed, but a different private key: the session derives different keys.
        let impostor = TestInitiator()
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: TestInitiator.json([
            "t": "open", "v": 1, "ext_pk": TestInitiator.b64(real.pub),
            "eph": TestInitiator.b64(Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation),
            "n": TestInitiator.b64(TestInitiator.random(16)),
        ]))
        #expect(sink.nextJSON()?["t"] as? String == "open2")
        // The impostor can't produce a frame the app accepts.
        let bogus = TestInitiator.json(["t": "m", "d": TestInitiator.b64(TestInitiator.random(40))])
        await rig.core.receive(id, frame: bogus)
        #expect(sink.closed)
        _ = impostor
    }

    @Test func protocolViolationsClose() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        func closes(_ frame: Data, on c: Client? = nil) async throws {
            let sink = TestSink()
            let id = await rig.core.connect(sink)
            await rig.core.receive(id, frame: frame)
            #expect(sink.closed)
        }
        try await closes(Data("not json".utf8))
        try await closes(TestInitiator.json(["t": "nope"]))
        try await closes(TestInitiator.json(["x": 1]))
        try await closes(TestInitiator.json(["t": "m", "d": "AAAA"]))  // sealed frame before open
        try await closes(TestInitiator.json(["t": "pair3", "ok": true]))
        // Inside a session: pair1 or another open is a violation.
        let c = try await rig.session(ini)
        await rig.core.receive(c.id, frame: ini.openMessage())
        #expect(c.sink.closed)
    }

    @Test func replayedOrTamperedFrameCloses() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        let frame = try c.ini.frame(["id": 1, "op": "status"])
        await rig.core.receive(c.id, frame: frame)
        #expect(c.sink.next() != nil)
        #expect(!c.sink.closed)
        await rig.core.receive(c.id, frame: frame)  // replay
        #expect(c.sink.closed)

        let c2 = try await rig.client()
        var bytes = TestInitiator.unb64((try JSONSerialization.jsonObject(with: try c2.ini.frame(["id": 1, "op": "status"])) as! [String: Any])["d"] as! String)
        bytes[0] ^= 1
        await rig.core.receive(c2.id, frame: TestInitiator.json(["t": "m", "d": TestInitiator.b64(bytes)]))
        #expect(c2.sink.closed)
    }

    @Test func skippedFrameCloses() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        _ = try c.ini.frame(["id": 1, "op": "status"])  // counter 0 never sent
        await rig.core.receive(c.id, frame: try c.ini.frame(["id": 2, "op": "status"]))
        #expect(c.sink.closed)
    }

    // Locked

    @Test func statusAndLockedErrors() async throws {
        let rig = try await Rig(unlocked: false)
        let c = try await rig.client()
        let st = try await c.call("status")
        #expect(st["locked"] as? Bool == true)
        for op in ["matches", "list", "item", "fill", "copy", "totp", "generate", "save_check", "save_commit"] {
            #expect(try await c.err(op, ["origin": "https://example.com", "item_id": "x"]) == "locked")
        }
        // `unlock` brings the app's UI forward and keeps working while locked.
        let u = try await c.call("unlock")
        #expect(u["ok"] as? Bool == true)
        #expect(rig.host.unlocks == 1)

        try await rig.service.unlock(password: "correct horse")
        await rig.core.lockChanged(locked: false)
        // The session was open while locked: it hears about the unlock after its first valid frame.
        #expect(try c.ini.unframe(try #require(c.sink.next()))["ev"] as? String == "unlocked")
        #expect(try await c.call("status")["locked"] as? Bool == false)
    }

    @Test func preferencesAnswerEvenWhileLockedAndPushWhenTheyChange() async throws {
        let rig = try await Rig(unlocked: false)
        let c = try await rig.client()
        // Defaults: nothing blocked, the list opens on focus. Works locked, like `status`.
        let first = try await c.call("prefs")
        #expect(first["ok"] as? Bool == true)
        #expect(first["blocked"] as? [String] == [])
        #expect(first["show_list"] as? Bool == true)

        await rig.core.setPreferences(ExtensionPreferences(blockedSites: ["bank.com"], showListOnFocus: false))
        #expect(try c.ini.unframe(try #require(c.sink.next()))["ev"] as? String == "prefs")
        let second = try await c.call("prefs")
        #expect(second["blocked"] as? [String] == ["bank.com"])
        #expect(second["show_list"] as? Bool == false)

        // The same preferences again say nothing.
        await rig.core.setPreferences(ExtensionPreferences(blockedSites: ["bank.com"], showListOnFocus: false))
        #expect(c.sink.next() == nil)
    }

    @Test func lockSendsEventThenClosesEverySession() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let a = try await rig.session(ini)
        let b = try await rig.session(try await rig.pairedBrowser(name: "Chrome"))
        _ = try await a.call("status")
        _ = try await b.call("status")
        await rig.service.lock()
        await rig.core.lockChanged(locked: true)
        for c in [a, b] {
            #expect(try c.ini.unframe(try #require(c.sink.next()))["ev"] as? String == "locked")
            #expect(c.sink.closed)
        }
    }

    @Test func appLockStateWinsOverVaultState() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        await rig.core.lockChanged(locked: true)  // the app locked; the vault's own lock may lag
        #expect(c.sink.closed)
        let c2 = try await rig.client()
        #expect(try await c2.err("matches", ["origin": "https://example.com"]) == "locked")
    }

    @Test func removingABrowserClosesItsSessions() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let c = try await rig.session(ini)
        await rig.core.removePaired(pub: TestInitiator.b64(ini.pub))
        #expect(c.sink.closed)
        #expect(await rig.core.pairedBrowsers().isEmpty)
        let s = TestSink()
        let id = await rig.core.connect(s)
        await rig.core.receive(id, frame: ini.openMessage())
        #expect(s.nextJSON()?["t"] as? String == "unpaired")
    }

    // Requests

    @Test func matchesByHost() async throws {
        let rig = try await Rig()
        let a = try await rig.add("Example", url: "https://example.com/login", totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        try await rig.add("Other", url: "https://other.org")
        let c = try await rig.client()
        let r = try await c.call("matches", ["origin": "https://Example.com"])
        let items = try #require(r["items"] as? [[String: Any]])
        #expect(items.count == 1)
        #expect(items[0]["id"] as? String == a)
        #expect(items[0]["title"] as? String == "Example")
        #expect(items[0]["username"] as? String == "me@example.com")
        #expect(items[0]["has_totp"] as? Bool == true)
        #expect(items[0]["password"] == nil)
        #expect(try await c.err("matches", ["origin": "ftp://example.com"]) == "bad_request")
        #expect(try await c.err("matches") == "bad_request")
    }

    @Test func httpOriginNeedsExplicitHttpUrl() async throws {
        let rig = try await Rig()
        let https = try await rig.add("Secure", password: "s3cret", url: "https://router.test")
        let bare = try await rig.add("Bare", password: "b", url: "router2.test")
        let plain = try await rig.add("Plain", password: "p", url: "http://Router3.test/admin")
        let c = try await rig.client()

        func ids(_ origin: String) async throws -> Set<String> {
            let r = try await c.call("matches", ["origin": origin])
            return Set((r["items"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
        }
        #expect(try await ids("http://router.test").isEmpty)
        #expect(try await ids("http://router2.test").isEmpty)
        #expect(try await ids("http://router3.test") == [plain])
        #expect(try await ids("https://router.test") == [https])
        #expect(try await ids("https://router2.test") == [bare])

        let h = "http://router.test"
        #expect(try await c.err("fill", ["item_id": https, "origin": h, "frame_origin": h]) == "no_match")
        let p = "http://router3.test"
        #expect(try await c.call("fill", ["item_id": plain, "origin": p, "frame_origin": p])["password"] as? String == "p")
        let s = "https://router.test"
        #expect(try await c.call("fill", ["item_id": https, "origin": s, "frame_origin": s])["password"] as? String == "s3cret")
        #expect(try await c.err("save_commit", ["origin": h, "username": "u", "password": "x", "item_id": https]) == "no_match")
    }

    @Test func fillRules() async throws {
        let rig = try await Rig()
        let id = try await rig.add("Example", password: "hunter2", url: "https://example.com", totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        let c = try await rig.client()
        let o = "https://example.com"

        let ok = try await c.call("fill", ["item_id": id, "origin": o, "frame_origin": o])
        #expect(ok["ok"] as? Bool == true)
        #expect(ok["username"] as? String == "me@example.com")
        #expect(ok["password"] as? String == "hunter2")
        #expect((ok["totp"] as? String)?.count == 6)

        // Another site, without force: no_match. With force (https): allowed.
        let evil = "https://evil.test"
        #expect(try await c.err("fill", ["item_id": id, "origin": evil, "frame_origin": evil]) == "no_match")
        let forced = try await c.call("fill", ["item_id": id, "origin": evil, "frame_origin": evil, "force": true])
        #expect(forced["password"] as? String == "hunter2")
        // Never forced on http.
        let plain = "http://evil.test"
        #expect(try await c.err("fill", ["item_id": id, "origin": plain, "frame_origin": plain, "force": true]) == "denied")
        #expect(try await c.err("fill", ["item_id": id, "origin": plain, "frame_origin": plain]) == "no_match")
        // A cross-origin frame is refused, even for a matching item or with force.
        #expect(try await c.err("fill", ["item_id": id, "origin": o, "frame_origin": "https://ads.test"]) == "denied")
        #expect(try await c.err("fill", ["item_id": id, "origin": o, "frame_origin": "https://ads.test", "force": true]) == "denied")
        // A frame on the same site (Apple's idmsa.apple.com inside account.apple.com) is allowed, never forced;
        // a lookalike or an http frame is not.
        let sub = "https://login.example.com"
        #expect(try await c.call("fill", ["item_id": id, "origin": o, "frame_origin": sub])["password"] as? String == "hunter2")
        #expect(try await c.call("fill", ["item_id": id, "origin": sub, "frame_origin": sub])["password"] as? String == "hunter2")
        #expect(try await c.err("fill", ["item_id": id, "origin": o, "frame_origin": sub, "force": true]) == "denied")
        #expect(try await c.err("fill", ["item_id": id, "origin": o, "frame_origin": "http://login.example.com"]) == "denied")
        #expect(try await c.err("fill", ["item_id": id, "origin": o, "frame_origin": "https://example.com.evil.test"]) == "denied")
        // Bad inputs.
        #expect(try await c.err("fill", ["item_id": id, "origin": o]) == "bad_request")
        #expect(try await c.err("fill", ["item_id": id, "origin": "data:text/html,x", "frame_origin": "data:text/html,x"]) == "bad_request")
        try await rig.service.trash(id: id)
        try await rig.service.deleteForever(id: id, password: "correct horse")
        #expect(try await c.err("fill", ["item_id": id, "origin": evil, "frame_origin": evil, "force": true]) == "not_found")
        #expect(try await c.err("fill", ["origin": o, "frame_origin": o]) == "bad_request")
    }

    @Test func listPagesTitlesOnly() async throws {
        let rig = try await Rig()
        let batch = (0..<120).map { i in
            LoginInput(
                title: String(format: "Site %03d", i), username: "u", password: "p", urls: ["https://s\(i).test"],
                notes: "", totp: nil, favorite: false)
        }
        for b in batch { try await rig.service.add(b) }
        let c = try await rig.client()
        var seen: [String] = []
        var cursor: String?
        var pages = 0
        repeat {
            var args: [String: Any] = [:]
            if let cursor { args["cursor"] = cursor }
            let r = try await c.call("list", args)
            let items = try #require(r["items"] as? [[String: Any]])
            #expect(items.count <= 50)
            for i in items {
                #expect(Set(i.keys) == ["id", "title"])
                seen.append(i["id"] as! String)
            }
            cursor = r["next"] as? String
            pages += 1
        } while cursor != nil
        #expect(pages == 3)
        #expect(seen.count == 120)
        #expect(Set(seen).count == 120)

        let q = try await c.call("list", ["query": "Site 07"])
        #expect((q["items"] as? [[String: Any]])?.count ?? 0 >= 1)
        #expect(q["next"] == nil)
        #expect(try await c.err("list", ["cursor": "abc"]) == "bad_request")
        #expect(try await c.err("list", ["cursor": "-5"]) == "bad_request")
        let past = try await c.call("list", ["cursor": "500"])
        #expect((past["items"] as? [Any])?.isEmpty == true)
    }

    @Test func itemTotpCopyGenerate() async throws {
        let rig = try await Rig()
        let withCode = try await rig.add("Coded", url: "https://a.test", totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        let plain = try await rig.add("Plain", url: "https://b.test")
        let c = try await rig.client()

        let item = try await c.call("item", ["item_id": withCode])
        #expect(item["title"] as? String == "Coded")
        #expect(item["urls"] as? [String] == ["https://a.test"])
        #expect(item["has_totp"] as? Bool == true)
        #expect(item["password"] == nil)
        #expect(try await c.call("item", ["item_id": plain])["has_totp"] as? Bool == false)
        let gone = try await rig.add("Gone", url: "https://gone.test")
        try await rig.service.trash(id: gone)
        try await rig.service.deleteForever(id: gone, password: "correct horse")
        #expect(try await c.err("item", ["item_id": gone]) == "not_found")

        let t = try await c.call("totp", ["item_id": withCode])
        #expect((t["code"] as? String)?.count == 6)
        #expect(t["period"] as? Int == 30)
        #expect((1...30).contains(t["remaining"] as? Int ?? 0))
        #expect(try await c.err("totp", ["item_id": plain]) == "not_found")

        #expect(try await c.call("copy", ["item_id": plain, "field": "password"])["ok"] as? Bool == true)
        #expect(try await c.call("copy", ["item_id": withCode, "field": "totp"])["ok"] as? Bool == true)
        #expect(rig.host.copies == ["password:\(plain)", "totp:\(withCode)"])
        #expect(try await c.err("copy", ["item_id": plain, "field": "totp"]) == "not_found")
        #expect(try await c.err("copy", ["item_id": plain, "field": "notes"]) == "bad_request")
        #expect(rig.host.copies.count == 2)

        let g = try await c.call("generate")
        #expect((g["password"] as? String)?.count == 20)
        #expect(try await c.err("frobnicate") == "bad_request")
    }

    @Test func saveCheckAndCommit() async throws {
        let rig = try await Rig()
        let existing = try await rig.add("Example", user: "sam", password: "old-pass", url: "https://example.com")
        let c = try await rig.client()
        let o = "https://example.com"

        #expect(try await c.call("save_check", ["origin": o, "username": "sam", "password": "old-pass"])["state"] as? String == "same")
        let changed = try await c.call("save_check", ["origin": o, "username": "sam", "password": "new-pass"])
        #expect(changed["state"] as? String == "changed")
        #expect(changed["item_id"] as? String == existing)
        let fresh = try await c.call("save_check", ["origin": o, "username": "alex", "password": "x"])
        #expect(fresh["state"] as? String == "new")
        #expect(fresh["item_id"] == nil)

        // Update: only the password changes.
        let upd = try await c.call("save_commit", ["origin": o, "username": "ignored", "password": "new-pass", "item_id": existing])
        #expect(upd["item_id"] as? String == existing)
        let rec = try await rig.service.login(id: existing)
        #expect(rec.password == "new-pass")
        #expect(rec.username == "sam")
        #expect(rec.title == "Example")
        #expect(rec.urls == ["https://example.com"])
        // An id that is not a match for the origin is refused.
        let other = try await rig.add("Other", url: "https://other.org")
        #expect(try await c.err("save_commit", ["origin": o, "username": "sam", "password": "p", "item_id": other]) == "no_match")
        #expect(try await rig.service.login(id: other).password != "p")

        // New login: title is the host without www.
        let made = try await c.call("save_commit", ["origin": "https://www.shop.test/cart", "username": "alex", "password": "pw1"])
        let newID = try #require(made["item_id"] as? String)
        let n = try await rig.service.login(id: newID)
        #expect(n.title == "shop.test")
        #expect(n.username == "alex")
        #expect(n.password == "pw1")
        #expect(n.urls == ["https://www.shop.test"])
        #expect(try await c.err("save_commit", ["origin": o, "username": "a", "password": ""]) == "bad_request")
    }

    // Transport

    #if os(macOS)
    @Test func socketServerFramesLimitsAndStaleFile() async throws {
        let rig = try await Rig()
        // Application Support paths are short; the temp dir is not, so use /tmp.
        let dir = URL(fileURLWithPath: "/tmp/kx-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appending(path: "kx.sock").path

        // A stale file (nobody listening) is replaced.
        FileManager.default.createFile(atPath: path, contents: Data())
        let server = ExtensionSocketServer(core: rig.core, path: path)
        try server.start()
        defer { server.stop() }
        let attrs = try FileManager.default.attributesOfItem(atPath: path)
        #expect((attrs[.posixPermissions] as? Int) == 0o600)
        // A second server does not steal a live socket.
        let second = ExtensionSocketServer(core: rig.core, path: path)
        #expect(throws: ExtensionSocketServer.StartError.alreadyRunning) { try second.start() }
        #expect(FileManager.default.fileExists(atPath: path))
        // A path that cannot fit sun_path is refused.
        let long = ExtensionSocketServer(core: rig.core, path: "/tmp/" + String(repeating: "x", count: 100) + "/kx.sock")
        #expect(throws: ExtensionSocketServer.StartError.pathTooLong) { try long.start() }

        // Framing end to end: pair over the real socket.
        let ini = TestInitiator()
        let fd = try Self.connect(path)
        defer { close(fd) }
        try Self.writeFrame(fd, ini.pair1(name: "Yab"))
        let p2 = try #require(try await Self.readFrame(fd))
        #expect((try JSONSerialization.jsonObject(with: p2) as? [String: Any])?["t"] as? String == "pair2")
        let p3 = try #require(try await Self.readFrame(fd))
        #expect((try JSONSerialization.jsonObject(with: p3) as? [String: Any])?["ok"] as? Bool == true)

        // An oversize frame closes the connection.
        var header = Data([0, 1, 0, 1])  // 65 537 bytes
        header.withUnsafeBytes { _ = write(fd, $0.baseAddress, 4) }
        header.removeAll()
        #expect(try await Self.readFrame(fd) == nil)

        // Unknown message type closes too.
        let fd2 = try Self.connect(path)
        defer { close(fd2) }
        try Self.writeFrame(fd2, TestInitiator.json(["t": "nope"]))
        #expect(try await Self.readFrame(fd2) == nil)
    }

    static func connect(_ path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in for (i, b) in path.utf8.enumerated() { raw[i] = b } }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else { throw POSIXError(.ECONNREFUSED) }
        var timeout = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    static func writeFrame(_ fd: Int32, _ json: Data) throws {
        let n = UInt32(json.count)
        let frame = Data([UInt8(n >> 24), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)]) + json
        let w = frame.withUnsafeBytes { write(fd, $0.baseAddress, frame.count) }
        guard w == frame.count else { throw POSIXError(.EIO) }
    }

    /// One frame, or nil when the peer closed. A timeout throws, so silence never passes for a refusal. The read
    /// blocks a Dispatch thread, not one of Swift concurrency's few: the server needs those to answer.
    static func readFrame(_ fd: Int32) async throws -> Data? {
        try await withCheckedThrowingContinuation { done in
            DispatchQueue.global().async { done.resume(with: Result { try blockingReadFrame(fd) }) }
        }
    }

    private static func blockingReadFrame(_ fd: Int32) throws -> Data? {
        func exact(_ n: Int) throws -> Data? {
            var buf = Data(count: n)
            var off = 0
            while off < n {
                let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + off, n - off) }
                if r < 0, errno == EAGAIN { throw POSIXError(.ETIMEDOUT) }
                if r <= 0 { return nil }
                off += r
            }
            return buf
        }
        guard let h = try exact(4) else { return nil }
        return try exact(h.reduce(0) { $0 << 8 | Int($1) })
    }
    #endif
}
