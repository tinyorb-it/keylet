import CryptoKit
import Foundation
import Testing

/// PLAN 1.1, Swift half: the shared vectors in `core/vectors/*.json` re-checked with an
/// independent implementation (Apple CryptoKit plus the small helpers below), NOT through the
/// Rust core. Rust checks `argon2id.json` (no Argon2 in CryptoKit) and
/// `cpace-ristretto255.json` (no ristretto255 in CryptoKit).
@Suite struct SharedVectorTests {
    // MARK: - Helpers

    struct VectorError: Error, CustomStringConvertible {
        let description: String
    }

    static func hex(_ s: String) -> Data {
        precondition(s.count % 2 == 0, "odd hex length")
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }

    static func toHex(_ d: some Sequence<UInt8>) -> String {
        d.map { String(format: "%02x", $0) }.joined()
    }

    static func u32be(_ v: UInt32) -> Data {
        Data([UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)])
    }

    /// Walk up from this file to the directory that holds `core/vectors`.
    static func vectorsDir() throws -> URL {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<10 {
            let candidate = dir.appending(path: "core/vectors", directoryHint: .isDirectory)
            if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            dir = dir.deletingLastPathComponent()
        }
        throw VectorError(description: "core/vectors not found above \(#filePath)")
    }

    static func load(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: vectorsDir().appending(path: name))
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw VectorError(description: "\(name) is not a JSON object")
        }
        return obj
    }

    static func hkdf(ikm: Data, salt: Data, info: Data, count: Int = 32) -> Data {
        let k = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: count)
        return k.withUnsafeBytes { Data($0) }
    }

    // MARK: - HChaCha20 / XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha)

    static func hchacha20(key: Data, nonce16: Data) -> Data {
        func le32(_ d: Data, _ o: Int) -> UInt32 {
            let b = [UInt8](d)
            return UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
        }
        var s = [UInt32](repeating: 0, count: 16)
        s[0] = 0x6170_7865; s[1] = 0x3320_646e; s[2] = 0x7962_2d32; s[3] = 0x6b20_6574
        for i in 0..<8 { s[4 + i] = le32(key, i * 4) }
        for i in 0..<4 { s[12 + i] = le32(nonce16, i * 4) }
        func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
        func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 16)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 12)
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 8)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 7)
        }
        for _ in 0..<10 {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        var out = Data()
        for w in [s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]] {
            out.append(contentsOf: [UInt8(w & 0xff), UInt8((w >> 8) & 0xff), UInt8((w >> 16) & 0xff), UInt8(w >> 24)])
        }
        return out
    }

    /// XChaCha20-Poly1305 via HChaCha20 subkey + IETF ChaChaPoly with nonce = 0^4 || nonce[16..24].
    static func xchachaParts(key: Data, nonce24: Data) throws -> (SymmetricKey, ChaChaPoly.Nonce) {
        let sub = hchacha20(key: key, nonce16: nonce24.prefix(16))
        let n = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 4) + nonce24.suffix(8))
        return (SymmetricKey(data: sub), n)
    }

    /// Envelope seal; returns the full envelope bytes.
    static func sealEnvelope(kind: UInt8, key: Data, epoch: UInt32, nonce: Data, plaintext: Data, ctxAAD: Data) throws -> Data {
        let header = Data([0x54, 0x4b, 0x01, kind, 0x01]) + u32be(epoch)
        let (sub, n) = try xchachaParts(key: key, nonce24: nonce)
        let box = try ChaChaPoly.seal(plaintext, using: sub, nonce: n, authenticating: header + ctxAAD)
        return header + nonce + box.ciphertext + box.tag
    }

    /// Envelope open; returns (epoch, plaintext).
    static func openEnvelope(kind: UInt8, key: Data, envelope: Data, ctxAAD: Data) throws -> (UInt32, Data) {
        let e = [UInt8](envelope)
        guard e.count >= 9 + 24 + 16, e[0] == 0x54, e[1] == 0x4b, e[2] == 0x01, e[3] == kind, e[4] == 0x01 else {
            throw VectorError(description: "bad envelope header")
        }
        let epoch = UInt32(e[5]) << 24 | UInt32(e[6]) << 16 | UInt32(e[7]) << 8 | UInt32(e[8])
        let nonce = Data(e[9..<33])
        let ct = Data(e[33..<(e.count - 16)])
        let tag = Data(e[(e.count - 16)...])
        let (sub, n) = try xchachaParts(key: key, nonce24: nonce)
        let box = try ChaChaPoly.SealedBox(nonce: n, ciphertext: ct, tag: tag)
        let pt = try ChaChaPoly.open(box, using: sub, authenticating: Data(e[0..<9]) + ctxAAD)
        return (epoch, pt)
    }

    // MARK: - 1. hkdf-labels.json

    @Test func hkdfLabels() throws {
        let v = try Self.load("hkdf-labels.json")
        let vk = Self.hex(v["vk"] as! String)
        let vaultID = Self.hex(v["vault_id"] as! String)
        let cases = v["cases"] as! [[String: Any]]
        #expect(!cases.isEmpty)
        for c in cases {
            let label = c["label"] as! String
            let epoch = UInt32(truncating: c["epoch"] as! NSNumber)
            let info = Data(label.utf8) + Self.u32be(epoch)
            let key = Self.hkdf(ikm: vk, salt: vaultID, info: info)
            #expect(Self.toHex(key) == c["key"] as! String, "\(label) epoch \(epoch)")
            if let mbid = c["mbid"] as? String {
                #expect(Self.toHex(key.prefix(16)) == mbid, "mbid \(label) epoch \(epoch)")
            }
        }
    }

    // MARK: - 2. envelope.json

    @Test func hchacha20DraftVector() {
        // draft-irtf-cfrg-xchacha section 2.2.1
        let key = Self.hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        let nonce = Self.hex("000000090000004a0000000031415927")
        #expect(Self.toHex(Self.hchacha20(key: key, nonce16: nonce))
            == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    }

    @Test func envelopes() throws {
        let v = try Self.load("envelope.json")
        let cases = v["cases"] as! [[String: Any]]
        #expect(!cases.isEmpty)
        for c in cases {
            let kind = UInt8(truncating: c["kind"] as! NSNumber)
            let key = Self.hex(c["key"] as! String)
            let epoch = UInt32(truncating: c["epoch"] as! NSNumber)
            let nonce = Self.hex(c["nonce"] as! String)
            let pt = Self.hex(c["plaintext"] as! String)
            let aad = Self.hex(c["ctx_aad"] as! String)
            let env = Self.hex(c["envelope"] as! String)

            let (gotEpoch, gotPT) = try Self.openEnvelope(kind: kind, key: key, envelope: env, ctxAAD: aad)
            #expect(gotEpoch == epoch, "kind \(kind) epoch")
            #expect(gotPT == pt, "kind \(kind) open")

            let sealed = try Self.sealEnvelope(kind: kind, key: key, epoch: epoch, nonce: nonce, plaintext: pt, ctxAAD: aad)
            #expect(sealed == env, "kind \(kind) seal")
        }
    }

    // MARK: - 3. wrap-pw.json

    @Test func wrapPw() throws {
        // The Argon2id step (password -> mkey) is checked in Rust; mkey is taken as given.
        let v = try Self.load("wrap-pw.json")
        let vaultID = Self.hex(v["vault_id"] as! String)
        let deviceID = Self.hex(v["device_id"] as! String)
        let vk = Self.hex(v["vk"] as! String)
        let epoch = UInt32(truncating: v["epoch"] as! NSNumber)
        let mkey = Self.hex(v["mkey"] as! String)

        let luk = Self.hkdf(ikm: mkey, salt: vaultID, info: Data("keylet/v1/luk".utf8) + deviceID)
        #expect(Self.toHex(luk) == v["luk"] as! String)

        // CRYPTO 4: kind 0x05, ctx_aad = "keylet/v1/lw-pw" || vault_id || device_id
        let aad = Data("keylet/v1/lw-pw".utf8) + vaultID + deviceID
        let env = Self.hex(v["wrap_pw"] as! String)
        let (gotEpoch, pt) = try Self.openEnvelope(kind: 0x05, key: luk, envelope: env, ctxAAD: aad)
        #expect(gotEpoch == epoch)
        #expect(pt == vk + Self.u32be(epoch))

        let sealed = try Self.sealEnvelope(
            kind: 0x05, key: luk, epoch: epoch, nonce: Self.hex(v["nonce"] as! String), plaintext: pt, ctxAAD: aad)
        #expect(sealed == env)
    }

    // MARK: - 4. padme.json

    static func padme(_ l: Int) -> Int {
        if l < 2 { return l }
        let e = Int.bitWidth - 1 - l.leadingZeroBitCount          // floor(log2 L)
        let s = Int.bitWidth - 1 - e.leadingZeroBitCount + 1      // floor(log2 E) + 1
        let lastBits = e - s
        let mask = (1 << lastBits) - 1
        return (l + mask) & ~mask
    }

    static func padded(_ l: Int, floor: Int) -> Int { max(padme(l), floor) }

    @Test func padmeVectors() throws {
        let v = try Self.load("padme.json")
        let pm = v["padme"] as! [[String: Any]]
        let pd = v["padded"] as! [[String: Any]]
        let pads = v["pad"] as! [[String: Any]]
        for r in pm {
            let l = r["l"] as! Int
            #expect(Self.padme(l) == r["padme"] as! Int, "padme(\(l))")
        }
        for r in pd {
            let l = r["l"] as! Int, f = r["floor"] as! Int
            #expect(Self.padded(l, floor: f) == r["padded"] as! Int, "padded(\(l), \(f))")
        }
        for r in pads {
            let data = Self.hex(r["data"] as! String)
            let floor = r["floor"] as! Int
            var out = data
            out.append(0x80)
            out.append(Data(repeating: 0, count: Self.padded(data.count + 1, floor: floor) - out.count))
            #expect(Self.toHex(out) == r["padded"] as! String, "pad len \(data.count) floor \(floor)")
        }
        #expect(pm.count + pd.count + pads.count > 0)
    }

    // MARK: - 5. xwing-draft11.json

    // CryptoKit cannot take caller-supplied randomness, so encapsulation with `eseed` is not
    // checkable here; Rust covers it. We check keygen from seed and decapsulation.
    @Test func xwingDraft11() throws {
        let v = try Self.load("xwing-draft11.json")
        let vectors = v["vectors"] as! [[String: Any]]
        #expect(!vectors.isEmpty)
        for (i, c) in vectors.enumerated() {
            let sk = try XWingMLKEM768X25519.PrivateKey(
                seedRepresentation: Self.hex(c["seed"] as! String), publicKey: nil)
            #expect(sk.publicKey.rawRepresentation == Self.hex(c["pk"] as! String), "pk #\(i)")
            let ss = try sk.decapsulate(Self.hex(c["ct"] as! String))
            #expect(ss.withUnsafeBytes { Data($0) } == Self.hex(c["ss"] as! String), "ss #\(i)")
        }
    }

    // MARK: - 6. hpke-xwing-0x647a.json

    @Test func hpkeXWing() throws {
        let v = try Self.load("hpke-xwing-0x647a.json")
        let vec = v["vector"] as! [String: Any]
        let suite = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        let sk = try XWingMLKEM768X25519.PrivateKey(
            seedRepresentation: Self.hex(vec["skRm"] as! String), publicKey: nil)
        #expect(sk.publicKey.rawRepresentation == Self.hex(vec["pkRm"] as! String))
        var r = try HPKE.Recipient(
            privateKey: sk, ciphersuite: suite, info: Self.hex(vec["info"] as! String),
            encapsulatedKey: Self.hex(vec["enc"] as! String))
        let encs = v["encryptions"] as! [[String: Any]]
        #expect(!encs.isEmpty)
        for (i, e) in encs.enumerated() {
            let pt = try r.open(Self.hex(e["ct"] as! String), authenticating: Self.hex(e["aad"] as! String))
            #expect(pt == Self.hex(e["pt"] as! String), "encryption #\(i)")
        }
        // The file carries no exporter values, so there is nothing to check with exportSecret.
    }

    // MARK: - 7. recovery.json

    static let crockford = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func crc16(_ d: Data) -> UInt16 {
        var crc: UInt16 = 0xFFFF
        for b in d {
            crc ^= UInt16(b) << 8
            for _ in 0..<8 { crc = (crc & 0x8000) != 0 ? (crc << 1) ^ 0x1021 : crc << 1 }
        }
        return crc
    }

    /// 18 bytes -> 29 symbols, MSB first, last symbol padded with a zero bit.
    static func encodeCompact(_ rk: Data) -> String {
        let bytes = rk + Data([UInt8(crc16(rk) >> 8), UInt8(crc16(rk) & 0xff)])
        var acc = 0, bits = 0
        var out = ""
        for b in bytes {
            acc = (acc << 8) | Int(b); bits += 8
            while bits >= 5 { bits -= 5; out.append(crockford[(acc >> bits) & 31]) }
            acc &= (1 << bits) - 1
        }
        if bits > 0 { out.append(crockford[(acc << (5 - bits)) & 31]) }
        return out
    }

    static func groups(_ s: String) -> String {
        stride(from: 0, to: s.count, by: 4).map { i -> String in
            let a = s.index(s.startIndex, offsetBy: i)
            return String(s[a..<s.index(a, offsetBy: min(4, s.count - i))])
        }.joined(separator: "-")
    }

    enum ParseResult: Equatable {
        case ok(Data), badChecksum, badCharacter(Int), incomplete, tooLong
    }

    static func parse(_ input: String) -> ParseResult {
        var symbols: [Int] = []
        var firstBad: Int?
        for ch in input.uppercased() {
            if ch == "-" || ch.isWhitespace { continue }
            var c = ch
            if c == "I" || c == "L" { c = "1" } else if c == "O" { c = "0" }
            if let v = crockford.firstIndex(of: c) { symbols.append(v) } else {
                if firstBad == nil { firstBad = symbols.count }
                symbols.append(-1)
            }
        }
        if let p = firstBad, p < 29 { return .badCharacter(p) }
        if symbols.count > 29 { return .tooLong }
        if symbols.count < 29 { return .incomplete }
        var acc = 0, bits = 0
        var bytes: [UInt8] = []
        for s in symbols.prefix(28) {
            acc = (acc << 5) | s; bits += 5
            while bits >= 8 { bits -= 8; bytes.append(UInt8((acc >> bits) & 0xff)) }
            acc &= (1 << bits) - 1
        }
        // 28 symbols = 140 bits = 17 bytes + 4 bits; the 29th symbol: 4 bits + 1 zero padding bit.
        let last = symbols[28]
        if last & 1 != 0 { return .badChecksum }  // non-zero padding bit is rejected
        bytes.append(UInt8((acc << 4) | (last >> 1)))
        let rk = Data(bytes.prefix(16))
        let crc = UInt16(bytes[16]) << 8 | UInt16(bytes[17])
        return crc == crc16(rk) ? .ok(rk) : .badChecksum
    }

    @Test func recovery() throws {
        let v = try Self.load("recovery.json")
        let keys = v["keys"] as! [[String: Any]]
        let parses = v["parse"] as! [[String: Any]]
        #expect(!keys.isEmpty && !parses.isEmpty)
        for k in keys {
            let rk = Self.hex(k["rk"] as! String)
            #expect(Self.toHex([UInt8(Self.crc16(rk) >> 8), UInt8(Self.crc16(rk) & 0xff)]) == k["crc16"] as! String)
            let compact = Self.encodeCompact(rk)
            #expect(compact.count == 29)
            #expect(compact == k["kit_compact"] as! String)
            #expect(Self.groups(compact) == k["kit_text"] as! String)

            let seed = Self.hkdf(ikm: rk, salt: Data("keylet/v1/rk".utf8), info: Data("keylet/v1/recovery-kem".utf8))
            let sk = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            let rpk = sk.publicKey.rawRepresentation
            #expect(rpk.count == 1216)
            #expect(Self.toHex(SHA256.hash(data: rpk)) == k["rpk_sha256"] as! String)
            let bid = SHA256.hash(data: Data("keylet/v1/backup-id".utf8) + rpk)
            #expect(Self.toHex(Array(bid).prefix(16)) == k["backup_id"] as! String)
            let brt = Self.hkdf(ikm: rk, salt: Data("keylet/v1/rk".utf8), info: Data("keylet/v1/backup-read".utf8))
            #expect(Self.toHex(brt) == k["brt"] as! String)
        }
        for p in parses {
            let input = p["input"] as! String
            let expected: ParseResult
            switch p["result"] as! String {
            case "ok": expected = .ok(Self.hex(p["rk"] as! String))
            case "bad_checksum": expected = .badChecksum
            case "bad_character": expected = .badCharacter(p["position"] as! Int)
            case "incomplete": expected = .incomplete
            case "too_long": expected = .tooLong
            default: throw VectorError(description: "unknown result \(p["result"] ?? "")")
            }
            #expect(Self.parse(input) == expected, "parse \"\(input)\"")
        }
    }
}
