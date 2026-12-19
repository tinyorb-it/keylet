import Foundation
import os

/// A browser the owner approved in the pairing dialog.
public struct PairedBrowser: Equatable, Sendable, Codable {
    /// The extension's static public key `E_s`, base64url without padding.
    public let pub: String
    public let name: String
    public let pairedMs: Int64
    /// This pairing has completed a v2 (hybrid) session, so `open` v1 from it is refused (ADR 0013 Phase 5b).
    /// Written only after the extension's first valid v2 frame. Absent in files from before Phase 5b and while
    /// unpinned (the same bytes as the desktop's `keylet-ext-host`), so older pairings start unpinned.
    public var v2: Bool

    public var pairedDate: Date { Date(timeIntervalSince1970: TimeInterval(pairedMs) / 1000) }

    public init(pub: String, name: String, pairedMs: Int64, v2: Bool = false) {
        self.pub = pub
        self.name = name
        self.pairedMs = pairedMs
        self.v2 = v2
    }

    private enum CodingKeys: String, CodingKey { case pub, name, pairedMs, v2 }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        pub = try c.decode(String.self, forKey: .pub)
        name = try c.decode(String.self, forKey: .name)
        pairedMs = try c.decode(Int64.self, forKey: .pairedMs)
        v2 = try c.decodeIfPresent(Bool.self, forKey: .v2) ?? false
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(pub, forKey: .pub)
        try c.encode(name, forKey: .name)
        try c.encode(pairedMs, forKey: .pairedMs)
        if v2 { try c.encode(true, forKey: .v2) }
    }
}

public enum ExtensionStoreError: Error, Equatable, Sendable {
    case badKeyFile
    case io(String)
}

/// The app's static key (`ext-key.bin`) and the paired list (`ext-paired.json`), both 0600 in `directory`.
/// Same-user malware is out of scope (ADR 0006 §2), so the key is a file, not a keychain item.
struct ExtensionStore: Sendable {
    let directory: URL
    /// DEBUG test namespace (`NAME-`); always empty in Release.
    var prefix = ""
    var keyURL: URL { directory.appending(path: "\(prefix)ext-key.bin") }
    var pairedURL: URL { directory.appending(path: "\(prefix)ext-paired.json") }

    /// The 32-byte app secret, made with the core on first use.
    func appSecret() throws -> Data {
        if let existing = try? Data(contentsOf: keyURL) {
            guard existing.count == 32 else { throw ExtensionStoreError.badKeyFile }
            return existing
        }
        let fresh = try extStaticGenerate()
        try Self.writeAtomically(fresh, to: keyURL)
        return fresh
    }

    func paired() -> [PairedBrowser] {
        guard let data = try? Data(contentsOf: pairedURL) else { return [] }
        return (try? JSONDecoder().decode([PairedBrowser].self, from: data)) ?? []
    }

    func isPaired(pub: Data) -> Bool { find(pub: pub) != nil }

    /// The pairing for this extension key, if any.
    func find(pub: Data) -> PairedBrowser? {
        let key = Base64URL.encode(pub)
        return paired().first { $0.pub == key }
    }

    /// Records that this pairing completed a v2 session (ADR 0013 Phase 5b). The caller does this only after the
    /// v2 confirmation, never for an unauthenticated peer. Writes only when the pairing exists and was not pinned.
    func pinV2(pub: String) throws {
        var list = paired()
        guard let i = list.firstIndex(where: { $0.pub == pub }), !list[i].v2 else { return }
        list[i].v2 = true
        try save(list)
    }

    func add(pub: Data, name: String, at date: Date) throws {
        let key = Base64URL.encode(pub)
        var list = paired().filter { $0.pub != key }
        list.append(PairedBrowser(pub: key, name: name, pairedMs: Int64(date.timeIntervalSince1970 * 1000)))
        try save(list)
    }

    func remove(pub: String) throws {
        try save(paired().filter { $0.pub != pub })
    }

    private func save(_ list: [PairedBrowser]) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        try Self.writeAtomically(try enc.encode(list), to: pairedURL)
    }

    /// Writes a new 0600 temp file next to `url`, syncs it and renames it over `url`.
    static func writeAtomically(_ data: Data, to url: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = url.deletingLastPathComponent().appending(path: ".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw ExtensionStoreError.io("create") }
        var ok = true
        data.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress! + off, raw.count - off)
                if n <= 0 { ok = false; return }
                off += n
            }
        }
        if ok { ok = fsync(fd) == 0 }
        close(fd)
        guard ok, rename(tmp.path, url.path) == 0 else {
            unlink(tmp.path)
            throw ExtensionStoreError.io("write")
        }
    }
}

/// Base64url without padding (ADR 0006 §3).
enum Base64URL {
    static func encode(_ d: some DataProtocol) -> String {
        Data(d).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !t.contains("=") else { return nil }
        t += String(repeating: "=", count: (4 - t.count % 4) % 4)
        return Data(base64Encoded: t)
    }
}
