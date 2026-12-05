import Foundation
import os

/// A browser the owner approved in the pairing dialog.
public struct PairedBrowser: Equatable, Sendable, Codable {
    /// The extension's static public key `E_s`, base64url without padding.
    public let pub: String
    public let name: String
    public let pairedMs: Int64

    public var pairedDate: Date { Date(timeIntervalSince1970: TimeInterval(pairedMs) / 1000) }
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

    func isPaired(pub: Data) -> Bool {
        let key = Base64URL.encode(pub)
        return paired().contains { $0.pub == key }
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
