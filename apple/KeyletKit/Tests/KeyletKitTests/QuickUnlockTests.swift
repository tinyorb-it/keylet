#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import KeyletKit

@Suite(.enabled(if: SecureEnclave.isAvailable, "needs a Secure Enclave")) struct QuickUnlockTests {
    private let vaultA = String(repeating: "ab12", count: 8)
    private let vaultB = String(repeating: "cd34", count: 8)
    private let secret = Data((0..<32).map { UInt8($0 &* 7 &+ 1) })

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keylet-quick-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    private func blob(_ dir: URL, _ m: QuickUnlockMethod, _ v: String) -> URL {
        dir.appending(path: ".keylet-quick-\(m.rawValue)-\(v).bin")
    }

    private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

    @Test func macLoginRoundTrip() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        #expect(!s.isEnabled(.macLogin, vaultID: vaultA))
        try s.enable(.macLogin, secret: secret, pin: nil, vaultID: vaultA)
        #expect(s.isEnabled(.macLogin, vaultID: vaultA))
        #expect(try s.unwrap(.macLogin, pin: nil, vaultID: vaultA, reason: "t") == secret)
        #expect(throws: QuickUnlockError.notSet) {
            try s.unwrap(.pin, pin: "1234", vaultID: vaultA, reason: "t")
        }
    }

    @Test func pinRoundTripAndTriesReset() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        try s.enable(.pin, secret: secret, pin: "2468", vaultID: vaultA)
        #expect(throws: QuickUnlockError.wrongPIN(remaining: 4)) {
            try s.unwrap(.pin, pin: "0000", vaultID: vaultA, reason: "t")
        }
        #expect(try s.unwrap(.pin, pin: "2468", vaultID: vaultA, reason: "t") == secret)
        // The correct PIN reset the count.
        #expect(throws: QuickUnlockError.wrongPIN(remaining: 4)) {
            try s.unwrap(.pin, pin: "0000", vaultID: vaultA, reason: "t")
        }
    }

    @Test func wrongPINExhaustsAndDeletes() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        try s.enable(.pin, secret: secret, pin: "2468", vaultID: vaultA)
        for remaining in [4, 3, 2, 1] {
            #expect(throws: QuickUnlockError.wrongPIN(remaining: remaining)) {
                try s.unwrap(.pin, pin: "1111", vaultID: vaultA, reason: "t")
            }
        }
        #expect(throws: QuickUnlockError.invalidated) {
            try s.unwrap(.pin, pin: "1111", vaultID: vaultA, reason: "t")
        }
        #expect(!exists(blob(dir, .pin, vaultA)))
        #expect(!s.isEnabled(.pin, vaultID: vaultA))
        #expect(throws: QuickUnlockError.notSet) {
            try s.unwrap(.pin, pin: "2468", vaultID: vaultA, reason: "t")
        }
    }

    @Test func corruptBlobIsInvalidated() throws {
        for mutate in ["flip", "truncate"] {
            let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
            let s = QuickUnlockStore(directory: dir)
            try s.enable(.macLogin, secret: secret, pin: nil, vaultID: vaultA)
            let url = blob(dir, .macLogin, vaultA)
            var data = try Data(contentsOf: url)
            if mutate == "flip" { data[data.count - 20] ^= 0x01 } else { data.removeLast(3) }
            try data.write(to: url)
            #expect(throws: QuickUnlockError.invalidated) {
                try s.unwrap(.macLogin, pin: nil, vaultID: vaultA, reason: "t")
            }
            #expect(!exists(url))
        }
    }

    @Test func invalidPINsAreRejected() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        for bad in ["12a4", "123", "123456789", ""] {
            #expect(throws: QuickUnlockError.invalidPIN) {
                try s.enable(.pin, secret: secret, pin: bad, vaultID: vaultA)
            }
        }
        #expect(throws: QuickUnlockError.invalidPIN) {
            try s.enable(.pin, secret: secret, pin: nil, vaultID: vaultA)
        }
        #expect(throws: DeviceKeyStoreError.invalidKeyData) {
            try s.enable(.macLogin, secret: Data(count: 31), pin: nil, vaultID: vaultA)
        }
    }

    @Test func disableAllRemovesFilesAndFilesAreOwnerOnly() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        try s.enable(.macLogin, secret: secret, pin: nil, vaultID: vaultA)
        try s.enable(.pin, secret: secret, pin: "2468", vaultID: vaultA)
        _ = try? s.unwrap(.pin, pin: "0000", vaultID: vaultA, reason: "t")  // writes the tries file
        for m in [QuickUnlockMethod.macLogin, .pin] {
            let attrs = try FileManager.default.attributesOfItem(atPath: blob(dir, m, vaultA).path)
            #expect((attrs[.posixPermissions] as? Int) == 0o600)
        }
        let tries = dir.appending(path: ".keylet-quick-pin-\(vaultA).tries")
        let tAttrs = try FileManager.default.attributesOfItem(atPath: tries.path)
        #expect((tAttrs[.posixPermissions] as? Int) == 0o600)
        s.disableAll(vaultID: vaultA)
        #expect(!exists(blob(dir, .macLogin, vaultA)))
        #expect(!exists(blob(dir, .pin, vaultA)))
        #expect(!exists(tries))
    }

    @Test func blobIsBoundToItsVault() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        try s.enable(.macLogin, secret: secret, pin: nil, vaultID: vaultA)
        try FileManager.default.copyItem(at: blob(dir, .macLogin, vaultA), to: blob(dir, .macLogin, vaultB))
        #expect(throws: QuickUnlockError.invalidated) {
            try s.unwrap(.macLogin, pin: nil, vaultID: vaultB, reason: "t")
        }
        #expect(!exists(blob(dir, .macLogin, vaultB)))
        #expect(try s.unwrap(.macLogin, pin: nil, vaultID: vaultA, reason: "t") == secret)
    }

    @Test func touchIDEnableWritesBlobWhenAvailable() throws {
        guard QuickUnlockStore.isTouchIDAvailable else { return }
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = QuickUnlockStore(directory: dir)
        try s.enable(.touchID, secret: secret, pin: nil, vaultID: vaultA)
        #expect(s.isEnabled(.touchID, vaultID: vaultA))
    }
}
#endif
