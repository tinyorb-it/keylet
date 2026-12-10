#if os(macOS)
import CommonCrypto
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// How the Mac app can unlock without the master password (ADR 0005).
public enum QuickUnlockMethod: String, CaseIterable, Sendable { case touchID, pin, macLogin }

public enum QuickUnlockError: Error, Equatable, Sendable {
    /// No Secure Enclave, or no Touch ID enrolled (touchID).
    case unavailable
    /// There is no blob for this method.
    case notSet
    /// The user cancelled Touch ID. Nothing was deleted.
    case cancelled
    /// Touch ID is locked out. Nothing was deleted.
    case biometryLockout
    /// The PIN was wrong; `remaining` tries are left.
    case wrongPIN(remaining: Int)
    /// The PIN is not 4 to 8 ASCII digits.
    case invalidPIN
    /// The blob is corrupt, the Secure Enclave key is unusable, or the PIN tries ran out. The blob has been deleted.
    case invalidated
}

/// Wraps the core's 32-byte unlock secret with a Secure Enclave key, one blob per method and vault.
public struct QuickUnlockStore: Sendable {
    public let directory: URL
    public static let maxPINTries = 5

    private static let secretLength = 32
    private static let version: UInt8 = 0x01
    private static let saltLength = 16
    private static let nonceLength = 12
    private static let tagLength = 16
    private static let pubLength = 65
    private static let pbkdfRounds: UInt32 = 600_000

    public init(directory: URL) {
        self.directory = directory
    }

    public static var isTouchIDAvailable: Bool {
        guard SecureEnclave.isAvailable else { return false }
        var error: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    // MARK: Files

    private func blobURL(_ m: QuickUnlockMethod, _ vaultID: String) -> URL {
        directory.appending(path: ".keylet-quick-\(m.rawValue)-\(vaultID).bin", directoryHint: .notDirectory)
    }

    private func triesURL(_ vaultID: String) -> URL {
        directory.appending(path: ".keylet-quick-pin-\(vaultID).tries", directoryHint: .notDirectory)
    }

    /// Every file this store keeps for `vaultID` (blobs and the PIN counter), present or not. A remote
    /// wipe deletes them all (ADR 0008 §3). Empty for a malformed id.
    public func files(vaultID: String) -> [URL] {
        guard (try? DeviceKeys.validate(vaultID: vaultID)) != nil else { return [] }
        return QuickUnlockMethod.allCases.map { blobURL($0, vaultID) } + [triesURL(vaultID)]
    }

    public func isEnabled(_ m: QuickUnlockMethod, vaultID: String) -> Bool {
        guard (try? DeviceKeys.validate(vaultID: vaultID)) != nil else { return false }
        return FileManager.default.fileExists(atPath: blobURL(m, vaultID).path)
    }

    private func writeAtomically(_ data: Data, to url: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        let temp = directory.appending(path: ".keylet-quick-\(UUID().uuidString).tmp", directoryHint: .notDirectory)
        guard fm.createFile(atPath: temp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            if fm.fileExists(atPath: url.path) {
                _ = try fm.replaceItemAt(url, withItemAt: temp)
            } else {
                try fm.moveItem(at: temp, to: url)
            }
        } catch {
            try? fm.removeItem(at: temp)
            throw error
        }
    }

    private func readTries(_ vaultID: String) -> Int {
        guard let data = try? Data(contentsOf: triesURL(vaultID)),
            let s = String(data: data, encoding: .utf8),
            let n = Int(s.trimmingCharacters(in: .whitespacesAndNewlines)), n >= 0
        else { return 0 }
        return n
    }

    // MARK: Enable / disable

    public func enable(_ m: QuickUnlockMethod, secret: Data, pin: String?, vaultID: String) throws {
        try DeviceKeys.validate(vaultID: vaultID)
        guard secret.count == Self.secretLength else { throw DeviceKeyStoreError.invalidKeyData }
        var pinBytes: Data?
        if m == .pin {
            guard let pin, Self.isValidPIN(pin) else { throw QuickUnlockError.invalidPIN }
            pinBytes = Data(pin.utf8)
        }
        defer { if pinBytes != nil { Self.zero(&pinBytes!) } }

        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if m == .touchID {
            guard Self.isTouchIDAvailable else { throw QuickUnlockError.unavailable }
            flags.insert(.biometryCurrentSet)
        }
        guard SecureEnclave.isAvailable else { throw QuickUnlockError.unavailable }
        var cfError: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError)
        else { throw cfError?.takeRetainedValue() ?? QuickUnlockError.unavailable }

        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        let eph = P256.KeyAgreement.PrivateKey()
        var ikm = try Self.sharedBytes(eph.sharedSecretFromKeyAgreement(with: se.publicKey))
        var salt = Data()
        var pinKey = Data()
        defer { Self.zero(&ikm); Self.zero(&pinKey) }
        if m == .pin {
            salt = Self.randomBytes(Self.saltLength)
            pinKey = try Self.pbkdf2(pinBytes!, salt: salt)
            ikm.append(pinKey)
        }
        let key = Self.deriveKey(ikm: ikm, m, vaultID)
        let nonce = try AES.GCM.Nonce(data: Self.randomBytes(Self.nonceLength))
        let sealed = try AES.GCM.seal(secret, using: key, nonce: nonce, authenticating: Self.aad(m, vaultID))

        let seData = se.dataRepresentation
        var blob = Data([Self.version])
        blob.append(UInt8(seData.count >> 8))
        blob.append(UInt8(seData.count & 0xff))
        blob.append(seData)
        blob.append(eph.publicKey.x963Representation)
        blob.append(salt)
        blob.append(contentsOf: nonce)
        blob.append(sealed.ciphertext)
        blob.append(sealed.tag)
        try writeAtomically(blob, to: blobURL(m, vaultID))
        if m == .pin { try? FileManager.default.removeItem(at: triesURL(vaultID)) }
    }

    public func disable(_ m: QuickUnlockMethod, vaultID: String) {
        guard (try? DeviceKeys.validate(vaultID: vaultID)) != nil else { return }
        try? FileManager.default.removeItem(at: blobURL(m, vaultID))
        if m == .pin { try? FileManager.default.removeItem(at: triesURL(vaultID)) }
    }

    public func disableAll(vaultID: String) {
        for m in QuickUnlockMethod.allCases { disable(m, vaultID: vaultID) }
    }

    // MARK: Unwrap

    public func unwrap(_ m: QuickUnlockMethod, pin: String?, vaultID: String, reason: String) throws -> Data {
        try DeviceKeys.validate(vaultID: vaultID)
        let url = blobURL(m, vaultID)
        guard FileManager.default.fileExists(atPath: url.path) else { throw QuickUnlockError.notSet }

        var pinBytes: Data?
        if m == .pin {
            guard let pin, Self.isValidPIN(pin) else { throw QuickUnlockError.invalidPIN }
            if readTries(vaultID) >= Self.maxPINTries {
                disable(.pin, vaultID: vaultID)
                throw QuickUnlockError.invalidated
            }
            pinBytes = Data(pin.utf8)
        }
        defer { if pinBytes != nil { Self.zero(&pinBytes!) } }

        // Parse strictly.
        guard let raw = try? Data(contentsOf: url) else { throw QuickUnlockError.notSet }
        let blob = Data(raw)  // zero-based indices
        let hasSalt = m == .pin
        guard blob.count >= 3, blob[0] == Self.version else { throw invalidate(m, vaultID) }
        let seLen = Int(blob[1]) << 8 | Int(blob[2])
        let expected = 3 + seLen + Self.pubLength + (hasSalt ? Self.saltLength : 0)
            + Self.nonceLength + Self.secretLength + Self.tagLength
        guard seLen > 0, blob.count == expected else { throw invalidate(m, vaultID) }
        var offset = 3
        func take(_ n: Int) -> Data {
            defer { offset += n }
            return blob.subdata(in: offset..<(offset + n))
        }
        let seData = take(seLen)
        let ephPubData = take(Self.pubLength)
        let salt = hasSalt ? take(Self.saltLength) : Data()
        let nonceData = take(Self.nonceLength)
        let ct = take(Self.secretLength)
        let tag = take(Self.tagLength)

        let ephPub: P256.KeyAgreement.PublicKey
        let box: AES.GCM.SealedBox
        do {
            ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephPubData)
            box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonceData), ciphertext: ct, tag: tag)
        } catch { throw invalidate(m, vaultID) }

        // Secure Enclave step. This is where Touch ID prompts.
        var ikm: Data
        let context = LAContext()
        context.localizedReason = reason
        if m == .touchID {
            // Ask for Touch ID first, so a cancel or lockout is a clean LAError and never deletes
            // the wrap. The Secure Enclave then accepts this authenticated context.
            if let failure = Self.evaluateBiometrics(context, reason: reason) {
                if let mapped = Self.mapLAError(failure) { throw mapped }
                throw QuickUnlockError.unavailable
            }
        }
        do {
            let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: seData, authenticationContext: context)
            ikm = try Self.sharedBytes(se.sharedSecretFromKeyAgreement(with: ephPub))
        } catch {
            if let mapped = Self.mapLAError(error) { throw mapped }
            throw invalidate(m, vaultID)
        }
        var pinKey = Data()
        defer { Self.zero(&ikm); Self.zero(&pinKey) }
        if m == .pin {
            pinKey = try Self.pbkdf2(pinBytes!, salt: salt)
            ikm.append(pinKey)
        }
        let key = Self.deriveKey(ikm: ikm, m, vaultID)
        let secret: Data
        do {
            secret = try AES.GCM.open(box, using: key, authenticating: Self.aad(m, vaultID))
        } catch {
            if m == .pin {
                let tries = readTries(vaultID) + 1
                if tries >= Self.maxPINTries {
                    disable(.pin, vaultID: vaultID)
                    throw QuickUnlockError.invalidated
                }
                try? writeAtomically(Data(String(tries).utf8), to: triesURL(vaultID))
                throw QuickUnlockError.wrongPIN(remaining: Self.maxPINTries - tries)
            }
            throw invalidate(m, vaultID)
        }
        guard secret.count == Self.secretLength else { throw invalidate(m, vaultID) }
        if m == .pin { try? FileManager.default.removeItem(at: triesURL(vaultID)) }
        return secret
    }

    // MARK: Helpers

    private func invalidate(_ m: QuickUnlockMethod, _ vaultID: String) -> QuickUnlockError {
        disable(m, vaultID: vaultID)
        return .invalidated
    }

    /// Blocks until the Touch ID sheet finishes. Returns the error, or nil on success.
    private static func evaluateBiometrics(_ context: LAContext, reason: String) -> Error? {
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            if !ok { box.error = error ?? LAError(.authenticationFailed) }
            done.signal()
        }
        done.wait()
        return box.error
    }

    private static func mapLAError(_ error: Error) -> QuickUnlockError? {
        let ns = error as NSError
        guard ns.domain == LAError.errorDomain, let code = LAError.Code(rawValue: ns.code) else { return nil }
        switch code {
        case .userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed: return .cancelled
        case .biometryLockout: return .biometryLockout
        default: return nil
        }
    }

    private static func isValidPIN(_ pin: String) -> Bool {
        let u = pin.utf8
        return (4...8).contains(u.count) && u.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    private static func aad(_ m: QuickUnlockMethod, _ vaultID: String) -> Data {
        Data("keylet/v1/mac-quick".utf8) + Data(m.rawValue.utf8) + Data(vaultID.utf8)
    }

    private static func deriveKey(ikm: Data, _ m: QuickUnlockMethod, _ vaultID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm), salt: Data(),
            info: Data("keylet/v1/mac-quick/\(m.rawValue)/\(vaultID)".utf8), outputByteCount: 32)
    }

    private static func sharedBytes(_ ss: SharedSecret) -> Data {
        ss.withUnsafeBytes { Data($0) }
    }

    private static func randomBytes(_ n: Int) -> Data {
        var d = Data(count: n)
        let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return d
    }

    private static func pbkdf2(_ pin: Data, salt: Data) throws -> Data {
        var out = Data(count: 32)
        let status = out.withUnsafeMutableBytes { outPtr in
            pin.withUnsafeBytes { pinPtr in
                salt.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pinPtr.baseAddress?.assumingMemoryBound(to: Int8.self), pin.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), pbkdfRounds,
                        outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), 32)
                }
            }
        }
        guard status == kCCSuccess else { throw QuickUnlockError.invalidated }
        return out
    }

    private static func zero(_ d: inout Data) {
        d.withUnsafeMutableBytes { if let p = $0.baseAddress { memset_s(p, $0.count, 0, $0.count) } }
    }
}
#endif
