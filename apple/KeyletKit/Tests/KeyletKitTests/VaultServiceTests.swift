import CryptoKit
import Foundation
import Testing
@testable import KeyletKit

@Suite struct VaultServiceTests {
    /// A service backed by a fresh temp directory. Uses the constrained class (cheapest real params).
    private func makeService() throws -> (VaultService, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(),
            url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        return (service, dir)
    }

    private func input(title: String = "Example", totp: String? = nil) -> LoginInput {
        LoginInput(
            title: title, username: "me@example.com", password: "s3cret-s3cret",
            urls: ["https://example.com/login"], notes: "", totp: totp, favorite: false)
    }

    private func createInput(rp: String = "example.com") -> PasskeyCreateInput {
        PasskeyCreateInput(
            rpId: rp, rpName: "Example", userHandle: Data([1, 2, 3, 4]), userName: "sam",
            userDisplayName: "Sam", algorithms: [-7], clientDataHash: Data(repeating: 9, count: 32),
            userVerified: true, userVerificationRequired: false, excludeCredentials: [],
            attachTo: nil)
    }

    @Test func passkeyRegisterAssertRemove() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")

        let reg = try await service.passkeyRegister(caller: .osVerified, createInput())
        let found = try await service.passkeyCandidates(caller: .osVerified, rpId: "example.com")
        #expect(found.count == 1)
        #expect(found.first?.itemId == reg.itemId)
        #expect(found.first?.credentialId == reg.credentialId)

        let hash = Data(repeating: 9, count: 32)
        let a = try await service.passkeyAssert(
            caller: .osVerified, rpId: "example.com", itemId: reg.itemId, clientDataHash: hash,
            userVerified: true)
        let key = try P256.Signing.PublicKey(derRepresentation: reg.publicKeySpkiDer)
        let sig = try P256.Signing.ECDSASignature(derRepresentation: a.signature)
        #expect(key.isValidSignature(sig, for: a.authenticatorData + hash))

        let record = try await service.login(id: reg.itemId)
        #expect(record.passkey?.rpId == "example.com")

        let web = PasskeyCaller.web(
            origin: "https://evil.example", topOrigin: nil, crossOriginAllowed: false)
        await #expect(throws: VaultError.passkeyNotAllowed) {
            try await service.passkeyCandidates(caller: web, rpId: "example.com")
        }

        try await service.passkeyRemove(itemId: reg.itemId)
        #expect(try await service.login(id: reg.itemId).passkey == nil)
        #expect(try await service.passkeyCandidates(caller: .osVerified, rpId: "example.com").isEmpty)
    }

    @Test func createLockUnlockReadBack() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }

        #expect(await !service.vaultExists)
        _ = try await service.create(password: "correct horse")
        #expect(await service.vaultExists)
        #expect(await service.isUnlocked)

        let id = try await service.add(input())
        await service.lock()
        #expect(await !service.isUnlocked)

        try await service.unlock(password: "correct horse")
        let record = try await service.login(id: id)
        #expect(record.title == "Example")
        #expect(record.password == "s3cret-s3cret")
        #expect(try await service.items().count == 1)
        #expect(try await service.search("exam").count == 1)
        #expect(try await service.matches(forHost: "example.com").count == 1)

        try await service.trash(id: id)
        #expect(try await service.items().first?.trashed == true)
        try await service.restore(id: id)
        try await service.deleteForever(id: id, password: "correct horse")
        #expect(try await service.items().isEmpty)
    }

    @Test func changePasswordReportsAndSwitchesPassword() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "old password")
        let report = try await service.changePassword(old: "old password", new: "new password")
        #expect(report.sent)
        #expect(report.delivered == 0)
        #expect(report.skipped == 0)
        await service.lock()
        await #expect(throws: VaultError.wrongPassword) {
            try await service.unlock(password: "old password")
        }
        try await service.unlock(password: "new password")
        #expect(await service.isUnlocked)
    }

    @Test func wrongPasswordIsReported() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "right")
        await service.lock()

        await #expect(throws: VaultError.wrongPassword) {
            try await service.unlock(password: "wrong")
        }
        #expect(await !service.isUnlocked)
        #expect(VaultError.wrongPassword.errorDescription == "That password didn't unlock this vault.")
    }

    @Test func callsWhileLockedThrow() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }

        // Never opened.
        await #expect(throws: VaultError.locked) { try await service.items() }

        _ = try await service.create(password: "pw")
        let id = try await service.add(input())
        await service.lock()
        await #expect(throws: VaultError.locked) { try await service.items() }
        await #expect(throws: VaultError.locked) { try await service.login(id: id) }
        await #expect(throws: VaultError.locked) { try await service.add(input()) }
        await #expect(throws: VaultError.locked) { try await service.totp(id: id) }
    }

    @Test func totpMatchesRFC6238() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "pw")
        let id = try await service.add(input(totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        let code = try await service.totp(id: id, at: Date(timeIntervalSince1970: 59))
        #expect(code?.code == "287082")
        #expect(code?.period == 30)

        let plain = try await service.add(input(title: "No OTP"))
        #expect(try await service.totp(id: plain) == nil)
    }

    @Test func createTwiceFails() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "pw")
        await #expect(throws: VaultError.vaultAlreadyExists) {
            _ = try await service.create(password: "pw")
        }
    }

    @Test func generatorHonoursLength() throws {
        var options = PasswordOptions.standard
        options.length = 32
        let generated = try Generator.password(options)
        #expect(generated.text.count == 32)
        #expect(generated.entropyBits > 100)
        #expect(try Generator.passphrase().text.split(separator: "-").count == 5)
        #expect(Generator.strength(of: "password").score <= 1)
        #expect(Generator.rating(forEntropyBits: 10).level == 1)
        #expect(try Generator.otpInfo(for: "GEZDGNBVGY3TQOJQ").digits == 6)
    }

    @Test func defaultKdfClassPerPlatform() {
        #if os(macOS)
        #expect(VaultLocation.defaultKdfClass == .desktop)
        #else
        #expect(VaultLocation.defaultKdfClass == .constrained)
        #endif
    }
}

@Suite struct VaultErrorThrottleTests {
    @Test func tooManyAttemptsMapsToAPlainMessageRoundedUp() {
        let e = VaultError(KeyletError.TooManyAttempts(retryAfterMs: 1_200))
        #expect(e == .tooManyAttempts(retryAfterMs: 1_200))
        #expect(e.errorDescription == "Too many wrong passwords. Try again in 2 seconds.")
        #expect(VaultError.tooManyAttempts(retryAfterMs: 1).errorDescription == "Too many wrong passwords. Try again in 1 second.")
    }
}
