import Foundation
import Testing
@testable import KeyletKit

@Suite struct RecoveryKitHelperTests {
    // A syntactically plausible kit; the helpers don't verify checksums.
    private let kit = "7KQ2-9WXM-AB3D-EF4G-HJ5K-MN6P-QR7S-T"

    @Test func groupsAndFormatting() {
        #expect(RecoveryKit.groups(kit) == ["7KQ2", "9WXM", "AB3D", "EF4G", "HJ5K", "MN6P", "QR7S", "T"])
        #expect(RecoveryKit.formatted("7kq29wxmab3d") == "7KQ2-9WXM-AB3D")
        #expect(RecoveryKit.formatted("7kq2 9wxm") == "7KQ2-9WXM")
        #expect(RecoveryKit.formatted("") == "")
    }

    @Test func crockfordSubstitutions() {
        #expect(RecoveryKit.normalized("o0Il1-") == "00111")
        #expect(RecoveryKit.normalized("  ab-cd\n") == "ABCD")
    }

    @Test func confirmGroupValidation() {
        #expect(RecoveryKit.confirms(entry: "9WXM", group: 1, of: kit))
        #expect(RecoveryKit.confirms(entry: "9wxm", group: 1, of: kit))
        #expect(RecoveryKit.confirms(entry: " 9w-xm ", group: 1, of: kit))
        #expect(!RecoveryKit.confirms(entry: "9WXN", group: 1, of: kit))
        #expect(!RecoveryKit.confirms(entry: "", group: 1, of: kit))
        #expect(!RecoveryKit.confirms(entry: "9WXM", group: 99, of: kit))
        // O reads as 0 and I/L as 1 in the kit, so typing them is fine.
        #expect(RecoveryKit.confirms(entry: "ab3d", group: 2, of: kit))
        #expect(RecoveryKit.confirms(entry: "Oil1", group: 0, of: "0111-ABCD-EFGH-JKMN-PQRS-TVWX-YZ12-3"))
        #expect(RecoveryKit.confirms(entry: "0111", group: 0, of: "0111-ABCD-EFGH-JKMN-PQRS-TVWX-YZ12-3"))
    }

    @Test func confirmNeverPicksTheShortLastGroup() {
        #expect(RecoveryKit.confirmableGroupIndexes(kit) == Array(0..<7))
        for _ in 0..<200 {
            #expect(RecoveryKit.randomConfirmIndex(for: kit) < 7)
        }
    }

    @Test func liveFeedbackMapping() {
        #expect(RecoveryKit.feedback(for: .valid) == .valid)
        #expect(RecoveryKit.feedback(for: .incomplete) == .hint("29 characters, like 7KQ2-9WXM-…"))
        #expect(RecoveryKit.feedback(for: .badCharacter(position: 4)) == .problem("Character 5 doesn't look right"))
        #expect(RecoveryKit.feedback(for: .badChecksum) == .problem("One of the characters is wrong"))
        guard case .problem = RecoveryKit.feedback(for: .tooLong) else {
            Issue.record("tooLong should be a problem")
            return
        }
    }

    @Test func checkKitUsesTheCore() {
        #expect(VaultService.checkKit("") == .incomplete)
        #expect(VaultService.checkKit("7kq2-9w") == .incomplete)
        // U is not a Crockford symbol (position 0, counting symbols only).
        #expect(VaultService.checkKit("UUUU") == .badCharacter(position: 0))
    }
}

@Suite struct RecoveryServiceTests {
    private func makeService() throws -> (VaultService, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-recovery-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        return (try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained), dir)
    }

    private let item = LoginInput(
        title: "Example", username: "me@example.com", password: "s3cret-s3cret",
        urls: ["https://example.com"], notes: "", totp: nil, favorite: false)

    @Test func createReturnsAValidKit() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let kit = try await service.create(password: "correct horse")
        #expect(VaultService.checkKit(kit) == .valid)
        #expect(RecoveryKit.groups(kit).count == 8)
        #expect(await service.hasRecovery)
    }

    @Test func kitIsTakenOnlyOnce() throws {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-recovery-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: dir) }
        try VaultLocation.prepareDirectory(dir)
        let vault = try KeyletVault.create(
            path: dir.appending(path: "v.keyletdb").path, password: "correct horse", kdfClass: .constrained,
            deviceKeys: try generateDeviceKeys(),
            vaultId: try newVaultId())
        #expect(vault.takeRecoveryKit() != nil)
        #expect(vault.takeRecoveryKit() == nil)
    }

    @Test func recoverWithKitSetsANewPassword() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let kit = try await service.create(password: "old password here")
        let id = try await service.add(item)
        await service.lock()

        // Typed lower-case, without hyphens: still fine.
        let sloppy = RecoveryKit.normalized(kit).lowercased()
        try await service.recover(kit: sloppy, newPassword: "brand new password")
        #expect(await service.isUnlocked)
        #expect(try await service.login(id: id).password == "s3cret-s3cret")

        await service.lock()
        await #expect(throws: VaultError.wrongPassword) {
            try await service.unlock(password: "old password here")
        }
        try await service.unlock(password: "brand new password")
        #expect(try await service.items().count == 1)
    }

    @Test func aDifferentVaultsKitIsWrong() async throws {
        let (service, dir) = try makeService()
        let (other, otherDir) = try makeService()
        defer {
            try? FileManager.default.removeItem(at: dir)
            try? FileManager.default.removeItem(at: otherDir)
        }
        _ = try await service.create(password: "first vault pw")
        let otherKit = try await other.create(password: "second vault pw")
        await service.lock()
        await #expect(throws: VaultError.wrongRecoveryKey) {
            try await service.recover(kit: otherKit, newPassword: "whatever password")
        }
        #expect(await !service.isUnlocked)
    }

    @Test func malformedKitIsInvalid() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "first vault pw")
        await service.lock()
        await #expect(throws: VaultError.invalidRecoveryKey) {
            try await service.recover(kit: "7KQ2-9WXM", newPassword: "whatever password")
        }
    }

    @Test func rotationKeepsTheOldKitUntilCommit() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let first = try await service.create(password: "correct horse")
        let second = try await service.beginRecoveryRotation(password: "correct horse")
        #expect(first != second)
        #expect(VaultService.checkKit(second) == .valid)

        // Before commit the old kit still recovers and the new one does not.
        await service.lock()
        await #expect(throws: VaultError.wrongRecoveryKey) {
            try await service.recover(kit: second, newPassword: "another password")
        }
        try await service.recover(kit: first, newPassword: "another password")

        // A pending kit does not survive a lock, so commit now has nothing to store.
        await #expect(throws: VaultError.noPendingRecovery) { try await service.commitRecoveryRotation() }

        let third = try await service.beginRecoveryRotation(password: nil)   // right after a recovery
        try await service.commitRecoveryRotation()
        await service.lock()
        await #expect(throws: VaultError.wrongRecoveryKey) {
            try await service.recover(kit: first, newPassword: "yet another password")
        }
        try await service.recover(kit: third, newPassword: "yet another password")
        #expect(await service.isUnlocked)
    }

    @Test func rotationChecksThePassword() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        await #expect(throws: VaultError.wrongPassword) {
            _ = try await service.beginRecoveryRotation(password: "nope")
        }
        await #expect(throws: VaultError.passwordRequired) {
            _ = try await service.beginRecoveryRotation(password: nil)
        }
        _ = try await service.beginRecoveryRotation(password: "correct horse")
    }

    @Test func cancelKeepsTheOldKit() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let first = try await service.create(password: "correct horse")
        _ = try await service.beginRecoveryRotation(password: "correct horse")
        await service.cancelRecoveryRotation()
        await #expect(throws: VaultError.noPendingRecovery) { try await service.commitRecoveryRotation() }
        await service.cancelRecoveryRotation()   // nothing pending: still fine
        await service.lock()
        try await service.recover(kit: first, newPassword: "another password")
    }

    @Test func rotationNeedsAnUnlockedVault() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        await service.lock()
        await #expect(throws: VaultError.locked) { _ = try await service.beginRecoveryRotation(password: "correct horse") }
        await #expect(throws: VaultError.locked) { try await service.commitRecoveryRotation() }
        await #expect(throws: VaultError.locked) { _ = try await service.verifyPassword("correct horse") }
    }

    @Test func verifyPasswordChecksWithoutChangingAnything() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let kit = try await service.create(password: "correct horse")
        #expect(try await service.verifyPassword("correct horse"))
        #expect(try await service.verifyPassword("wrong horse") == false)
        #expect(await service.isUnlocked)
        await service.lock()
        try await service.unlock(password: "correct horse")   // the password is unchanged
        await service.lock()
        try await service.recover(kit: kit, newPassword: "correct horse")
    }

    @Test func errorMessagesArePlain() {
        #expect(VaultError.wrongRecoveryKey.errorDescription == "That Recovery Kit doesn't match this vault.")
        #expect(VaultError.invalidRecoveryKey.errorDescription == "Check the Recovery Kit — a character looks wrong.")
        #expect(VaultError.noRecovery.errorDescription == "This vault has no Recovery Kit yet.")
    }
}
