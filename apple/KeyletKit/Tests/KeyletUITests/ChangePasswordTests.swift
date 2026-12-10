import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct ChangePasswordTests {
    private let tail = " Your Recovery Kit still works."
    private func report(_ delivered: UInt32, _ skipped: UInt32, sent: Bool = true) -> PasswordChangeReport {
        PasswordChangeReport(delivered: delivered, skipped: skipped, sent: sent)
    }

    @Test func summaryNotSent() {
        #expect(PasswordChangeCopy.summary(report(0, 0, sent: false))
            == "Password changed on this device only. Your other devices keep the old password." + tail)
    }
    @Test func summarySentToNobody() {
        #expect(PasswordChangeCopy.summary(report(0, 0)) == "Password changed." + tail)
    }
    @Test func summaryOneDevice() {
        #expect(PasswordChangeCopy.summary(report(1, 0))
            == "Password changed. Your other device switches to it after its next unlock, which still uses the old password." + tail)
    }
    @Test func summaryThreeDevices() {
        #expect(PasswordChangeCopy.summary(report(3, 0))
            == "Password changed. Your 3 other devices switch to it after their next unlock, which still uses the old password." + tail)
    }
    @Test func summaryDeliveredAndOneSkipped() {
        #expect(PasswordChangeCopy.summary(report(2, 1))
            == "Password changed. Your 2 other devices switch to it after their next unlock, which still uses the old password. One device couldn't get the new password and keeps the old one. Change the password on it too." + tail)
    }
    @Test func summarySkippedTwo() {
        #expect(PasswordChangeCopy.summary(report(0, 2))
            == "Password changed. 2 devices couldn't get the new password and keep the old one. Change the password on each of them too." + tail)
    }

    /// The model, its vault folder and its defaults suite; `cleanUp` removes both.
    private func makeModel() throws -> (AppModel, URL, UserDefaults) {
        let name = "keyletui-cp-\(UUID().uuidString)"
        let dir = FileManager.default.temporaryDirectory.appending(path: name, directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let suite = TestDefaults.make(name: name)
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: suite), clipboard: InMemoryClipboard(),
            syncSettings: SyncSettings(defaults: suite))
        return (model, dir, suite)
    }

    private func cleanUp(_ dir: URL, _ suite: UserDefaults) {
        try? FileManager.default.removeItem(at: dir)
        suite.removePersistentDomain(forName: dir.lastPathComponent)
    }

    private let old = "correct horse battery staple"
    private let new = "purple tractor quietly orbiting seven moons"

    @Test func changeThenUnlockNeedsTheNewPassword() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: old)
        let r = await model.changePassword(old: old, new: new)
        #expect(r != nil)
        #expect(model.errorMessage == nil)
        model.lock()
        await model.unlock(password: old)
        #expect(model.phase == .locked)
        await model.unlock(password: new)
        #expect(model.phase == .unlocked)
    }

    @Test func wrongCurrentPasswordSetsErrorAndKeepsPassword() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: old)
        let r = await model.changePassword(old: "not the password", new: new)
        #expect(r == nil)
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        model.lock()
        await model.unlock(password: old)
        #expect(model.phase == .unlocked)
    }

    @Test func unlockHintOnlyWithSyncServer() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: old)
        model.lock()
        await model.unlock(password: "wrong")
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        model.syncServerOverride = URL(string: "https://sync.example.com")  // not persisted
        await model.unlock(password: "wrong again")
        #expect(model.errorMessage?.hasSuffix(AppModel.syncedUnlockHint) == true)
        #expect(model.errorMessage?.hasPrefix("That password didn't unlock this vault.") == true)
    }
}
