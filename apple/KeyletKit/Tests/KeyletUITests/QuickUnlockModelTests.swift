#if os(macOS)
import CryptoKit
import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
private final class Clock {
    var date = Date(timeIntervalSince1970: 1_800_000_000)
    /// When the Mac "started"; a test restarts it by moving this.
    var boot: Date? = Date(timeIntervalSince1970: 1_799_990_000)
}

@MainActor
private func makeModel(clock: Clock) throws -> (AppModel, URL, UserDefaults) {
    let name = "keyletui-qu-\(UUID().uuidString)"
    let dir = FileManager.default.temporaryDirectory.appending(path: name, directoryHint: .isDirectory)
    let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
    let suite = TestDefaults.make(name: name)
    let model = AppModel(
        service: service, settings: KeyletSettings(defaults: suite), clipboard: InMemoryClipboard(),
        now: { clock.date }, syncSettings: SyncSettings(defaults: suite), bootTime: { clock.boot })
    return (model, dir, suite)
}

private func cleanUp(_ dir: URL, _ suite: UserDefaults) {
    try? FileManager.default.removeItem(at: dir)
    suite.removePersistentDomain(forName: dir.lastPathComponent)
}

private let pw = "correct horse battery staple"

@MainActor
@Suite struct PasswordUnlockRecordTests {
    @Test func passwordUnlockRecordsTimeAndAllowsQuickUnlock() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        model.lock()
        model.settings.lastPasswordUnlock = nil
        #expect(!model.quickUnlockAllowed)
        await model.unlock(password: pw)
        #expect(model.settings.lastPasswordUnlock == clock.date)
        #expect(model.quickUnlockAllowed)
        clock.date = clock.date.addingTimeInterval(15 * 24 * 3600)
        #expect(!model.quickUnlockAllowed)
    }

    @Test func passwordUnlockRecordsTheBootSession() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        #expect(model.settings.lastPasswordUnlockBoot == clock.boot)
    }

    @Test func requireMasterAfterRestartBlocksQuickUnlockUntilThePasswordIsTyped() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        model.lock()
        // Off (the default): a restart changes nothing.
        clock.boot = clock.boot!.addingTimeInterval(3600)
        #expect(model.quickUnlockAllowed)

        model.settings.requireMasterAfterRestart = true
        #expect(!model.quickUnlockAllowed)
        #expect(model.needsPasswordAfterRestart)
        // Typing the master password in the new boot session lifts it, until the next restart.
        await model.unlock(password: pw)
        #expect(model.quickUnlockAllowed)
        model.lock()
        #expect(model.quickUnlockAllowed)
        clock.boot = clock.boot!.addingTimeInterval(3600)
        #expect(!model.quickUnlockAllowed)
        // A wrong password doesn't count.
        await model.unlock(password: "nope nope nope nope")
        #expect(!model.quickUnlockAllowed)
    }

    @Test func requireMasterAfterRestartFailsClosedWithoutARecord() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        model.lock()
        model.settings.requireMasterAfterRestart = true
        #expect(model.quickUnlockAllowed)
        model.settings.lastPasswordUnlockBoot = nil // an upgrade from before the setting existed
        #expect(!model.quickUnlockAllowed)
        clock.boot = nil // the kernel can't say
        model.settings.lastPasswordUnlockBoot = Date()
        #expect(!model.quickUnlockAllowed)
    }

    @Test func wrongPasswordDoesNotRecord() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        model.lock()
        model.settings.lastPasswordUnlock = nil
        await model.unlock(password: "nope nope nope nope")
        #expect(model.settings.lastPasswordUnlock == nil)
    }
}

@MainActor
@Suite(.enabled(if: SecureEnclave.isAvailable, "needs a Secure Enclave")) struct QuickUnlockModelTests {
    @Test func enableMacLoginThenQuickUnlock() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        let ok = await model.enableQuickUnlock(.macLogin, password: pw, pin: nil)
        #expect(ok)
        #expect(model.quickUnlock == [.macLogin])
        model.lock()
        await model.unlock(password: "wrong wrong wrong wrong")  // drain pending lock; stays locked
        #expect(model.phase == .locked)
        await model.macDidUnlock()
        #expect(model.phase == .unlocked)
        #expect(!model.isRecentlyAuthenticated)
    }

    @Test func enableWithWrongPasswordFails() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        let ok = await model.enableQuickUnlock(.macLogin, password: "not the password", pin: nil)
        #expect(!ok)
        #expect(model.quickUnlock.isEmpty)
        #expect(model.errorMessage != nil)
    }

    @Test func lapsedQuickUnlockIsRefused() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        #expect(await model.enableQuickUnlock(.macLogin, password: pw, pin: nil))
        model.lock()
        clock.date = clock.date.addingTimeInterval(15 * 24 * 3600)
        #expect(model.quickUnlockLapsed)
        await model.quickUnlock(.macLogin)
        #expect(model.phase == .locked)
    }

    @Test func wrongPINReportsTriesLeft() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        #expect(await model.enableQuickUnlock(.pin, password: pw, pin: "2468"))
        model.lock()
        await model.quickUnlock(.pin, pin: "0000")
        #expect(model.phase == .locked)
        #expect(model.errorMessage == "Wrong PIN. 4 tries left.")
        await model.quickUnlock(.pin, pin: "2468")
        #expect(model.phase == .unlocked)
    }

    @Test func changePasswordTurnsEverythingOff() async throws {
        let clock = Clock()
        let (model, dir, suite) = try makeModel(clock: clock)
        defer { cleanUp(dir, suite) }
        await model.start()
        await model.createVault(password: pw)
        #expect(await model.enableQuickUnlock(.macLogin, password: pw, pin: nil))
        #expect(await model.enableQuickUnlock(.pin, password: pw, pin: "2468"))
        let r = await model.changePassword(old: pw, new: "purple tractor quietly orbiting seven moons")
        #expect(r != nil)
        #expect(model.quickUnlock.isEmpty)
        #expect(model.quickUnlockNeedsReenable)
    }
}
#endif
