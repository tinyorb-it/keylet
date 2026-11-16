import Foundation
import Testing
import TuckKit
@testable import TuckUI

@MainActor
@Suite struct PolicyTests {
    @Test func shortPasswordIsRejected() {
        let c = MasterPasswordCheck(password: "abc", confirmation: "abc")
        #expect(!c.isLongEnough)
        #expect(!c.isAcceptable)
        #expect(c.blockingMessage(confirming: false) != nil)
    }

    @Test func longButGuessablePasswordIsRejected() {
        let c = MasterPasswordCheck(password: "password1234", confirmation: "password1234")
        #expect(c.isLongEnough)
        #expect(!c.isStrongEnough)
        #expect(!c.isAcceptable)
    }

    @Test func strongPassphraseNeedsMatchingConfirmation() {
        let pw = "correct horse battery staple"
        #expect(MasterPasswordCheck(password: pw, confirmation: pw).isAcceptable)
        let mismatch = MasterPasswordCheck(password: pw, confirmation: "correct horse battery")
        #expect(!mismatch.isAcceptable)
        #expect(mismatch.blockingMessage(confirming: true) == "The two passwords don't match.")
    }

    @Test func backoffStartsAfterFiveFailures() {
        var b = UnlockBackoff()
        let t0 = Date(timeIntervalSince1970: 1_000)
        for _ in 0..<4 { b.recordFailure(at: t0) }
        #expect(b.remaining(at: t0) == 0)
        b.recordFailure(at: t0)
        #expect(b.remaining(at: t0) == 5)
        #expect(b.remaining(at: t0.addingTimeInterval(5)) == 0)
        b.recordFailure(at: t0)
        #expect(b.remaining(at: t0) == 10)
        b.recordFailure(at: t0)
        #expect(b.remaining(at: t0) == 20)
        b.recordSuccess()
        #expect(b.failures == 0 && b.remaining(at: t0) == 0)
    }

    @Test func backoffIsCapped() {
        #expect(UnlockBackoff.delay(afterFailure: 40) == UnlockBackoff.maxDelay)
    }

    @Test func monogramHashMatchesTheWebReference() {
        // FNV-1a 32-bit of "a" is 0xE40C292C; case-insensitive.
        #expect(MonogramHash.h32("a") == 0xE40C292C)
        #expect(MonogramHash.h32("A") == MonogramHash.h32("a"))
        #expect(MonogramHash.hueIndex(for: "a") == Int(0xE40C292C % 8))
    }

    @Test func heroPrefersRecentThenFavouriteThenFirst() {
        func item(_ id: String, fav: Bool = false) -> ItemSummary {
            ItemSummary(id: id, title: id, username: "", primaryHost: nil, hasTotp: false,
                        favorite: fav, modifiedMs: 0, trashed: false)
        }
        let items = [item("a"), item("b", fav: true), item("c")]
        #expect(HeroSelection.pick(from: items, lastUsedID: "c")?.item.id == "c")
        #expect(HeroSelection.pick(from: items, lastUsedID: "c")?.reason == .recent)
        #expect(HeroSelection.pick(from: items, lastUsedID: "gone")?.item.id == "b")
        #expect(HeroSelection.pick(from: items, lastUsedID: nil)?.reason == .favourite)
        #expect(HeroSelection.pick(from: [item("a"), item("c")], lastUsedID: nil)?.item.id == "a")
        #expect(HeroSelection.pick(from: [], lastUsedID: nil) == nil)
    }
}

@MainActor
@Suite struct AppModelTests {
    private final class Clock { var now = Date(timeIntervalSince1970: 10_000) }

    private func makeModel(clock: Clock = Clock()) throws -> (AppModel, InMemoryClipboard, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "tuckui-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(url: dir.appending(path: "v.tuckdb"), kdfClass: .constrained)
        let suite = "tuckui-tests-\(UUID().uuidString)"
        let clipboard = InMemoryClipboard()
        let model = AppModel(
            service: service, settings: TuckSettings(defaults: UserDefaults(suiteName: suite)!),
            clipboard: clipboard, now: { clock.now })
        return (model, clipboard, dir)
    }

    private let password = "correct horse battery staple"

    private func sample(_ title: String, favorite: Bool = false) -> LoginInput {
        LoginInput(title: title, username: "me@example.com", password: "pw-\(title)",
                   urls: ["https://\(title.lowercased()).example.com"], notes: "", totp: nil, favorite: favorite)
    }

    @Test func startFindsNoVaultThenCreateUnlocks() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        #expect(model.phase == .noVault)
        await model.createVault(password: password)
        #expect(model.phase == .unlocked)
    }

    @Test func onboardingHoldsTheKitStepUntilCompleted() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let kit = await model.beginVault(password: password)
        #expect(kit != nil)
        #expect(model.phase == .noVault)
        await model.completeOnboarding()
        #expect(model.phase == .unlocked)
        #expect(model.hasRecovery)
    }

    @Test func lockingDuringTheKitStepSendsYouToUnlock() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        _ = await model.beginVault(password: password)
        model.lock()
        #expect(model.phase == .locked)
        await model.completeOnboarding()
        #expect(model.phase == .locked)
    }

    @Test func recoveryWithTheKitThenANewKit() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let kit = try #require(await model.beginVault(password: password))
        await model.completeOnboarding()
        model.lock()

        #expect(await model.recover(kit: "7KQ2-9WXM", newPassword: "a different long passphrase") == .invalidRecoveryKey)
        #expect(model.phase == .locked)
        #expect(await model.recover(kit: kit, newPassword: "a different long passphrase") == nil)
        #expect(model.phase == .locked)   // held on the recovery screen
        let fresh = try #require(await model.rotateRecovery())
        #expect(fresh != kit)
        await model.completeRecovery()
        #expect(model.phase == .unlocked)
    }

    @Test func wrongPasswordShowsMessageAndBacksOffAfterFive() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.lock()
        #expect(model.phase == .locked)

        for _ in 0..<4 {
            await model.unlock(password: "nope")
            #expect(model.errorMessage == "That password didn't unlock this vault.")
            #expect(model.remainingLockout() == 0)
        }
        await model.unlock(password: "nope")
        #expect(model.remainingLockout() == 5)

        // Attempts during the lockout are ignored, even with the right password.
        await model.unlock(password: password)
        #expect(model.phase == .locked)

        clock.now.addTimeInterval(5.1)
        await model.unlock(password: password)
        #expect(model.phase == .unlocked)
        #expect(model.remainingLockout() == 0)
    }

    @Test func lockClearsEverythingDecrypted() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        await model.save(sample("Alpha"), id: nil)
        #expect(model.items.count == 1)
        model.editorRequest = .new
        let session = model.sessionID

        model.lock()
        #expect(model.items.isEmpty)
        #expect(model.trashedItems.isEmpty)
        #expect(model.editorRequest == nil)
        #expect(model.lastCopy == nil)
        #expect(model.phase == .locked)
        #expect(model.sessionID != session)
    }

    @Test func autoLockAfterIdle() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.autoLockMinutes = 5
        clock.now.addTimeInterval(4 * 60)
        #expect(!model.lockIfIdle())
        model.noteActivity()
        clock.now.addTimeInterval(4 * 60)
        #expect(!model.lockIfIdle())
        clock.now.addTimeInterval(60)
        #expect(model.lockIfIdle())
        #expect(model.phase == .locked)
    }

    @Test func heroFollowsLastCopiedThenFavouriteThenFirst() async throws {
        let (model, clipboard, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        #expect(model.hero == nil)

        await model.save(sample("Bravo"), id: nil)
        await model.save(sample("Alpha"), id: nil)
        #expect(model.hero?.item.title == "Alpha")
        #expect(model.hero?.reason == .first)

        await model.save(sample("Charlie", favorite: true), id: nil)
        #expect(model.hero?.item.title == "Charlie")
        #expect(model.hero?.reason == .favourite)

        let bravo = try #require(model.items.first { $0.title == "Bravo" })
        await model.copy(.password, itemID: bravo.id)
        #expect(clipboard.contents == "pw-Bravo")
        #expect(model.hero?.item.title == "Bravo")
        #expect(model.hero?.reason == .recent)
    }

    @Test func clipboardClearsOnlyIfUnchanged() async throws {
        let (model, clipboard, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.clipboardClearSeconds = 30
        model.copyText("secret")
        #expect(clipboard.contents == "secret")
        #expect(clipboard.lastExpiry == 30)
        let token = clipboard.changeCount
        clipboard.foreignCopy("something else")
        clipboard.clearIfUnchanged(since: token)
        #expect(clipboard.contents == "something else")
    }
}
