import Foundation
import Testing
import SwiftUI
import KeyletKit
@testable import KeyletUI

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
            ItemSummary(id: id, kind: .login, title: id, subtitle: "", username: "", primaryHost: nil,
                        hasTotp: false, favorite: fav, modifiedMs: 0, trashed: false, collections: [])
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
    private final class Clock {
        var now = Date(timeIntervalSince1970: 10_000)
        var instant = ContinuousClock.now
        func advance(_ seconds: Double) {
            now = now.addingTimeInterval(seconds)
            instant = instant.advanced(by: .seconds(seconds))
        }
    }

    private func makeModel(clock: Clock = Clock()) throws -> (AppModel, InMemoryClipboard, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let clipboard = InMemoryClipboard()
        let defaults = TestDefaults.make("keyletui-tests")
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults),
            clipboard: clipboard, now: { clock.now }, monotonic: { clock.instant },
            syncSettings: SyncSettings(defaults: defaults))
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
        #expect(model.isRecentlyAuthenticated)
        let fresh = try #require(await model.beginRecoveryRotation(password: nil))   // post-recovery: no password
        #expect(fresh != kit)
        #expect(await model.commitRecoveryRotation())
        await model.completeRecovery()
        #expect(model.phase == .unlocked)
    }

    @Test func recentAuthenticationLastsTwoMinutes() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        #expect(!model.isRecentlyAuthenticated)
        await model.createVault(password: password)
        model.lock()
        #expect(!model.isRecentlyAuthenticated)

        await model.unlock(password: password)
        #expect(model.isRecentlyAuthenticated)
        clock.advance(119)
        #expect(model.isRecentlyAuthenticated)
        clock.advance(2)
        #expect(!model.isRecentlyAuthenticated)

        // A wrong password does not extend it; a right one does.
        #expect(await model.verifyPassword("nope") == false)
        #expect(model.errorMessage == "That password didn't unlock this vault.")
        #expect(!model.isRecentlyAuthenticated)
        #expect(await model.verifyPassword(password))
        #expect(model.isRecentlyAuthenticated)

        model.lock()
        #expect(!model.isRecentlyAuthenticated)
    }

    @Test func rotationFlowAsksForThePasswordThenCommitsOnConfirm() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let old = try #require(await model.beginVault(password: password))
        await model.completeOnboarding()
        clock.advance(300)   // no longer recently authenticated

        let flow = RecoveryKitRotation(model: model, replacing: true)
        #expect(flow.stage == .password)
        await flow.submitPassword("nope")
        #expect(flow.stage == .password)
        await flow.submitPassword(password)
        #expect(flow.stage == .warning)
        await flow.confirmWarning()
        guard case .kit(let new) = flow.stage else { Issue.record("expected a kit"); return }
        #expect(new != old)
        await flow.confirmSaved()
        #expect(flow.stage == .done)
        #expect(flow.successMessage == "Your new Recovery Kit is ready. The old one no longer works.")

        model.lock()
        #expect(await model.recover(kit: old, newPassword: "a different long passphrase") == .wrongRecoveryKey)
        #expect(await model.recover(kit: new, newPassword: "a different long passphrase") == nil)
    }

    @Test func postRecoveryOfferNeedsNoPassword() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let kit = try #require(await model.beginVault(password: password))
        await model.completeOnboarding()
        model.lock()
        #expect(await model.recover(kit: kit, newPassword: "a different long passphrase") == nil)
        let flow = RecoveryKitRotation(model: model, replacing: true, requirePassword: false, warn: false)
        #expect(flow.stage == .working)
        await flow.start()
        guard case .kit = flow.stage else { Issue.record("expected a kit"); return }
    }

    @Test func cancellingTheFlowKeepsTheOldKit() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let old = try #require(await model.beginVault(password: password))
        await model.completeOnboarding()

        // A Kit rotation always asks for the password, even when recently authenticated.
        let flow = RecoveryKitRotation(model: model, replacing: true)
        #expect(flow.stage == .password)
        await flow.submitPassword(password)
        #expect(flow.stage == .warning)
        await flow.confirmWarning()
        guard case .kit = flow.stage else { Issue.record("expected a kit"); return }
        await flow.cancel()

        // Nothing is pending any more, and the old kit still works after a lock.
        #expect(await model.commitRecoveryRotation() == false)
        model.lock()
        #expect(await model.recover(kit: old, newPassword: "a different long passphrase") == nil)
    }

    @Test func lockingMidFlowKeepsTheOldKit() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        let old = try #require(await model.beginVault(password: password))
        await model.completeOnboarding()

        let flow = RecoveryKitRotation(model: model, replacing: true)
        await flow.submitPassword(password)
        await flow.confirmWarning()
        model.lock()
        await flow.confirmSaved()   // the vault is locked: nothing is stored
        #expect(flow.stage != .done)
        #expect(flow.commitError != nil)
        await flow.cancel()
        #expect(await model.recover(kit: old, newPassword: "a different long passphrase") == nil)
    }

    @Test func setUpFlowSkipsTheWarning() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        _ = await model.beginVault(password: password)
        await model.completeOnboarding()
        let flow = RecoveryKitRotation(model: model, replacing: false)
        #expect(flow.stage == .password)
        await flow.submitPassword(password)   // no warning: goes straight to making the kit
        guard case .kit = flow.stage else { Issue.record("expected a kit"); return }
        await flow.confirmSaved()
        #expect(flow.stage == .done)
        #expect(flow.successMessage == "Your Recovery Kit is ready.")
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

    @Test func passwordChecksBackOffLikeUnlockAndSurviveALock() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)

        // The Recovery Kit flow's password check: four free misses, then the wait starts.
        for _ in 0..<4 {
            #expect(await model.verifyPassword("nope") == false)
            #expect(model.remainingLockout() == 0)
            #expect(model.lockedOutUntil == nil)
        }
        #expect(await model.verifyPassword("nope") == false)
        #expect(model.remainingLockout() == 5)
        #expect(model.lockedOutUntil == clock.now.addingTimeInterval(5))

        // Refused during the wait, even with the right password, and the refusal doesn't extend it.
        #expect(await model.verifyPassword(password) == false)
        #expect(model.remainingLockout() == 5)

        // Locking (closing the window, auto-lock) does not clear it: unlock is refused too.
        model.lock()
        await model.unlock(password: password)
        #expect(model.phase == .locked)
        #expect(model.remainingLockout() == 5)

        // The wait doubles with each further failure.
        clock.advance(5.1)
        await model.unlock(password: "nope")
        #expect(model.remainingLockout() == 10)

        clock.advance(10.1)
        await model.unlock(password: password)
        #expect(model.phase == .unlocked)
        #expect(model.lockedOutUntil == nil)
        #expect(model.remainingLockout() == 0)
    }

    @Test func lockoutStateCountsDownAndEnds() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        #expect(LockoutState.at(t0, until: nil) == .none)
        #expect(LockoutState.at(t0, until: t0.addingTimeInterval(5)) == .waiting(seconds: 5))
        #expect(LockoutState.at(t0.addingTimeInterval(0.2), until: t0.addingTimeInterval(5)) == .waiting(seconds: 5))
        #expect(LockoutState.at(t0.addingTimeInterval(4.1), until: t0.addingTimeInterval(5)) == .waiting(seconds: 1))
        #expect(LockoutState.at(t0.addingTimeInterval(5), until: t0.addingTimeInterval(5)) == .expired)
        #expect(LockoutState.at(t0, until: t0.addingTimeInterval(5)).isWaiting)
        #expect(!LockoutState.expired.isWaiting)
        #expect(AppModel.lockoutMessage(seconds: 1) == "Too many tries. Try again in 1 second.")
        #expect(AppModel.lockoutMessage(seconds: 40) == "Too many tries. Try again in 40 seconds.")
    }

    @Test func mismatchIsOnlyReportedOnceTheConfirmationIsAsLongAsThePassword() {
        let pw = "correct horse battery staple"
        #expect(!MasterPasswordCheck(password: pw, confirmation: "").showsMismatch)
        #expect(!MasterPasswordCheck(password: pw, confirmation: "c").showsMismatch)
        #expect(!MasterPasswordCheck(password: pw, confirmation: String(pw.dropLast())).showsMismatch)
        #expect(MasterPasswordCheck(password: pw, confirmation: String(pw.dropLast()) + "x").showsMismatch)
        #expect(MasterPasswordCheck(password: pw, confirmation: pw + "x").showsMismatch)
        #expect(!MasterPasswordCheck(password: pw, confirmation: pw).showsMismatch)
    }

    @Test func secretCharactersAreClassedByWeightAndUnderlineNotColourAlone() {
        #expect(SecretCharacterClass("7") == .digit)
        #expect(SecretCharacterClass("a") == .other)
        #expect(SecretCharacterClass("Q") == .other)
        #expect(SecretCharacterClass("!") == .symbol)
        #expect(SecretCharacterClass("-") == .symbol)
        #expect(SecretCharacterClass("é") == .other)

        let text = secretAttributed("aB3!")
        #expect(String(text.characters) == "aB3!")
        let runs = Array(text.runs)
        // "aB" plain, "3" bold, "!" underlined.
        let plain = text[runs[0].range]
        #expect(String(plain.characters) == "aB")
        #expect(runs[0].underlineStyle == nil && runs[0].inlinePresentationIntent == nil)
        #expect(runs[1].inlinePresentationIntent == .stronglyEmphasized)
        #expect(runs[1].underlineStyle == nil)
        #expect(runs[2].underlineStyle == Text.LineStyle(pattern: .solid, color: KeyletTokens.Colors.warn))
        #expect(runs[2].inlinePresentationIntent == nil)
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

    @Test func emptyTrashDeletesOnlyTrashedLogins() async throws {
        let (model, _, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        let a = try #require(await model.save(sample("Alpha"), id: nil))
        let b = try #require(await model.save(sample("Bravo"), id: nil))
        let c = try #require(await model.save(sample("Charlie"), id: nil))
        await model.trash(id: a)
        await model.trash(id: b)
        #expect(model.trashedItems.count == 2)

        // Deleting logins for good needs the master password (ADR 0010 R2); a wrong one deletes nothing.
        #expect(await model.emptyTrash(password: nil) == false)
        #expect(await model.emptyTrash(password: "not the password") == false)
        #expect(model.trashedItems.count == 2)
        #expect(await model.emptyTrash(password: password))
        #expect(model.trashedItems.isEmpty)
        #expect(model.items.map(\.id) == [c])
        #expect(await model.login(id: a) == nil)
        #expect(await model.login(id: b) == nil)
        #expect(await model.login(id: c) != nil)
    }

    @Test func autoLockAfterIdle() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = .whileUsing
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

    // MARK: Stay unlocked (#9, ADR 0005 amendment)

    @Test func stayUnlockedDefaultsToWithMac() {
        #expect(KeyletSettings(defaults: TestDefaults.make("keyletui-stay")).stayUnlocked == .withMac)
        #expect(!StayUnlocked.withMac.locksOnSystemLock)
        #expect(!StayUnlocked.withMac.shouldLock(idleFor: 86_400, unlockedFor: 86_400, idleLimit: 60))
        #expect(StayUnlocked.whileUsing.locksOnSystemLock)
        #expect(StayUnlocked.allCases.filter(\.locksOnSystemLock) == [.whileUsing])
        #expect(StayUnlocked.allCases.compactMap(\.sessionLimit) == [3600, 14400, 28800])
    }

    @Test func whileUsingLocksOnSystemLockAndIdle() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = .whileUsing
        model.systemDidLock()
        #expect(model.phase == .locked)
    }

    /// "Unlock with the Mac" (owner, 2026-12-19): screen lock, sleep and idle leave the vault unlocked.
    @Test func withMacSurvivesScreenLockAndIdle() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = .withMac
        model.settings.autoLockMinutes = 1
        clock.now.addTimeInterval(24 * 60 * 60)
        model.systemDidLock()
        #expect(!model.lockIfIdle())
        #expect(model.phase == .unlocked)
    }

    @Test(arguments: [StayUnlocked.oneHour, .fourHours, .eightHours])
    func longerChoicesSurviveScreenLockAndIdleUntilTheirTime(_ policy: StayUnlocked) async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = policy
        model.settings.autoLockMinutes = 1
        let limit = try #require(policy.sessionLimit)
        // Idle far beyond the Auto-lock time, screen locks, Mac sleeps: still unlocked, no prompt needed.
        clock.now.addTimeInterval(limit / 2)
        model.systemDidLock()
        #expect(!model.lockIfIdle())
        #expect(model.phase == .unlocked)
        // Opening the Pocket or window is not an unlock event: activity does not change the session.
        model.noteActivity()
        clock.now.addTimeInterval(limit / 2 - 1)
        #expect(!model.lockIfIdle())
        clock.now.addTimeInterval(1)
        #expect(model.lockIfIdle())
        #expect(model.phase == .locked)
    }

    @Test func aWakeAfterTheLimitLocksEvenThoughTimersWereAsleep() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = .oneHour
        clock.now.addTimeInterval(3600 + 5)
        model.systemDidLock()  // the screen lock after the Mac slept past the limit
        #expect(model.phase == .locked)
    }

    @Test func switchingBackToWhileUsingAppliesIdleAgain() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        model.settings.stayUnlocked = .eightHours
        model.settings.autoLockMinutes = 5
        clock.now.addTimeInterval(10 * 60)
        #expect(!model.lockIfIdle())
        model.settings.stayUnlocked = .whileUsing
        #expect(model.lockIfIdle())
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

    @Test func theCoreThrottleFeedsTheUIBackoff() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        for _ in 0..<5 {
            #expect(await model.verifyPassword("wrong wrong wrong wrong") == false)
            clock.advance(model.remainingLockout() + 1)
        }
        #expect(model.remainingLockout() == 0)
        // The core still refuses for about a second of real time, even with the right password.
        #expect(await model.verifyPassword(password) == false)
        #expect(model.remainingLockout() > 0)
        #expect(model.errorMessage?.contains("Too many") == true)
    }

    @Test func aWrongPasswordThroughRecoveryRotationCountsAsAFailure() async throws {
        let clock = Clock()
        let (model, _, dir) = try makeModel(clock: clock)
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.start()
        await model.createVault(password: password)
        for i in 0..<5 {
            #expect(model.remainingLockout() == 0 || i == 4)
            _ = await model.beginRecoveryRotation(password: "wrong wrong wrong wrong")
        }
        #expect(model.remainingLockout() > 0)
    }

    private func makeKeyedModel(url: URL, keys: InMemoryDeviceKeyStore) throws -> AppModel {
        let service = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained, deviceKeys: keys)
        let defaults = TestDefaults.make("keyletui-tests")
        return AppModel(service: service, settings: KeyletSettings(defaults: defaults),
                        clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
    }

    @Test func aNormalVaultCanBeEditedAndLockResetsTheFlag() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeKeyedModel(url: dir.appending(path: "v.keyletdb"), keys: InMemoryDeviceKeyStore())
        #expect(model.canEdit)
        await model.start()
        await model.createVault(password: password)
        #expect(model.phase == .unlocked && model.canEdit)
        model.lock()
        #expect(model.canEdit)
    }

    @Test func missingDeviceKeysOpenTheVaultReadOnly() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "v.keyletdb")
        let keys = InMemoryDeviceKeyStore()
        let first = try makeKeyedModel(url: url, keys: keys)
        await first.start()
        await first.createVault(password: password)
        #expect(first.canEdit)
        first.lock()
        try await Task.sleep(for: .milliseconds(200))
        keys.removeAll()

        let second = try makeKeyedModel(url: url, keys: keys)
        await second.start()
        await second.unlock(password: password)
        #expect(second.phase == .unlocked)
        #expect(!second.canEdit)
        second.lock()
        #expect(second.canEdit)
    }
}

@Suite struct UnlockBackoffThrottleTests {
    private let t0 = Date(timeIntervalSince1970: 1_000)

    @Test func throttleExtendsButNeverShortens() {
        var b = UnlockBackoff()
        b.recordThrottle(retryAfter: 4, at: t0)
        #expect(b.remaining(at: t0) == 4)
        b.recordThrottle(retryAfter: 1, at: t0)
        #expect(b.remaining(at: t0) == 4)
        b.recordThrottle(retryAfter: 9, at: t0)
        #expect(b.remaining(at: t0) == 9)
    }

    @Test func throttleKeepsTheFailureCount() {
        var b = UnlockBackoff()
        b.recordFailure(at: t0)
        b.recordFailure(at: t0)
        b.recordThrottle(retryAfter: 3, at: t0)
        #expect(b.failures == 2)
    }
}
