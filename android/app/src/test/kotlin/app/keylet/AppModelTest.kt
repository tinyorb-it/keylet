package app.keylet

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.KeyletException
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.DeviceState
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultMessages
import app.keylet.pairing.PairingPhase
import app.keylet.pairing.PairingState
import app.keylet.pairing.SponsorModel
import app.keylet.pairing.SponsorStep
import app.keylet.platform.AutoLock
import app.keylet.policy.isLogin
import app.keylet.platform.SecretClipboard
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppModelTest {
    private class Clip : SecretClipboard {
        val copies = mutableListOf<Pair<String, Int>>()
        override fun copy(text: String, clearAfterSeconds: Int) { copies += text to clearAfterSeconds }
    }

    private class Env(val vault: FakeVault, scope: TestScope, store: InMemoryBackoffStore = InMemoryBackoffStore()) {
        var now = 1_000_000L
        val clip = Clip()
        val settings = KeyletSettings(InMemoryPrefStore())
        val backoff = UnlockBackoff(store)
        val model = AppModel(vault, settings, clip, backoff, scope, nowMs = { now }, monotonicMs = { now })
    }

    private fun TestScope.env(vault: FakeVault = FakeVault(), store: InMemoryBackoffStore = InMemoryBackoffStore()) =
        Env(vault, TestScope(StandardTestDispatcher(testScheduler)), store)

    private val input = LoginInput("Mail", "me", "pw1", listOf("https://m.example.com"), "", null, false)

    @Test fun startFindsTheVault() = runTest {
        val e = env(FakeVault(exists = false))
        assertEquals(AppModel.Phase.Loading, e.model.phase.value)
        e.model.start()
        assertEquals(AppModel.Phase.NoVault, e.model.phase.value)
        assertEquals(AppModel.Phase.Locked, env().also { it.model.start() }.model.phase.value)
    }

    @Test fun createShowsTheKitOnceThenUnlocks() = runTest {
        val e = env(FakeVault(exists = false))
        e.model.start()
        assertTrue(e.model.createVault("pw"))
        val p = e.model.phase.value as AppModel.Phase.Onboarding
        assertEquals("KIT", p.kit)
        assertFalse(p.toString().contains("KIT"))
        assertTrue(e.model.isRecentlyAuthenticated())
        e.model.completeOnboarding()
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
    }

    @Test fun lockingDuringOnboardingEndsTheSession() = runTest {
        val e = env(FakeVault(exists = false))
        e.model.start(); e.model.createVault("pw")
        e.model.lock()
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        e.model.completeOnboarding()  // nothing held any more
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
    }

    @Test fun correctPasswordUnlocksAndStartsRecentAuth() = runTest {
        val e = env(); e.model.start()
        e.model.unlock("pw")
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertTrue(e.model.isRecentlyAuthenticated())
        assertNull(e.model.errorMessage.value)
    }

    @Test fun aLockDuringAPasswordCheckStartsNoRecentAuth() = runTest {
        val calls = listOf<suspend (AppModel) -> Unit>(
            { assertTrue(it.verifyPassword("pw")) },
            { assertTrue(it.deleteForever("id1", "pw")) },
            { assertNotNull(it.changePassword("pw", "new password")) },
        )
        for (call in calls) {
            val e = env()
            e.model.start(); e.model.unlock("pw")
            e.vault.passwordGate = CompletableDeferred()
            val running = launch { call(e.model) }
            runCurrent()
            e.model.lock()
            e.vault.passwordGate!!.complete(Unit)
            running.join()
            assertFalse(e.model.isRecentlyAuthenticated())
        }
    }

    @Test fun wrongPasswordSetsMessageAndFifthFailureLocksOut() = runTest {
        val e = env(); e.model.start()
        repeat(4) {
            e.model.unlock("bad")
            assertEquals("That password didn't unlock this vault.", e.model.errorMessage.value)
            assertNull(e.model.lockedOutUntil.value)
        }
        e.model.unlock("bad")
        assertEquals(e.now + 5_000, e.model.lockedOutUntil.value)
        assertEquals(5, e.vault.unlockAttempts)
        // refused while locked out, without touching the vault
        e.model.unlock("pw")
        assertEquals(5, e.vault.unlockAttempts)
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        e.now += 5_000
        e.model.unlock("pw")
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertNull(e.model.lockedOutUntil.value)
    }

    @Test fun successResetsTheFailureCount() = runTest {
        val e = env(); e.model.start()
        repeat(3) { e.model.unlock("bad") }
        e.model.unlock("pw")
        e.model.lock(); runCurrent()
        repeat(4) { e.model.unlock("bad") }
        assertNull(e.model.lockedOutUntil.value)   // 4 free again
    }

    @Test fun coreThrottleExtendsTheBackoff() = runTest {
        val e = env(); e.model.start()
        e.vault.throttleMs = 30_000
        e.model.unlock("pw")
        assertEquals(e.now + 30_000, e.model.lockedOutUntil.value)
        assertEquals("Too many wrong passwords. Try again in 30 seconds.", e.model.errorMessage.value)
        assertEquals(0, e.backoff.failures)
        assertEquals(30_000L, e.model.remainingLockoutMs())
    }

    @Test fun backoffSurvivesARestart() = runTest {
        val store = InMemoryBackoffStore()
        val first = env(store = store); first.model.start()
        repeat(5) { first.model.unlock("bad") }
        val second = env(store = store)
        second.now = first.now
        second.model.start()
        second.model.unlock("pw")
        assertEquals(AppModel.Phase.Locked, second.model.phase.value)
        assertEquals(0, second.vault.unlockAttempts)
    }

    @Test fun secretUnlockSkipsRecentAuthAndZeroesTheSecret() = runTest {
        val e = env(); e.model.start()
        val secret = byteArrayOf(9, 9, 9)
        assertEquals(AppModel.SecretUnlock.Ok, e.model.unlockWithSecret(secret))
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertFalse(e.model.isRecentlyAuthenticated())
        assertTrue(secret.all { it == 0.toByte() })
    }

    @Test fun staleSecretFallsBackWithoutBackoff() = runTest {
        val e = env(); e.model.start()
        e.vault.secretOk = false
        val secret = byteArrayOf(9)
        assertEquals(AppModel.SecretUnlock.Stale, e.model.unlockWithSecret(secret))
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        assertEquals(0, e.backoff.failures)
        assertTrue(secret.all { it == 0.toByte() })
        e.vault.secretError = KeyletException.PasswordRequired()
        assertEquals(AppModel.SecretUnlock.Stale, e.model.unlockWithSecret(byteArrayOf(1)))
    }

    @Test fun recoverHoldsTheSessionUntilCompleted() = runTest {
        val e = env(); e.model.start()
        assertFalse(e.model.recover("BADKIT", "new"))
        assertEquals("That Recovery Kit doesn't match this vault.", e.model.errorMessage.value)
        assertTrue(e.model.recover("GOODKIT", "new"))
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        assertTrue(e.model.isRecentlyAuthenticated())
        e.model.completeRecovery()
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
    }

    @Test fun recentAuthExpiresAfter120Seconds() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        e.now += 119_000
        assertTrue(e.model.isRecentlyAuthenticated())
        e.now += 1_000
        assertFalse(e.model.isRecentlyAuthenticated())
        assertTrue(e.model.verifyPassword("pw"))
        assertTrue(e.model.isRecentlyAuthenticated())
    }

    @Test fun verifyPasswordFailureCountsAndMessages() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        repeat(5) { assertFalse(e.model.verifyPassword("bad")) }
        assertEquals("That password didn't unlock this vault.", e.model.errorMessage.value)
        assertEquals(e.now + 5_000, e.model.lockedOutUntil.value)
        assertFalse(e.model.verifyPassword("pw"))   // refused while locked out
    }

    @Test fun changePasswordStartsRecentAuth() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        e.now += 200_000
        assertNull(e.model.changePassword("bad", "new"))
        assertFalse(e.model.isRecentlyAuthenticated())
        assertEquals(1, e.backoff.failures)
        assertTrue(e.model.changePassword("pw", "new") != null)
        assertTrue(e.model.isRecentlyAuthenticated())
        assertEquals(0, e.backoff.failures)
    }

    @Test fun lockClearsEverything() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        e.model.save(input, null)
        assertEquals(1, e.model.items.value.size)
        val session = e.model.sessionId.value
        e.model.lock(); runCurrent()
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        assertTrue(e.model.items.value.isEmpty())
        assertFalse(e.model.isRecentlyAuthenticated())
        assertTrue(e.model.sessionId.value != session)
        assertEquals(1, e.vault.lockCalls)
        assertEquals(SyncStatus.Off, e.model.syncStatus.value)
    }

    @Test fun itemsAreOrderedAndTrashSplit() = runTest {
        val e = env(); e.model.start()
        e.vault.items += listOf(
            e.vault.summary("1", "banana"), e.vault.summary("2", "Apple"),
            e.vault.summary("3", "zed", fav = true), e.vault.summary("4", "old", trashed = true),
        )
        e.model.unlock("pw")
        assertEquals(listOf("zed", "Apple", "banana"), e.model.items.value.map { it.title })
        assertEquals(listOf("old"), e.model.trashedItems.value.map { it.title })
        e.model.trash("1")
        assertEquals(listOf("zed", "Apple"), e.model.items.value.map { it.title })
        e.model.restore("1")
        assertEquals(3, e.model.items.value.size)
        assertTrue(e.model.deleteForever("4", "pw"))
        assertTrue(e.model.trashedItems.value.isEmpty())
        assertEquals(listOf("Apple"), e.model.search("  appl ").map { it.title })
        assertTrue(e.model.search("   ").isEmpty())
    }

    @Test fun deleteForeverWrongThenRightPassword() = runTest {
        val e = env(); e.model.start()
        e.vault.items += e.vault.summary("1", "old", trashed = true)
        e.model.unlock("pw")
        assertFalse(e.model.deleteForever("1", ""))
        assertEquals(0, e.vault.deleteCalls)
        assertFalse(e.model.deleteForever("1", "bad"))
        assertEquals(VaultMessages.WRONG_PASSWORD, e.model.errorMessage.value)
        assertEquals(1, e.backoff.failures)
        assertEquals(1, e.model.trashedItems.value.size)
        assertFalse(e.model.isWorking.value)
        e.now += 60_000
        assertTrue(e.model.deleteForever("1", "pw"))
        assertNull(e.model.errorMessage.value)
        assertEquals(0, e.backoff.failures)
        assertTrue(e.model.trashedItems.value.isEmpty())
    }

    @Test fun deleteForeverRespectsTheLockoutBeforeAskingTheCore() = runTest {
        val e = env(); e.model.start()
        e.vault.items += e.vault.summary("1", "old", trashed = true)
        e.model.unlock("pw")
        e.backoff.recordThrottle(30_000, e.now)
        assertFalse(e.model.deleteForever("1", "pw"))
        assertEquals(0, e.vault.deleteCalls)
        e.now += 30_000
        e.vault.throttleMs = 5_000
        assertFalse(e.model.deleteForever("1", "pw"))
        assertTrue(e.model.remainingLockoutMs() > 0)
        assertEquals(1, e.model.trashedItems.value.size)
    }

    @Test fun nonLoginItemsAreListedAndCanBeTrashedAndRestored() = runTest {
        val e = env(); e.model.start()
        e.vault.items += e.vault.summary("1", "Visa", kind = ItemKind.CARD)
        e.model.unlock("pw")
        assertEquals(listOf("Visa"), e.model.items.value.map { it.title })
        assertFalse(e.model.items.value.single().isLogin)
        e.model.trash("1")
        assertEquals(listOf("Visa"), e.model.trashedItems.value.map { it.title })
        e.model.restore("1")
        assertEquals(1, e.model.items.value.size)
    }

    @Test fun readOnlyErrorClearsCanEdit() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        e.vault.editable = false
        assertNull(e.model.save(input, "x"))
        assertFalse(e.model.canEdit.value)
        assertTrue(e.model.errorMessage.value!!.startsWith("This device can't make changes"))
    }

    @Test fun copyWritesToTheClipboardAndFlashesFor1600ms() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        val id = e.model.save(input, null)!!
        e.model.copy(CopyKind.Password, id)
        assertEquals("pw1" to 90, e.clip.copies.single())
        assertEquals(id, e.settings.lastUsedItemId)
        assertEquals(id, e.model.lastCopy.value?.itemId)
        advanceTimeBy(1_599); runCurrent()
        assertTrue(e.model.lastCopy.value != null)
        advanceTimeBy(2); runCurrent()
        assertNull(e.model.lastCopy.value)
        e.settings.clipboardClearSeconds = 30
        e.model.copy(CopyKind.Username, id)
        assertEquals("me" to 30, e.clip.copies.last())
        e.model.copy(CopyKind.Code, id)
        assertEquals("123456", e.clip.copies.last().first)
    }

    @Test fun idleLockHonoursTheSetting() = runTest {
        val e = env(); e.model.start(); e.model.unlock("pw")
        e.now += 14 * 60_000
        assertFalse(e.model.lockIfIdle())
        e.model.noteActivity()
        e.now += 14 * 60_000
        assertFalse(e.model.lockIfIdle())
        e.now += 60_000
        assertTrue(e.model.lockIfIdle())
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
    }

    @Test fun syncServerSettingFollowsThePolicy() = runTest {
        val e = env()
        assertFalse(e.model.setSyncServer("http://example.com"))
        assertTrue(e.model.setSyncServer("https://sync.example.com"))
        assertEquals("https://sync.example.com", e.model.syncServer.value)
        assertEquals(SyncStatus.Off, e.model.syncStatus.value)
    }

    // region Devices

    private val pictures = listOf("cat", "dog", "owl", "fox")

    /** Unlocked, on virtual time; work runs as soon as it is started, so the order of calls shows. */
    private class Devices(val test: TestScope) {
        val vault = FakeVault().apply { deviceList += device("laptop") }
        val settings = KeyletSettings(InMemoryPrefStore())
        val backoff = UnlockBackoff(InMemoryBackoffStore())
        val scope = TestScope(UnconfinedTestDispatcher(test.testScheduler)).backgroundScope
        val model = AppModel(
            vault, settings, object : SecretClipboard { override fun copy(text: String, clearAfterSeconds: Int) {} },
            backoff, test.backgroundScope, nowMs = { test.testScheduler.currentTime },
            monotonicMs = { test.testScheduler.currentTime },
        )
        val sponsor get() = model.sponsorModel!!
    }

    private suspend fun TestScope.devices(): Devices = Devices(this).also {
        it.model.start(); it.model.unlock("pw"); it.model.refreshDevices()
    }

    private fun TestScope.tick(ms: Long = SponsorModel.POLL_MS) { advanceTimeBy(ms); runCurrent() }

    private fun TestScope.showCode(d: Devices): SponsorModel {
        val sponsor = d.sponsor
        sponsor.start(); tick()
        assertTrue(sponsor.step.value is SponsorStep.Code)
        return sponsor
    }

    private fun TestScope.showPictures(d: Devices): SponsorStep.Confirm {
        val sponsor = showCode(d)
        d.vault.sponsorSession.current = PairingState(PairingPhase.CONFIRM, pictures)
        tick()
        return sponsor.step.value as SponsorStep.Confirm
    }

    private fun Devices.state(id: String) = model.devices.value.single { it.id == id }.state

    @Test fun removingADeviceMarksItAndForgetsIt() = runTest {
        val d = devices()
        d.vault.admittedIds = setOf("phone")
        d.vault.sponsorSession.deliverSetsDone = false
        val shown = showPictures(d)
        d.sponsor.submit(shown, "pw"); runCurrent()
        assertEquals(setOf("phone"), d.model.unfinishedDevices.value)
        assertEquals(DeviceState.ACTIVE, d.state("phone"))

        assertEquals(AppModel.Removal.Removed, d.model.removeDevice("phone", "pw", lost = true))
        assertEquals(true, d.vault.removedLost)
        assertEquals(DeviceState.LOST, d.state("phone"))
        assertTrue(d.model.unfinishedDevices.value.isEmpty())
        assertNull(d.model.errorMessage.value)
        assertFalse(d.model.isWorking.value)
    }

    @Test fun aRemovalThatBrokeOffSaysSoUntilOneSucceeds() = runTest {
        val d = devices()
        d.vault.removeError = KeyletException.Io("disk full")
        d.vault.removedBeforeError = true
        assertEquals(AppModel.Removal.Unfinished, d.model.removeDevice("laptop", "pw", false))
        assertEquals(DeviceState.REMOVED, d.state("laptop"))
        assertEquals(setOf("laptop"), d.model.unfinishedRemovals.value)

        // It was never saved: after a lock the device is back, still marked, and can be removed again.
        d.vault.deviceList.replaceAll { it.copy(state = DeviceState.ACTIVE) }
        d.vault.removeError = null
        d.model.lock(); d.model.unlock("pw"); d.model.refreshDevices()
        assertEquals(DeviceState.ACTIVE, d.state("laptop"))
        assertEquals(setOf("laptop"), d.model.unfinishedRemovals.value)
        assertEquals(AppModel.Removal.Removed, d.model.removeDevice("laptop", "pw", false))
        assertTrue(d.model.unfinishedRemovals.value.isEmpty())
    }

    @Test fun aRemovalThatBreaksOffDuringALockIsSaidAfterTheUnlock() = runTest {
        for (error in listOf(KeyletException.Io("disk full"), KeyletException.WrongPassword())) {
            val d = devices()
            val gate = CompletableDeferred<Unit>()
            d.vault.removeGate = gate
            d.vault.removeError = error
            val removal = async { d.model.removeDevice("laptop", "pw", true) }
            runCurrent()
            d.model.lock(); runCurrent()
            gate.complete(Unit)
            assertEquals(AppModel.Removal.Failed, removal.await())
            assertNull(d.model.errorMessage.value)  // nothing on the lock screen
            // A refusal changed nothing, so there is nothing to say.
            val expected = if (error is KeyletException.Io) setOf("laptop") else emptySet()
            assertEquals(expected, d.model.unfinishedRemovals.value)
            d.model.unlock("pw")
            assertEquals(expected, d.model.unfinishedRemovals.value)
        }
    }

    @Test fun aLockWhileLookingAtABrokenOffRemovalKeepsTheMark() = runTest {
        val d = devices()
        val gate = CompletableDeferred<Unit>()
        d.vault.removeError = KeyletException.Io("disk full")
        d.vault.removedBeforeError = true
        d.vault.devicesGate = gate
        val removal = async { d.model.removeDevice("laptop", "pw", true) }
        runCurrent()
        d.model.lock(); runCurrent()
        gate.complete(Unit)
        assertEquals(AppModel.Removal.Failed, removal.await())
        assertNull(d.model.errorMessage.value)
        assertEquals(setOf("laptop"), d.model.unfinishedRemovals.value)
    }

    @Test fun aBrokenOffRemovalIsMarkedWhenTheListCantBeRead() = runTest {
        val d = devices()
        d.vault.removeError = KeyletException.Io("disk full")
        d.vault.removedBeforeError = true
        d.vault.devicesError = KeyletException.Io("disk full")
        assertEquals(AppModel.Removal.Unfinished, d.model.removeDevice("laptop", "pw", true))
        assertEquals(setOf("laptop"), d.model.unfinishedRemovals.value)
    }

    @Test fun aRefusedRemovalIsNotMarkedWhenTheListCantBeRead() = runTest {
        val d = devices()
        d.vault.devicesError = KeyletException.Io("disk full")
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "bad", true))
        assertEquals(emptySet<String>(), d.model.unfinishedRemovals.value)
        assertEquals(VaultMessages.WRONG_PASSWORD, d.model.errorMessage.value)
    }

    @Test fun aRemovalThatFailedKeepsTheDeviceAndSaysWhy() = runTest {
        val d = devices()
        val error = KeyletException.Io("disk full")
        d.vault.removeError = error
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "pw", false))
        assertEquals(DeviceState.ACTIVE, d.state("laptop"))
        assertEquals(VaultMessages.forError(error), d.model.errorMessage.value)
        assertFalse(d.model.isWorking.value)
    }

    @Test fun aWrongPasswordOnRemovalCountsOnce() = runTest {
        val d = devices()
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "bad", false))
        assertEquals(1, d.backoff.failures)
        assertEquals(VaultMessages.WRONG_PASSWORD, d.model.errorMessage.value)
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "", false))
        assertEquals(1, d.vault.removeCalls)
    }

    @Test fun aWrongPasswordWhileAddingCountsOnce() = runTest {
        val d = devices()
        val shown = showPictures(d)
        d.sponsor.submit(shown, "bad"); runCurrent()
        assertEquals(1, d.backoff.failures)
        tick(5_000)
        assertEquals(1, d.backoff.failures)
    }

    @Test fun aCoreThrottleOnlyExtendsTheWait() = runTest {
        val d = devices()
        d.vault.throttleMs = 30_000
        val now = testScheduler.currentTime
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "pw", false))
        assertEquals(now + 30_000, d.model.lockedOutUntil.value)
        assertEquals(0, d.backoff.failures)
        tick(30_000)

        // A longer wait that is already running is not cut down by a shorter one.
        d.vault.removeGate = CompletableDeferred()
        d.vault.throttleMs = 1_000
        val pending = async { d.model.removeDevice("laptop", "pw", false) }
        runCurrent()
        d.backoff.recordThrottle(600_000, testScheduler.currentTime)
        val long = d.backoff.lockedUntilMs
        d.vault.removeGate!!.complete(Unit); runCurrent()
        assertEquals(AppModel.Removal.Failed, pending.await())
        assertEquals(long, d.model.lockedOutUntil.value)
        assertEquals(0, d.backoff.failures)
    }

    @Test fun aLockoutBlocksARemovalBeforeTheCoreIsAsked() = runTest {
        val d = devices()
        repeat(5) { d.model.removeDevice("laptop", "bad", false) }
        assertTrue(d.model.remainingLockoutMs() > 0)
        assertEquals(AppModel.Removal.Failed, d.model.removeDevice("laptop", "pw", false))
        assertEquals(5, d.vault.removeCalls)
        assertEquals(DeviceState.ACTIVE, d.state("laptop"))
    }

    @Test fun afterALockARemovalLeavesNoTextOnTheLockScreen() = runTest {
        val d = devices()
        d.vault.removeGate = CompletableDeferred()
        val pending = async { d.model.removeDevice("laptop", "bad", false) }
        runCurrent()
        d.model.lock()
        assertTrue(d.model.devices.value.isEmpty())
        d.vault.removeGate!!.complete(Unit); runCurrent()
        assertEquals(AppModel.Removal.Failed, pending.await())
        assertNull(d.model.errorMessage.value)
        assertEquals(1, d.backoff.failures)
        assertTrue(d.model.devices.value.isEmpty())
    }

    @Test fun aRemovalFinishesAlthoughTheScreenWentAway() = runTest {
        val d = devices()
        d.vault.removeGate = CompletableDeferred()
        val screen = launch { d.model.removeDevice("laptop", "bad", false) }
        runCurrent()
        screen.cancel(); runCurrent()
        d.vault.removeGate!!.complete(Unit); runCurrent()
        assertEquals(1, d.backoff.failures)
        assertFalse(d.model.isWorking.value)
    }

    @Test fun afterALockAWrongPasswordWhileAddingLeavesNoText() = runTest {
        val d = devices()
        val shown = showPictures(d)
        d.vault.admitCheckGate = CompletableDeferred()
        val sponsor = d.sponsor
        sponsor.submit(shown, "bad"); runCurrent()
        d.model.lock(); runCurrent()
        d.vault.admitCheckGate!!.complete(Unit); runCurrent()
        assertNull(d.model.errorMessage.value)
        assertEquals(1, d.backoff.failures)
        assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), sponsor.step.value)
    }

    @Test fun lockCancelsThePairingBeforeItLocksTheVault() = runTest {
        // With an eager scope the vault's lock runs inside lock(), so the order is visible.
        val vault = FakeVault()
        val scope = TestScope(UnconfinedTestDispatcher(testScheduler)).backgroundScope
        val model = AppModel(
            vault, KeyletSettings(InMemoryPrefStore()),
            object : SecretClipboard { override fun copy(text: String, clearAfterSeconds: Int) {} },
            UnlockBackoff(InMemoryBackoffStore()), scope, monotonicMs = { testScheduler.currentTime },
        )
        model.start(); model.unlock("pw")
        val sponsor = model.sponsorModel!!
        sponsor.start(); tick()
        vault.events.clear()
        model.lock()
        assertEquals(listOf("sessionCancel", "vaultLock"), vault.events)
        assertEquals(SponsorStep.Failed(SponsorModel.LEFT_MESSAGE), sponsor.step.value)
        assertNull(model.sponsorModel)
    }

    @Test fun leavingTheAppCancelsThePairingBeforeAnyLock() = runTest {
        for (minutes in listOf(1, 15)) {
            val d = devices()
            d.settings.autoLockMinutes = minutes
            val sponsor = showCode(d)
            d.vault.events.clear()
            AutoLock(d.model, d.settings, backgroundScope) { testScheduler.currentTime }.onBackground()
            runCurrent()
            assertEquals("sessionCancel", d.vault.events.first())
            assertEquals(SponsorStep.Failed(SponsorModel.LEFT_MESSAGE), sponsor.step.value)
            assertEquals(if (minutes == 1) AppModel.Phase.Locked else AppModel.Phase.Unlocked, d.model.phase.value)
        }
    }

    @Test fun theIdleLockWaitsForTheCodeButNotForever() = runTest {
        val d = devices()
        d.settings.autoLockMinutes = 1
        val sponsor = showCode(d)
        tick(3 * 60_000L)
        assertFalse(d.model.lockIfIdle())
        tick(2 * 60_000L + 1_000)  // just past five minutes: the code has expired
        assertEquals(SponsorStep.Failed(SponsorModel.EXPIRED_MESSAGE), sponsor.step.value)
        assertTrue(d.model.lockIfIdle())
        assertEquals(AppModel.Phase.Locked, d.model.phase.value)
    }

    @Test fun theIdleClockRunsNormallyOnceThePicturesShow() = runTest {
        val d = devices()
        d.settings.autoLockMinutes = 1
        val sponsor = showCode(d)
        tick(3 * 60_000L)
        d.vault.sponsorSession.current = PairingState(PairingPhase.CONFIRM, pictures)
        tick()
        tick(59_000)
        assertFalse(d.model.lockIfIdle())
        tick(1_000)
        assertTrue(d.model.lockIfIdle())
        assertEquals(SponsorStep.Failed(SponsorModel.LEFT_MESSAGE), sponsor.step.value)
    }

    @Test fun unfinishedDevicesSurviveLockAndUnlock() = runTest {
        val d = devices()
        d.vault.sponsorSession.deliverSetsDone = false
        val shown = showPictures(d)
        d.sponsor.submit(shown, "pw"); runCurrent()
        d.model.lock(); runCurrent()
        assertEquals(setOf("new-device"), d.model.unfinishedDevices.value)
        d.model.unlock("pw")
        assertEquals(setOf("new-device"), d.model.unfinishedDevices.value)
    }

    @Test fun addingADeviceRefreshesTheList() = runTest {
        val d = devices()
        val shown = showPictures(d)
        d.sponsor.submit(shown, "pw"); runCurrent()
        assertEquals(DeviceState.ACTIVE, d.state("new-device"))
    }

    // endregion
}
