package app.keylet

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.KeyletException
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultMessages
import app.keylet.policy.isLogin
import app.keylet.platform.SecretClipboard
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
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
}
