package app.keylet.pairing

import app.keylet.AppModel
import app.keylet.FakePairingSession
import app.keylet.FakeVault
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultException
import app.keylet.data.VaultMessages
import app.keylet.platform.AutoLock
import app.keylet.platform.SecretClipboard
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import java.util.Locale
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class JoinModelTest {
    private class Network : JoinNetwork {
        var starts = 0
        var stops = 0
        override suspend fun hosts() = listOf("10.0.2.2")
        override fun start() { starts++ }
        override fun stop() { stops++ }
    }

    private val words = "one two three four five six"
    private val leftover = JoinStep.Failed(JoinModel.LEFTOVER_MESSAGE)
    private val pictures = listOf("a", "b", "c", "d")

    private class Env(val test: TestScope) {
        val vault = FakeVault(exists = false)
        val network = Network()
        val settings = KeyletSettings(InMemoryPrefStore())
        val scope = test.backgroundScope  // a running pairing polls until it ends
        val model = AppModel(
            vault, settings, object : SecretClipboard { override fun copy(text: String, clearAfterSeconds: Int) {} },
            UnlockBackoff(InMemoryBackoffStore()), scope, monotonicMs = { test.testScheduler.currentTime },
            joinNetwork = network,
        )
        lateinit var join: JoinModel
        val session get() = vault.pairing
        val welcome = byteArrayOf(5, 6, 7)
        val export = byteArrayOf(8, 9)
    }

    private suspend fun TestScope.env(): Env = Env(this).also { it.model.start(); it.join = it.model.joinModel!! }

    private fun TestScope.tick(ms: Long = JoinModel.POLL_MS) { advanceTimeBy(ms); runCurrent() }

    private val Env.step get() = join.step.value

    private fun TestScope.confirm(e: Env) {
        assertTrue(e.join.submit(words))
        runCurrent()
        e.session.current = PairingState(PairingPhase.CONFIRM, pictures, "macOS")
        tick()
        assertTrue(e.step is JoinStep.Confirm)
    }

    private fun TestScope.arrive(e: Env) {
        e.session.artifacts.complete(PairingArtifacts(e.welcome, e.export))
        runCurrent()
    }

    private fun TestScope.atPassword(e: Env) {
        confirm(e)
        e.join.submitPassword("bad")
        arrive(e)
        assertTrue(e.step is JoinStep.Password)
    }

    private fun assertWiped(e: Env) {
        assertArrayEquals(ByteArray(3), e.welcome)
        assertArrayEquals(ByteArray(2), e.export)
    }

    private fun assertEnded(e: Env, step: JoinStep) {
        assertEquals(step, e.step)
        assertEquals(1, e.network.starts)
        assertEquals(1, e.network.stops)
        assertTrue(e.session.cancelCalls > 0)
        assertEquals(1, e.session.closeCalls)
        assertFalse(e.vault.joinPending)
    }

    @Test fun joinsAndOpensTheVault() = runTest {
        val e = env()
        confirm(e)
        assertEquals(words, e.vault.pairingCode)
        assertEquals(listOf("10.0.2.2"), e.vault.pairingHosts)
        assertEquals(1, e.network.stops)
        val c = e.step as JoinStep.Confirm
        assertEquals(pictures, c.sas)
        assertFalse(c.toString().contains("a,"))
        assertFalse(e.join.submitPassword(""))
        assertTrue(e.join.submitPassword("pw"))
        assertFalse(e.join.submitPassword("pw"))
        assertEquals(JoinStep.Waiting, e.step)
        arrive(e)
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertNull(e.model.joinModel)
        assertTrue(e.model.isRecentlyAuthenticated())
        assertEquals(1, e.session.finishCalls)
        assertEquals(1, e.session.closeCalls)
        assertEquals(1, e.network.stops)
        assertEquals(0, e.vault.lockCalls)
        assertWiped(e)
    }

    @Test fun aWrongPasswordAsksAgainWithoutPairingAgain() = runTest {
        val e = env()
        atPassword(e)
        assertEquals(JoinStep.Password(VaultMessages.WRONG_PASSWORD), e.step)
        assertEquals(0, e.session.cancelCalls)
        assertFalse(e.join.submitPassword(""))
        assertTrue(e.join.submitPassword("still bad"))
        runCurrent()
        assertTrue(e.step is JoinStep.Password)
        assertTrue(e.join.submitPassword("pw"))
        runCurrent()
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertEquals(1, e.network.starts)
        assertEquals(3, e.vault.joinCalls)
        assertWiped(e)
    }

    @Test fun noAnswerAfterThirtySeconds() = runTest {
        val e = env()
        e.join.submit(words); runCurrent()
        tick(29_750)
        assertEquals(JoinStep.Searching, e.step)
        tick(500)
        assertEnded(e, JoinStep.Failed(JoinModel.NO_ANSWER_MESSAGE))
    }

    @Test fun noAnswerAlsoWhenTheStartHangs() = runTest {
        val e = env()
        e.vault.startGate = CompletableDeferred()
        e.join.submit(words)
        tick(30_250)
        assertEquals(JoinStep.Failed(JoinModel.NO_ANSWER_MESSAGE), e.step)
        assertEquals(1, e.network.stops)
        e.vault.startGate!!.complete(Unit)
        runCurrent()
        assertEquals(1, e.session.closeCalls)
        assertFalse(e.vault.joinPending)
    }

    @Test fun onlyFourPicturesAreAccepted() = runTest {
        for (sas in listOf(emptyList(), pictures.take(3), pictures + "e")) {
            val e = env()
            e.join.submit(words); runCurrent()
            e.session.current = PairingState(PairingPhase.CONFIRM, sas)
            tick()
            assertEnded(e, JoinStep.Failed(JoinModel.GENERIC_MESSAGE))
        }
    }

    @Test fun aFailedSessionHidesTheCoreText() = runTest {
        val searching = env()
        searching.join.submit(words); runCurrent()
        searching.session.current = PairingState(PairingPhase.FAILED, error = "technical")
        tick()
        assertEnded(searching, JoinStep.Failed(JoinModel.GENERIC_MESSAGE))

        val confirming = env()
        confirm(confirming)
        confirming.session.current = PairingState(PairingPhase.FAILED, error = "technical")
        tick()
        assertEnded(confirming, JoinStep.Failed(JoinModel.STOPPED_MESSAGE))

        val waiting = env()
        confirm(waiting)
        waiting.join.submitPassword("pw"); runCurrent()
        waiting.session.artifacts.completeExceptionally(IllegalStateException("technical"))
        runCurrent()
        assertEnded(waiting, JoinStep.Failed(JoinModel.STOPPED_MESSAGE))
    }

    @Test fun aStartThatThrowsFailsPlainly() = runTest {
        val e = env()
        e.vault.pairingError = VaultException.Storage("technical")
        e.join.submit(words); runCurrent()
        assertEquals(JoinStep.Failed(JoinModel.GENERIC_MESSAGE), e.step)
        assertEquals(1, e.network.stops)
        e.vault.pairingError = null
        assertTrue(e.join.submit(words))  // a new code from Failed
    }

    @Test fun theyDontMatch() = runTest {
        val e = env()
        confirm(e)
        e.join.theyDontMatch(); runCurrent()
        assertEnded(e, JoinStep.Failed(JoinModel.STOPPED_MESSAGE))
        assertTrue(JoinModel.STOPPED_MESSAGE.contains("remove it there under Devices"))
        e.join.restart()
        assertEquals(JoinStep.EnterCode(), e.step)
    }

    @Test fun cancelInEveryState() = runTest {
        val idle = env()
        idle.join.cancel(); runCurrent()
        assertEquals(JoinStep.Cancelled, idle.step)
        assertFalse(idle.join.submit(words))
        assertEquals(0, idle.network.stops)

        val searching = env()
        searching.join.submit(words); runCurrent()
        searching.join.cancel()
        assertTrue(searching.session.cancelCalls > 0)  // at once
        searching.join.cancel(); runCurrent()
        assertEnded(searching, JoinStep.Cancelled)
        assertEquals(1, searching.vault.cancelJoinCalls)

        val confirming = env()
        confirm(confirming)
        confirming.join.cancel(); runCurrent()
        assertEnded(confirming, leftover)
        confirming.join.cancel(); runCurrent()  // a second cancel closes
        assertEquals(JoinStep.Cancelled, confirming.step)

        val waiting = env()
        confirm(waiting)
        waiting.join.submitPassword("pw"); runCurrent()
        waiting.join.cancel(); runCurrent()
        assertEnded(waiting, leftover)
        assertEquals(0, waiting.vault.joinCalls)

        val after = env()
        atPassword(after)
        after.join.cancel(); runCurrent()
        assertEnded(after, leftover)
        assertWiped(after)
        assertFalse(after.join.submitPassword("pw"))
    }

    @Test fun cancelWhileTheStartIsInFlightClosesWhatOpens() = runTest {
        val e = env()
        e.vault.startGate = CompletableDeferred()
        e.join.submit(words); runCurrent()
        e.join.cancel(); runCurrent()
        assertEquals(1, e.network.stops)
        assertEquals(0, e.session.closeCalls)
        e.vault.startGate!!.complete(Unit); runCurrent()
        assertEquals(1, e.session.closeCalls)
        assertEquals(JoinStep.Cancelled, e.step)
    }

    @Test fun artifactsThatArriveAfterCancelAreWiped() = runTest {
        val e = env()
        confirm(e)
        e.join.submitPassword("pw"); runCurrent()
        e.session.artifacts.complete(PairingArtifacts(e.welcome, e.export))
        e.join.cancel(); runCurrent()
        assertWiped(e)
        assertEquals(0, e.vault.joinCalls)
    }

    @Test fun cancelDoesNothingWhileWriting() = runTest {
        val e = env()
        confirm(e)
        e.vault.joinGate = CompletableDeferred()
        e.join.submitPassword("pw"); arrive(e)
        assertEquals(JoinStep.Joining, e.step)
        e.join.cancel(); e.join.restart(); e.join.theyDontMatch(); runCurrent()
        assertEquals(JoinStep.Joining, e.step)
        assertEquals(0, e.session.cancelCalls)
        e.vault.joinGate!!.complete(Unit); runCurrent()
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
    }

    @Test fun backgroundEndsAPairingBeforeTheWrite() = runTest {
        val confirming = env()
        confirm(confirming)
        confirming.model.onBackground(); runCurrent()
        assertEnded(confirming, leftover)

        val waiting = env()
        confirm(waiting)
        waiting.join.submitPassword("pw"); runCurrent()
        waiting.model.onBackground(); runCurrent()
        assertEnded(waiting, leftover)

        val locked = env()
        atPassword(locked)
        locked.model.lock(); runCurrent()
        assertEnded(locked, leftover)
        assertWiped(locked)
        assertEquals(AppModel.Phase.NoVault, locked.model.phase.value)
    }

    @Test fun autoLockTellsTheModelAboutBackgroundWhateverTheSetting() = runTest {
        val e = env()
        e.settings.autoLockMinutes = 5
        confirm(e)
        AutoLock(e.model, e.settings, e.scope) { testScheduler.currentTime }.onBackground()
        runCurrent()
        assertEnded(e, leftover)
    }

    @Test fun backgroundOrLockDuringTheWriteEndsLocked() = runTest {
        for (event in listOf<(AppModel) -> Unit>({ it.onBackground() }, { it.lock() })) {
            val e = env()
            confirm(e)
            e.vault.joinGate = CompletableDeferred()
            e.join.submitPassword("pw"); arrive(e)
            event(e.model); runCurrent()
            e.vault.joinGate!!.complete(Unit); runCurrent()
            assertEquals(AppModel.Phase.Locked, e.model.phase.value)
            assertTrue(e.vault.lockCalls > 0)
            assertFalse(e.vault.unlocked)
            assertFalse(e.model.isRecentlyAuthenticated())
            assertWiped(e)
        }
    }

    @Test fun backgroundDuringAWrongPasswordCheckEndsThePairing() = runTest {
        val e = env()
        atPassword(e)
        e.join.submitPassword("bad")
        e.model.onBackground()
        runCurrent()
        assertEnded(e, leftover)
    }

    @Test fun doubleSubmitStartsOnce() = runTest {
        val e = env()
        assertTrue(e.join.submit(words))
        assertFalse(e.join.submit(words))
        runCurrent()
        assertEquals(1, e.network.starts)
    }

    @Test fun aNewAttemptAfterRestart() = runTest {
        val e = env()
        confirm(e)
        e.join.restart()
        e.vault.pairing = FakePairingSession()
        confirm(e)
        assertTrue(e.vault.joinPending)
        assertEquals(2, e.network.stops)
    }

    @Test fun aJoinThatFailsSaysToRemoveTheOtherEntry() = runTest {
        val e = env()
        e.vault.joinError = VaultException.Storage("technical")
        confirm(e)
        e.join.submitPassword("pw"); arrive(e)
        assertEquals(JoinStep.Failed(JoinModel.NOT_SAVED_MESSAGE), e.step)
        assertEquals(AppModel.Phase.NoVault, e.model.phase.value)
        assertEquals(1, e.session.closeCalls)
        assertWiped(e)
    }

    @Test fun codeParsing() {
        val table = listOf(
            words to words,
            "  one  two\tthree\nfour five six  " to words,
            "one-two-three-four-five-six" to words,
            "One, TWO. Three_four FIVE six" to words,
            "one two three four five" to null,
            "one two three four five six seven" to null,
            "" to null,
            "  KEYLET1:AbC-d_e.f \n" to "KEYLET1:AbC-d_e.f",
            "keylet1:abc" to null,
        )
        for ((input, want) in table) assertEquals(input, want, JoinModel.pairingCode(input))
        val before = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertEquals("iris two three four five six", JoinModel.pairingCode("IRIS TWO THREE FOUR FIVE SIX"))
        } finally {
            Locale.setDefault(before)
        }
    }

    @Test fun onlyAPairingQrIsTakenFromTheCamera() {
        assertEquals("KEYLET1:AbC-d_e.f", JoinModel.scannedCode(" KEYLET1:AbC-d_e.f \n"))
        assertNull(JoinModel.scannedCode(words))
        assertNull(JoinModel.scannedCode("keylet1:abc"))
        assertNull(JoinModel.scannedCode("https://example.com/KEYLET1:abc"))
        assertNull(JoinModel.scannedCode(""))
    }

    @Test fun aBadCodeShowsTheHintAndStartsNothing() = runTest {
        val e = env()
        assertFalse(e.join.submit("one two"))
        assertEquals(JoinStep.EnterCode(JoinModel.SIX_WORDS_MESSAGE), e.step)
        runCurrent()
        assertEquals(0, e.network.starts)
    }

    @Test fun anUnfinishedSetupThatCannotBeRemovedIsShown() = runTest {
        val e = Env(this)
        e.vault.existsError = VaultException.Storage("technical")
        e.vault.pairingError = VaultException.Storage("technical")
        e.model.start()
        assertEquals(AppModel.Phase.NoVault, e.model.phase.value)
        assertEquals(AppModel.UNFINISHED_SETUP_MESSAGE, e.model.setupError.value)
        assertFalse(e.model.createVault("pw"))
        assertNotNull(e.model.errorMessage.value)
        assertEquals(AppModel.Phase.NoVault, e.model.phase.value)
        val join = e.model.joinModel!!
        join.submit(words); runCurrent()
        assertEquals(JoinStep.Failed(JoinModel.GENERIC_MESSAGE), join.step.value)
    }
}
