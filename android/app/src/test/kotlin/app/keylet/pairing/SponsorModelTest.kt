package app.keylet.pairing

import app.keylet.FakeSponsorSession
import app.keylet.FakeVault
import app.keylet.core.ffi.KeyletException
import app.keylet.data.VaultException
import app.keylet.data.VaultMessages
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SponsorModelTest {
    private class Advert : PairingAdvert {
        var starts = 0
        var stops = 0
        override fun start() { starts++ }
        override fun stop() { stops++ }
    }

    private class Gate : PasswordGate {
        var lockout = 0L
        var rights = 0
        val refusals = mutableListOf<Exception>()
        var changes = 0
        override fun remainingLockoutMs() = lockout
        override fun right() { rights++ }
        override fun refused(e: Exception) { refusals += e }
        override fun devicesChanged() { changes++ }
    }

    private val pictures = listOf("cat", "dog", "owl", "fox")

    private class Env(test: TestScope) {
        val vault = FakeVault()
        val advert = Advert()
        val gate = Gate()
        val model = SponsorModel(
            test.backgroundScope, vault, advert, { test.testScheduler.currentTime }, gate,
        )
        val session get() = vault.sponsorSession
        val step get() = model.step.value
    }

    private fun TestScope.env() = Env(this)

    private fun TestScope.tick(ms: Long = SponsorModel.POLL_MS) { advanceTimeBy(ms); runCurrent() }

    private fun TestScope.atCode(e: Env = env()): Env {
        e.model.start()
        runCurrent()
        assertTrue(e.step is SponsorStep.Code)
        return e
    }

    private fun TestScope.atPictures(e: Env = env()): Env {
        atCode(e)
        e.session.current = PairingState(PairingPhase.CONFIRM, pictures, "Mac")
        tick()
        assertTrue(e.step is SponsorStep.Confirm)
        return e
    }

    private fun TestScope.submit(e: Env, password: String = "pw") {
        assertTrue(e.model.submit(e.step as SponsorStep.Confirm, password))
        runCurrent()
    }

    private fun assertSessionGone(e: Env) {
        assertTrue(e.session.cancelCalls > 0)
        assertEquals(1, e.session.closeCalls)
        assertEquals(1, e.advert.starts)
        assertEquals(1, e.advert.stops)
    }

    private fun assertWiped(e: Env) {
        assertArrayEquals(ByteArray(3), e.vault.artifacts.welcome)
        assertArrayEquals(ByteArray(2), e.vault.artifacts.export)
    }

    @Test fun showsTheCodeAndFollowsTheRotatingQr() = runTest {
        val e = atCode()
        val first = e.step as SponsorStep.Code
        assertEquals("one two three four five six", first.words)
        assertEquals("KEYLET1:first", first.qr)
        tick()
        assertSame(first, e.step)  // nothing changed, so the screen isn't redrawn
        e.session.qrText = "KEYLET1:second"
        tick()
        assertEquals("KEYLET1:second", (e.step as SponsorStep.Code).qr)
        assertEquals(1, e.advert.starts)
        assertEquals(0, e.advert.stops)
    }

    @Test fun aQrTheCoreNoLongerAcceptsLeavesTheScreenAndTheWordsStay() = runTest {
        val e = atCode()
        e.session.qrText = null
        tick()
        val wordsOnly = e.step as SponsorStep.Code
        assertNull(wordsOnly.qr)
        assertEquals("one two three four five six", wordsOnly.words)
        e.session.qrText = "KEYLET1:second"
        tick()
        assertEquals("KEYLET1:second", (e.step as SponsorStep.Code).qr)
    }

    @Test fun theWordsShowWhenNoQrCouldBeMade() = runTest {
        val e = env()
        e.session.qrText = null
        atCode(e)
        assertNull((e.step as SponsorStep.Code).qr)
    }

    @Test fun picturesReplaceTheCodeAndStopTheAdvert() = runTest {
        val e = atPictures()
        val confirm = e.step as SponsorStep.Confirm
        assertEquals(pictures, confirm.sas)
        assertEquals("Mac", confirm.peer)
        assertNull(confirm.error)
        assertEquals(1, e.advert.stops)
        tick(5_000)
        assertSame(confirm, e.step)
        assertEquals(1, e.advert.starts)
        assertEquals(1, e.advert.stops)
    }

    @Test fun wrongPictureCountOrNoRecordFails() = runTest {
        val cases = listOf(emptyList<String>(), pictures.take(3), pictures + "hen").map { it to true } +
            listOf(pictures to false)
        for ((sas, hasRecord) in cases) {
            val e = atCode()
            if (!hasRecord) e.session.record = null
            e.session.current = PairingState(PairingPhase.CONFIRM, sas)
            tick()
            assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), e.step)
            assertSessionGone(e)
        }
    }

    @Test fun aSessionThatEndsByItselfFails() = runTest {
        val failed = atCode()
        failed.session.current = PairingState(PairingPhase.FAILED, error = "core says no")
        tick()
        assertEquals(SponsorStep.Failed("core says no"), failed.step)
        assertSessionGone(failed)

        val done = atCode()
        done.session.current = PairingState(PairingPhase.DONE)
        tick()
        assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), done.step)

        val confirming = atPictures()
        confirming.session.current = PairingState(PairingPhase.FAILED)
        tick()
        assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), confirming.step)
        assertSessionGone(confirming)
    }

    @Test fun submitIsRefusedWhenStaleEmptyOrLockedOut() = runTest {
        val e = atPictures()
        val shown = e.step as SponsorStep.Confirm
        assertFalse(e.model.submit(SponsorStep.Confirm(shown.sas, shown.peer), "pw"))  // not the screen shown
        assertFalse(e.model.submit(shown, ""))
        e.gate.lockout = 1
        assertFalse(e.model.submit(shown, "pw"))
        runCurrent()
        assertSame(shown, e.step)
        assertEquals(0, e.vault.admitCalls)
        assertTrue(e.gate.refusals.isEmpty())
        e.gate.lockout = 0
        assertTrue(e.model.submit(shown, "pw"))
        assertFalse(e.model.submit(shown, "pw"))  // only once
        assertEquals(SponsorStep.Adding, e.step)
    }

    @Test fun aWrongPasswordIsRecordedOnceAndCanBeRetried() = runTest {
        val e = atPictures()
        val first = e.step as SponsorStep.Confirm
        submit(e, "bad")
        val again = e.step as SponsorStep.Confirm
        assertEquals(pictures, again.sas)
        assertEquals("Mac", again.peer)
        assertEquals(VaultMessages.WRONG_PASSWORD, again.error)
        assertEquals(1, e.gate.refusals.size)
        assertTrue(e.gate.refusals.single() is KeyletException.WrongPassword)
        assertEquals(0, e.session.cancelCalls)  // the code isn't used up
        assertEquals(0, e.vault.saveCalls)
        assertFalse(e.model.submit(first, "pw"))  // the old screen is stale
        submit(e)
        assertEquals(SponsorStep.Done, e.step)
        assertEquals(1, e.gate.rights)
        assertEquals(1, e.gate.refusals.size)
    }

    @Test fun aCoreThrottleIsRecordedWithoutAnInlineError() = runTest {
        val e = atPictures()
        e.vault.throttleMs = 30_000
        submit(e)
        assertNull((e.step as SponsorStep.Confirm).error)
        assertTrue(e.gate.refusals.single() is KeyletException.TooManyAttempts)
        assertEquals(0, e.session.cancelCalls)
    }

    @Test fun anotherFailureWhileAddingEndsThePairing() = runTest {
        val e = atPictures()
        e.vault.admitError = KeyletException.ReadOnly()
        submit(e)
        assertEquals(SponsorStep.Failed(VaultMessages.forError(KeyletException.ReadOnly())), e.step)
        assertTrue(e.gate.refusals.single() is KeyletException.ReadOnly)
        assertSessionGone(e)
    }

    @Test fun aDeviceIsAddedAndSent() = runTest {
        val e = atPictures()
        submit(e)
        assertEquals(SponsorStep.Done, e.step)
        assertArrayEquals(byteArrayOf(4, 4, 4), e.vault.admitRecord)
        assertEquals(listOf<Byte>(5, 6, 7) to listOf<Byte>(8, 9), e.session.delivered)
        assertWiped(e)
        assertTrue(e.model.unfinished.value.isEmpty())
        assertEquals(1, e.gate.rights)
        assertEquals(1, e.gate.changes)
        assertSessionGone(e)
        tick(SponsorModel.SEND_LIMIT_MS)  // the send limit is off again
        assertEquals(1, e.session.cancelCalls)
    }

    @Test fun theIdIsMarkedUnfinishedWhileSending() = runTest {
        val e = atPictures()
        e.session.deliverGate = CompletableDeferred()
        submit(e)
        assertEquals(SponsorStep.Sending, e.step)
        assertEquals(setOf("new-device"), e.model.unfinished.value)
        e.session.deliverGate!!.complete(Unit)
        runCurrent()
        assertEquals(SponsorStep.Done, e.step)
        assertTrue(e.model.unfinished.value.isEmpty())
    }

    @Test fun cancelOrInterruptWhileOpeningClosesTheSessionThatArrivesLate() = runTest {
        val ends = listOf<Pair<(SponsorModel) -> Unit, SponsorStep>>(
            { m: SponsorModel -> m.cancel() } to SponsorStep.Idle,
            { m: SponsorModel -> m.interrupt() } to SponsorStep.Failed(SponsorModel.LEFT_MESSAGE),
        )
        for ((event, after) in ends) {
            val e = env()
            e.vault.sponsorStartGate = CompletableDeferred()
            e.model.start()
            runCurrent()
            assertEquals(SponsorStep.Opening, e.step)
            event(e.model)
            assertEquals(after, e.step)
            e.vault.sponsorStartGate!!.complete(Unit)
            runCurrent()
            assertEquals(after, e.step)
            assertEquals(1, e.session.cancelCalls)
            assertEquals(1, e.session.closeCalls)
            assertEquals(0, e.advert.starts)
        }
    }

    @Test fun cancelAndInterruptOnTheCodeAndThePicturesEndAtOnce() = runTest {
        for (atConfirm in listOf(false, true)) {
            val cancelled = if (atConfirm) atPictures() else atCode()
            cancelled.model.cancel()
            assertEquals(SponsorStep.Idle, cancelled.step)
            assertSessionGone(cancelled)

            val left = if (atConfirm) atPictures() else atCode()
            left.model.interrupt()
            assertEquals(SponsorStep.Failed(SponsorModel.LEFT_MESSAGE), left.step)
            assertSessionGone(left)
        }
    }

    @Test fun interruptBeforeTheSaveSavesNothing() = runTest {
        val e = atPictures()
        e.vault.admitGate = CompletableDeferred()
        submit(e)
        e.model.interrupt()
        assertEquals(SponsorStep.Stopping, e.step)
        assertEquals(1, e.session.cancelCalls)  // at once, not after the vault call
        e.vault.admitGate!!.complete(Unit)
        runCurrent()
        assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), e.step)
        assertEquals(0, e.vault.saveCalls)
        assertEquals(0, e.session.deliverCalls)
        assertTrue(e.model.unfinished.value.isEmpty())
        assertSessionGone(e)
    }

    @Test fun aWrongPasswordIsStillRecordedAfterAnInterrupt() = runTest {
        val e = atPictures()
        e.vault.admitCheckGate = CompletableDeferred()
        submit(e, "bad")
        e.model.interrupt()
        e.vault.admitCheckGate!!.complete(Unit)
        runCurrent()
        assertTrue(e.gate.refusals.single() is KeyletException.WrongPassword)
        assertEquals(SponsorStep.Failed(SponsorModel.STOPPED_MESSAGE), e.step)
        assertEquals(1, e.session.closeCalls)
    }

    @Test fun interruptAfterTheSaveLeavesItUnfinishedAndSendsNothing() = runTest {
        for (event in listOf<(SponsorModel) -> Unit>({ it.interrupt() }, { it.cancel() })) {
            val e = atPictures()
            e.vault.admitSavedGate = CompletableDeferred()
            submit(e)
            event(e.model)
            assertEquals(SponsorStep.Stopping, e.step)
            e.model.start()  // nothing new while this one is still ending
            e.model.cancel()
            assertEquals(SponsorStep.Stopping, e.step)
            e.vault.admitSavedGate!!.complete(Unit)
            runCurrent()
            assertEquals(SponsorStep.Unfinished(SponsorModel.NOT_SENT_MESSAGE), e.step)
            assertEquals(0, e.session.deliverCalls)
            assertEquals(setOf("new-device"), e.model.unfinished.value)
            assertWiped(e)
            assertEquals(1, e.gate.rights)
            assertEquals(1, e.gate.changes)
            assertSessionGone(e)
        }
    }

    @Test fun interruptWhileSendingCancelsAndKeepsTheId() = runTest {
        val e = atPictures()
        e.session.deliverGate = CompletableDeferred()
        submit(e)
        e.model.interrupt()
        runCurrent()
        assertEquals(SponsorStep.Unfinished(SponsorModel.UNCONFIRMED_MESSAGE), e.step)
        assertEquals(setOf("new-device"), e.model.unfinished.value)
        assertWiped(e)
        assertSessionGone(e)
    }

    @Test fun aDeliveryThatIsNotConfirmedIsUnfinished() = runTest {
        val notDone = atPictures()
        notDone.session.deliverSetsDone = false
        submit(notDone)

        val threw = atPictures()
        threw.session.deliverError = KeyletException.InvalidInput("broken pipe")
        submit(threw)

        for (e in listOf(notDone, threw)) {
            assertEquals(SponsorStep.Unfinished(SponsorModel.UNCONFIRMED_MESSAGE), e.step)
            assertEquals(setOf("new-device"), e.model.unfinished.value)
            assertWiped(e)
        }
    }

    @Test fun aHangingDeliveryIsCancelledAfterTwoMinutes() = runTest {
        val e = atPictures()
        e.session.deliverGate = CompletableDeferred()
        submit(e)
        tick(SponsorModel.SEND_LIMIT_MS - 1_000)
        assertEquals(SponsorStep.Sending, e.step)
        assertEquals(0, e.session.cancelCalls)
        tick(1_000)
        assertEquals(SponsorStep.Unfinished(SponsorModel.UNCONFIRMED_MESSAGE), e.step)
        assertEquals(setOf("new-device"), e.model.unfinished.value)
        assertWiped(e)
    }

    @Test fun aSaveThatMayHaveHappenedIsReported() = runTest {
        val known = atPictures()
        known.vault.admitError = VaultException.DeviceMaybeAdded(setOf("a", "b"))
        submit(known)
        assertEquals(SponsorStep.Unfinished(SponsorModel.NOT_SENT_MESSAGE), known.step)
        assertEquals(setOf("a", "b"), known.model.unfinished.value)

        val unknown = atPictures()
        unknown.vault.admitError = VaultException.DeviceMaybeAdded(emptySet())
        submit(unknown)
        assertEquals(SponsorStep.Unfinished(SponsorModel.MAYBE_MESSAGE), unknown.step)
        assertTrue(unknown.model.unfinished.value.isEmpty())

        for (e in listOf(known, unknown)) {
            assertEquals(1, e.gate.changes)
            assertEquals(0, e.session.deliverCalls)
            assertSessionGone(e)
        }
    }

    @Test fun theCodeExpiresAfterFiveMinutes() = runTest {
        val e = atCode()
        tick(SponsorModel.LIMIT_MS - 1_000)
        assertTrue(e.step is SponsorStep.Code)
        tick(1_000)
        assertEquals(SponsorStep.Failed(SponsorModel.EXPIRED_MESSAGE), e.step)
        assertSessionGone(e)
    }

    @Test fun thePicturesExpireFiveMinutesAfterTheyAppear() = runTest {
        val e = atCode()
        tick(SponsorModel.LIMIT_MS - 10_000)
        e.session.current = PairingState(PairingPhase.CONFIRM, pictures)
        tick()
        tick(SponsorModel.LIMIT_MS - 1_000)  // past the code's limit: the pictures have their own
        assertTrue(e.step is SponsorStep.Confirm)
        tick(1_000)
        assertEquals(SponsorStep.Failed(SponsorModel.EXPIRED_MESSAGE), e.step)
        assertSessionGone(e)
    }

    @Test fun lastWaitingMovesOnlyWhileTheCodeWaits() = runTest {
        val e = env()
        assertEquals(Long.MIN_VALUE, e.model.lastWaitingMs)
        atCode(e)
        tick(10_000)
        assertEquals(testScheduler.currentTime, e.model.lastWaitingMs)
        val last = e.model.lastWaitingMs
        e.session.current = PairingState(PairingPhase.CONFIRM, pictures)
        tick(20_000)
        assertEquals(last, e.model.lastWaitingMs)
        submit(e)
        tick(20_000)
        assertEquals(last, e.model.lastWaitingMs)
    }

    @Test fun aBusyPortIsRetriedUpToFourTimes() = runTest {
        val recovers = env()
        repeat(3) { recovers.vault.sponsorStartErrors += KeyletException.InvalidInput("port in use") }
        recovers.model.start()
        tick(3 * SponsorModel.OPEN_RETRY_MS)
        assertTrue(recovers.step is SponsorStep.Code)
        assertEquals(4, recovers.vault.sponsorStartCalls)

        val gives = env()
        repeat(5) { gives.vault.sponsorStartErrors += KeyletException.InvalidInput("port in use") }
        gives.model.start()
        tick(10_000)
        assertEquals(SponsorStep.Failed(SponsorModel.OPEN_MESSAGE), gives.step)
        assertEquals(SponsorModel.OPEN_TRIES, gives.vault.sponsorStartCalls)
        assertEquals(0, gives.advert.starts)
    }

    @Test fun anotherStartErrorIsNotRetried() = runTest {
        val e = env()
        e.vault.sponsorStartErrors += VaultException.Storage("no device keys")
        e.model.start()
        tick(10_000)
        assertEquals(SponsorStep.Failed(VaultMessages.forError(VaultException.Storage("x"))), e.step)
        assertEquals(1, e.vault.sponsorStartCalls)
    }

    @Test fun startIsIgnoredWhileRunning() = runTest {
        val e = atCode()
        e.model.start(); e.model.enter(); runCurrent()
        assertEquals(1, e.vault.sponsorStartCalls)
        atPictures(env()).also {
            it.model.start(); runCurrent()
            assertTrue(it.step is SponsorStep.Confirm)
            assertEquals(1, it.vault.sponsorStartCalls)
        }
    }

    @Test fun enterKeepsAnUnfinishedDeviceOnScreenButStartDoesNot() = runTest {
        val e = atPictures()
        e.session.deliverSetsDone = false
        submit(e)
        val unfinished = e.step
        e.model.enter(); runCurrent()
        assertSame(unfinished, e.step)
        e.vault.sponsorSession = FakeSponsorSession()
        e.model.start(); runCurrent()
        assertTrue(e.step is SponsorStep.Code)
        assertEquals(setOf("new-device"), e.model.unfinished.value)
    }

    @Test fun forgetDropsOneId() = runTest {
        val e = atPictures()
        e.vault.admitError = VaultException.DeviceMaybeAdded(setOf("a", "b"))
        submit(e)
        e.model.forget("a")
        assertEquals(setOf("b"), e.model.unfinished.value)
        e.model.forget("never-there")
        assertEquals(setOf("b"), e.model.unfinished.value)
    }

    @Test fun theyDontMatchEndsOnlyFromThePictures() = runTest {
        val code = atCode()
        code.model.theyDontMatch()
        assertTrue(code.step is SponsorStep.Code)

        val e = atPictures()
        e.model.theyDontMatch()
        assertEquals(SponsorStep.Failed(SponsorModel.MISMATCH_MESSAGE), e.step)
        assertEquals(0, e.vault.admitCalls)
        assertSessionGone(e)
    }

    @Test fun secretStatesPrintNothingSecret() = runTest {
        val code = SponsorStep.Code("apple pear plum", "KEYLET1:secret").toString()
        assertFalse(code.contains("apple") || code.contains("secret"))
        val confirm = SponsorStep.Confirm(pictures, "Mac").toString()
        assertFalse(pictures.any { confirm.contains(it) })
    }

    @Test fun deviceTextDropsControlAndDirectionCharacters() {
        assertEquals("Maclaptop", SponsorModel.cleanDeviceText("Mac\n\u0000\tlaptop\u007f"))
        assertEquals("evilgpj.exe", SponsorModel.cleanDeviceText("evil\u202Egpj\u2066.exe\u200B\u2028\u2029\uFEFF"))
        assertNull(SponsorModel.cleanDeviceText(null))
        assertNull(SponsorModel.cleanDeviceText(" \u200F\n "))
    }

    @Test fun deviceTextIsShortAndNeverCutsACharacterInHalf() {
        assertEquals("a".repeat(40), SponsorModel.cleanDeviceText("a".repeat(500)))
        val face = "\uD83D\uDE00"  // two chars in UTF-16
        assertEquals("a".repeat(39), SponsorModel.cleanDeviceText("a".repeat(39) + face))
        assertEquals("a".repeat(38) + face, SponsorModel.cleanDeviceText("a".repeat(38) + face + "tail"))
    }

    /** Unicode "tag" characters are invisible but lie outside the 16-bit range. */
    @Test fun deviceTextDropsInvisibleCharactersBeyondSixteenBits() {
        val hidden = String(Character.toChars(0xE0041)) + String(Character.toChars(0xE007F))
        assertEquals("Mac", SponsorModel.cleanDeviceText("Mac$hidden"))
    }
}
