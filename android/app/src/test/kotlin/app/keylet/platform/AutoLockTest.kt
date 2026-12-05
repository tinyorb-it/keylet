package app.keylet.platform

import app.keylet.AppModel
import app.keylet.FakeVault
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.KeyletSettings
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AutoLockTest {
    private var clock = 0L
    private val settings = KeyletSettings(InMemoryPrefStore())

    private fun TestScope.setup(): Pair<AppModel, AutoLock> {
        val scope = TestScope(StandardTestDispatcher(testScheduler))
        val model = AppModel(
            FakeVault(), settings, object : SecretClipboard { override fun copy(text: String, clearAfterSeconds: Int) {} },
            UnlockBackoff(InMemoryBackoffStore()), scope, monotonicMs = { clock + testScheduler.currentTime },
        )
        return model to AutoLock(model, settings, scope) { clock + testScheduler.currentTime }
    }

    private suspend fun AppModel.unlocked() { start(); unlock("pw") }

    @Test fun oneMinuteLocksOnBackground() = runTest {
        val (m, a) = setup(); settings.autoLockMinutes = 1
        m.unlocked()
        a.onBackground()
        assertEquals(AppModel.Phase.Locked, m.phase.value)
    }

    @Test fun timerLocksAfterTheSettingWhileBackgrounded() = runTest {
        val (m, a) = setup(); settings.autoLockMinutes = 5
        m.unlocked()
        a.onBackground()
        advanceTimeBy(299_000); runCurrent()
        assertEquals(AppModel.Phase.Unlocked, m.phase.value)
        advanceTimeBy(2_000); runCurrent()
        assertEquals(AppModel.Phase.Locked, m.phase.value)
    }

    @Test fun returningInTimeCancelsTheTimer() = runTest {
        val (m, a) = setup(); settings.autoLockMinutes = 5
        m.unlocked()
        a.onBackground()
        advanceTimeBy(60_000); runCurrent()
        a.onForeground()
        advanceTimeBy(600_000); runCurrent()
        assertEquals(AppModel.Phase.Unlocked, m.phase.value)
    }

    @Test fun returningLateLocksByTheMonotonicClock() = runTest {
        val (m, a) = setup(); settings.autoLockMinutes = 5
        m.unlocked()
        a.onBackground()
        clock += 400_000   // time passed while the process was frozen: the timer never ran
        a.onForeground()
        assertEquals(AppModel.Phase.Locked, m.phase.value)
    }

    @Test fun foregroundIdleCheckEveryFiveSeconds() = runTest {
        val (m, a) = setup(); settings.autoLockMinutes = 5
        a.startIdleWatch(); runCurrent()
        m.unlocked(); runCurrent()
        advanceTimeBy(299_000); runCurrent()
        assertEquals(AppModel.Phase.Unlocked, m.phase.value)
        advanceTimeBy(6_000); runCurrent()
        assertEquals(AppModel.Phase.Locked, m.phase.value)
    }
}
