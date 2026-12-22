package app.keylet.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UnlockBackoffTest {
    private val store = InMemoryBackoffStore()
    private val b = UnlockBackoff(store)

    @Test fun firstFourFailuresAreFree() {
        repeat(4) { b.recordFailure(0) }
        assertEquals(0, b.remaining(0))
        assertNull(b.lockedUntilMs)
    }

    @Test fun delaysDoubleFromFiveSecondsAndCapAt900() {
        val expected = listOf(5, 10, 20, 40, 80, 160, 320, 640, 900, 900)
        expected.forEachIndexed { i, s ->
            assertEquals("failure ${i + 5}", s * 1000L, UnlockBackoff.delayAfterFailureMs(i + 5))
        }
        assertEquals(900_000L, UnlockBackoff.delayAfterFailureMs(1000))
        assertEquals(0L, UnlockBackoff.delayAfterFailureMs(4))
    }

    @Test fun fifthFailureLocksFiveSeconds() {
        repeat(5) { b.recordFailure(1_000) }
        assertEquals(5_000L, b.remaining(1_000))
        assertEquals(1_000L, b.remaining(5_000))
        assertEquals(0L, b.remaining(6_000))
        assertEquals(0L, b.remaining(99_999))
    }

    @Test fun throttleOnlyExtends() {
        repeat(5) { b.recordFailure(0) }          // locked until 5_000
        b.recordThrottle(2_000, 0)                 // shorter: ignored
        assertEquals(5_000L, b.lockedUntilMs)
        b.recordThrottle(30_000, 0)                // longer: extends
        assertEquals(30_000L, b.lockedUntilMs)
        assertEquals(5, b.failures)
    }

    @Test fun throttleWorksWithNoPriorFailure() {
        b.recordThrottle(7_000, 100)
        assertEquals(7_100L, b.lockedUntilMs)
        assertEquals(0, b.failures)
    }

    @Test fun successResets() {
        repeat(6) { b.recordFailure(0) }
        b.recordSuccess()
        assertEquals(0, b.failures)
        assertNull(b.lockedUntilMs)
        assertEquals(0L, b.remaining(0))
    }

    @Test fun statePersistsThroughTheStore() {
        repeat(5) { b.recordFailure(10) }
        val reloaded = UnlockBackoff(store)
        assertEquals(5, reloaded.failures)
        assertEquals(5_010L, reloaded.lockedUntilMs)
        reloaded.recordFailure(10)
        assertEquals(10_010L, UnlockBackoff(store).lockedUntilMs)
    }
}
