package app.keylet.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundLockPolicyTest {
    @Test fun oneMinuteLocksImmediately() {
        assertTrue(BackgroundLockPolicy.locksImmediately(1))
        assertTrue(BackgroundLockPolicy.shouldLock(0, 1))
        assertFalse(BackgroundLockPolicy.locksImmediately(5))
    }

    @Test fun longerSettingsLockAtTheThreshold() {
        assertFalse(BackgroundLockPolicy.shouldLock(299_999, 5))
        assertTrue(BackgroundLockPolicy.shouldLock(300_000, 5))
        assertFalse(BackgroundLockPolicy.shouldLock(0, 15))
        assertTrue(BackgroundLockPolicy.shouldLock(3_600_000, 60))
    }
}

class RecentAuthTest {
    private var t = 1_000L
    private val auth = RecentAuth({ t })

    @Test fun inactiveUntilStarted() = assertFalse(auth.isActive)

    @Test fun activeFor120Seconds() {
        auth.start()
        t += 119_999
        assertTrue(auth.isActive)
        t += 1
        assertFalse(auth.isActive)
    }

    @Test fun clearEndsIt() {
        auth.start()
        auth.clear()
        assertFalse(auth.isActive)
    }

    @Test fun startRestartsTheWindow() {
        auth.start()
        t += 100_000
        auth.start()
        t += 100_000
        assertTrue(auth.isActive)
    }
}

class ChoicesTest {
    @Test fun autoLock() {
        assertEquals(listOf(1, 5, 15, 60), AutoLockChoices.values)
        assertEquals(15, AutoLockChoices.DEFAULT)
        assertEquals(5, AutoLockChoices.normalize(5))
        assertEquals(15, AutoLockChoices.normalize(7))
        assertEquals(15, AutoLockChoices.normalize(null))
    }

    @Test fun clipboard() {
        assertEquals(listOf(30, 90, 0), ClipboardClearChoices.values)
        assertEquals(90, ClipboardClearChoices.DEFAULT)
        assertEquals(0, ClipboardClearChoices.normalize(0))
        assertEquals(90, ClipboardClearChoices.normalize(45))
    }
}
