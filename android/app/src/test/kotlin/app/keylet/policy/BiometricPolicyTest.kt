package app.keylet.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BiometricPolicyTest {
    private val day = 24L * 60 * 60 * 1000
    private var now = 100 * day
    private val policy = BiometricPolicy { now }

    private fun eval(
        enabled: Boolean = true, blob: Boolean = true, hw: Boolean = true, last: Long? = now - day,
    ) = policy.evaluate(enabled, blob, hw, last)

    private fun reason(o: BiometricOffer) = (o as BiometricOffer.Withheld).reason

    @Test fun offeredWhenEverythingHolds() = assertTrue(eval() is BiometricOffer.Offered)

    @Test fun exactlyFourteenDaysIsStillOffered() = assertTrue(eval(last = now - 14 * day) is BiometricOffer.Offered)

    @Test fun oneMillisecondOverFourteenDaysIsDue() =
        assertEquals(BiometricReason.PasswordDue, reason(eval(last = now - 14 * day - 1)))

    @Test fun eachReason() {
        assertEquals(BiometricReason.Disabled, reason(eval(enabled = false)))
        assertEquals(BiometricReason.NoBlob, reason(eval(blob = false)))
        assertEquals(BiometricReason.Unavailable, reason(eval(hw = false)))
        assertEquals(BiometricReason.PasswordDue, reason(eval(last = null)))
    }

    @Test fun clockMovedBackwardsIsDue() = assertEquals(BiometricReason.PasswordDue, reason(eval(last = now + 1)))

    @Test fun reasonsAreCheckedInOrder() {
        assertEquals(BiometricReason.Disabled, reason(eval(enabled = false, blob = false, hw = false, last = null)))
        assertEquals(BiometricReason.NoBlob, reason(eval(blob = false, hw = false, last = null)))
    }
}
