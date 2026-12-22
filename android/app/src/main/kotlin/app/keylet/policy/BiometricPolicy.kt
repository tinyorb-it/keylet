package app.keylet.policy

/** Why biometric unlock is not offered right now. */
enum class BiometricReason { Disabled, NoBlob, Unavailable, PasswordDue }

sealed interface BiometricOffer {
    data object Offered : BiometricOffer
    class Withheld(val reason: BiometricReason) : BiometricOffer
}

/**
 * When biometric unlock may be offered (ADR 0004 section 1): switched on, a sealed secret exists, the sensor is
 * usable, and the master password was typed within [MAX_AGE_MS]. A clock that moved backwards counts as due.
 */
class BiometricPolicy(private val nowMs: () -> Long) {
    fun evaluate(enabled: Boolean, blobExists: Boolean, hardwareAvailable: Boolean, lastPasswordUnlockAtMs: Long?): BiometricOffer {
        if (!enabled) return BiometricOffer.Withheld(BiometricReason.Disabled)
        if (!blobExists) return BiometricOffer.Withheld(BiometricReason.NoBlob)
        if (!hardwareAvailable) return BiometricOffer.Withheld(BiometricReason.Unavailable)
        val age = lastPasswordUnlockAtMs?.let { nowMs() - it }
        if (age == null || age < 0 || age > MAX_AGE_MS) return BiometricOffer.Withheld(BiometricReason.PasswordDue)
        return BiometricOffer.Offered
    }

    companion object {
        const val MAX_AGE_MS = 14L * 24 * 60 * 60 * 1000
    }
}
