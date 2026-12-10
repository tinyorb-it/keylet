package app.keylet.policy

import java.text.BreakIterator

/**
 * Master-password policy from CRYPTO 5.1: at least 10 characters and a zxcvbn score of 3 or more.
 * [scoreOf] supplies the score (the Rust estimator in the app), so tests need no native library.
 */
class MasterPasswordCheck(
    password: String,
    confirmation: String,
    scoreOf: (String) -> Int,
) {
    val length: Int = graphemes(password)
    val confirmationLength: Int = graphemes(confirmation)
    val score: Int = if (password.isEmpty()) 0 else scoreOf(password)
    val matchesConfirmation: Boolean = password == confirmation

    val isLongEnough get() = length >= MINIMUM_LENGTH
    val isStrongEnough get() = score >= MINIMUM_SCORE
    val isAcceptable get() = isLongEnough && isStrongEnough && matchesConfirmation

    /** Say the two passwords differ only once the confirmation is as long as the password. */
    val showsMismatch get() = confirmationLength > 0 && confirmationLength >= length && !matchesConfirmation

    /** The first thing that blocks creation, in plain words; null when the password is fine. */
    fun blockingMessage(confirming: Boolean): String? = when {
        !isLongEnough -> "Use at least $MINIMUM_LENGTH characters."
        !isStrongEnough -> "That one is easy to guess. Try a few unrelated words, or tap Suggest."
        confirming && !matchesConfirmation -> "The two passwords don't match."
        else -> null
    }

    companion object {
        const val MINIMUM_LENGTH = 10
        const val MINIMUM_SCORE = 3

        private fun graphemes(s: String): Int {
            if (s.isEmpty()) return 0
            val it = BreakIterator.getCharacterInstance()
            it.setText(s)
            var n = 0
            while (it.next() != BreakIterator.DONE) n++
            return n
        }
    }
}
