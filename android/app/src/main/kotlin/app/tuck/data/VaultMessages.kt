package app.tuck.data

import app.tuck.core.ffi.TuckException

/** Plain-English messages that are safe to show (same words as Apple's VaultError). */
object VaultMessages {
    const val WRONG_PASSWORD = "That password didn't unlock this vault."
    const val GENERIC = "Something went wrong. Please try again."

    fun tooManyAttempts(retryAfterMs: Long): String {
        val s = maxOf(1L, (retryAfterMs + 999) / 1000)
        return "Too many wrong passwords. Try again in $s ${if (s == 1L) "second" else "seconds"}."
    }

    fun forError(e: Throwable): String = when (e) {
        is TuckException.WrongPassword -> WRONG_PASSWORD
        is TuckException.TooManyAttempts -> tooManyAttempts(e.retryAfterMs.toLong())
        is TuckException.Locked -> "The vault is locked. Unlock it to continue."
        is TuckException.NotFound -> "That item couldn't be found. It may have been deleted."
        is TuckException.Corrupt -> "This vault's data looks damaged and can't be read."
        is TuckException.InvalidInput ->
            if (e.detail.isEmpty()) "Something you entered isn't valid." else "Something you entered isn't valid: ${e.detail}."
        is TuckException.Io, is VaultException.Storage -> "Keylet couldn't read or write the vault file."
        is TuckException.Internal -> "Something went wrong inside Keylet. Please try again."
        is VaultException.NoVault -> "There's no vault on this device yet."
        is VaultException.AlreadyExists -> "A vault already exists on this device."
        is TuckException.WrongRecoveryKey -> "That Recovery Kit doesn't match this vault."
        is TuckException.InvalidRecoveryKey -> "Check the Recovery Kit — a character looks wrong."
        is TuckException.NoRecovery -> "This vault has no Recovery Kit yet."
        is TuckException.NoPendingRecovery ->
            "That new Recovery Kit was never saved. Your current kit still works. Please start again."
        is TuckException.PasswordRequired -> "Enter your master password to make a new Recovery Kit."
        is TuckException.ReadOnly ->
            "This device can't make changes to this vault because its device keys are missing or don't match. " +
                "You can still view and copy items."
        else -> GENERIC
    }
}
