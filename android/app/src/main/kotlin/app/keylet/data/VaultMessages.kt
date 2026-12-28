package app.keylet.data

import app.keylet.core.ffi.KeyletException

/** Plain-English messages that are safe to show (same words as Apple's VaultError). */
object VaultMessages {
    const val WRONG_PASSWORD = "That password didn't unlock this vault."
    const val GENERIC = "Something went wrong. Please try again."

    fun tooManyAttempts(retryAfterMs: Long): String {
        val s = maxOf(1L, (retryAfterMs + 999) / 1000)
        return "Too many wrong passwords. Try again in $s ${if (s == 1L) "second" else "seconds"}."
    }

    fun forError(e: Throwable): String = when (e) {
        is KeyletException.WrongPassword -> WRONG_PASSWORD
        is KeyletException.TooManyAttempts -> tooManyAttempts(e.retryAfterMs.toLong())
        is KeyletException.Locked -> "The vault is locked. Unlock it to continue."
        is KeyletException.NotFound -> "That item couldn't be found. It may have been deleted."
        is KeyletException.Corrupt -> "This vault's data looks damaged and can't be read."
        is KeyletException.InvalidInput ->
            if (e.detail.isEmpty()) "Something you entered isn't valid." else "Something you entered isn't valid: ${e.detail}."
        is KeyletException.Io, is VaultException.Storage -> "Keylet couldn't read or write the vault file."
        is KeyletException.Internal -> "Something went wrong inside Keylet. Please try again."
        is VaultException.NoVault -> "There's no vault on this device yet."
        is VaultException.AlreadyExists -> "A vault already exists on this device."
        is VaultException.PairingStopped -> "Pairing stopped. Start again with a new code."
        is VaultException.DeviceMaybeAdded -> "A device may have been added. Check Devices."
        is KeyletException.WrongRecoveryKey -> "That Recovery Kit doesn't match this vault."
        is KeyletException.InvalidRecoveryKey -> "Check the Recovery Kit — a character looks wrong."
        is KeyletException.NoRecovery -> "This vault has no Recovery Kit yet."
        is KeyletException.NoPendingRecovery ->
            "That new Recovery Kit was never saved. Your current kit still works. Please start again."
        is KeyletException.PasswordRequired -> "Enter your master password to make a new Recovery Kit."
        is KeyletException.ReadOnly ->
            "This device can't make changes to this vault because its device keys are missing or don't match. " +
                "You can still view and copy items."
        else -> GENERIC
    }
}
