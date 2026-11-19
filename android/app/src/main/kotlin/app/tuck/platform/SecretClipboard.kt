package app.tuck.platform

/** Puts a secret on the clipboard and arranges for it to be cleared. */
interface SecretClipboard {
    /** [clearAfterSeconds] of 0 means never. */
    fun copy(text: String, clearAfterSeconds: Int)
}
