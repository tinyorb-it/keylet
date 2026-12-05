package app.keylet.policy

/** When the vault locks after the app has been in the background (ADR 0004 section 7). */
object BackgroundLockPolicy {
    /** With the shortest setting (1 minute) the vault locks the moment the app leaves the foreground. */
    fun locksImmediately(autoLockMinutes: Int): Boolean = autoLockMinutes <= 1

    /** Whether to lock on returning to the foreground after [elapsedMs] in the background. */
    fun shouldLock(elapsedMs: Long, autoLockMinutes: Int): Boolean =
        locksImmediately(autoLockMinutes) || elapsedMs >= autoLockMinutes * 60_000L
}
