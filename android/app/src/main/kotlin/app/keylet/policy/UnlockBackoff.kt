package app.keylet.policy

/**
 * Exponential back-off after repeated wrong master passwords (CRYPTO 5.1; port of Apple's Policies.swift).
 * All times are epoch milliseconds, supplied by the caller so tests need no clock. State is persisted
 * through [store], so killing the app does not reset it.
 */
class UnlockBackoff(private val store: BackoffStore) {
    private var state: BackoffState = store.load()

    val failures: Int get() = state.failures
    val lockedUntilMs: Long? get() = state.lockedUntilMs

    /** Milliseconds left before another attempt is allowed. */
    fun remaining(nowMs: Long): Long {
        val until = state.lockedUntilMs ?: return 0
        return maxOf(0L, until - nowMs)
    }

    fun recordFailure(nowMs: Long) {
        val n = state.failures + 1
        val d = delayAfterFailureMs(n)
        update(BackoffState(n, if (d > 0) nowMs + d else null))
    }

    /** The core refused an attempt for [retryAfterMs]: keep the lock-out at least that long. Never shortens it. */
    fun recordThrottle(retryAfterMs: Long, nowMs: Long) {
        val until = nowMs + retryAfterMs
        val current = state.lockedUntilMs
        if (current != null && current >= until) return
        update(state.copy(lockedUntilMs = until))
    }

    fun recordSuccess() = update(BackoffState())

    private fun update(next: BackoffState) {
        state = next
        store.save(next)
    }

    companion object {
        const val FREE_ATTEMPTS = 4
        const val BASE_DELAY_MS = 5_000L
        const val MAX_DELAY_MS = 15 * 60 * 1_000L

        /** Delay after the n-th consecutive failure: 0 for the first four, then 5 s, 10 s, 20 s ... capped at 900 s. */
        fun delayAfterFailureMs(n: Int): Long {
            if (n <= FREE_ATTEMPTS) return 0
            val shift = n - FREE_ATTEMPTS - 1
            if (shift >= 20) return MAX_DELAY_MS
            return minOf(MAX_DELAY_MS, BASE_DELAY_MS shl shift)
        }
    }
}
