package app.keylet.policy

/** Whether the master password was typed correctly in the last 120 s, by a monotonic clock. Cleared on lock. */
class RecentAuth(
    private val monotonicMs: () -> Long,
    private val windowMs: Long = WINDOW_MS,
) {
    private var at: Long? = null

    fun start() { at = monotonicMs() }
    fun clear() { at = null }

    val isActive: Boolean
        get() {
            val t = at ?: return false
            return monotonicMs() - t < windowMs
        }

    companion object {
        const val WINDOW_MS = 120_000L
    }
}
