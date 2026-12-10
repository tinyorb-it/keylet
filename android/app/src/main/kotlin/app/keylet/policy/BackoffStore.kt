package app.keylet.policy

/** Persisted unlock back-off state (ADR 0004 section 7). */
interface BackoffStore {
    fun load(): BackoffState
    fun save(state: BackoffState)
}

/** [lockedUntilMs] is an epoch-millisecond instant, or null when no lock-out is running. */
data class BackoffState(val failures: Int = 0, val lockedUntilMs: Long? = null)

/** A store that keeps nothing across restarts; for tests. */
class InMemoryBackoffStore(private var state: BackoffState = BackoffState()) : BackoffStore {
    override fun load() = state
    override fun save(state: BackoffState) { this.state = state }
}
