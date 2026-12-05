package app.keylet.data

import app.keylet.policy.BackoffState
import app.keylet.policy.BackoffStore

/** Persists the unlock back-off in the settings file (excluded from backup), so killing the app doesn't reset it. */
class SharedPrefsBackoffStore(private val store: PrefStore) : BackoffStore {
    override fun load(): BackoffState =
        BackoffState(
            failures = (store.getInt(FAILURES) ?: 0).coerceAtLeast(0),
            lockedUntilMs = store.getLong(LOCKED_UNTIL),
        )

    override fun save(state: BackoffState) {
        store.putInt(FAILURES, state.failures)
        val until = state.lockedUntilMs
        if (until == null) store.remove(LOCKED_UNTIL) else store.putLong(LOCKED_UNTIL, until)
    }

    private companion object {
        const val FAILURES = "keylet.unlockFailures"
        const val LOCKED_UNTIL = "keylet.unlockLockedUntilMs"
    }
}
