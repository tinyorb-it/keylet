package app.keylet.platform

import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import app.keylet.AppModel
import app.keylet.data.KeyletSettings
import app.keylet.policy.BackgroundLockPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Auto-lock (ADR 0004 section 7). In the background: lock at once when the setting is 1 minute or less, else
 * lock after the setting; on return, re-check the elapsed time on the monotonic clock. In the foreground: lock
 * when idle, checked every 5 s as on Apple.
 */
class AutoLock(
    private val model: AppModel,
    private val settings: KeyletSettings,
    private val scope: CoroutineScope,
    private val elapsedRealtimeMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private var backgroundedAt: Long? = null
    private var timer: Job? = null
    private var idleWatch: Job? = null

    /** Hooks the process lifecycle and starts the idle watch. Call once, on the main thread. */
    fun start() {
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) = onBackground()
            override fun onStart(owner: LifecycleOwner) = onForeground()
        })
        startIdleWatch()
    }

    fun onBackground() {
        model.onBackground()
        timer?.cancel()
        val minutes = settings.autoLockMinutes
        if (BackgroundLockPolicy.locksImmediately(minutes)) {
            backgroundedAt = null
            model.lock()
            return
        }
        backgroundedAt = elapsedRealtimeMs()
        timer = scope.launch {
            delay(minutes * 60_000L)
            backgroundedAt = null
            model.lock()
        }
    }

    fun onForeground() {
        timer?.cancel()
        timer = null
        val since = backgroundedAt ?: return
        backgroundedAt = null
        if (BackgroundLockPolicy.shouldLock(elapsedRealtimeMs() - since, settings.autoLockMinutes)) model.lock()
    }

    fun startIdleWatch() {
        idleWatch?.cancel()
        idleWatch = scope.launch {
            model.phase.collectLatest { phase ->
                if (phase is AppModel.Phase.Unlocked) {
                    while (true) {
                        delay(IDLE_CHECK_MS)
                        if (model.lockIfIdle()) break
                    }
                }
            }
        }
    }

    companion object {
        const val IDLE_CHECK_MS = 5_000L
    }
}
