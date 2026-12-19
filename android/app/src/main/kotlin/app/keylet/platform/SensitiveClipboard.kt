package app.keylet.platform

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Sensitive copies with auto-clear (ADR 0004 section 5). The clear runs from an app-scoped coroutine; when it
 * fires it leaves the clipboard alone only if the clip description is readable and shows a different timestamp
 * (someone copied something else since). An unreadable description, or no remembered timestamp, clears anyway.
 */
class SensitiveClipboard(
    private val port: ClipboardPort,
    private val scope: CoroutineScope,
) : SecretClipboard {
    private var pending: Job? = null

    override fun copy(text: String, clearAfterSeconds: Int) {
        pending?.cancel()
        pending = null
        port.setSensitive(text)
        if (clearAfterSeconds <= 0) return
        val mine = port.currentTimestamp()
        pending = scope.launch {
            delay(clearAfterSeconds * 1000L)
            val now = port.currentTimestamp()
            if (now != null && mine != null && now != mine) return@launch
            port.clear()
        }
    }
}
