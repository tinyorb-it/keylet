package app.keylet.platform

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle

/** The few clipboard operations [SensitiveClipboard] needs. */
interface ClipboardPort {
    /** Sets a clip flagged sensitive. */
    fun setSensitive(text: String)

    /** Timestamp of the current clip's description, or null when it can't be read (app in background). */
    fun currentTimestamp(): Long?

    fun clear()
}

class AndroidClipboardPort(private val manager: ClipboardManager) : ClipboardPort {
    override fun setSensitive(text: String) {
        val clip = ClipData.newPlainText("", text)
        val extras = PersistableBundle()
        extras.putBoolean(
            if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else SENSITIVE_KEY,
            true,
        )
        clip.description.extras = extras
        manager.setPrimaryClip(clip)
    }

    override fun currentTimestamp(): Long? = try {
        val d = manager.primaryClipDescription
        if (d == null) null else d.timestamp
    } catch (_: SecurityException) {
        null
    }

    override fun clear() {
        try { manager.clearPrimaryClip() } catch (_: SecurityException) { }
    }

    private companion object {
        const val SENSITIVE_KEY = "android.content.extra.IS_SENSITIVE"
    }
}
