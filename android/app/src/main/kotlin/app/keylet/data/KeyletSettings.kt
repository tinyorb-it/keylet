package app.keylet.data

import app.keylet.policy.AutoLockChoices
import app.keylet.policy.ClipboardClearChoices
import app.keylet.policy.SyncServerPolicy
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** User preferences (never secrets), persisted in a [PrefStore]; same keys as Apple's KeyletSettings. */
class KeyletSettings(private val store: PrefStore) {
    private val _autoLockMinutes = MutableStateFlow(AutoLockChoices.normalize(store.getInt(AUTO_LOCK)))
    private val _clipboardClearSeconds =
        MutableStateFlow(ClipboardClearChoices.normalize(store.getInt(CLIPBOARD_CLEAR)))
    private val _syncServer = MutableStateFlow(readSyncServer())
    private val _biometricEnabled = MutableStateFlow(store.getInt(BIOMETRIC_ENABLED) == 1)

    /** Minutes of inactivity before the vault locks. */
    val autoLockMinutesFlow: StateFlow<Int> get() = _autoLockMinutes
    var autoLockMinutes: Int
        get() = _autoLockMinutes.value
        set(v) {
            val n = AutoLockChoices.normalize(v)
            store.putInt(AUTO_LOCK, n)
            _autoLockMinutes.value = n
        }

    /** Seconds until a copied secret is cleared; 0 means never. */
    val clipboardClearSecondsFlow: StateFlow<Int> get() = _clipboardClearSeconds
    var clipboardClearSeconds: Int
        get() = _clipboardClearSeconds.value
        set(v) {
            val n = ClipboardClearChoices.normalize(v)
            store.putInt(CLIPBOARD_CLEAR, n)
            _clipboardClearSeconds.value = n
        }

    /** The item whose password, username or code was copied last. */
    var lastUsedItemId: String?
        get() = store.getString(LAST_USED)
        set(v) { if (v == null) store.remove(LAST_USED) else store.putString(LAST_USED, v) }

    /** Whether fingerprint unlock is switched on (ADR 0004 section 1). */
    val biometricEnabledFlow: StateFlow<Boolean> get() = _biometricEnabled
    var biometricEnabled: Boolean
        get() = _biometricEnabled.value
        set(v) {
            store.putInt(BIOMETRIC_ENABLED, if (v) 1 else 0)
            _biometricEnabled.value = v
        }

    /** Wall-clock time of the last password unlock, recover, create or change; null if unknown. */
    var lastPasswordUnlockAtMs: Long?
        get() = store.getLong(LAST_PASSWORD_UNLOCK)
        set(v) { if (v == null) store.remove(LAST_PASSWORD_UNLOCK) else store.putLong(LAST_PASSWORD_UNLOCK, v) }

    /** The sync server address; only an address [SyncServerPolicy] allows is ever stored. */
    val syncServerFlow: StateFlow<String?> get() = _syncServer
    val syncServer: String? get() = _syncServer.value

    /** Stores [url] (null clears it). Returns false, storing nothing, when the policy refuses it. */
    fun setSyncServer(url: String?): Boolean {
        if (url == null) {
            store.remove(SYNC_SERVER)
            _syncServer.value = null
            return true
        }
        if (!SyncServerPolicy.isAllowed(url)) return false
        store.putString(SYNC_SERVER, url)
        _syncServer.value = url
        return true
    }

    private fun readSyncServer(): String? =
        store.getString(SYNC_SERVER)?.takeIf { SyncServerPolicy.isAllowed(it) }

    private companion object {
        const val AUTO_LOCK = "keylet.autoLockMinutes"
        const val CLIPBOARD_CLEAR = "keylet.clipboardClearSeconds"
        const val LAST_USED = "keylet.lastUsedItemID"
        const val SYNC_SERVER = "keylet.syncServer"
        const val BIOMETRIC_ENABLED = "keylet.biometricEnabled"
        const val LAST_PASSWORD_UNLOCK = "keylet.lastPasswordUnlockAtMs"
    }
}
