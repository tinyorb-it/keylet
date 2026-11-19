package app.tuck

import android.app.Application
import android.content.ClipboardManager
import android.os.SystemClock
import app.tuck.autofill.BrowserVerifier
import app.tuck.core.ffi.estimateStrength
import app.tuck.data.BiometricKeys
import app.tuck.data.FileBiometricBlobStore
import app.tuck.data.KeystoreDeviceKeyStore
import app.tuck.platform.AndroidBiometricAuthenticator
import app.tuck.policy.BiometricPolicy
import app.tuck.data.SharedPrefsBackoffStore
import app.tuck.data.SharedPrefsStore
import app.tuck.data.TuckSettings
import app.tuck.data.VaultRepository
import app.tuck.platform.AndroidClipboardPort
import app.tuck.platform.AutoLock
import app.tuck.platform.DebugOptions
import app.tuck.platform.SensitiveClipboard
import app.tuck.policy.UnlockBackoff
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/** Owns the process-wide [AppModel] (manual DI, no framework). */
class TuckApp : Application() {
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private var model: AppModel? = null

    /** The fingerprint-unlock controller; built together with [model]. */
    var biometric: BiometricController? = null
        private set

    /** Decides which apps may report a web origin for autofill (ADR 0004 section 8). */
    val browserVerifier: BrowserVerifier by lazy {
        BrowserVerifier.create(this, resources.openRawResource(R.raw.privileged_browsers).bufferedReader().use { it.readText() })
    }

    /** Password strength score for the master-password policy (Rust estimator). */
    val strengthScore: (String) -> Int = { estimateStrength(it).score.toInt() }

    /**
     * The model, built on first use. Debug [options] (vault path, settings name) only take effect on that first
     * call, so the activity passes them before anything else asks.
     */
    @Synchronized
    fun model(options: DebugOptions = DebugOptions.NONE): AppModel {
        model?.let { return it }
        val prefs = getSharedPreferences(options.settingsName ?: DEFAULT_SETTINGS, MODE_PRIVATE)
        if (options.settingsName != null) prefs.edit().clear().apply()  // debug only: a fresh settings domain
        val store = SharedPrefsStore(prefs)
        val settings = TuckSettings(store)
        val vaultFile = options.vaultFile ?: VaultRepository.defaultVaultFile(this)
        val repo = VaultRepository(vaultFile, KeystoreDeviceKeyStore(this, vaultFile.parentFile!!))
        val clipboard = SensitiveClipboard(
            AndroidClipboardPort(getSystemService(ClipboardManager::class.java)), appScope,
        )
        val m = AppModel(
            vault = repo, settings = settings, clipboard = clipboard,
            backoff = UnlockBackoff(SharedPrefsBackoffStore(store)), scope = appScope,
            monotonicMs = { SystemClock.elapsedRealtime() },
        )
        biometric = BiometricController(
            model = m, settings = settings, keys = BiometricKeys(this),
            blobs = FileBiometricBlobStore(vaultFile.parentFile!!),
            authenticator = AndroidBiometricAuthenticator(this),
            policy = BiometricPolicy { System.currentTimeMillis() }, scope = appScope,
            promptTitle = getString(R.string.bio_prompt_title), negativeLabel = getString(R.string.bio_use_password),
        )
        AutoLock(m, settings, appScope).start()
        model = m
        return m
    }

    companion object {
        const val DEFAULT_SETTINGS = "tuck.settings"
    }
}
