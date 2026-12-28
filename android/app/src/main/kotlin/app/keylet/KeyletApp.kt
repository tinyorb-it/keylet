package app.keylet

import android.app.Application
import android.content.ClipboardManager
import android.os.Build
import android.os.SystemClock
import app.keylet.autofill.BrowserVerifier
import app.keylet.core.ffi.estimateStrength
import app.keylet.data.BiometricKeys
import app.keylet.data.FileBiometricBlobStore
import app.keylet.data.KeystoreDeviceKeyStore
import app.keylet.data.KeystoreKeys
import app.keylet.pairing.AndroidJoinNetwork
import app.keylet.pairing.AndroidPairingAdvert
import app.keylet.platform.AndroidBiometricAuthenticator
import app.keylet.policy.BiometricPolicy
import app.keylet.data.SharedPrefsBackoffStore
import app.keylet.data.SharedPrefsStore
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultRepository
import app.keylet.platform.AndroidClipboardPort
import app.keylet.platform.AutoLock
import app.keylet.platform.DebugOptions
import app.keylet.platform.SensitiveClipboard
import app.keylet.policy.UnlockBackoff
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/** Owns the process-wide [AppModel] (manual DI, no framework). */
class KeyletApp : Application() {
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
        val settings = KeyletSettings(store)
        val vaultFile = options.vaultFile ?: VaultRepository.defaultVaultFile(this)
        val repo = VaultRepository(
            vaultFile, KeystoreDeviceKeyStore(this, vaultFile.parentFile!!), { KeystoreKeys.deviceKey(this) },
            deviceName = Build.MODEL, deviceModel = Build.MODEL,
        )
        val clipboard = SensitiveClipboard(
            AndroidClipboardPort(getSystemService(ClipboardManager::class.java)), appScope,
        )
        val m = AppModel(
            vault = repo, settings = settings, clipboard = clipboard,
            backoff = UnlockBackoff(SharedPrefsBackoffStore(store)), scope = appScope,
            monotonicMs = { SystemClock.elapsedRealtime() },
            joinNetwork = AndroidJoinNetwork(this, options.pairHosts),
            advert = AndroidPairingAdvert(this),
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
        const val DEFAULT_SETTINGS = "keylet.settings"
    }
}
