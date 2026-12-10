package app.keylet

import app.keylet.data.BiometricBlob
import app.keylet.data.BiometricBlobStore
import app.keylet.data.BiometricKeyPort
import app.keylet.data.BiometricKeys
import app.keylet.data.KeyletSettings
import app.keylet.platform.BiometricAuthenticator
import app.keylet.platform.BiometricAvailability
import app.keylet.platform.BiometricResult
import app.keylet.policy.BiometricOffer
import app.keylet.policy.BiometricPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Fingerprint unlock orchestration (ADR 0004 section 1): turning it on and off, unlocking, and the cleanup when the
 * sealed secret goes stale. Holds no secrets; every LUK array is zero-filled inside [BiometricBlob] and
 * [AppModel.unlockWithSecret].
 */
class BiometricController(
    private val model: AppModel,
    private val settings: KeyletSettings,
    private val keys: BiometricKeyPort,
    private val blobs: BiometricBlobStore,
    private val authenticator: BiometricAuthenticator,
    private val policy: BiometricPolicy,
    private val scope: CoroutineScope,
    private val promptTitle: String,
    private val negativeLabel: String,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    /** Why fingerprint unlock was turned off or interrupted; the unlock screen shows a message for it. */
    enum class Notice { PasswordChanged, EnrollmentChanged, Reset, LockedOut }

    enum class UnlockOutcome { Unlocked, NotOffered, Cancelled, FellBack, Failed }
    enum class EnableOutcome { Enabled, WrongPassword, Cancelled, Failed }

    private val _notice = MutableStateFlow<Notice?>(null)
    val notice: StateFlow<Notice?> = _notice.asStateFlow()

    private val _reEnableOffer = MutableStateFlow(false)
    /** True when a dialog should offer to turn fingerprint unlock back on. */
    val reEnableOffer: StateFlow<Boolean> = _reEnableOffer.asStateFlow()

    private val _enabled = MutableStateFlow(settings.biometricEnabled)
    val enabled: StateFlow<Boolean> = _enabled.asStateFlow()

    private var reEnablePending = false
    private var autoPromptedSession = -1L

    init {
        model.onPasswordChanged = { onPasswordChanged() }
        scope.launch {
            model.phase.collect { p ->
                if (p == AppModel.Phase.Unlocked) {
                    _notice.value = null
                    if (reEnablePending) {
                        reEnablePending = false
                        if (authenticator.availability() == BiometricAvailability.Available) _reEnableOffer.value = true
                    }
                }
            }
        }
    }

    fun availability(): BiometricAvailability = authenticator.availability()

    fun offer(): BiometricOffer = policy.evaluate(
        enabled = settings.biometricEnabled,
        blobExists = blobs.exists(),
        hardwareAvailable = authenticator.availability() == BiometricAvailability.Available,
        lastPasswordUnlockAtMs = settings.lastPasswordUnlockAtMs,
    )

    val isOffered: Boolean get() = offer() is BiometricOffer.Offered

    /** True once per locked session, so the unlock screen prompts on entry but not again after a cancel. */
    fun takeAutoPrompt(sessionId: Long): Boolean {
        if (autoPromptedSession == sessionId) return false
        autoPromptedSession = sessionId
        return true
    }

    fun clearNotice() { _notice.value = null }

    // region Turning on and off

    /** Settings: re-checks the master password (back-off applies), then wraps this device's secret. */
    suspend fun enable(password: String): EnableOutcome {
        if (!model.verifyPassword(password)) return EnableOutcome.WrongPassword
        settings.lastPasswordUnlockAtMs = nowMs()  // the password was just typed
        return wrap()
    }

    /** The "turn on again" dialog: the password was typed moments ago, so only the recent-auth window is needed. */
    suspend fun reEnable(): EnableOutcome {
        _reEnableOffer.value = false
        if (!model.isRecentlyAuthenticated()) return EnableOutcome.Failed
        return wrap()
    }

    fun dismissReEnable() { _reEnableOffer.value = false }

    fun disable() {
        cleanup()
    }

    private suspend fun wrap(): EnableOutcome {
        val vaultId = model.vaultId() ?: return EnableOutcome.Failed
        var done = false
        try {
            val cipher = try { keys.encryptCipher() } catch (e: Exception) { return EnableOutcome.Failed }
            return when (val r = authenticator.authenticate(cipher, promptTitle, negativeLabel)) {
                is BiometricResult.Success -> {
                    val luk = model.unlockSecret() ?: return EnableOutcome.Failed
                    val blob = try {
                        BiometricBlob.seal(r.cipher, luk, vaultId)
                    } catch (e: Exception) {
                        return EnableOutcome.Failed
                    }
                    blobs.write(blob)
                    blob.fill(0)
                    settings.biometricEnabled = true
                    _enabled.value = true
                    done = true
                    EnableOutcome.Enabled
                }
                BiometricResult.Cancelled -> EnableOutcome.Cancelled
                BiometricResult.LockedOut -> { _notice.value = Notice.LockedOut; EnableOutcome.Failed }
                BiometricResult.Failed -> EnableOutcome.Failed
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return EnableOutcome.Failed
        } finally {
            if (!done) {
                // Nothing was stored: leave no key behind either (unless a working setup already exists).
                if (!blobs.exists()) keys.delete()
            }
        }
    }

    // endregion

    // region Unlocking

    suspend fun unlock(): UnlockOutcome {
        if (!isOffered) return UnlockOutcome.NotOffered
        val vaultId = model.vaultId() ?: return UnlockOutcome.Failed
        val blob = blobs.read() ?: return fallBack(Notice.Reset)
        val iv = BiometricBlob.iv(blob) ?: return fallBack(Notice.Reset)
        val cipher = try {
            keys.decryptCipher(iv)
        } catch (e: BiometricKeys.Invalidated) {
            return fallBack(Notice.EnrollmentChanged)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return fallBack(Notice.Reset)
        }
        return when (val r = authenticator.authenticate(cipher, promptTitle, negativeLabel)) {
            is BiometricResult.Success -> {
                val luk = try {
                    BiometricBlob.open(r.cipher, blob, vaultId)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    return fallBack(Notice.Reset)
                }
                when (model.unlockWithSecret(luk)) {
                    AppModel.SecretUnlock.Ok -> UnlockOutcome.Unlocked
                    AppModel.SecretUnlock.Stale -> fallBack(Notice.PasswordChanged)
                    AppModel.SecretUnlock.Failed -> UnlockOutcome.Failed
                }
            }
            BiometricResult.Cancelled -> UnlockOutcome.Cancelled
            BiometricResult.LockedOut -> { _notice.value = Notice.LockedOut; UnlockOutcome.FellBack }
            BiometricResult.Failed -> UnlockOutcome.Failed
        }
    }

    /** Deletes the key and blob, turns the switch off and asks for the password once. */
    private fun fallBack(notice: Notice): UnlockOutcome {
        cleanup()
        _notice.value = notice
        reEnablePending = true
        return UnlockOutcome.FellBack
    }

    private fun cleanup() {
        keys.delete()
        blobs.delete()
        settings.biometricEnabled = false
        _enabled.value = false
    }

    /** Change Password succeeded here, so the sealed secret is stale: drop it and offer to seal the new one. */
    private fun onPasswordChanged() {
        val was = settings.biometricEnabled || blobs.exists()
        cleanup()
        if (was && authenticator.availability() == BiometricAvailability.Available) _reEnableOffer.value = true
    }

    // endregion
}
