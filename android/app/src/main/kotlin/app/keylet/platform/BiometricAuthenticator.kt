package app.keylet.platform

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import javax.crypto.Cipher
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

enum class BiometricAvailability { Available, NoneEnrolled, Unavailable }

sealed interface BiometricResult {
    /** The user authenticated; [cipher] is now usable. */
    class Success(val cipher: Cipher) : BiometricResult
    /** Cancelled, or the "Use password" button. */
    data object Cancelled : BiometricResult
    /** Too many wrong attempts. */
    data object LockedOut : BiometricResult
    data object Failed : BiometricResult
}

/** A Class 3 biometric prompt bound to a cipher; faked in tests. */
interface BiometricAuthenticator {
    fun availability(): BiometricAvailability
    suspend fun authenticate(cipher: Cipher, title: String, negativeButton: String): BiometricResult
}

/** The framework prompt (API 30+), so no androidx.biometric or FragmentActivity is needed. */
class AndroidBiometricAuthenticator(private val context: Context) : BiometricAuthenticator {
    override fun availability(): BiometricAvailability {
        val manager = context.getSystemService(BiometricManager::class.java) ?: return BiometricAvailability.Unavailable
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.Available
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricAvailability.NoneEnrolled
            else -> BiometricAvailability.Unavailable
        }
    }

    override suspend fun authenticate(cipher: Cipher, title: String, negativeButton: String): BiometricResult =
        suspendCancellableCoroutine { cont ->
            val signal = CancellationSignal()
            cont.invokeOnCancellation { signal.cancel() }
            val executor = context.mainExecutor
            val prompt = BiometricPrompt.Builder(context)
                .setTitle(title)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton(negativeButton, executor) { _, _ -> if (cont.isActive) cont.resume(BiometricResult.Cancelled) }
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(cipher), signal, executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val c = result.cryptoObject?.cipher
                        if (cont.isActive) cont.resume(if (c != null) BiometricResult.Success(c) else BiometricResult.Failed)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        val r = when (errorCode) {
                            BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
                            BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> BiometricResult.Cancelled
                            BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
                            BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT -> BiometricResult.LockedOut
                            else -> BiometricResult.Failed
                        }
                        if (cont.isActive) cont.resume(r)
                    }
                },
            )
        }
}
