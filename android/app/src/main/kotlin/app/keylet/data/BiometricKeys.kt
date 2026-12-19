package app.keylet.data

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The biometric key as the controller sees it; tests use a plain AES key. */
interface BiometricKeyPort {
    /** An encrypt cipher for a fresh IV; creates the key if absent. Must be authenticated through a prompt before use. */
    fun encryptCipher(): Cipher

    /** A decrypt cipher for [iv]. Throws [BiometricKeys.Invalidated] when the key is gone or no longer valid. */
    fun decryptCipher(iv: ByteArray): Cipher

    fun delete()
}

/**
 * The Keystore key that wraps the Local Unlock Key (ADR 0004 section 1): AES-256-GCM, every use needs a Class 3
 * biometric (no device-PIN fallback), invalidated by new enrolments, never usable on a locked device.
 */
class BiometricKeys(private val context: Context) : BiometricKeyPort {
    /** The key is missing or permanently invalidated (a fingerprint was added or removed). */
    class Invalidated(cause: Throwable? = null) : GeneralSecurityException("biometric key invalidated", cause)

    @Synchronized
    override fun encryptCipher(): Cipher {
        return try {
            Cipher.getInstance(TRANSFORM).also { it.init(Cipher.ENCRYPT_MODE, getOrCreate()) }
        } catch (_: KeyPermanentlyInvalidatedException) {
            delete()  // an old key from before a new enrolment: start over with a fresh one
            Cipher.getInstance(TRANSFORM).also { it.init(Cipher.ENCRYPT_MODE, getOrCreate()) }
        }
    }

    @Synchronized
    override fun decryptCipher(iv: ByteArray): Cipher {
        val key = try {
            keyStore().getKey(ALIAS, null) as? SecretKey
        } catch (e: UnrecoverableKeyException) {
            throw Invalidated(e)
        } ?: throw Invalidated()
        return try {
            Cipher.getInstance(TRANSFORM).also { it.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv)) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw Invalidated(e)
        }
    }

    @Synchronized
    override fun delete() {
        runCatching { keyStore().deleteEntry(ALIAS) }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun getOrCreate(): SecretKey {
        (keyStore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            try {
                return generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // fall back to the TEE
            }
        }
        return generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        gen.init(spec)
        return gen.generateKey()
    }

    companion object {
        const val ALIAS = "keylet.bio.v1"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
    }
}
