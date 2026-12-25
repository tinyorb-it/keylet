package app.keylet.data

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Device keys sealed with a Keystore AES-256-GCM key, no user authentication (ADR 0004 section 2).
 * Blob `device-keys-v1.bin` = 0x01 || iv[12] || ciphertext, AAD "keylet/v1/android-dk", in [directory].
 * [keyProvider] is the Keystore key by default; tests pass a plain AES key.
 */
class KeystoreDeviceKeyStore(
    private val directory: File,
    private val durable: DurableFiles = FileDurableFiles,
    keyProvider: () -> SecretKey,
) : DeviceKeyStore {
    constructor(context: Context, directory: File) :
        this(directory, keyProvider = { KeystoreKeys.deviceKey(context) })

    private val sealed = SealedBlob(keyProvider)
    private val blob get() = File(directory, BLOB_NAME)

    override fun load(): ByteArray? {
        val file = blob
        if (!file.isFile) return null
        return try {
            sealed.open(file.readBytes(), AAD)
        } catch (_: GeneralSecurityException) {
            null  // missing key or failed authentication: the caller makes new keys
        } catch (_: java.io.IOException) {
            null
        }
    }

    override fun save(keys: ByteArray) = durable.write(blob, sealed.seal(keys, AAD))

    override fun delete() = durable.delete(blob)

    override fun exists(): Boolean = !durable.isAbsent(blob)

    companion object {
        const val BLOB_NAME = "device-keys-v1.bin"
        private val AAD = "keylet/v1/android-dk".toByteArray(Charsets.UTF_8)
    }
}

internal object KeystoreKeys {
    private const val PROVIDER = "AndroidKeyStore"
    const val DEVICE_KEY_ALIAS = "keylet.dk.v1"

    @Synchronized
    fun deviceKey(context: Context): SecretKey {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (ks.getKey(DEVICE_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // fall back to the TEE
            }
        }
        return generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            DEVICE_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        gen.init(spec)
        return gen.generateKey()
    }
}
