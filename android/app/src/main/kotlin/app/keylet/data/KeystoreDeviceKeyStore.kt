package app.keylet.data

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device keys sealed with a Keystore AES-256-GCM key, no user authentication (ADR 0004 section 2).
 * Blob `device-keys-v1.bin` = 0x01 || iv[12] || ciphertext, AAD "keylet/v1/android-dk", in [directory].
 * [keyProvider] is the Keystore key by default; tests pass a plain AES key.
 */
class KeystoreDeviceKeyStore(
    private val directory: File,
    private val keyProvider: () -> SecretKey,
) : DeviceKeyStore {
    constructor(context: Context, directory: File) :
        this(directory, { KeystoreKeys.deviceKey(context) })

    private val blob get() = File(directory, BLOB_NAME)

    override fun load(): ByteArray? {
        val file = blob
        if (!file.isFile) return null
        return try {
            val bytes = file.readBytes()
            if (bytes.size <= 1 + IV_SIZE || bytes[0] != VERSION) return null
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(
                Cipher.DECRYPT_MODE, keyProvider(),
                GCMParameterSpec(TAG_BITS, bytes, 1, IV_SIZE),
            )
            cipher.updateAAD(AAD)
            cipher.doFinal(bytes, 1 + IV_SIZE, bytes.size - 1 - IV_SIZE)
        } catch (_: GeneralSecurityException) {
            null  // missing key or failed authentication: the caller makes new keys
        } catch (_: java.io.IOException) {
            null
        }
    }

    override fun save(keys: ByteArray) {
        directory.mkdirs()
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, keyProvider())
        cipher.updateAAD(AAD)
        val ct = cipher.doFinal(keys)
        val iv = cipher.iv
        check(iv.size == IV_SIZE) { "unexpected IV size" }
        val out = ByteArray(1 + IV_SIZE + ct.size)
        out[0] = VERSION
        iv.copyInto(out, 1)
        ct.copyInto(out, 1 + IV_SIZE)
        ct.fill(0)
        val tmp = File(directory, "$BLOB_NAME.tmp")
        tmp.writeBytes(out)
        out.fill(0)
        if (!tmp.renameTo(blob)) {
            tmp.delete()
            throw java.io.IOException("could not store device keys")
        }
    }

    override fun delete() {
        blob.delete()
    }

    override fun exists(): Boolean = blob.isFile

    companion object {
        const val BLOB_NAME = "device-keys-v1.bin"
        private const val VERSION: Byte = 1
        private const val IV_SIZE = 12
        private const val TAG_BITS = 128
        private const val TRANSFORM = "AES/GCM/NoPadding"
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
