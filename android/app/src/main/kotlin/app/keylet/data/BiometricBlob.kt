package app.keylet.data

import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import javax.crypto.Cipher

/** Where the sealed LUK lives; the file one is [FileBiometricBlobStore]. */
interface BiometricBlobStore {
    fun exists(): Boolean
    fun read(): ByteArray?
    fun write(blob: ByteArray)
    fun delete()
}

/**
 * Blob format `0x01 || iv[12] || GCM(LUK)[48]` with AAD `"keylet/v1/android-bio" || vault id` (ADR 0004 section 1).
 * Both helpers take a cipher that a biometric prompt has already authenticated.
 */
object BiometricBlob {
    const val VERSION: Byte = 1
    const val IV_SIZE = 12
    private val AAD_PREFIX = "keylet/v1/android-bio".toByteArray(Charsets.UTF_8)

    fun aad(vaultId: String): ByteArray = AAD_PREFIX + vaultId.toByteArray(Charsets.UTF_8)

    /** The IV stored in [blob], or null when it is not a version-1 blob. */
    fun iv(blob: ByteArray): ByteArray? =
        if (blob.size > 1 + IV_SIZE && blob[0] == VERSION) blob.copyOfRange(1, 1 + IV_SIZE) else null

    /** Encrypts [luk] with the authenticated encrypt [cipher]. [luk] is zero-filled before returning. */
    fun seal(cipher: Cipher, luk: ByteArray, vaultId: String): ByteArray {
        var ct: ByteArray? = null
        try {
            cipher.updateAAD(aad(vaultId))
            ct = cipher.doFinal(luk)
            val iv = cipher.iv
            if (iv == null || iv.size != IV_SIZE) throw GeneralSecurityException("unexpected IV size")
            val out = ByteArray(1 + IV_SIZE + ct.size)
            out[0] = VERSION
            iv.copyInto(out, 1)
            ct.copyInto(out, 1 + IV_SIZE)
            return out
        } finally {
            luk.fill(0)
            ct?.fill(0)
        }
    }

    /** Decrypts [blob] with the authenticated decrypt [cipher] (built from [iv]); the caller zero-fills the result. */
    fun open(cipher: Cipher, blob: ByteArray, vaultId: String): ByteArray {
        if (iv(blob) == null) throw GeneralSecurityException("not a biometric blob")
        cipher.updateAAD(aad(vaultId))
        return cipher.doFinal(blob, 1 + IV_SIZE, blob.size - 1 - IV_SIZE)
    }
}

class FileBiometricBlobStore(private val directory: File) : BiometricBlobStore {
    private val file get() = File(directory, NAME)

    override fun exists(): Boolean = file.isFile

    override fun read(): ByteArray? = try {
        if (file.isFile) file.readBytes() else null
    } catch (_: IOException) {
        null
    }

    override fun write(blob: ByteArray) {
        directory.mkdirs()
        val tmp = File(directory, "$NAME.tmp")
        tmp.writeBytes(blob)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IOException("could not store the biometric blob")
        }
    }

    override fun delete() {
        file.delete()
    }

    companion object {
        const val NAME = "bio-v1.bin"
    }
}
