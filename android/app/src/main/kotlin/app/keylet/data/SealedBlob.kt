package app.keylet.data

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** `0x01 || iv[12] || AES-256-GCM ciphertext` with the caller's AAD (ADR 0004 section 2). */
internal class SealedBlob(private val keyProvider: () -> SecretKey) {
    fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, keyProvider())
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plain)
        val iv = cipher.iv
        check(iv.size == IV_SIZE) { "unexpected IV size" }
        val out = ByteArray(1 + IV_SIZE + ct.size)
        out[0] = VERSION
        iv.copyInto(out, 1)
        ct.copyInto(out, 1 + IV_SIZE)
        ct.fill(0)
        return out
    }

    /** The caller zero-fills the result. */
    fun open(blob: ByteArray, aad: ByteArray): ByteArray {
        if (blob.size <= 1 + IV_SIZE || blob[0] != VERSION) throw GeneralSecurityException("not a sealed blob")
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, keyProvider(), GCMParameterSpec(TAG_BITS, blob, 1, IV_SIZE))
        cipher.updateAAD(aad)
        return cipher.doFinal(blob, 1 + IV_SIZE, blob.size - 1 - IV_SIZE)
    }

    private companion object {
        const val VERSION: Byte = 1
        const val IV_SIZE = 12
        const val TAG_BITS = 128
        const val TRANSFORM = "AES/GCM/NoPadding"
    }
}
