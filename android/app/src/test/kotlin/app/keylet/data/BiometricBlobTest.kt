package app.keylet.data

import java.io.File
import java.nio.file.Files
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class BiometricBlobTest {
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val vaultId = "0123456789abcdef0123456789abcdef"
    private lateinit var dir: File

    @Before fun setUp() { dir = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletbio").toFile() }
    @After fun tearDown() { dir.deleteRecursively() }

    private fun enc() = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    private fun dec(blob: ByteArray) = Cipher.getInstance("AES/GCM/NoPadding")
        .apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, BiometricBlob.iv(blob))) }

    @Test fun roundTripAndFormat() {
        val luk = ByteArray(32) { it.toByte() }
        val blob = BiometricBlob.seal(enc(), luk.copyOf(), vaultId)
        assertEquals(1 + 12 + 32 + 16, blob.size)
        assertEquals(1.toByte(), blob[0])
        assertArrayEquals(luk, BiometricBlob.open(dec(blob), blob, vaultId))
    }

    @Test fun sealZeroFillsTheSecret() {
        val luk = ByteArray(32) { 9 }
        BiometricBlob.seal(enc(), luk, vaultId)
        assertTrue(luk.all { it == 0.toByte() })
    }

    @Test fun sealZeroFillsOnFailure() {
        val luk = ByteArray(32) { 9 }
        val notInitialised = Cipher.getInstance("AES/GCM/NoPadding")
        try { BiometricBlob.seal(notInitialised, luk, vaultId); fail() } catch (_: Exception) {}
        assertTrue(luk.all { it == 0.toByte() })
    }

    @Test fun wrongVaultIdFails() {
        val blob = BiometricBlob.seal(enc(), ByteArray(32) { 1 }, vaultId)
        try {
            BiometricBlob.open(dec(blob), blob, "f".repeat(32))
            fail("expected an authentication failure")
        } catch (_: GeneralSecurityException) {}
    }

    @Test fun wrongAadPrefixFails() {
        val c = enc()
        c.updateAAD("keylet/v1/android-dk".toByteArray() + vaultId.toByteArray())
        val ct = c.doFinal(ByteArray(32))
        val blob = byteArrayOf(1) + c.iv + ct
        try { BiometricBlob.open(dec(blob), blob, vaultId); fail() } catch (_: GeneralSecurityException) {}
    }

    @Test fun tamperedOrWrongVersionBlobFails() {
        val blob = BiometricBlob.seal(enc(), ByteArray(32) { 1 }, vaultId)
        val bad = blob.copyOf().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }
        try { BiometricBlob.open(dec(blob), bad, vaultId); fail() } catch (_: GeneralSecurityException) {}
        assertNull(BiometricBlob.iv(byteArrayOf(2) + ByteArray(60)))
        assertNull(BiometricBlob.iv(byteArrayOf(1, 2, 3)))
    }

    @Test fun eachSealUsesAFreshIv() {
        val a = BiometricBlob.seal(enc(), ByteArray(32), vaultId)
        val b = BiometricBlob.seal(enc(), ByteArray(32), vaultId)
        assertFalse(BiometricBlob.iv(a)!!.contentEquals(BiometricBlob.iv(b)!!))
    }

    @Test fun fileStoreWritesReadsAndDeletes() {
        val store = FileBiometricBlobStore(dir)
        assertFalse(store.exists()); assertNull(store.read())
        store.write(byteArrayOf(1, 2, 3))
        assertTrue(File(dir, "bio-v1.bin").isFile)
        assertArrayEquals(byteArrayOf(1, 2, 3), store.read())
        assertFalse(File(dir, "bio-v1.bin.tmp").exists())
        store.delete()
        assertFalse(store.exists())
    }
}
