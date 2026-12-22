package app.keylet.data

import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class KeystoreDeviceKeyStoreTest {
    private lateinit var dir: File
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private lateinit var store: KeystoreDeviceKeyStore

    @Before fun setUp() {
        dir = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletdk").toFile()
        store = KeystoreDeviceKeyStore(dir) { key }
    }

    @After fun tearDown() { dir.deleteRecursively() }

    @Test fun roundTripsAndUsesTheBlobFormat() {
        val keys = ByteArray(64) { it.toByte() }
        store.save(keys)
        val blob = File(dir, "device-keys-v1.bin").readBytes()
        assertEquals(1.toByte(), blob[0])
        assertEquals(1 + 12 + 64 + 16, blob.size)
        assertArrayEquals(keys, store.load())
    }

    @Test fun missingBlobIsNull() = assertNull(store.load())

    @Test fun tamperedBlobIsNull() {
        store.save(ByteArray(32) { 7 })
        val f = File(dir, "device-keys-v1.bin")
        val b = f.readBytes()
        b[b.size - 1] = (b.last().toInt() xor 1).toByte()
        f.writeBytes(b)
        assertNull(store.load())
    }

    @Test fun wrongKeyIsNull() {
        store.save(ByteArray(32) { 7 })
        val other = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        assertNull(KeystoreDeviceKeyStore(dir) { other }.load())
    }

    @Test fun wrongVersionOrTruncatedIsNull() {
        val f = File(dir, "device-keys-v1.bin")
        f.writeBytes(byteArrayOf(2) + ByteArray(40))
        assertNull(store.load())
        f.writeBytes(byteArrayOf(1, 2, 3))
        assertNull(store.load())
    }

    @Test fun deleteRemovesTheBlob() {
        store.save(ByteArray(32))
        store.delete()
        assertFalse(File(dir, "device-keys-v1.bin").exists())
        assertNull(store.load())
    }

    @Test fun eachSaveUsesAFreshIv() {
        store.save(ByteArray(32))
        val a = File(dir, "device-keys-v1.bin").readBytes().copyOfRange(1, 13)
        store.save(ByteArray(32))
        val b = File(dir, "device-keys-v1.bin").readBytes().copyOfRange(1, 13)
        assertTrue(!a.contentEquals(b))
    }
}
