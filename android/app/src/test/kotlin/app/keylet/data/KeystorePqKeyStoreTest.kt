package app.keylet.data

import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.PqKeySlot
import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class KeystorePqKeyStoreTest {
    private lateinit var dir: File
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val id = "0123456789abcdef0123456789abcdef"
    private val seed = ByteArray(32) { it.toByte() }

    @Before fun setUp() { dir = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletpq").toFile() }
    @After fun tearDown() { dir.deleteRecursively() }

    private fun store(vaultId: String = id) = KeystorePqKeyStore(dir, { key }, FileDurableFiles, vaultId)

    private inline fun <reified E : Throwable> refuses(body: () -> Unit) {
        try { body(); fail("expected ${E::class.simpleName}") } catch (e: Throwable) { if (e !is E) throw e }
    }

    @Test fun emptyIsNullAndAStoredSeedComesBack() {
        val s = store()
        assertTrue(s.isRealKeystore())
        assertNull(s.load(PqKeySlot.ML_DSA_SEED))
        s.store(PqKeySlot.ML_DSA_SEED, seed.copyOf())
        assertArrayEquals(seed, s.load(PqKeySlot.ML_DSA_SEED))
        assertNull(s.load(PqKeySlot.X_WING_SEED))
        assertTrue(File(dir, "pq-mldsa-$id.bin").isFile)
    }

    @Test fun aFullSlotIsNeverOverwritten() {
        val s = store()
        s.store(PqKeySlot.X_WING_SEED, seed.copyOf())
        val before = File(dir, "pq-xwing-$id.bin").readBytes()
        refuses<KeyletException> { s.store(PqKeySlot.X_WING_SEED, ByteArray(32) { 9 }) }
        assertArrayEquals(before, File(dir, "pq-xwing-$id.bin").readBytes())
    }

    @Test fun damagedSwappedOrMovedBlobsThrow() {
        store().store(PqKeySlot.ML_DSA_SEED, seed.copyOf())
        val file = File(dir, "pq-mldsa-$id.bin")
        val good = file.readBytes()

        file.copyTo(File(dir, "pq-xwing-$id.bin"))
        refuses<KeyletException.Corrupt> { store().load(PqKeySlot.X_WING_SEED) }
        val other = "f".repeat(32)
        file.copyTo(File(dir, "pq-mldsa-$other.bin"))
        refuses<KeyletException.Corrupt> { store(other).load(PqKeySlot.ML_DSA_SEED) }

        file.writeBytes(good.copyOf().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() })
        refuses<KeyletException.Corrupt> { store().load(PqKeySlot.ML_DSA_SEED) }
        file.writeBytes(byteArrayOf(1, 2))
        refuses<KeyletException.Corrupt> { store().load(PqKeySlot.ML_DSA_SEED) }
        file.writeBytes(SealedBlob { key }.seal(ByteArray(31), "keylet/v1/android-pq/mldsa/$id".toByteArray()))
        refuses<KeyletException.Corrupt> { store().load(PqKeySlot.ML_DSA_SEED) }
    }

    @Test fun failuresAreKeyletExceptions() {
        val broken = KeystorePqKeyStore(dir, { error("keystore down") }, FileDurableFiles, id)
        refuses<KeyletException.Internal> { broken.store(PqKeySlot.ML_DSA_SEED, seed.copyOf()) }
        refuses<KeyletException.InvalidInput> { store().store(PqKeySlot.ML_DSA_SEED, ByteArray(16)) }
    }

    @Test fun onlyPendingOrAHexVaultIdIsAccepted() {
        assertEquals("pending", store(KeystorePqKeyStore.PENDING).vaultId)
        for (bad in listOf("", "../x", "ABCDEF0123456789ABCDEF0123456789", "0".repeat(31), "0".repeat(33))) {
            refuses<IllegalArgumentException> { store(bad) }
        }
    }
}
