package app.keylet.data

import app.keylet.core.ffi.CutoverPhaseRecord
import app.keylet.core.ffi.KdfClass
import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.KeyletVault
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.SponsorBundle
import app.keylet.core.ffi.generateDeviceKeys
import app.keylet.core.ffi.newVaultId
import java.io.File
import java.io.IOException
import java.nio.file.Files
import javax.crypto.KeyGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** Joining, its clean-up and creating, with real files, blobs and the real Rust core. */
class VaultJoinTest {
    private class FaultyFiles : DurableFiles {
        var stuck: (File) -> Boolean = { false }
        var unlistable = false
        var failWrite: (File) -> Boolean = { false }
        override fun write(file: File, bytes: ByteArray) {
            if (failWrite(file)) throw IOException("write")
            FileDurableFiles.write(file, bytes)
        }
        override fun delete(file: File) {
            if (stuck(file) && file.exists()) throw IOException("delete")
            FileDurableFiles.delete(file)
        }
        override fun list(directory: File) = if (unlistable) null else FileDurableFiles.list(directory)
    }

    private val pw = "correct horse battery staple"
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private lateinit var root: File
    private lateinit var dir: File
    private lateinit var vaultFile: File
    private val files = FaultyFiles()

    @Before fun setUp() {
        root = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletjoin").toFile()
        dir = File(root, "vault")
        vaultFile = File(dir, "vault.keyletdb")
    }

    @After fun tearDown() { root.deleteRecursively() }

    private fun deviceKeys(durable: DurableFiles = files) = KeystoreDeviceKeyStore(dir, durable) { key }

    private fun repo(store: DeviceKeyStore = deviceKeys()) =
        VaultRepository(vaultFile, store, { key }, io = Dispatchers.Unconfined, durable = files)

    private fun names(): Set<String> = dir.list()?.toSet() ?: emptySet()

    private fun blobs() = names().filter { it.startsWith("pq-") || it.startsWith("device-keys") }.toSet()

    private fun sponsor(record: ByteArray): SponsorBundle {
        val keys = generateDeviceKeys()
        val vault = KeyletVault.create(
            File(root, "sponsor.keyletdb").path, pw, KdfClass.CONSTRAINED, keys, newVaultId(),
        )
        vault.add(LoginInput("Shared", "me", "s3cret", listOf("https://m.example.com"), "", null, false))
        return vault.sponsor(pw, record).also { vault.lock(); vault.destroy() }
    }

    private suspend inline fun <reified E : Throwable> refuses(body: () -> Unit) {
        try { body(); fail("expected ${E::class.simpleName}") } catch (e: Throwable) { if (e !is E) throw e }
    }

    @Test fun joinsForRealAfterAWrongPasswordAndSurvivesReopening() = runBlocking {
        val r = repo()
        val bundle = sponsor(r.beginJoin())
        assertEquals(setOf("pq-mldsa-pending.bin", "pq-xwing-pending.bin"), names())

        refuses<KeyletException.WrongPassword> { r.join(bundle.welcome, bundle.export, "wrong password") }
        assertEquals(setOf("pq-mldsa-pending.bin", "pq-xwing-pending.bin"), names())

        r.join(bundle.welcome, bundle.export, pw)
        assertEquals(listOf("Shared"), r.items().map { it.title })
        assertTrue(r.canEdit())
        val id = r.vaultId()
        assertEquals(setOf("device-keys-v1.bin", "pq-mldsa-$id.bin", "pq-xwing-$id.bin"), blobs())
        assertFalse("joining" in names())
        r.lock()
        r.close()

        val again = repo()
        assertTrue(again.vaultExists())
        again.unlock(pw)
        assertTrue(again.canEdit())
        assertEquals("s3cret", again.login(again.items().single().id).password)
        assertEquals(setOf("device-keys-v1.bin", "pq-mldsa-$id.bin", "pq-xwing-$id.bin"), blobs())
        again.close()
    }

    @Test fun joinsAVaultWithPostQuantumProtection() = runBlocking {
        val r = repo()
        val record = r.beginJoin()
        val sponsorDir = File(root, "sponsor").apply { mkdirs() }
        val owner = KeyletVault.create(
            File(sponsorDir, "sponsor.keyletdb").path, pw, KdfClass.CONSTRAINED, generateDeviceKeys(), newVaultId(),
        )
        val chain: ByteArray
        val bundle: SponsorBundle
        try {
            owner.setKeyStore(KeystorePqKeyStore(sponsorDir, { key }, FileDurableFiles, owner.vaultId()))
            owner.add(LoginInput("Shared", "me", "s3cret", listOf("https://m.example.com"), "", null, false))
            val preview = owner.upgradePreview()
            assertNull(preview.blocked)
            chain = owner.upgradeVaultProtection(pw, preview.invitees)
            val status = owner.cutoverStatus()
            assertNotEquals(CutoverPhaseRecord.NOT_STARTED, status.phase)
            assertFalse(status.upgradeAvailable)
            assertArrayEquals(chain, status.chainId)
            bundle = owner.sponsor(pw, record)
        } finally {
            owner.lock()
            owner.destroy()
        }

        r.join(bundle.welcome, bundle.export, pw)
        assertEquals(listOf("Shared"), r.items().map { it.title })
        assertTrue(r.canEdit())
        val id = r.vaultId()
        assertTrue(blobs().containsAll(listOf("device-keys-v1.bin", "pq-mldsa-$id.bin", "pq-xwing-$id.bin")))
        assertFalse("pq-mldsa-pending.bin" in names() || "pq-xwing-pending.bin" in names())
        r.lock()
        r.close()

        val again = repo()
        again.unlock(pw)
        assertTrue(again.canEdit())
        assertEquals("s3cret", again.login(again.items().single().id).password)
        again.lock()
        again.close()

        // The repository doesn't expose the protection status, so ask the core: this phone is on the chain.
        val joined = KeyletVault.open(vaultFile.path)
        try {
            joined.setKeyStore(KeystorePqKeyStore(dir, { key }, FileDurableFiles, id))
            joined.unlock(pw, deviceKeys().load()!!)
            val status = joined.cutoverStatus()
            assertArrayEquals(chain, status.chainId)
            assertNotEquals(CutoverPhaseRecord.NOT_STARTED, status.phase)
            assertFalse(status.upgradeAvailable)
        } finally {
            joined.lock()
            joined.destroy()
        }
    }

    @Test fun joinIsRefusedWhenAVaultExistsAndItsKeysStay() = runBlocking {
        val r = repo()
        val bundle = sponsor(r.beginJoin())
        r.cancelJoin()
        r.create(pw)
        val device = File(dir, "device-keys-v1.bin").readBytes()
        refuses<VaultException.AlreadyExists> { r.beginJoin() }
        refuses<VaultException.PairingStopped> { r.join(bundle.welcome, bundle.export, pw) }
        r.close()

        // Pending keys made before the vault appeared: the join still touches nothing.
        val other = File(root, "other")
        vaultFile.parentFile!!.renameTo(other)
        val late = repo()
        val second = late.beginJoin().let { File(root, "sponsor.keyletdb").delete(); sponsor(it) }
        other.listFiles()!!.forEach { it.copyTo(File(dir, it.name), overwrite = true) }
        refuses<VaultException.AlreadyExists> { late.join(second.welcome, second.export, pw) }
        assertArrayEquals(device, File(dir, "device-keys-v1.bin").readBytes())
        assertTrue(vaultFile.isFile)
        late.close()
        val again = repo()
        again.unlock(pw)
        assertTrue(again.canEdit())
        again.close()
    }

    private fun halfJoined() {
        dir.mkdirs()
        listOf(
            "joining", "vault.keyletdb", "vault.keyletdb-wal", "vault.keyletdb-shm", "vault.keyletdb-journal",
            "device-keys-v1.bin", "pq-mldsa-${"a".repeat(32)}.bin", "pq-xwing-pending.bin", "joining.tmp",
        ).forEach { File(dir, it).writeText("x") }
    }

    @Test fun aKilledJoinIsCleanedAtStart() = runBlocking {
        halfJoined()
        assertFalse(repo().vaultExists())
        assertTrue(names().isEmpty())
    }

    @Test fun pendingSeedsAndTemporaryFilesAreDroppedAtStart() = runBlocking {
        dir.mkdirs()
        listOf("pq-mldsa-pending.bin", "device-keys-v1.bin.tmp", "device-keys-v1.bin").forEach { File(dir, it).writeText("x") }
        repo().vaultExists()
        assertEquals(setOf("device-keys-v1.bin"), names())
    }

    @Test fun aVaultThatCannotBeRemovedKeepsTheKeysAndIsNeverOpened() = runBlocking {
        halfJoined()
        files.stuck = { it.name == "vault.keyletdb" }
        val r = repo()
        refuses<VaultException.Storage> { r.vaultExists() }
        refuses<VaultException.Storage> { r.unlock(pw) }
        refuses<VaultException.Storage> { r.create(pw) }
        assertTrue(names().containsAll(listOf("joining", "vault.keyletdb", "device-keys-v1.bin", "pq-xwing-pending.bin")))
        files.stuck = { false }
        assertFalse(r.vaultExists())
        assertTrue(names().isEmpty())
    }

    @Test fun anUnlistableDirectoryDeletesNothing() = runBlocking {
        halfJoined()
        val before = names()
        files.unlistable = true
        refuses<VaultException.Storage> { repo().vaultExists() }
        assertEquals(before, names())
    }

    @Test fun aMarkerThatCannotBeRemovedFailsTheJoin() = runBlocking {
        val r = repo()
        val bundle = sponsor(r.beginJoin())
        var failures = 1
        files.stuck = { it.name == "joining" && failures-- > 0 }
        refuses<VaultException.Storage> { r.join(bundle.welcome, bundle.export, pw) }
        assertFalse(r.vaultExists())
        assertTrue(names().isEmpty())
        refuses<KeyletException.Locked> { r.items() }
        refuses<VaultException.PairingStopped> { r.join(bundle.welcome, bundle.export, pw) }
    }

    @Test fun aMarkerThatStaysBlocksUntilItCanBeRemoved() = runBlocking {
        val r = repo()
        val bundle = sponsor(r.beginJoin())
        files.stuck = { it.name == "joining" }
        refuses<VaultException.Storage> { r.join(bundle.welcome, bundle.export, pw) }
        refuses<VaultException.Storage> { r.vaultExists() }
        assertFalse(vaultFile.exists())
        files.stuck = { false }
        assertFalse(r.vaultExists())
        assertTrue(names().isEmpty())
    }

    @Test fun aFailedWriteDuringJoinLeavesNothing() = runBlocking {
        val r = repo()
        val bundle = sponsor(r.beginJoin())
        files.failWrite = { it.name.startsWith("pq-xwing") }
        refuses<Exception> { r.join(bundle.welcome, bundle.export, pw) }
        assertTrue(names().isEmpty())
    }

    @Test fun createFailingWhileAVaultFileIsPresentKeepsTheKeys() = runBlocking {
        val real = deviceKeys()
        val planting = object : DeviceKeyStore by real {
            override fun save(keys: ByteArray) {
                real.save(keys)
                vaultFile.writeText("not a vault")
            }
        }
        files.stuck = { it.name == "vault.keyletdb" }
        refuses<KeyletException> { repo(planting).create(pw) }
        assertTrue("device-keys-v1.bin" in names())
        assertTrue(vaultFile.isFile)
    }

    @Test fun cancelJoinIsIdempotent() = runBlocking {
        val r = repo()
        r.cancelJoin()
        val bundle = sponsor(r.beginJoin())
        r.cancelJoin()
        r.cancelJoin()
        assertTrue(names().isEmpty())
        refuses<VaultException.PairingStopped> { r.join(bundle.welcome, bundle.export, pw) }
    }

    @Test fun badWelcomeBytesLeaveNothing() = runBlocking {
        val r = repo()
        r.beginJoin()
        refuses<KeyletException> { r.join(ByteArray(40) { 3 }, ByteArray(10), pw) }
        assertTrue(names().isEmpty())
        assertFalse(r.vaultExists())
    }

    @Test fun aBadCodeStartsNoPairingAndLeavesNothing() = runBlocking {
        refuses<KeyletException.InvalidInput> { repo().startJoinerPairing("nonsense", emptyList()) }
        assertTrue(names().isEmpty())
    }
}
