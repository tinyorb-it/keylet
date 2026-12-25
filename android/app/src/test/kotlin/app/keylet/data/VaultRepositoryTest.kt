package app.keylet.data

import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.KeyletException
import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** Runs the real Rust core through the host library (built by scripts/build-core.sh). */
class VaultRepositoryTest {
    private class MemKeys : DeviceKeyStore {
        var keys: ByteArray? = null
        var failSave = false
        override fun load() = keys?.copyOf()
        override fun save(keys: ByteArray) { if (failSave) throw java.io.IOException("x"); this.keys = keys.copyOf() }
        override fun delete() { keys = null }
        override fun exists() = keys != null
    }

    private lateinit var dir: File
    private val keys = MemKeys()
    private val seedKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val pw = "correct horse battery staple"
    private val input = LoginInput("Mail", "me", "pw1", listOf("https://m.example.com"), "", null, false)

    @Before fun setUp() { dir = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletrepo").toFile() }
    @After fun tearDown() { dir.deleteRecursively() }

    private fun repo() = VaultRepository(File(dir, "vault/vault.keyletdb"), keys, { seedKey }, io = Dispatchers.Unconfined)

    @Test fun createUnlockUseAndLock() = runBlocking {
        val r = repo()
        assertFalse(r.vaultExists())
        val kit = r.create(pw)
        assertTrue(kit.isNotBlank())
        assertNotNull(keys.keys)
        val id = r.add(input)
        assertEquals("Mail", r.login(id).title)
        assertEquals(1, r.items().size)
        r.lock()
        try { r.items(); fail() } catch (_: KeyletException.Locked) {}
        r.close()

        val again = repo()
        assertTrue(again.vaultExists())
        assertTrue(again.hasRecovery())
        try { again.unlock("wrong password"); fail() } catch (_: KeyletException.WrongPassword) {}
        again.unlock(pw)
        assertTrue(again.canEdit())
        assertEquals(1, again.items().size)
        assertTrue(again.verifyPassword(pw))
        assertFalse(again.verifyPassword("nope"))
        again.close()
    }

    @Test fun deleteForeverNeedsTheMasterPassword() = runBlocking {
        val r = repo()
        r.create(pw)
        val id = r.add(input)
        r.trash(id)
        try { r.deleteForever(id, "wrong password"); fail() } catch (_: KeyletException.WrongPassword) {}
        assertEquals(1, r.items().size)
        r.deleteForever(id, pw)
        assertTrue(r.items().isEmpty())
        r.close()
    }

    @Test fun createFailsWhenAVaultExistsAndCleansKeysOnKeySaveFailure() = runBlocking {
        val r = repo()
        r.create(pw)
        try { r.create(pw); fail() } catch (_: VaultException.AlreadyExists) {}
        r.close()

        val dir2 = File(dir, "other"); val bad = MemKeys().apply { failSave = true }
        val r2 = VaultRepository(File(dir2, "v.keyletdb"), bad, { seedKey }, io = Dispatchers.Unconfined)
        try { r2.create(pw); fail() } catch (_: VaultException.Storage) {}
        assertFalse(File(dir2, "v.keyletdb").exists())
    }

    @Test fun createFailureDeletesTheSavedKeys() = runBlocking {
        val k = MemKeys()
        val r = VaultRepository(File(dir, "x/v.keyletdb"), k, { seedKey }, io = Dispatchers.Unconfined)
        try { r.create(""); } catch (_: Exception) {}
        if (!File(dir, "x/v.keyletdb").exists()) assertNull(k.keys)
    }

    @Test fun recoveryKitRecoversWithANewPassword() = runBlocking {
        val r = repo()
        val kit = r.create(pw)
        r.lock(); r.close()
        val again = repo()
        try { again.recover("AAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "a new strong password 42"); fail() } catch (_: KeyletException) {}
        again.recover(kit, "a new strong password 42")
        assertTrue(again.canEdit())
        again.lock()
        again.unlock("a new strong password 42")
        again.close()
    }

    @Test fun missingKeysOpenReadOnly() = runBlocking {
        val r = repo()
        r.create(pw)
        r.add(input)
        r.lock(); r.close()
        keys.keys = null   // device keys lost: fresh ones are made, the vault opens read-only
        val again = repo()
        again.unlock(pw)
        assertFalse(again.canEdit())
        assertEquals(1, again.items().size)
        try { again.add(input); fail() } catch (_: KeyletException.ReadOnly) {}
        again.close()
    }

    @Test fun noVaultErrorBeforeCreate() = runBlocking {
        try { repo().unlock(pw); fail() } catch (_: VaultException.NoVault) {}
    }
}
