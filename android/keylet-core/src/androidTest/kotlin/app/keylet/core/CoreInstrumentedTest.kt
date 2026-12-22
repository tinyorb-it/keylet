package app.keylet.core

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import app.keylet.core.ffi.KdfClass
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.KeyletVault
import app.keylet.core.ffi.generateDeviceKeys
import app.keylet.core.ffi.newVaultId
import java.io.File
import java.util.UUID
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class CoreInstrumentedTest {
    private lateinit var dir: File
    private val password = "correct horse battery staple"

    @Before
    fun setUp() {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        dir = File(cache, "keylet-test-${UUID.randomUUID()}").also { it.mkdirs() }
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun deviceIsArm64() {
        assertTrue(Build.SUPPORTED_ABIS.contains("arm64-v8a"))
    }

    @Test
    fun createUnlockAndRead() {
        val path = File(dir, "vault").absolutePath
        val keys = generateDeviceKeys()
        val vaultId = newVaultId()

        val itemId = KeyletVault.create(path, password, KdfClass.PHONE, keys, vaultId).use { vault ->
            assertNotNull(vault.takeRecoveryKit())
            val id = vault.add(
                LoginInput(
                    title = "Example",
                    username = "alice",
                    password = "hunter2",
                    urls = listOf("https://example.com"),
                    notes = "",
                    totp = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
                    favorite = false,
                ),
            )
            vault.lock()
            id
        }

        KeyletVault.open(path).use { vault ->
            try {
                vault.unlock("wrong password", keys)
                fail("wrong password must not unlock")
            } catch (_: KeyletException.WrongPassword) {
            }
            vault.unlock(password, keys)

            assertEquals(1, vault.list().size)
            val login = vault.get(itemId)
            assertEquals("Example", login.title)
            assertEquals("alice", login.username)
            assertEquals("hunter2", login.password)
            assertEquals(listOf("https://example.com"), login.urls)

            val code = vault.totp(itemId, 59UL)
            assertNotNull(code)
            assertTrue(Regex("\\d{6}").matches(code!!.code))

            val secret = vault.unlockSecret()
            vault.lock()
            vault.unlockWithSecret(secret, keys)
            assertEquals("Example", vault.get(itemId).title)
        }
    }
}
