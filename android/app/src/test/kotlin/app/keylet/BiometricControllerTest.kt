package app.keylet

import app.keylet.data.BiometricBlob
import app.keylet.data.BiometricBlobStore
import app.keylet.data.BiometricKeyPort
import app.keylet.data.BiometricKeys
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.KeyletSettings
import app.keylet.platform.BiometricAuthenticator
import app.keylet.platform.BiometricAvailability
import app.keylet.platform.BiometricResult
import app.keylet.platform.SecretClipboard
import app.keylet.policy.BiometricPolicy
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class BiometricControllerTest {
    private class Keys : BiometricKeyPort {
        var key: SecretKey? = null
        var invalidated = false
        var deletes = 0
        override fun encryptCipher(): Cipher {
            val k = key ?: KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }
            return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, k) }
        }
        override fun decryptCipher(iv: ByteArray): Cipher {
            val k = key
            if (k == null || invalidated) throw BiometricKeys.Invalidated()
            return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, iv)) }
        }
        override fun delete() { key = null; invalidated = false; deletes++ }
    }

    private class Blobs : BiometricBlobStore {
        var blob: ByteArray? = null
        override fun exists() = blob != null
        override fun read() = blob?.copyOf()
        override fun write(blob: ByteArray) { this.blob = blob.copyOf() }
        override fun delete() { blob = null }
    }

    private class Auth : BiometricAuthenticator {
        var availability = BiometricAvailability.Available
        var next: (Cipher) -> BiometricResult = { BiometricResult.Success(it) }
        var prompts = 0
        override fun availability() = availability
        override suspend fun authenticate(cipher: Cipher, title: String, negativeButton: String): BiometricResult {
            prompts++
            return next(cipher)
        }
    }

    private class Env(scope: TestScope) {
        var now = 1_000_000_000L
        val vault = FakeVault()
        val settings = KeyletSettings(InMemoryPrefStore())
        val model = AppModel(
            vault, settings, object : SecretClipboard { override fun copy(text: String, clearAfterSeconds: Int) {} },
            UnlockBackoff(InMemoryBackoffStore()), scope, nowMs = { now }, monotonicMs = { now },
        )
        val keys = Keys()
        val blobs = Blobs()
        val auth = Auth()
        val controller = BiometricController(
            model, settings, keys, blobs, auth, BiometricPolicy { now }, scope, "t", "n", nowMs = { now },
        )
    }

    private fun TestScope.env() = Env(TestScope(StandardTestDispatcher(testScheduler)))

    /** Starts locked, unlocks with the password, turns fingerprint unlock on, then locks. */
    private suspend fun TestScope.enabledEnv(): Env {
        val e = env()
        e.model.start()
        e.model.unlock("pw")
        assertEquals(BiometricController.EnableOutcome.Enabled, e.controller.enable("pw"))
        e.model.lock(); runCurrent()
        return e
    }

    @Test fun enableSealsTheSecretAndSwitchesOn() = runTest {
        val e = env()
        e.model.start(); e.model.unlock("pw")
        assertEquals(BiometricController.EnableOutcome.Enabled, e.controller.enable("pw"))
        assertTrue(e.settings.biometricEnabled)
        assertTrue(e.blobs.exists())
        assertEquals(1 + 12 + 3 + 16, e.blobs.blob!!.size)
        assertEquals(1, e.auth.prompts)
    }

    @Test fun enableNeedsTheRightPasswordAndNoPromptOtherwise() = runTest {
        val e = env()
        e.model.start(); e.model.unlock("pw")
        assertEquals(BiometricController.EnableOutcome.WrongPassword, e.controller.enable("nope"))
        assertEquals(0, e.auth.prompts)
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
    }

    @Test fun cancellingTheEnablePromptLeavesNothingBehind() = runTest {
        val e = env()
        e.model.start(); e.model.unlock("pw")
        e.auth.next = { BiometricResult.Cancelled }
        assertEquals(BiometricController.EnableOutcome.Cancelled, e.controller.enable("pw"))
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
        assertNull(e.keys.key)
    }

    @Test fun unlockOkUnlocksWithoutRecentAuthAndZeroFills() = runTest {
        val e = enabledEnv()
        assertTrue(e.controller.isOffered)
        assertEquals(BiometricController.UnlockOutcome.Unlocked, e.controller.unlock())
        assertEquals(AppModel.Phase.Unlocked, e.model.phase.value)
        assertFalse(e.model.isRecentlyAuthenticated())
        assertArrayEquals(byteArrayOf(1, 2, 3), e.vault.lastSecretCopy)
        assertTrue(e.vault.lastSecret!!.all { it == 0.toByte() })
        assertTrue(e.settings.biometricEnabled)
    }

    @Test fun staleSecretCleansUpAndAsksForThePassword() = runTest {
        val e = enabledEnv()
        e.vault.secretOk = false
        assertEquals(BiometricController.UnlockOutcome.FellBack, e.controller.unlock())
        assertEquals(AppModel.Phase.Locked, e.model.phase.value)
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
        assertNull(e.keys.key)
        assertEquals(BiometricController.Notice.PasswordChanged, e.controller.notice.value)
        assertTrue(e.vault.lastSecret!!.all { it == 0.toByte() })
    }

    @Test fun invalidatedKeyCleansUp() = runTest {
        val e = enabledEnv()
        e.keys.invalidated = true
        assertEquals(BiometricController.UnlockOutcome.FellBack, e.controller.unlock())
        assertEquals(0, e.auth.prompts - 1)  // only the enable prompt happened
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
        assertEquals(BiometricController.Notice.EnrollmentChanged, e.controller.notice.value)
    }

    @Test fun cancelAndLockoutKeepOrReportCorrectly() = runTest {
        val e = enabledEnv()
        e.auth.next = { BiometricResult.Cancelled }
        assertEquals(BiometricController.UnlockOutcome.Cancelled, e.controller.unlock())
        assertTrue(e.settings.biometricEnabled)
        assertNull(e.controller.notice.value)
        e.auth.next = { BiometricResult.LockedOut }
        assertEquals(BiometricController.UnlockOutcome.FellBack, e.controller.unlock())
        assertEquals(BiometricController.Notice.LockedOut, e.controller.notice.value)
        assertTrue(e.settings.biometricEnabled)  // the sealed secret is still good
    }

    @Test fun wrongVaultIdInTheBlobFallsBack() = runTest {
        val e = enabledEnv()
        // A blob sealed for another vault cannot be opened here.
        val c = e.keys.encryptCipher()
        e.blobs.write(BiometricBlob.seal(c, byteArrayOf(1, 2, 3), "f".repeat(32)))
        assertEquals(BiometricController.UnlockOutcome.FellBack, e.controller.unlock())
        assertEquals(BiometricController.Notice.Reset, e.controller.notice.value)
        assertFalse(e.settings.biometricEnabled)
    }

    @Test fun passwordDueAfterFourteenDays() = runTest {
        val e = enabledEnv()
        e.now += BiometricPolicy.MAX_AGE_MS + 1
        assertFalse(e.controller.isOffered)
        assertEquals(BiometricController.UnlockOutcome.NotOffered, e.controller.unlock())
        e.model.unlock("pw")  // a password unlock restarts the window
        e.model.lock(); runCurrent()
        assertTrue(e.controller.isOffered)
    }

    @Test fun reEnableIsOfferedAfterPasswordUnlockFollowingCleanup() = runTest {
        val e = enabledEnv()
        e.vault.secretOk = false
        e.controller.unlock()
        runCurrent()
        assertFalse(e.controller.reEnableOffer.value)
        e.model.unlock("pw"); runCurrent()
        assertTrue(e.controller.reEnableOffer.value)
        assertNull(e.controller.notice.value)
        e.vault.secretOk = true
        assertEquals(BiometricController.EnableOutcome.Enabled, e.controller.reEnable())
        assertFalse(e.controller.reEnableOffer.value)
        assertTrue(e.settings.biometricEnabled)
        assertTrue(e.blobs.exists())
    }

    @Test fun dismissingTheOfferDoesNotEnable() = runTest {
        val e = enabledEnv()
        e.vault.secretOk = false
        e.controller.unlock()
        e.model.unlock("pw"); runCurrent()
        e.controller.dismissReEnable()
        assertFalse(e.controller.reEnableOffer.value)
        assertFalse(e.settings.biometricEnabled)
    }

    @Test fun changePasswordDropsTheWrapAndOffersToRenew() = runTest {
        val e = enabledEnv()
        e.model.unlock("pw"); runCurrent()
        assertTrue(e.blobs.exists())
        assertTrue(e.model.changePassword("pw", "new password") != null)
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
        assertNull(e.keys.key)
        assertTrue(e.controller.reEnableOffer.value)
    }

    @Test fun changePasswordWithBiometricsOffDoesNotOffer() = runTest {
        val e = env()
        e.model.start(); e.model.unlock("pw")
        e.model.changePassword("pw", "new password")
        assertFalse(e.controller.reEnableOffer.value)
    }

    @Test fun disableDeletesKeyAndBlob() = runTest {
        val e = enabledEnv()
        e.controller.disable()
        assertFalse(e.settings.biometricEnabled)
        assertFalse(e.blobs.exists())
        assertNull(e.keys.key)
    }

    @Test fun autoPromptIsTakenOncePerSession() = runTest {
        val e = enabledEnv()
        assertTrue(e.controller.takeAutoPrompt(3))
        assertFalse(e.controller.takeAutoPrompt(3))
        assertTrue(e.controller.takeAutoPrompt(4))
    }

    @Test fun passwordUnlockStampsTheTime() = runTest {
        val e = env()
        e.model.start()
        assertNull(e.settings.lastPasswordUnlockAtMs)
        e.model.unlock("pw")
        assertEquals(e.now, e.settings.lastPasswordUnlockAtMs)
    }
}
