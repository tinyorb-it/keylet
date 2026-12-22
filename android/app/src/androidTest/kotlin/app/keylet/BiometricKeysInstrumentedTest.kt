package app.keylet

import android.content.Context
import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.test.core.app.ApplicationProvider
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import app.keylet.data.BiometricKeys
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** The real Keystore key's properties (ADR 0004 section 1). Needs a secure lock screen; the key is deleted after. */
class BiometricKeysInstrumentedTest {
    private lateinit var keys: BiometricKeys

    @Before fun setUp() {
        keys = BiometricKeys(ApplicationProvider.getApplicationContext<Context>())
        keys.delete()
    }

    @After fun tearDown() { keys.delete() }

    private fun keyInfo(): KeyInfo {
        val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(BiometricKeys.ALIAS, null) as SecretKey
        return SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
    }

    @Test fun keyIsBoundToAClass3BiometricOnEveryUse() {
        keys.encryptCipher()
        val info = keyInfo()
        assertTrue(info.isUserAuthenticationRequired)
        assertTrue(info.isInvalidatedByBiometricEnrollment)
        assertEquals(0, info.userAuthenticationValidityDurationSeconds)
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, info.userAuthenticationType)
        assertEquals(256, info.keySize)
        val level = info.securityLevel
        println("BIOMETRIC_KEY_SECURITY_LEVEL=$level")
        // The emulator has no secure hardware, so its Keystore reports SOFTWARE; real devices must be TEE or StrongBox.
        val emulator = Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")
        assertTrue(
            "security level $level",
            level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT || level == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                (emulator && level == KeyProperties.SECURITY_LEVEL_SOFTWARE),
        )
    }

    @Test fun usingTheKeyWithoutAuthenticationFails() {
        try {
            val cipher: Cipher = keys.encryptCipher()
            cipher.doFinal(ByteArray(32))
            fail("encrypting without a biometric must not work")
        } catch (e: UserNotAuthenticatedException) {
            println("NOAUTH_EXCEPTION=${e.javaClass.name}")
        } catch (e: IllegalBlockSizeException) {
            println("NOAUTH_EXCEPTION=${e.javaClass.name}")
        } catch (e: GeneralSecurityException) {
            println("NOAUTH_EXCEPTION=${e.javaClass.name}")
            throw AssertionError("unexpected exception type: $e", e)
        }
    }

    @Test fun missingKeyIsReportedAsInvalidated() {
        try {
            keys.decryptCipher(ByteArray(12))
            fail()
        } catch (_: BiometricKeys.Invalidated) {}
    }
}
