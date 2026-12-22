package app.keylet.autofill

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserVerifierTest {
    private val json = """
        {"apps":[
          {"type":"android","info":{"package_name":"com.browser.a","signatures":[
            {"build":"release","cert_fingerprint_sha256":"AA:BB:CC"},
            {"build":"userdebug","cert_fingerprint_sha256":"11:22:33"}]}},
          {"type":"ios","info":{"package_name":"com.ios.only","signatures":[{"cert_fingerprint_sha256":"AA:BB:CC"}]}},
          {"type":"android","info":{"package_name":"com.browser.b","signatures":[{"build":"release","cert_fingerprint_sha256":"de:ad:be:ef"}]}},
          {"type":"android","info":{"package_name":"com.broken"}}
        ]}
    """.trimIndent()

    private fun verifier(installed: Map<String, Set<String>>) =
        BrowserVerifier(BrowserVerifier.parse(json)) { installed[it] }

    @Test fun parsesAndroidEntriesAndNormalisesFingerprints() {
        val m = BrowserVerifier.parse(json)
        assertEquals(setOf("AABBCC"), m["com.browser.a"])
        assertEquals(setOf("DEADBEEF"), m["com.browser.b"])
        assertFalse("com.ios.only" in m)
        assertFalse("com.broken" in m)
    }

    @Test fun badJsonGivesAnEmptyList() {
        assertTrue(BrowserVerifier.parse("not json").isEmpty())
        assertTrue(BrowserVerifier.parse("{\"apps\":").isEmpty())
        assertTrue(BrowserVerifier.parse("[]").isEmpty())
    }

    @Test fun matchingPackageAndCertificateIsVerified() {
        assertTrue(verifier(mapOf("com.browser.a" to setOf("AABBCC"))).isVerifiedBrowser("com.browser.a"))
        assertFalse(verifier(mapOf("com.browser.a" to setOf("112233"))).isVerifiedBrowser("com.browser.a"))
        assertTrue(verifier(mapOf("com.browser.b" to setOf("de:ad:be:ef"))).isVerifiedBrowser("com.browser.b"))
    }

    @Test fun anyCurrentSignerMayMatch() {
        assertTrue(verifier(mapOf("com.browser.a" to setOf("FFFFFF", "AABBCC"))).isVerifiedBrowser("com.browser.a"))
    }

    @Test fun wrongCertificateIsRejected() {
        assertFalse(verifier(mapOf("com.browser.a" to setOf("FFFFFF"))).isVerifiedBrowser("com.browser.a"))
        // A certificate that is valid for another browser does not help.
        assertFalse(verifier(mapOf("com.browser.b" to setOf("AABBCC"))).isVerifiedBrowser("com.browser.b"))
    }

    @Test fun unknownOrNotInstalledPackagesAreRejected() {
        assertFalse(verifier(mapOf("com.evil" to setOf("AABBCC"))).isVerifiedBrowser("com.evil"))
        assertFalse(verifier(emptyMap()).isVerifiedBrowser("com.browser.a"))
        assertFalse(verifier(mapOf("com.browser.a" to emptySet())).isVerifiedBrowser("com.browser.a"))
    }

    @Test fun theBundledSnapshotParses() {
        val file = listOf("src/main/res/raw/privileged_browsers.json", "app/src/main/res/raw/privileged_browsers.json")
            .map(::File).first { it.exists() }
        val m = BrowserVerifier.parse(file.readText())
        assertTrue(m.size > 5)
        assertTrue(m["com.android.chrome"]!!.contains("F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"))
        assertFalse("com.android.browser" in m)
    }

    @Test fun nonReleaseSignaturesAreIgnored() {
        val j = """{"apps":[{"type":"android","info":{"package_name":"com.dbg","signatures":[
            {"build":"userdebug","cert_fingerprint_sha256":"11:22"},{"cert_fingerprint_sha256":"33:44"}]}}]}"""
        val v = BrowserVerifier(BrowserVerifier.parse(j)) { setOf("1122", "3344") }
        assertFalse(v.isVerifiedBrowser("com.dbg"))
        assertFalse(v.isListed("com.dbg"))
    }

    @Test fun bundledSnapshotHasNoUserdebugEntries() {
        val file = listOf("src/main/res/raw/privileged_browsers.json", "app/src/main/res/raw/privileged_browsers.json")
            .map(::File).first { it.exists() }
        assertFalse(file.readText().contains("userdebug"))
    }
}
