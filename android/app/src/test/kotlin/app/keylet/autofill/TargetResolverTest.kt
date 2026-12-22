package app.keylet.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TargetResolverTest {
    private val verifier = BrowserVerifier(mapOf("com.browser" to setOf("AA"))) { if (it == "com.browser") setOf("AA") else null }
    private val impostor = BrowserVerifier(mapOf("com.browser" to setOf("AA"))) { setOf("BB") }

    @Test fun verifiedBrowserWithDomainIsWeb() {
        assertEquals("example.com", (TargetResolver.resolve("com.browser", "Example.com", verifier) as Target.Web).host)
    }

    @Test fun listedBrowserWithoutDomainFillsNothing() {
        assertNull(TargetResolver.resolve("com.browser", null, verifier))
        assertNull(TargetResolver.resolve("com.browser", "  ", verifier))
    }

    @Test fun listedPackageWithBadSignatureFillsNothing() {
        assertNull(TargetResolver.resolve("com.browser", "example.com", impostor))
        assertNull(TargetResolver.resolve("com.browser", null, impostor))
    }

    @Test fun unlistedAppWithDomainIsStillAppOnly() {
        val t = TargetResolver.resolve("com.other", "evil.com", verifier)
        assertTrue(t is Target.App)
        assertEquals("com.other", (t as Target.App).packageName)
    }

    @Test fun unlistedAppWithoutDomainIsApp() {
        assertTrue(TargetResolver.resolve("com.other", null, verifier) is Target.App)
    }
}
