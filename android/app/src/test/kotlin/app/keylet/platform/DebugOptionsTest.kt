package app.keylet.platform

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DebugOptionsTest {
    private lateinit var cache: File

    @Before fun setUp() { cache = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletcache").toFile() }
    @After fun tearDown() { cache.deleteRecursively() }

    private fun parse(debug: Boolean = true, vault: String? = null, name: String? = null, seed: Boolean = false, shots: Boolean = false) =
        DebugOptions.parse(debug, cache, vault, name, seed, shots)

    @Test fun ignoredOutsideDebug() {
        assertEquals(DebugOptions.NONE, parse(debug = false, vault = "${cache.path}/v/x", name = "n", seed = true, shots = true))
    }

    @Test fun vaultPathInsideCacheIsHonoured() {
        val o = parse(vault = "${cache.path}/v/vault.keyletdb")
        assertEquals(File("${cache.canonicalPath}/v/vault.keyletdb"), o.vaultFile)
    }

    @Test fun vaultPathOutsideCacheIsIgnored() {
        assertNull(parse(vault = "/private/tmp/elsewhere/vault").vaultFile)
        assertNull(parse(vault = "${cache.path}/../escape").vaultFile)
        assertNull(parse(vault = cache.path).vaultFile)
        assertNull(parse(vault = "${cache.path}-sibling/x").vaultFile)
    }

    @Test fun settingsNameMustBeSimple() {
        assertEquals("keylet.test", parse(name = "keylet.test").settingsName)
        assertNull(parse(name = "../x").settingsName)
        assertNull(parse(name = "").settingsName)
    }

    @Test fun flagsPassThrough() {
        val o = parse(seed = true, shots = true)
        assertTrue(o.seedDemo)
        assertTrue(o.allowScreenshots)
        assertFalse(parse().seedDemo)
    }

    @Test fun pairHostsAreFilteredAndOnlyInDebug() {
        fun hosts(debug: Boolean, value: String?) =
            DebugOptions.parse(debug, cache, null, null, false, false, pairHosts = value).pairHosts

        assertEquals(listOf("10.0.2.2", "192.168.1.5"), hosts(true, "10.0.2.2, 192.168.1.5,8.8.8.8,mac.local,"))
        assertEquals(emptyList<String>(), hosts(true, null))
        assertEquals(emptyList<String>(), hosts(false, "10.0.2.2"))
    }
}
