package app.keylet.autofill

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginRecord
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private fun summary(id: String, title: String, user: String, trashed: Boolean = false, kind: ItemKind = ItemKind.LOGIN) =
    ItemSummary(id, kind, title, user, user, null, false, false, 1, trashed, emptyList())

class CredentialMatcherTest {
    /** Mimics the core prefilter: it strips schemes, so it returns anything whose host (or package) equals the query, ignoring www. */
    private class FakeSource(private val records: List<LoginRecord>) : CredentialSource {
        val asked = mutableListOf<String>()
        override suspend fun candidates(host: String): List<ItemSummary> {
            asked += host
            return records.filter { r ->
                r.urls.any { u ->
                    val h = u.substringAfter("://").substringBefore('/').lowercase()
                    h.removePrefix("www.") == host.lowercase().removePrefix("www.")
                }
            }.map { summary(it.id, it.title, it.username) }
        }
        override suspend fun login(id: String) = records.firstOrNull { it.id == id }
    }

    private fun rec(id: String, vararg urls: String) =
        LoginRecord(id, "T$id", "u$id", "p$id", urls.toList(), "", null, false, 1, 1, null)

    private fun match(target: Target, vararg records: LoginRecord): List<String> = runBlocking {
        CredentialMatcher(FakeSource(records.toList())).match(target).map { it.id }
    }

    @Test fun appTargetNamedLikeAHostDoesNotMatchAWebLogin() {
        assertEquals(emptyList<String>(), match(Target.App("accounts.google.com"), rec("1", "https://accounts.google.com")))
    }

    @Test fun webTargetNamedLikeAPackageDoesNotMatchAnAppLogin() {
        assertEquals(emptyList<String>(), match(Target.Web("com.example.app"), rec("1", "androidapp://com.example.app")))
    }

    @Test fun subdomainsDoNotMatchInEitherDirection() {
        assertEquals(emptyList<String>(), match(Target.Web("example.com"), rec("1", "https://login.example.com")))
        assertEquals(emptyList<String>(), match(Target.Web("login.example.com"), rec("1", "https://example.com")))
        assertFalse(UrlRules.matchesWeb("https://login.example.com", "example.com"))
        assertFalse(UrlRules.matchesWeb("https://example.com", "login.example.com"))
        assertFalse(UrlRules.matchesWeb("https://evil-example.com", "example.com"))
    }

    @Test fun wwwIsIgnoredAndHttpAndHttpsBothMatch() {
        assertEquals(listOf("1", "2", "3"), match(
            Target.Web("example.com"),
            rec("1", "https://www.example.com/login"), rec("2", "http://example.com"), rec("3", "WWW.Example.com"),
        ))
        assertEquals(listOf("1"), match(Target.Web("www.example.com"), rec("1", "https://example.com")))
    }

    @Test fun portsPathsAndUserinfoDoNotChangeTheHost() {
        assertTrue(UrlRules.matchesWeb("https://user:pw@Example.com:8443/a?b#c", "example.com"))
        assertTrue(UrlRules.matchesWeb("example.com/login", "example.com"))
        assertFalse(UrlRules.matchesWeb("https://example.com.evil.com/", "example.com"))
        assertFalse(UrlRules.matchesWeb("https://evil.com/?u=https://example.com", "example.com"))
        assertFalse(UrlRules.matchesWeb("evil.com/redirect?u=http://example.com", "example.com"))
    }

    @Test fun webTargetsIgnoreOtherSchemes() {
        assertFalse(UrlRules.matchesWeb("ftp://example.com", "example.com"))
        assertFalse(UrlRules.matchesWeb("androidapp://example.com", "example.com"))
    }

    @Test fun appMatchIsExactAndSchemeIsCaseInsensitive() {
        assertEquals(listOf("1"), match(Target.App("com.example.app"), rec("1", "androidapp://com.example.app")))
        assertTrue(UrlRules.matchesApp("AndroidApp://com.example.app", "com.example.app"))
        assertFalse(UrlRules.matchesApp("androidapp://com.example.app/extra", "com.example.app"))
        assertFalse(UrlRules.matchesApp("androidapp://com.example.app2", "com.example.app"))
        assertFalse(UrlRules.matchesApp("androidapp://xcom.example.app", "com.example.app"))
        assertFalse(UrlRules.matchesApp("androidapp://COM.example.app", "com.example.app"))
        assertFalse(UrlRules.matchesApp("https://com.example.app", "com.example.app"))
        assertFalse(UrlRules.matchesApp("com.example.app", "com.example.app"))
    }

    @Test fun anItemWithBothKindsOfUrlMatchesOnlyThroughTheRightOne() {
        val both = rec("1", "https://example.com", "androidapp://com.example.app")
        assertEquals(listOf("1"), match(Target.Web("example.com"), both))
        assertEquals(listOf("1"), match(Target.App("com.example.app"), both))
        // Each URL is checked against its own kind: the app's package is not a web host, and the site is not a package.
        assertEquals(emptyList<String>(), match(Target.Web("com.example.app"), both))
        assertEquals(emptyList<String>(), match(Target.App("example.com"), both))
    }

    @Test fun trashedCandidatesAreSkipped() = runBlocking {
        val r = rec("1", "https://example.com")
        val source = object : CredentialSource {
            override suspend fun candidates(host: String) = listOf(summary("1", "T", "u", trashed = true))
            override suspend fun login(id: String) = r
        }
        assertEquals(emptyList<LoginRecord>(), CredentialMatcher(source).match(Target.Web("example.com")))
    }

    @Test fun nonLoginsAreNeverLoadedOrOffered() {
        val source = object : CredentialSource {
            override suspend fun candidates(host: String) =
                ItemKind.entries.filter { it != ItemKind.LOGIN }.map { summary(it.name, "T", "u", kind = it) }
            override suspend fun login(id: String): LoginRecord = error("asked for a non-login: $id")
        }
        assertEquals(emptyList<LoginRecord>(), runBlocking { CredentialMatcher(source).match(Target.Web("example.com")) })
    }

    @Test fun theCoreIsAskedWithTheHostOrPackage() {
        val source = FakeSource(emptyList())
        runBlocking {
            CredentialMatcher(source).match(Target.Web("example.com"))
            CredentialMatcher(source).match(Target.App("com.example.app"))
        }
        assertEquals(listOf("example.com", "com.example.app"), source.asked)
    }
}
