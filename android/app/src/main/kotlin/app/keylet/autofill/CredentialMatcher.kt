package app.keylet.autofill

import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginRecord
import app.keylet.policy.isLogin

/** What a fill request is for. Web only ever comes from a verified browser (ADR 0004 section 8). */
sealed interface Target {
    data class Web(val host: String) : Target
    data class App(val packageName: String) : Target

    /** The string the core's host index is asked about (a prefilter only). */
    val queryHost: String
        get() = when (this) {
            is Web -> host
            is App -> packageName
        }
}

/** The vault as the matcher sees it. */
interface CredentialSource {
    /** The core's `matches_for_host`; a prefilter, because the core strips schemes. */
    suspend fun candidates(host: String): List<ItemSummary>
    suspend fun login(id: String): LoginRecord?
}

/**
 * URL rules (ADR 0004 section 8). Host handling mirrors the core's `host_of` and `host_match`: exact host, or the
 * same host ignoring one leading `www.`. No other subdomain matching. Web targets match only http(s) or
 * scheme-less URLs; app targets match only the exact `androidapp://<package>` URL.
 */
object UrlRules {
    const val APP_SCHEME = "androidapp"
    private val SCHEME = Regex("[A-Za-z][A-Za-z0-9+.-]*")

    fun appUrl(packageName: String) = "$APP_SCHEME://$packageName"

    private fun schemeOf(s: String): String? {
        val i = s.indexOf("://")
        if (i <= 0) return null
        val scheme = s.substring(0, i)
        return if (SCHEME.matches(scheme)) scheme.lowercase() else null
    }

    private fun stripWww(h: String) = h.removePrefix("www.")

    /** The lower-cased host of [url], or null. */
    fun hostOf(url: String): String? {
        val s = url.trim()
        val scheme = schemeOf(s)
        val rest = if (scheme != null) s.substring(scheme.length + 3) else s
        val authority = rest.split('/', '?', '#').first()
        val hostPort = authority.substringAfterLast('@')
        val host = if (hostPort.startsWith("[")) hostPort.drop(1).substringBefore(']') else hostPort.substringBefore(':')
        return host.trimEnd('.').lowercase().ifEmpty { null }
    }

    fun matchesWeb(url: String, targetHost: String): Boolean {
        val s = url.trim()
        val scheme = schemeOf(s)
        if (scheme != null && scheme != "http" && scheme != "https") return false
        val host = hostOf(s) ?: return false
        val target = targetHost.trim().trimEnd('.').lowercase()
        if (target.isEmpty()) return false
        return host == target || stripWww(host) == stripWww(target)
    }

    fun matchesApp(url: String, packageName: String): Boolean {
        if (packageName.isEmpty()) return false
        val s = url.trim()
        val prefix = "$APP_SCHEME://"
        return s.length == prefix.length + packageName.length &&
            s.regionMatches(0, prefix, 0, prefix.length, ignoreCase = true) &&
            s.endsWith(packageName)
    }

    fun matches(url: String, target: Target): Boolean = when (target) {
        is Target.Web -> matchesWeb(url, target.host)
        is Target.App -> matchesApp(url, target.packageName)
    }
}

/** Finds the logins that may be offered for a [Target]; shared by Autofill and the Credential Manager provider. */
class CredentialMatcher(private val source: CredentialSource) {
    suspend fun match(target: Target): List<LoginRecord> {
        val out = ArrayList<LoginRecord>()
        for (candidate in source.candidates(target.queryHost)) {
            if (candidate.trashed || !candidate.isLogin) continue
            val record = source.login(candidate.id) ?: continue
            if (record.urls.any { UrlRules.matches(it, target) }) out.add(record)
        }
        return out
    }
}
