package app.keylet.policy

import java.net.Inet4Address
import java.net.InetAddress
import java.net.URI

/**
 * Which sync server addresses are allowed (port of Apple's SyncSettings.isAllowed): `https` anywhere; `http`
 * only for a server on the user's own network (localhost, *.local, loopback, private and link-local addresses).
 * No user info, query or fragment.
 */
object SyncServerPolicy {
    /** Shown when a server address is refused. */
    const val REJECTION_MESSAGE = "Use https, or http only for a server on your own network."

    fun isAllowed(url: String): Boolean {
        val uri = try { URI(url) } catch (_: Exception) { return false }
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "http" && scheme != "https") return false
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return false
        val host = uri.host?.lowercase()?.removePrefix("[")?.removeSuffix("]")
        if (host.isNullOrEmpty()) return false
        return scheme == "https" || isLocalHost(host)
    }

    private val IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")

    private fun isLocalHost(host: String): Boolean {
        if (host == "localhost" || host.endsWith(".local")) return true
        val bare = host.substringBefore('%')
        IPV4.matchEntire(bare)?.let { m ->
            val b = m.groupValues.drop(1).map { it.toInt() }
            if (b.any { it > 255 }) return false
            return when {
                b[0] == 127 || b[0] == 10 -> true
                b[0] == 192 && b[1] == 168 -> true
                b[0] == 169 && b[1] == 254 -> true
                b[0] == 172 && b[1] in 16..31 -> true
                else -> false
            }
        }
        if (':' in bare && bare.all { it in "0123456789abcdef:." }) {
            val addr = try { InetAddress.getByName(bare) } catch (_: Exception) { return false }
            if (addr is Inet4Address) return false  // an IPv4-mapped literal is not treated as local
            val b = addr.address.map { it.toInt() and 0xFF }
            if (b.subList(0, 15).all { it == 0 } && b[15] == 1) return true  // ::1
            if (b[0] and 0xFE == 0xFC) return true                             // fc00::/7
            if (b[0] == 0xFE && b[1] and 0xC0 == 0x80) return true            // fe80::/10
        }
        return false
    }
}
