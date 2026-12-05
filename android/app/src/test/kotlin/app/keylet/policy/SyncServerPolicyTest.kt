package app.keylet.policy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncServerPolicyTest {
    private fun ok(u: String) = assertTrue(u, SyncServerPolicy.isAllowed(u))
    private fun no(u: String) = assertFalse(u, SyncServerPolicy.isAllowed(u))

    @Test fun httpsAnywhere() {
        ok("https://sync.example.com")
        ok("https://sync.example.com:8443/path")
        ok("HTTPS://Sync.Example.com")
        ok("https://8.8.8.8")
    }

    @Test fun httpOnlyOnOwnNetwork() {
        no("http://sync.example.com")
        no("http://8.8.8.8")
        ok("http://localhost:8080")
        ok("http://nas.local")
        ok("http://127.0.0.1:8787")
        ok("http://10.1.2.3")
        ok("http://192.168.1.5")
        ok("http://169.254.10.10")
        ok("http://172.16.0.1")
        ok("http://172.31.255.255")
        no("http://172.15.0.1")
        no("http://172.32.0.1")
        no("http://192.169.0.1")
        no("http://11.0.0.1")
        no("http://999.1.1.1")
    }

    @Test fun ipv6() {
        ok("http://[::1]:8080")
        ok("http://[fc00::1]")
        ok("http://[fd12:3456::1]")
        ok("http://[fe80::1]")
        no("http://[2001:db8::1]")
        no("http://[::ffff:127.0.0.1]")
        ok("https://[2001:db8::1]")
    }

    @Test fun otherSchemesAndGarbage() {
        no("ftp://example.com")
        no("example.com")
        no("")
        no("https://")
        no("https:///path")
        no("not a url")
        no("file:///etc/passwd")
    }

    @Test fun noUserInfoQueryOrFragment() {
        no("https://user@example.com")
        no("https://user:pw@example.com")
        no("https://example.com?x=1")
        no("https://example.com/p#frag")
        no("http://localhost?x")
    }

    @Test fun tricksDoNotPass() {
        no("http://localhost.evil.com")
        no("http://evil.com/.local")
        no("http://127.0.0.1.evil.com")
    }
}
