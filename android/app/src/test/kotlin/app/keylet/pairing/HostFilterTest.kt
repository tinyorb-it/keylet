package app.keylet.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostFilterTest {
    @Test fun keepsPrivateAndLinkLocal() {
        val hosts = listOf(
            "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.254", "192.168.0.10", "169.254.3.4",
        )
        assertEquals(hosts, filterHosts(hosts))
    }

    @Test fun refusesEverythingElse() {
        val refused = listOf(
            // public and near misses
            "8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.0.1", "169.253.0.1", "11.0.0.1", "100.64.0.1",
            // loopback, unspecified, broadcast, multicast
            "127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.251",
            // IPv6 and names
            "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "localhost", "mac.local", "example.com",
            // leading zeros and junk
            "010.0.0.1", "10.0.0.01", "192.168.001.1", "10.0.0", "10.0.0.0.1", "10.0.0.256", "10.0.0.1000",
            " 10.0.0.1", "10.0.0.1 ", "10.0.0.1:47831", "10.0.0.1%wlan0", "10.0.0.1/24", "0x0a.0.0.1",
            "167772161", "", "...", "١٠.0.0.1",
        )
        for (host in refused) assertEquals(host, emptyList<String>(), filterHosts(listOf(host)))
    }

    @Test fun removesDuplicatesKeepingOrder() {
        assertEquals(listOf("10.0.0.2", "10.0.0.1"), filterHosts(listOf("10.0.0.2", "10.0.0.1", "10.0.0.2")))
    }

    @Test fun atMostSixteen() {
        val many = List(20) { "10.0.0.$it" }
        assertEquals(many.take(16), filterHosts(listOf("8.8.8.8", many[0]) + many))
    }

    @Test fun localNetworkPermissionIsAskedFromApi37() {
        assertFalse(needsLocalNetworkPermission(30, false))
        assertFalse(needsLocalNetworkPermission(36, false))
        assertTrue(needsLocalNetworkPermission(37, false))
        assertTrue(needsLocalNetworkPermission(38, false))
        assertFalse(needsLocalNetworkPermission(37, true))
    }
}
