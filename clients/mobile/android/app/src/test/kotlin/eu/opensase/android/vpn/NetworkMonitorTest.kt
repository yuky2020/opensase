package eu.opensase.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.Inet6Address
import java.net.InetAddress

class NetworkMonitorTest {

    @Test
    fun filterLocalAddrs_keepsPrivateIpv4AndGlobalIpv6AndDropsDisallowed() {
        val ipv4Private = InetAddress.getByName("192.168.1.10")
        val ipv4SiteLocal = InetAddress.getByName("10.0.0.5")
        val ipv4Public = InetAddress.getByName("203.0.113.5")
        val ipv6Global = InetAddress.getByName("2001:db8::5")
        val ipv6Ula = InetAddress.getByName("fd12:3456::1")

        val input = listOf(
            InetAddress.getByName("127.0.0.1"),
            InetAddress.getByName("::1"),
            InetAddress.getByName("169.254.1.2"),
            InetAddress.getByName("fe80::1"),
            InetAddress.getByName("224.0.0.251"),
            InetAddress.getByName("ff02::1"),
            InetAddress.getByName("0.0.0.0"),
            InetAddress.getByName("::"),
            ipv4Private,
            ipv4Private,
            ipv4SiteLocal,
            ipv4Public,
            ipv6Global,
            ipv6Ula,
        )

        val got = filterLocalAddrs(input)

        assertEquals(
            listOf(
                ipv4Private.hostAddress,
                ipv4SiteLocal.hostAddress,
                ipv4Public.hostAddress,
                ipv6Global.hostAddress,
                ipv6Ula.hostAddress,
            ),
            got,
        )
    }

    @Test
    fun filterLocalAddrs_stripsIpv6ZoneAndDeduplicates() {
        val ipv6Global = InetAddress.getByName("2001:db8::9")
        val scopedGlobal = Inet6Address.getByAddress(null, ipv6Global.address, 1)
        val scopedLinkLocal = Inet6Address.getByAddress(null, InetAddress.getByName("fe80::1").address, 1)

        val got = filterLocalAddrs(listOf(scopedLinkLocal, scopedGlobal, ipv6Global))

        assertEquals(listOf(ipv6Global.hostAddress), got)
    }

    @Test
    fun filterLocalAddrs_emptyListReturnsEmpty() {
        assertEquals(emptyList<String>(), filterLocalAddrs(emptyList()))
    }
}
