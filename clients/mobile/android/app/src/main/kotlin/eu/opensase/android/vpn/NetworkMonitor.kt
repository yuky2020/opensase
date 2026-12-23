package eu.opensase.android.vpn

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import eu.opensase.android.core.NetworkType
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.InetAddress

/**
 * Filters physical-network addresses down to global or site-local unicast IP strings,
 * dropping loopback, link-local, multicast, and unspecified addresses.
 */
fun filterLocalAddrs(addrs: List<InetAddress>): List<String> {
    val seen = LinkedHashSet<String>()
    for (addr in addrs) {
        if (addr.isAnyLocalAddress ||
            addr.isLoopbackAddress ||
            addr.isLinkLocalAddress ||
            addr.isMulticastAddress
        ) {
            continue
        }
        val host = addr.hostAddress ?: continue
        val clean = host.substringBefore('%')
        if (clean.isNotEmpty()) seen.add(clean)
    }
    return seen.toList()
}

/**
 * Tracks the best physical (non-VPN) network: the one the core's sockets use and the type
 * reported to the core.
 *
 * Not registerDefaultNetworkCallback: although the app is excluded from its own VPN
 * (addDisallowedApplication), Android can make that VPN the app's default network once it is
 * up, and then the callback only ever sees the VPN (which this class ignores), so Wi-Fi to
 * cellular changes never reached the core (issue #128).
 */
class NetworkMonitor(private val cm: ConnectivityManager) {
    data class Current(
        val network: Network?,
        val type: NetworkType,
        val localAddrs: List<String> = emptyList(),
    )

    private val _current = MutableStateFlow(Current(null, NetworkType.UNKNOWN))
    val current: StateFlow<Current> = _current.asStateFlow()

    /**
     * Server name that the user set as Android Private DNS (strict mode), or "". Android then
     * sends every name lookup to that server over TLS (port 853), which the Edge blocks, and
     * never falls back to the tunnel's DNS. In automatic mode the name is null and it does.
     */
    private val _privateDns = MutableStateFlow("")
    val privateDns: StateFlow<String> = _privateDns.asStateFlow()

    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            _current.value = Current(network, caps.toNetworkType(), localAddrsFor(network))
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val caps = cm.getNetworkCapabilities(network) ?: return
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val addrs = filterLocalAddrs(linkProperties.linkAddresses.map { it.address })
            _privateDns.value = linkProperties.privateDnsServerName.orEmpty()
            _current.value = Current(network, caps.toNetworkType(), addrs)
        }

        override fun onLost(network: Network) {
            if (_current.value.network == network) _current.value = Current(null, NetworkType.UNKNOWN)
        }
    }

    private fun localAddrsFor(network: Network): List<String> {
        val lp = cm.getLinkProperties(network) ?: return emptyList()
        return filterLocalAddrs(lp.linkAddresses.map { it.address })
    }

    fun start() {
        if (registered) return
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        if (active != null && caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            _current.value = Current(active, caps.toNetworkType(), localAddrsFor(active))
            _privateDns.value = cm.getLinkProperties(active)?.privateDnsServerName.orEmpty()
        }
        // INTERNET and NOT_VPN: the same capabilities as the system default request, without VPNs.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Follows the best matching network without asking the system to bring one up.
            cm.registerBestMatchingNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
        } else {
            // API 29-30: requestNetwork is satisfied by the existing default physical network.
            cm.requestNetwork(request, callback)
        }
        registered = true
    }

    fun stop() {
        if (!registered) return
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
        }
        registered = false
        _privateDns.value = ""
    }
}
