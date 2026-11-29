package eu.opensase.android.vpn

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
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
 * Tracks the default network of this app. The app is excluded from its own VPN
 * (addDisallowedApplication), so this is the underlying physical network.
 */
class NetworkMonitor(private val cm: ConnectivityManager) {
    data class Current(
        val network: Network?,
        val type: NetworkType,
        val localAddrs: List<String> = emptyList(),
    )

    private val _current = MutableStateFlow(Current(null, NetworkType.UNKNOWN))
    val current: StateFlow<Current> = _current.asStateFlow()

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
        }
        cm.registerDefaultNetworkCallback(callback)
        registered = true
    }

    fun stop() {
        if (!registered) return
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
        }
        registered = false
    }
}
