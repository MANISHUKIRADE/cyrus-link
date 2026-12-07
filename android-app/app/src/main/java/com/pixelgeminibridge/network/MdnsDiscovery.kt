package com.pixelgeminibridge.network

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import java.nio.charset.StandardCharsets

data class DiscoveredLaptop(
    val deviceId: String,
    val name: String,
    val host: String,
    val port: Int
)

/**
 * Discovers the Linux laptop daemon on local Wi-Fi via mDNS (_geminibridge._tcp.).
 * Keeps LAN connections working automatically even if the router assigns a new DHCP IP.
 */
class MdnsDiscovery(
    context: Context,
    private val onFound: (DiscoveredLaptop) -> Unit
) {
    private val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var listener: NsdManager.DiscoveryListener? = null

    fun start() {
        stop()
        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) { stop() }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onServiceLost(service: NsdServiceInfo) {}

            override fun onServiceFound(service: NsdServiceInfo) {
                if (!service.serviceType.contains("_geminibridge")) return
                @Suppress("DEPRECATION")
                nsd.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val host = info.host?.hostAddress ?: return
                        val attrs = info.attributes
                        val id = attrs["id"]?.toString(StandardCharsets.UTF_8).orEmpty()
                        val name = attrs["name"]?.toString(StandardCharsets.UTF_8) ?: info.serviceName
                        if (id.isNotBlank()) {
                            onFound(DiscoveredLaptop(id, name, host, info.port))
                        }
                    }
                })
            }
        }
        listener = l
        try {
            nsd.discoverServices("_geminibridge._tcp.", NsdManager.PROTOCOL_DNS_SD, l)
        } catch (_: Exception) {
        }
    }

    fun stop() {
        listener?.let {
            try {
                nsd.stopServiceDiscovery(it)
            } catch (_: Exception) {
            }
        }
        listener = null
    }
}
