package app.keylet.pairing

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import kotlinx.coroutines.delay

internal const val SERVICE_TYPE = "_keylet-pair._udp"
private const val MAX_HOSTS = 16
private const val SEARCH_MS = 1_500L
private const val SETTLE_MS = 400L
private const val STEP_MS = 100L

private val IPV4 = Regex("""(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})""")

/**
 * The addresses the joiner may be handed (ADR 0004 section 9): IPv4 literals in a private or link-local range,
 * without duplicates, at most 16. Never resolves a name.
 */
fun filterHosts(hosts: List<String>): List<String> =
    hosts.asSequence().filter(::isLocalIpv4).distinct().take(MAX_HOSTS).toList()

private fun isLocalIpv4(host: String): Boolean {
    val parts = IPV4.matchEntire(host)?.groupValues?.drop(1)?.map { it.toInt() } ?: return false
    if (parts.any { it > 255 }) return false
    val (a, b) = parts
    return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168) || (a == 169 && b == 254)
}

/**
 * Looks for the sponsor with NSD while holding a multicast lock (ADR 0004 section 9; Apple's PairingBrowser).
 * Every failure just means fewer addresses, as the core also broadcasts. [extraHosts] go first.
 */
class AndroidJoinNetwork(context: Context, private val extraHosts: List<String> = emptyList()) : JoinNetwork {
    private val app = context.applicationContext
    private var search: Search? = null

    @Synchronized
    override fun start() {
        if (search != null) return
        search = Search().also { it.start() }
    }

    override suspend fun hosts(): List<String> {
        val current = synchronized(this) { search }
        if (current != null) {
            var waited = 0L
            while (waited < SEARCH_MS && !current.done && current.found().isEmpty()) {
                delay(STEP_MS)
                waited += STEP_MS
            }
            // Another device may be advertising too: give the rest a moment.
            if (!current.done && current.found().isNotEmpty()) delay(SETTLE_MS)
        }
        return filterHosts(extraHosts + current?.found().orEmpty())
    }

    @Synchronized
    override fun stop() {
        search?.stop()
        search = null
    }

    /** One search; callbacks that arrive after [stop] are ignored. */
    private inner class Search : NsdManager.DiscoveryListener {
        private val lock = Any()
        private val addresses = LinkedHashSet<String>()
        private val seen = HashSet<String>()
        private val queue = ArrayDeque<NsdServiceInfo>()
        private val callbacks = ArrayList<Any>()
        private var resolving = false
        private var nsd: NsdManager? = null
        private var multicast: WifiManager.MulticastLock? = null

        /** Nothing more will be found. */
        @Volatile
        var done = false
            private set

        fun found(): List<String> = synchronized(lock) { filterHosts(addresses.toList()) }

        fun start() {
            runCatching {
                multicast = app.getSystemService(WifiManager::class.java)?.createMulticastLock("keylet-pairing")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
            runCatching {
                nsd = app.getSystemService(NsdManager::class.java)
                nsd!!.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, this)
            }.onFailure { done = true }
        }

        fun stop() = synchronized(lock) {
            done = true
            runCatching { nsd?.stopServiceDiscovery(this) }
            if (Build.VERSION.SDK_INT >= 34) unwatch()
            callbacks.clear()
            queue.clear()
            runCatching { multicast?.let { if (it.isHeld) it.release() } }
            multicast = null
        }

        override fun onServiceFound(serviceInfo: NsdServiceInfo) {
            synchronized(lock) {
                if (done || seen.size >= MAX_HOSTS || !seen.add(serviceInfo.serviceName)) return
                if (Build.VERSION.SDK_INT >= 34) {
                    watch(serviceInfo)
                } else {
                    queue.add(serviceInfo)
                    resolveNext()
                }
            }
        }

        override fun onServiceLost(serviceInfo: NsdServiceInfo) {
            synchronized(lock) { seen.remove(serviceInfo.serviceName) }
        }

        override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
            done = true
        }

        override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        override fun onDiscoveryStarted(serviceType: String) {}
        override fun onDiscoveryStopped(serviceType: String) {}

        private fun add(found: List<String>) = synchronized(lock) {
            if (!done) addresses.addAll(filterHosts(found))
        }

        @RequiresApi(34)
        private fun watch(service: NsdServiceInfo) {
            val callback = object : NsdManager.ServiceInfoCallback {
                override fun onServiceUpdated(serviceInfo: NsdServiceInfo) {
                    add(serviceInfo.hostAddresses.mapNotNull { it.hostAddress })
                }

                override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {}
                override fun onServiceLost() {}
                override fun onServiceInfoCallbackUnregistered() {}
            }
            runCatching {
                nsd?.registerServiceInfoCallback(service, { it.run() }, callback)
                callbacks.add(callback)
            }
        }

        @RequiresApi(34)
        private fun unwatch() {
            for (callback in callbacks) {
                runCatching { nsd?.unregisterServiceInfoCallback(callback as NsdManager.ServiceInfoCallback) }
            }
        }

        /** Before API 34 only one resolve can run at a time. */
        @Suppress("DEPRECATION")
        private fun resolveNext() {
            if (done || resolving) return
            val next = queue.removeFirstOrNull() ?: return
            resolving = true
            val listener = object : NsdManager.ResolveListener {
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    add(listOfNotNull(serviceInfo.host?.hostAddress))
                    finished()
                }

                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = finished()

                private fun finished() = synchronized(lock) {
                    resolving = false
                    resolveNext()
                }
            }
            runCatching { nsd!!.resolveService(next, listener) }.onFailure { resolving = false }
        }
    }
}
