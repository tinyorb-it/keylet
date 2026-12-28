package app.keylet.pairing

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager

/**
 * Announces an open pairing with NSD, so a device that broadcast doesn't reach still finds this one, and holds the
 * multicast lock that lets the core hear broadcast probes. Says only "Keylet": no names, no ids.
 */
class AndroidPairingAdvert(context: Context) : PairingAdvert {
    private val app = context.applicationContext
    private val nsd: NsdManager? = app.getSystemService(NsdManager::class.java)
    private var running: Registration? = null

    override fun start() {
        stop()
        running = Registration().also { it.start() }
    }

    override fun stop() {
        running?.stop()
        running = null
    }

    private inner class Registration : NsdManager.RegistrationListener {
        private val lock = Any()
        private var stopped = false
        private var registered = false
        private var multicast: WifiManager.MulticastLock? = null

        fun start() {
            runCatching {
                multicast = app.getSystemService(WifiManager::class.java)?.createMulticastLock("keylet-pairing")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
            val info = NsdServiceInfo().apply {
                serviceName = "Keylet"
                serviceType = SERVICE_TYPE
                port = DISCOVERY_PORT
            }
            // Without it, broadcast still works.
            runCatching { nsd?.registerService(info, NsdManager.PROTOCOL_DNS_SD, this) }
        }

        fun stop() {
            val unregister = synchronized(lock) {
                stopped = true
                registered.also { registered = false }
            }
            if (unregister) unregister()
            runCatching { multicast?.let { if (it.isHeld) it.release() } }
            multicast = null
        }

        private fun unregister() {
            runCatching { nsd?.unregisterService(this) }
        }

        override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {
            // Stopped before the system answered: it can only be taken back now.
            val late = synchronized(lock) {
                registered = !stopped
                stopped
            }
            if (late) unregister()
        }

        override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
        override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
    }

    private companion object {
        const val DISCOVERY_PORT = 47831  // the core's UDP port (pairing.rs)
    }
}
