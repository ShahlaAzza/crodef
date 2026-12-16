package dev.crodef.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap

/**
 * Android `NsdManager` registration and LAN discovery helper for `_crodef._tcp.`.
 *
 * Acquires a `WifiManager.MulticastLock` only while discovery is active and forwards resolved
 * peers into `CrodefNativeBridge.nativeOnNsdPeerDiscovered` / `nativeOnNsdPeerLost`.
 */
class CrodefNsdHelper(context: Context) {

    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    private val lock = Any()
    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var localServiceName: String? = null

    private val resolveQueue = ArrayDeque<NsdServiceInfo>()
    private var resolving = false
    private val serviceToDeviceId = ConcurrentHashMap<String, String>()

    companion object {
        private const val TAG = "CrodefNsdHelper"
        const val SERVICE_TYPE = "_crodef._tcp."
    }

    fun registerService(deviceId: String, deviceName: String, sftpPort: Int, pairPort: Int) {
        if (sftpPort <= 0) return
        synchronized(lock) {
            unregisterServiceLocked()

            val suffix = deviceId.take(8).ifEmpty { "00000000" }
            val cleanName = deviceName.trim().ifEmpty { "Crodef" }
                .replace('.', '_')
                .replace('\\', '_')
            val instanceName = "$cleanName-$suffix".take(63)
            localServiceName = instanceName

            val serviceInfo = NsdServiceInfo().apply {
                serviceName = instanceName
                serviceType = SERVICE_TYPE
                port = sftpPort
                setAttribute("id", deviceId)
                setAttribute("name", deviceName.take(64))
                setAttribute("os", "android")
                setAttribute("ver", "1")
                setAttribute("sftp_port", sftpPort.toString())
                setAttribute("pair_port", pairPort.coerceAtLeast(0).toString())
            }

            val listener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) {
                    synchronized(lock) {
                        localServiceName = info.serviceName
                    }
                    Log.i(TAG, "Registered mDNS service: ${info.serviceName}")
                }

                override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    Log.w(TAG, "NSD registration failed: $errorCode")
                }

                override fun onServiceUnregistered(info: NsdServiceInfo) {
                    Log.i(TAG, "Unregistered mDNS service: ${info.serviceName}")
                }

                override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    Log.w(TAG, "NSD unregistration failed: $errorCode")
                }
            }
            registrationListener = listener
            runCatching {
                nsdManager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
            }.onFailure {
                Log.w(TAG, "registerService failed", it)
                registrationListener = null
            }
        }
    }

    fun unregisterService() {
        synchronized(lock) {
            unregisterServiceLocked()
        }
    }

    fun startDiscovery() {
        synchronized(lock) {
            if (discoveryListener != null) {
                return
            }
            acquireMulticastLockLocked()

            val listener = object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String) {
                    Log.d(TAG, "NSD discovery started for $regType")
                }

                override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                    val isLocal = synchronized(lock) {
                        localServiceName != null && serviceInfo.serviceName == localServiceName
                    }
                    if (isLocal) {
                        return
                    }
                    enqueueResolve(serviceInfo)
                }

                override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                    val deviceId = serviceToDeviceId.remove(serviceInfo.serviceName)
                    if (!deviceId.isNullOrEmpty()) {
                        CrodefNativeBridge.ensureInitialized(appContext)
                        CrodefNativeBridge.nativeOnNsdPeerLost(deviceId)
                    }
                }

                override fun onDiscoveryStopped(serviceType: String) {
                    Log.d(TAG, "NSD discovery stopped")
                    releaseMulticastLock()
                }

                override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                    Log.w(TAG, "onStartDiscoveryFailed: $errorCode")
                    synchronized(lock) {
                        discoveryListener = null
                        releaseMulticastLockLocked()
                    }
                }

                override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                    Log.w(TAG, "onStopDiscoveryFailed: $errorCode")
                    synchronized(lock) {
                        discoveryListener = null
                        releaseMulticastLockLocked()
                    }
                }
            }

            discoveryListener = listener
            runCatching {
                nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            }.onFailure {
                Log.w(TAG, "discoverServices failed", it)
                discoveryListener = null
                releaseMulticastLockLocked()
            }
        }
    }

    fun stopDiscovery() {
        synchronized(lock) {
            val listener = discoveryListener ?: run {
                releaseMulticastLockLocked()
                return
            }
            discoveryListener = null
            resolveQueue.clear()
            runCatching { nsdManager.stopServiceDiscovery(listener) }
                .onFailure { Log.w(TAG, "stopServiceDiscovery error", it) }
            releaseMulticastLockLocked()
        }
    }

    fun stopAll() {
        stopDiscovery()
        unregisterService()
    }

    private fun unregisterServiceLocked() {
        val listener = registrationListener ?: return
        registrationListener = null
        localServiceName = null
        runCatching { nsdManager.unregisterService(listener) }
            .onFailure { Log.w(TAG, "unregisterService error", it) }
    }

    private fun acquireMulticastLockLocked() {
        if (multicastLock?.isHeld == true) return
        runCatching {
            val lockObj = wifiManager.createMulticastLock("crodef_nsd_lock").apply {
                setReferenceCounted(false)
                acquire()
            }
            multicastLock = lockObj
        }.onFailure { Log.w(TAG, "Failed to acquire Wifi MulticastLock", it) }
    }

    private fun releaseMulticastLock() {
        synchronized(lock) {
            releaseMulticastLockLocked()
        }
    }

    private fun releaseMulticastLockLocked() {
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        }.onFailure { Log.w(TAG, "Failed to release Wifi MulticastLock", it) }
        multicastLock = null
    }

    private fun enqueueResolve(serviceInfo: NsdServiceInfo) {
        synchronized(lock) {
            resolveQueue.addLast(serviceInfo)
            if (!resolving) {
                resolveNextLocked()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveNextLocked() {
        val next = resolveQueue.pollFirst() ?: run {
            resolving = false
            return
        }
        resolving = true
        runCatching {
            nsdManager.resolveService(
                next,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        Log.d(TAG, "resolveService failed (${serviceInfo.serviceName}): $errorCode")
                        synchronized(lock) { resolveNextLocked() }
                    }

                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        handleResolvedService(resolved)
                        synchronized(lock) { resolveNextLocked() }
                    }
                }
            )
        }.onFailure {
            Log.w(TAG, "resolveService threw", it)
            resolving = false
        }
    }

    @Suppress("DEPRECATION")
    private fun handleResolvedService(resolved: NsdServiceInfo) {
        val attrs = resolved.attributes
        val deviceId = attrs["id"]?.toString(Charsets.UTF_8)?.trim().orEmpty()
        if (deviceId.isEmpty()) {
            return
        }
        val name = attrs["name"]?.toString(Charsets.UTF_8)?.trim()
            ?.takeIf { it.isNotEmpty() } ?: resolved.serviceName
        val os = attrs["os"]?.toString(Charsets.UTF_8)?.trim()
            ?.takeIf { it.isNotEmpty() } ?: "unknown"
        val ver = attrs["ver"]?.toString(Charsets.UTF_8)?.trim()?.toIntOrNull() ?: 1
        val sftpPort = attrs["sftp_port"]?.toString(Charsets.UTF_8)?.trim()?.toIntOrNull()
            ?: resolved.port
        if (sftpPort <= 0) return
        val pairPortRaw = attrs["pair_port"]?.toString(Charsets.UTF_8)?.trim()?.toIntOrNull() ?: 0

        val addrs = ArrayList<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            for (addr: InetAddress in resolved.hostAddresses) {
                addr.hostAddress?.let { addrs.add(it) }
            }
        }
        if (addrs.isEmpty()) {
            resolved.host?.hostAddress?.let { addrs.add(it) }
        }
        if (addrs.isEmpty()) {
            return
        }

        serviceToDeviceId[resolved.serviceName] = deviceId

        val peerJson = JSONObject().apply {
            put("device_id", deviceId)
            put("name", name)
            put("os", os)
            put("protocol_version", ver)
            put("addrs", JSONArray(addrs))
            put("sftp_port", sftpPort)
            put("pair_port", if (pairPortRaw > 0) pairPortRaw else JSONObject.NULL)
            put("discovered_at_unix", System.currentTimeMillis() / 1000L)
        }.toString()

        CrodefNativeBridge.ensureInitialized(appContext)
        CrodefNativeBridge.nativeOnNsdPeerDiscovered(peerJson)
    }
}
