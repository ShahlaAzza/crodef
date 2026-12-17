package dev.crodef.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.MediaScannerConnection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android 14+ Foreground Service keeping Crodef SSH2/SFTP host sharing, active client
 * mounts (System Files + local WebDAV bridge), and local folder mirrors alive even when
 * the Flutter UI is closed.
 */
class CrodefHostService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private val mirrorExecutor = Executors.newSingleThreadExecutor()
    private val mirrorSyncInFlight = AtomicBoolean(false)
    private val lastMirrorAttemptUnix = ConcurrentHashMap<String, Long>()
    private var nsdHelper: CrodefNsdHelper? = null
    private var idleTimeoutMs: Long = 0L
    private var lastActivityElapsedMs: Long = 0L
    private var running: Boolean = false
    private var hostActive: Boolean = false
    private var mountedCount: Int = 0
    private var enabledMirrorCount: Int = 0

    companion object {
        private const val TAG = "CrodefHostService"
        private const val NOTIFICATION_ID = 22440
        const val ACTION_START_HOST = "dev.crodef.app.action.START_HOST"
        const val ACTION_STOP_HOST = "dev.crodef.app.action.STOP_HOST"
        const val ACTION_SYNC_MOUNTS = "dev.crodef.app.action.SYNC_MOUNTS"
        const val ACTION_SYNC_MIRRORS = "dev.crodef.app.action.SYNC_MIRRORS"
        const val ACTION_STOP_ALL = "dev.crodef.app.action.STOP_ALL"
        const val EXTRA_IDLE_TIMEOUT_MS = "idle_timeout_ms"
        const val EXTRA_MOUNTED_COUNT = "mounted_count"
        const val EXTRA_MIRROR_COUNT = "mirror_count"
        private const val POLL_INTERVAL_MS = 10_000L

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var isHostActive: Boolean = false
            private set

        fun start(context: Context, idleTimeoutMs: Long = 0L) {
            val intent = Intent(context, CrodefHostService::class.java).apply {
                action = ACTION_START_HOST
                putExtra(EXTRA_IDLE_TIMEOUT_MS, idleTimeoutMs)
            }
            startForegroundCompatStatic(context, intent)
        }

        fun stop(context: Context) {
            if (!isRunning) {
                context.stopService(Intent(context, CrodefHostService::class.java))
                return
            }
            val intent = Intent(context, CrodefHostService::class.java).apply {
                action = ACTION_STOP_HOST
            }
            runCatching { context.startService(intent) }
                .onFailure { context.stopService(Intent(context, CrodefHostService::class.java)) }
        }

        fun syncMounts(
            context: Context,
            mountedCount: Int,
            mirrorCount: Int = CrodefNativeBridge.enabledMirrorCount()
        ) {
            syncKeepAlive(context, ACTION_SYNC_MOUNTS, mountedCount, mirrorCount)
        }

        fun syncMirrors(
            context: Context,
            mirrorCount: Int = CrodefNativeBridge.enabledMirrorCount(),
            mountedCount: Int = CrodefNativeBridge.activeMountCount()
        ) {
            syncKeepAlive(context, ACTION_SYNC_MIRRORS, mountedCount, mirrorCount)
        }

        private fun syncKeepAlive(
            context: Context,
            action: String,
            mountedCount: Int,
            mirrorCount: Int
        ) {
            val mounts = mountedCount.coerceAtLeast(0)
            val mirrors = mirrorCount.coerceAtLeast(0)
            val needService = mounts > 0 || mirrors > 0
            if (!needService && !isRunning) {
                return
            }
            val intent = Intent(context, CrodefHostService::class.java).apply {
                this.action = action
                putExtra(EXTRA_MOUNTED_COUNT, mounts)
                putExtra(EXTRA_MIRROR_COUNT, mirrors)
            }
            if (needService && !isRunning) {
                startForegroundCompatStatic(context, intent)
            } else {
                runCatching { context.startService(intent) }
                    .onFailure {
                        if (needService) {
                            startForegroundCompatStatic(context, intent)
                        }
                    }
            }
        }

        private fun startForegroundCompatStatic(context: Context, intent: Intent) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }

    private val monitorRunnable = object : Runnable {
        override fun run() {
            if (!running) return
            val state = queryStateData()
            val connectedCount = state?.optJSONArray("connected_devices")?.length() ?: 0
            mountedCount = countActiveMounts(state)
            enabledMirrorCount = countEnabledMirrors(state)

            if (hostActive) {
                if (connectedCount > 0) {
                    lastActivityElapsedMs = SystemClock.elapsedRealtime()
                } else if (idleTimeoutMs > 0L) {
                    val idleFor = SystemClock.elapsedRealtime() - lastActivityElapsedMs
                    if (idleFor >= idleTimeoutMs) {
                        Log.i(TAG, "Idle timeout elapsed ($idleFor ms); stopping host sharing")
                        stopHostOnly()
                        if (mountedCount == 0 && enabledMirrorCount == 0) {
                            stopAllAndSelf()
                            return
                        }
                        val helper = nsdHelper ?: CrodefNsdHelper(this@CrodefHostService).also { nsdHelper = it }
                        helper.startDiscovery()
                    }
                }
            }

            if (!hostActive && mountedCount == 0 && enabledMirrorCount == 0) {
                stopAllAndSelf()
                return
            }

            if (enabledMirrorCount > 0) {
                scheduleDueMirrorsSync()
            }

            updateNotification(connectedCount)
            handler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_ALL -> {
                stopAllAndSelf()
                return START_NOT_STICKY
            }

            ACTION_STOP_HOST -> {
                if (!CrodefNativeBridge.ensureInitialized(this)) {
                    stopAllAndSelf()
                    return START_NOT_STICKY
                }
                stopHostOnly()
                mountedCount = CrodefNativeBridge.activeMountCount()
                enabledMirrorCount = CrodefNativeBridge.enabledMirrorCount()
                if (mountedCount > 0 || enabledMirrorCount > 0) {
                    val helper = nsdHelper ?: CrodefNsdHelper(this).also { nsdHelper = it }
                    helper.startDiscovery()
                    ensureRunningForeground(queryConnectedCount())
                    if (enabledMirrorCount > 0) {
                        scheduleDueMirrorsSync()
                    }
                    return START_STICKY
                }
                stopAllAndSelf()
                return START_NOT_STICKY
            }

            ACTION_SYNC_MOUNTS, ACTION_SYNC_MIRRORS -> {
                if (!CrodefNativeBridge.ensureInitialized(this)) {
                    if (!running) {
                        stopForegroundAndSelfSafe()
                    }
                    return START_NOT_STICKY
                }
                val nativeCount = CrodefNativeBridge.activeMountCount()
                val extraCount = if (intent.hasExtra(EXTRA_MOUNTED_COUNT)) {
                    intent.getIntExtra(EXTRA_MOUNTED_COUNT, 0).coerceAtLeast(0)
                } else {
                    nativeCount
                }
                mountedCount = if (nativeCount > 0) nativeCount else extraCount

                val nativeMirrors = CrodefNativeBridge.enabledMirrorCount()
                val extraMirrors = if (intent.hasExtra(EXTRA_MIRROR_COUNT)) {
                    intent.getIntExtra(EXTRA_MIRROR_COUNT, 0).coerceAtLeast(0)
                } else {
                    nativeMirrors
                }
                enabledMirrorCount = if (nativeMirrors > 0) nativeMirrors else extraMirrors

                if (mountedCount > 0 || enabledMirrorCount > 0 || hostActive) {
                    val helper = nsdHelper ?: CrodefNsdHelper(this).also { nsdHelper = it }
                    if (mountedCount > 0 || enabledMirrorCount > 0) {
                        helper.startDiscovery()
                    } else {
                        helper.stopDiscovery()
                    }
                    ensureRunningForeground(queryConnectedCount())
                    if (enabledMirrorCount > 0) {
                        scheduleDueMirrorsSync()
                    }
                    return START_STICKY
                }
                stopForegroundAndSelfSafe()
                return START_NOT_STICKY
            }

            else -> {
                if (intent?.hasExtra(EXTRA_IDLE_TIMEOUT_MS) == true) {
                    idleTimeoutMs = intent.getLongExtra(EXTRA_IDLE_TIMEOUT_MS, 0L).coerceAtLeast(0L)
                }

                if (!CrodefNativeBridge.ensureInitialized(this)) {
                    Log.e(TAG, "Failed to initialize CrodefNativeBridge; stopping CrodefHostService")
                    stopForegroundAndSelfSafe()
                    return START_NOT_STICKY
                }

                hostActive = true
                isHostActive = true
                mountedCount = CrodefNativeBridge.activeMountCount()
                enabledMirrorCount = CrodefNativeBridge.enabledMirrorCount()
                ensureRunningForeground(0)

                val startRes = runCatching { CrodefNativeBridge.nativeStartHost() }.getOrNull()
                val hostJson = startRes?.let { runCatching { JSONObject(it) }.getOrNull() }
                if (hostJson?.optBoolean("ok", false) != true) {
                    Log.e(TAG, "nativeStartHost failed: $startRes")
                }

                val stateData = queryStateData()
                if (stateData != null) {
                    val deviceId = stateData.optString("device_id")
                    val deviceName = stateData.optString("device_name", "Android")
                    val sftpPort = stateData.optInt("sftp_port", 22440)
                    val pairPort = stateData.optInt("pair_port", 0)
                    if (deviceId.isNotEmpty()) {
                        val helper = nsdHelper ?: CrodefNsdHelper(this).also { nsdHelper = it }
                        helper.registerService(deviceId, deviceName, sftpPort, pairPort)
                        if (mountedCount > 0 || enabledMirrorCount > 0) {
                            helper.startDiscovery()
                        }
                    }
                }

                lastActivityElapsedMs = SystemClock.elapsedRealtime()
                val connected = stateData?.optJSONArray("connected_devices")?.length() ?: 0
                if (enabledMirrorCount > 0) {
                    scheduleDueMirrorsSync()
                }
                updateNotification(connected)
                refreshQuickTiles()
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        running = false
        isRunning = false
        hostActive = false
        isHostActive = false
        enabledMirrorCount = 0
        handler.removeCallbacks(monitorRunnable)
        mirrorExecutor.shutdownNow()
        nsdHelper?.stopAll()
        nsdHelper = null
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
        }
        refreshQuickTiles()
        super.onDestroy()
    }

    private fun stopHostOnly() {
        hostActive = false
        isHostActive = false
        nsdHelper?.unregisterService()
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
        }
        refreshQuickTiles()
    }

    private fun stopAllAndSelf() {
        running = false
        isRunning = false
        hostActive = false
        isHostActive = false
        mountedCount = 0
        enabledMirrorCount = 0
        handler.removeCallbacks(monitorRunnable)
        nsdHelper?.stopAll()
        nsdHelper = null
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
            runCatching { CrodefNativeBridge.nativeUnmountAll() }
            runCatching { CrodefNativeBridge.notifyRootsChanged(this) }
        }
        refreshQuickTiles()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopForegroundAndSelfSafe() {
        if (!running) {
            startForegroundCompat(buildNotification(0))
        }
        running = false
        isRunning = false
        hostActive = false
        isHostActive = false
        mountedCount = 0
        enabledMirrorCount = 0
        handler.removeCallbacks(monitorRunnable)
        nsdHelper?.stopAll()
        nsdHelper = null
        refreshQuickTiles()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureRunningForeground(connectedCount: Int) {
        val notification = buildNotification(connectedCount)
        if (!running) {
            startForegroundCompat(notification)
            running = true
            isRunning = true
            handler.removeCallbacks(monitorRunnable)
            handler.postDelayed(monitorRunnable, POLL_INTERVAL_MS)
        } else {
            updateNotification(connectedCount)
        }
        refreshQuickTiles()
    }

    private fun refreshQuickTiles() {
        CrodefQuickTileService.requestListeningState(this)
        CrodefMountTileService.requestListeningState(this)
    }

    private fun scheduleDueMirrorsSync() {
        if (!running || !CrodefNativeBridge.isInitialized()) return
        if (!mirrorSyncInFlight.compareAndSet(false, true)) return

        runCatching {
            mirrorExecutor.execute {
                try {
                    runDueMirrorsBackground()
                } finally {
                    mirrorSyncInFlight.set(false)
                }
            }
        }.onFailure { err ->
            mirrorSyncInFlight.set(false)
            Log.w(TAG, "Failed to schedule mirror sync task", err)
        }
    }

    private fun runDueMirrorsBackground() {
        if (!running || !CrodefNativeBridge.isInitialized()) return
        val listRaw = runCatching { CrodefNativeBridge.nativeListMirrors() }.getOrNull() ?: return
        val listEnv = runCatching { JSONObject(listRaw) }.getOrNull() ?: return
        if (!listEnv.optBoolean("ok", false)) return
        val mirrors = listEnv.optJSONArray("data") ?: return

        val activeIds = HashSet<String>()
        var anySynced = false

        for (i in 0 until mirrors.length()) {
            if (!running) break
            val mirror = mirrors.optJSONObject(i) ?: continue
            val deviceId = mirror.optString("device_id")
            if (deviceId.isEmpty()) continue
            activeIds.add(deviceId)

            if (!mirror.optBoolean("enabled", false) || mirror.optBoolean("syncing", false)) {
                continue
            }
            val intervalSecs = mirror.optLong("auto_sync_interval_secs", 30L)
            if (intervalSecs <= 0L) {
                continue
            }
            val nowUnix = System.currentTimeMillis() / 1000L
            val lastSync = if (mirror.isNull("last_sync_unix")) 0L else mirror.optLong("last_sync_unix", 0L)
            val lastAttempt = lastMirrorAttemptUnix[deviceId] ?: 0L
            val effectiveLast = maxOf(lastSync, lastAttempt)
            if (effectiveLast > 0L && (nowUnix - effectiveLast) < intervalSecs) {
                continue
            }

            lastMirrorAttemptUnix[deviceId] = nowUnix
            val syncRaw = runCatching { CrodefNativeBridge.nativeSyncMirrorNow(deviceId) }.getOrNull()
            lastMirrorAttemptUnix[deviceId] = System.currentTimeMillis() / 1000L
            anySynced = true

            val syncEnv = syncRaw?.let { runCatching { JSONObject(it) }.getOrNull() }
            if (syncEnv?.optBoolean("ok", false) == true) {
                val data = syncEnv.optJSONObject("data")
                val touched = data?.optJSONArray("touched_local_paths")
                if (touched != null && touched.length() > 0) {
                    val paths = ArrayList<String>(touched.length())
                    for (j in 0 until touched.length()) {
                        val p = touched.optString(j).trim()
                        if (p.isNotEmpty()) {
                            paths.add(p)
                        }
                    }
                    if (paths.isNotEmpty()) {
                        MediaScannerConnection.scanFile(
                            applicationContext,
                            paths.toTypedArray(),
                            null,
                            null
                        )
                    }
                }
            } else {
                Log.d(TAG, "Background mirror sync skipped/failed for $deviceId: $syncRaw")
            }
        }

        val iter = lastMirrorAttemptUnix.keys.iterator()
        while (iter.hasNext()) {
            if (!activeIds.contains(iter.next())) {
                iter.remove()
            }
        }

        if (anySynced && running) {
            handler.post {
                if (running) {
                    updateNotification(queryConnectedCount())
                }
            }
        }
    }

    private fun queryStateData(): JSONObject? {
        if (!CrodefNativeBridge.isInitialized()) return null
        return runCatching { JSONObject(CrodefNativeBridge.nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data")
    }

    private fun queryConnectedCount(): Int {
        return queryStateData()?.optJSONArray("connected_devices")?.length() ?: 0
    }

    private fun countActiveMounts(state: JSONObject?): Int {
        val mounts = state?.optJSONArray("mounts") ?: return 0
        var count = 0
        for (i in 0 until mounts.length()) {
            val mount = mounts.optJSONObject(i) ?: continue
            if (mount.optBoolean("mounted", false)) {
                count++
            }
        }
        return count
    }

    private fun countEnabledMirrors(state: JSONObject?): Int {
        val mirrors = state?.optJSONArray("mirrors") ?: return 0
        var count = 0
        for (i in 0 until mirrors.length()) {
            val mirror = mirrors.optJSONObject(i) ?: continue
            if (mirror.optBoolean("enabled", false)) {
                count++
            }
        }
        return count
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            } catch (se: SecurityException) {
                Log.w(TAG, "Falling back to DATA_SYNC foreground service type", se)
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channelId = getString(R.string.host_notification_channel_id)
            val channelName = getString(R.string.host_notification_channel_name)
            val channelDesc = getString(R.string.host_notification_channel_desc)
            val channel = NotificationChannel(
                channelId,
                channelName,
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = channelDesc
                setShowBadge(false)
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    private fun updateNotification(connectedDevices: Int) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(connectedDevices))
    }

    private fun buildNotification(connectedDevices: Int): Notification {
        val channelId = getString(R.string.host_notification_channel_id)
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, CrodefHostService::class.java).apply {
            action = ACTION_STOP_ALL
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val connLabel = if (connectedDevices == 1) "device" else "devices"
        val mountLabel = if (mountedCount == 1) "device" else "devices"
        val mirrorLabel = if (enabledMirrorCount == 1) "mirror" else "mirrors"
        val contentText = when {
            hostActive && mountedCount == 0 && enabledMirrorCount == 0 ->
                "${getString(R.string.host_notification_title)} \u2022 $connectedDevices $connLabel"
            !hostActive && mountedCount > 0 && enabledMirrorCount == 0 ->
                "${getString(R.string.mount_notification_title)} \u2022 $mountedCount $mountLabel"
            !hostActive && mountedCount == 0 && enabledMirrorCount > 0 ->
                "${getString(R.string.mirror_notification_title)} \u2022 $enabledMirrorCount $mirrorLabel"
            else -> {
                val parts = ArrayList<String>(3)
                if (hostActive) {
                    parts.add("Sharing ($connectedDevices $connLabel)")
                }
                if (mountedCount > 0) {
                    parts.add("$mountedCount mounted")
                }
                if (enabledMirrorCount > 0) {
                    parts.add("$enabledMirrorCount $mirrorLabel")
                }
                if (parts.isEmpty()) {
                    getString(R.string.host_notification_title)
                } else {
                    parts.joinToString(" \u2022 ")
                }
            }
        }

        return Notification.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_crodef_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentPendingIntent)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.host_notification_stop),
                    stopPendingIntent
                ).build()
            )
            .build()
    }
}
