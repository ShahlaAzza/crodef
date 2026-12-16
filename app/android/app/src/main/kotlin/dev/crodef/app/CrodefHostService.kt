package dev.crodef.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import org.json.JSONObject

/**
 * Android 14+ Foreground Service keeping the Crodef SSH2/SFTP host daemon and LAN discovery
 * active even when the Flutter UI is closed.
 */
class CrodefHostService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private var nsdHelper: CrodefNsdHelper? = null
    private var idleTimeoutMs: Long = 0L
    private var lastActivityElapsedMs: Long = 0L
    private var running: Boolean = false

    companion object {
        private const val TAG = "CrodefHostService"
        private const val NOTIFICATION_ID = 22440
        const val ACTION_START_HOST = "dev.crodef.app.action.START_HOST"
        const val ACTION_STOP_HOST = "dev.crodef.app.action.STOP_HOST"
        const val EXTRA_IDLE_TIMEOUT_MS = "idle_timeout_ms"
        private const val POLL_INTERVAL_MS = 10_000L

        @Volatile
        var isRunning: Boolean = false
            private set

        fun start(context: Context, idleTimeoutMs: Long = 0L) {
            val intent = Intent(context, CrodefHostService::class.java).apply {
                action = ACTION_START_HOST
                putExtra(EXTRA_IDLE_TIMEOUT_MS, idleTimeoutMs)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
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
    }

    private val monitorRunnable = object : Runnable {
        override fun run() {
            if (!running) return
            val state = runCatching { JSONObject(CrodefNativeBridge.nativeGetStateJson()) }
                .getOrNull()
                ?.optJSONObject("data")
            val connectedCount = state?.optJSONArray("connected_devices")?.length() ?: 0
            updateNotification(connectedCount)

            if (connectedCount > 0) {
                lastActivityElapsedMs = SystemClock.elapsedRealtime()
            } else if (idleTimeoutMs > 0L) {
                val idleFor = SystemClock.elapsedRealtime() - lastActivityElapsedMs
                if (idleFor >= idleTimeoutMs) {
                    Log.i(TAG, "Idle timeout elapsed ($idleFor ms); stopping host service")
                    stopHostAndSelf()
                    return
                }
            }
            handler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_HOST) {
            stopHostAndSelf()
            return START_NOT_STICKY
        }

        if (intent?.hasExtra(EXTRA_IDLE_TIMEOUT_MS) == true) {
            idleTimeoutMs = intent.getLongExtra(EXTRA_IDLE_TIMEOUT_MS, 0L).coerceAtLeast(0L)
        }

        if (!CrodefNativeBridge.ensureInitialized(this)) {
            Log.e(TAG, "Failed to initialize CrodefNativeBridge; stopping CrodefHostService")
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = buildNotification(0)
        startForegroundCompat(notification)

        val startRes = runCatching { CrodefNativeBridge.nativeStartHost() }.getOrNull()
        val hostJson = startRes?.let { runCatching { JSONObject(it) }.getOrNull() }
        if (hostJson?.optBoolean("ok", false) != true) {
            Log.e(TAG, "nativeStartHost failed: $startRes")
        }

        val stateData = runCatching { JSONObject(CrodefNativeBridge.nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data")
        if (stateData != null) {
            val deviceId = stateData.optString("device_id")
            val deviceName = stateData.optString("device_name", "Android")
            val sftpPort = stateData.optInt("sftp_port", 22440)
            val pairPort = stateData.optInt("pair_port", 0)
            if (deviceId.isNotEmpty()) {
                val helper = nsdHelper ?: CrodefNsdHelper(this).also { nsdHelper = it }
                helper.registerService(deviceId, deviceName, sftpPort, pairPort)
            }
        }

        lastActivityElapsedMs = SystemClock.elapsedRealtime()
        if (!running) {
            running = true
            isRunning = true
            CrodefQuickTileService.requestListeningState(this)
            handler.removeCallbacks(monitorRunnable)
            handler.postDelayed(monitorRunnable, POLL_INTERVAL_MS)
        }

        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        isRunning = false
        handler.removeCallbacks(monitorRunnable)
        nsdHelper?.stopAll()
        nsdHelper = null
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
        }
        CrodefQuickTileService.requestListeningState(this)
        super.onDestroy()
    }

    private fun stopHostAndSelf() {
        running = false
        isRunning = false
        handler.removeCallbacks(monitorRunnable)
        nsdHelper?.stopAll()
        nsdHelper = null
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
        }
        CrodefQuickTileService.requestListeningState(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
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
            action = ACTION_STOP_HOST
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val deviceLabel = if (connectedDevices == 1) "device" else "devices"
        val contentText = "${getString(R.string.host_notification_title)} \u2022 $connectedDevices $deviceLabel"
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
