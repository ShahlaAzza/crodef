package dev.crodef.app

import android.annotation.TargetApi
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

/**
 * Android Quick Settings tile toggling Crodef mounted remote devices.
 */
@TargetApi(Build.VERSION_CODES.N)
class CrodefMountTileService : TileService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()

    companion object {
        private const val TAG = "CrodefMountTileService"

        fun requestListeningState(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
            runCatching {
                TileService.requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, CrodefMountTileService::class.java)
                )
            }.onFailure { err ->
                Log.w(TAG, "Failed to request QS mount tile listening state", err)
            }
        }
    }

    override fun onTileAdded() {
        super.onTileAdded()
        syncTileState()
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { toggleMounts() }
        } else {
            toggleMounts()
        }
    }

    override fun onDestroy() {
        executor.shutdown()
        super.onDestroy()
    }

    private fun toggleMounts() {
        val appContext = applicationContext
        val currentCount = CrodefNativeBridge.activeMountCount()
        if (currentCount > 0) {
            executor.execute {
                runCatching { CrodefNativeBridge.nativeUnmountAll() }
                    .onFailure { Log.w(TAG, "nativeUnmountAll failed from QS tile", it) }
                CrodefNativeBridge.syncMountState(appContext)
                mainHandler.post { syncTileState() }
            }
            return
        }

        val autoMountIds = readAutoMountDeviceIds()
        if (autoMountIds.isEmpty()) {
            openMainActivity()
            return
        }

        executor.execute {
            if (!CrodefNativeBridge.ensureInitialized(appContext)) {
                mainHandler.post { openMainActivity() }
                return@execute
            }
            val authRequired = CrodefMountPrefs.isWebdavAuthRequired(appContext)
            val optsJson = JSONObject().put("webdav_auth_required", authRequired).toString()
            for (deviceId in autoMountIds) {
                runCatching { CrodefNativeBridge.nativeMountDevice(deviceId, optsJson) }
                    .onFailure { Log.w(TAG, "Auto-mount failed for $deviceId from QS tile", it) }
            }
            CrodefNativeBridge.syncMountState(appContext)
            val mountedAfter = CrodefNativeBridge.activeMountCount()
            mainHandler.post {
                updateTile(mountedAfter)
                if (mountedAfter == 0) {
                    openMainActivity()
                }
            }
        }
    }

    private fun readAutoMountDeviceIds(): List<String> {
        val prefsFile = File(File(filesDir, "crodef"), "ui_prefs.json")
        if (!prefsFile.exists()) return emptyList()
        return runCatching {
            val json = JSONObject(prefsFile.readText())
            val arr = json.optJSONArray("auto_mount_device_ids") ?: return emptyList()
            buildList {
                for (i in 0 until arr.length()) {
                    val id = arr.optString(i).trim()
                    if (id.isNotEmpty()) add(id)
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun openMainActivity() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    0,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        }.onFailure {
            runCatching { startActivity(intent) }
                .onFailure { err -> Log.w(TAG, "Failed to open MainActivity from QS tile", err) }
        }
    }

    private fun syncTileState() {
        updateTile(CrodefNativeBridge.activeMountCount())
    }

    private fun updateTile(mountedCount: Int) {
        val tile = qsTile ?: return
        val active = mountedCount > 0
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.mount_tile_label)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_crodef_notification)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) {
                "$mountedCount mounted"
            } else {
                getString(R.string.mount_tile_subtitle_off)
            }
        }
        tile.updateTile()
    }
}
