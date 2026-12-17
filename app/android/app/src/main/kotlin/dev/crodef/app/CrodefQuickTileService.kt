package dev.crodef.app

import android.annotation.TargetApi
import android.content.ComponentName
import android.content.Context
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import org.json.JSONObject

/**
 * Android Quick Settings tile providing a 1-tap toggle for Crodef LAN host file sharing.
 *
 * Requires Android N (API 24+); app minSdk is 26.
 */
@TargetApi(Build.VERSION_CODES.N)
class CrodefQuickTileService : TileService() {

    companion object {
        private const val TAG = "CrodefQuickTileService"

        fun requestListeningState(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
            runCatching {
                TileService.requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, CrodefQuickTileService::class.java)
                )
            }.onFailure { err ->
                Log.w(TAG, "Failed to request QS tile listening state", err)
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
            unlockAndRun { toggleHostSharing() }
        } else {
            toggleHostSharing()
        }
    }

    private fun toggleHostSharing() {
        if (isHostSharingActive()) {
            stopHostSharing()
            updateTile(active = false)
        } else {
            val started = startHostSharing()
            updateTile(active = started)
        }
    }

    private fun isHostSharingActive(): Boolean {
        if (CrodefHostService.isHostActive) {
            return true
        }
        if (!CrodefNativeBridge.isInitialized()) {
            return false
        }
        val stateData = runCatching { JSONObject(CrodefNativeBridge.nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data")
        return stateData?.optBoolean("host_running", false) == true
    }

    private fun startHostSharing(): Boolean {
        return runCatching {
            CrodefHostService.start(this)
            true
        }.onFailure { err ->
            Log.e(TAG, "Failed to start CrodefHostService from Quick Settings tile", err)
        }.getOrDefault(false)
    }

    private fun stopHostSharing() {
        runCatching { CrodefHostService.stop(this) }
            .onFailure { err ->
                Log.w(TAG, "Failed to stop CrodefHostService from Quick Settings tile", err)
            }
        if (CrodefNativeBridge.isInitialized()) {
            runCatching { CrodefNativeBridge.nativeStopHost() }
                .onFailure { err ->
                    Log.w(TAG, "Failed to stop native host from Quick Settings tile", err)
                }
        }
    }

    private fun syncTileState() {
        updateTile(active = isHostSharingActive())
    }

    private fun updateTile(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.quick_tile_label)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_crodef_notification)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = getString(
                if (active) R.string.quick_tile_subtitle_on else R.string.quick_tile_subtitle_off
            )
        }
        tile.updateTile()
    }
}
