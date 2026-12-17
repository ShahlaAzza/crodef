package dev.crodef.app

import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.util.Log
import org.json.JSONObject
import java.io.File

/**
 * Thread-safe singleton bridge to `libcrodef_ffi.so`.
 *
 * Lazily initializes the shared Rust `CrodefNode` runtime whether the process is woken by
 * Flutter (`MainActivity`), Android System Files (`CrodefDocumentsProvider`), or background
 * sharing (`CrodefHostService`).
 */
object CrodefNativeBridge {
    private const val TAG = "CrodefNativeBridge"
    private const val LIB_NAME = "crodef_ffi"

    @Volatile
    private var libraryLoaded = false

    @Volatile
    private var initialized = false

    private val initLock = Any()

    @Volatile
    private var safBridge: SafStorageBridge? = null

    fun ensureInitialized(context: Context): Boolean {
        if (initialized) {
            return true
        }
        synchronized(initLock) {
            if (initialized) {
                return true
            }
            val appContext = context.applicationContext
            if (!libraryLoaded) {
                System.loadLibrary(LIB_NAME)
                libraryLoaded = true
            }

            val dataDir = File(appContext.filesDir, "crodef").apply {
                if (!exists()) {
                    mkdirs()
                }
            }
            val model = Build.MODEL?.trim()?.takeIf { it.isNotEmpty() } ?: "Android Device"
            val initEnvelope = nativeInit(dataDir.absolutePath, model, Build.VERSION.SDK_INT)
            val initJson = runCatching { JSONObject(initEnvelope) }.getOrNull()
            val ok = initJson?.optBoolean("ok", false) == true
            if (!ok) {
                Log.e(TAG, "nativeInit failed: $initEnvelope")
                return false
            }

            val bridge = safBridge ?: SafStorageBridge(appContext).also { safBridge = it }
            val safEnvelope = nativeRegisterSafBridge(bridge)
            val safOk = runCatching { JSONObject(safEnvelope).optBoolean("ok", false) }
                .getOrDefault(false)
            if (!safOk) {
                Log.e(TAG, "nativeRegisterSafBridge failed: $safEnvelope")
                return false
            }

            initialized = true
            return true
        }
    }

    fun isInitialized(): Boolean = initialized

    fun shutdown() {
        synchronized(initLock) {
            if (!libraryLoaded || !initialized) {
                return
            }
            runCatching { nativeShutdown() }
                .onFailure { Log.w(TAG, "nativeShutdown failed", it) }
            initialized = false
        }
    }

    fun notifyRootsChanged(context: Context) {
        val rootsUri: Uri = DocumentsContract.buildRootsUri(CrodefDocumentsProvider.AUTHORITY)
        context.applicationContext.contentResolver.notifyChange(rootsUri, null)
    }

    fun notifyChildrenChanged(context: Context, parentDocumentId: String) {
        val childrenUri: Uri =
            DocumentsContract.buildChildDocumentsUri(CrodefDocumentsProvider.AUTHORITY, parentDocumentId)
        context.applicationContext.contentResolver.notifyChange(childrenUri, null)
    }

    fun activeMountCount(): Int {
        if (!initialized) return 0
        val stateData = runCatching { JSONObject(nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data") ?: return 0
        val mounts = stateData.optJSONArray("mounts") ?: return 0
        var count = 0
        for (i in 0 until mounts.length()) {
            val mount = mounts.optJSONObject(i) ?: continue
            if (mount.optBoolean("mounted", false)) {
                count++
            }
        }
        return count
    }

    fun isDeviceMounted(deviceId: String): Boolean {
        if (!initialized || deviceId.isBlank()) return false
        val stateData = runCatching { JSONObject(nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data") ?: return false
        val mounts = stateData.optJSONArray("mounts") ?: return false
        for (i in 0 until mounts.length()) {
            val mount = mounts.optJSONObject(i) ?: continue
            if (mount.optString("device_id") == deviceId && mount.optBoolean("mounted", false)) {
                return true
            }
        }
        return false
    }

    fun enabledMirrorCount(): Int {
        if (!initialized) return 0
        val stateData = runCatching { JSONObject(nativeGetStateJson()) }
            .getOrNull()
            ?.optJSONObject("data") ?: return 0
        val mirrors = stateData.optJSONArray("mirrors") ?: return 0
        var count = 0
        for (i in 0 until mirrors.length()) {
            val mirror = mirrors.optJSONObject(i) ?: continue
            if (mirror.optBoolean("enabled", false)) {
                count++
            }
        }
        return count
    }

    fun syncMountState(context: Context) {
        val appContext = context.applicationContext
        val count = activeMountCount()
        val mirrorCount = enabledMirrorCount()
        notifyRootsChanged(appContext)
        CrodefMountTileService.requestListeningState(appContext)
        CrodefHostService.syncMounts(appContext, count, mirrorCount)
    }

    @JvmStatic
    private external fun nativeInit(dataDir: String, deviceName: String, sdkInt: Int): String

    @JvmStatic
    external fun nativeShutdown(): String

    @JvmStatic
    private external fun nativeRegisterSafBridge(safBridge: SafStorageBridge): String

    @JvmStatic
    external fun nativeGetStateJson(): String

    @JvmStatic
    external fun nativeStartHost(): String

    @JvmStatic
    external fun nativeStopHost(): String

    @JvmStatic
    external fun nativeOnNsdPeerDiscovered(peerJson: String): String

    @JvmStatic
    external fun nativeOnNsdPeerLost(deviceId: String): String

    @JvmStatic
    external fun nativeListTrustedDevices(): String

    @JvmStatic
    external fun nativeMountDevice(deviceId: String, optsJson: String?): String

    @JvmStatic
    external fun nativeUnmountDevice(deviceId: String): String

    @JvmStatic
    external fun nativeUnmountAll(): String

    @JvmStatic
    external fun nativeClientStat(deviceId: String, vpath: String): String

    @JvmStatic
    external fun nativeClientReaddir(deviceId: String, vpath: String): String

    @JvmStatic
    external fun nativeClientReadAt(deviceId: String, vpath: String, offset: Long, len: Int): ByteArray?

    @JvmStatic
    external fun nativeClientWriteAt(deviceId: String, vpath: String, offset: Long, data: ByteArray): Int

    @JvmStatic
    external fun nativeClientCreate(deviceId: String, vpath: String, isDir: Boolean): String

    @JvmStatic
    external fun nativeClientRename(deviceId: String, oldVpath: String, newVpath: String): String

    @JvmStatic
    external fun nativeClientDelete(deviceId: String, vpath: String, recursive: Boolean): String

    @JvmStatic
    external fun nativeClientTruncate(deviceId: String, vpath: String, newSize: Long): String

    @JvmStatic
    external fun nativeAddShare(shareJson: String): String

    @JvmStatic
    external fun nativeConfigureMirror(configJson: String): String

    @JvmStatic
    external fun nativeRemoveMirror(deviceId: String, deleteLocalFiles: Boolean): String

    @JvmStatic
    external fun nativeSyncMirrorNow(deviceId: String): String

    @JvmStatic
    external fun nativeListMirrors(): String

    @JvmStatic
    external fun nativeRotateWebdavPassword(): String
}
