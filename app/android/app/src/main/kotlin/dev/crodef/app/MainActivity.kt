package dev.crodef.app

import android.app.Activity
import android.content.Intent
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.widget.Toast
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

/**
 * Main Flutter entrypoint exposing Android platform capabilities over `MethodChannel("dev.crodef.app/android")`.
 */
class MainActivity : FlutterActivity() {

    private var nsdHelper: CrodefNsdHelper? = null
    private var pendingSafResult: MethodChannel.Result? = null
    private var pendingAllFilesResult: MethodChannel.Result? = null
    private val shortcutExecutor = Executors.newSingleThreadExecutor()

    companion object {
        const val CHANNEL = "dev.crodef.app/android"
        const val ACTION_OPEN_MOUNTED_DEVICE = "dev.crodef.app.action.OPEN_MOUNTED_DEVICE"
        const val EXTRA_DEVICE_ID = "device_id"
        private const val REQ_PICK_SAF_TREE = 4101
        private const val REQ_ALL_FILES_ACCESS = 4102
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CrodefNativeBridge.ensureInitialized(this)
        if (savedInstanceState == null) {
            handleShortcutIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShortcutIntent(intent)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                handleMethodCall(call, result)
            }
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "initNode" -> {
                val ok = CrodefNativeBridge.ensureInitialized(this)
                if (ok) {
                    if (CrodefNativeBridge.activeMountCount() > 0 ||
                        CrodefNativeBridge.enabledMirrorCount() > 0
                    ) {
                        CrodefNativeBridge.syncMountState(this)
                    }
                    result.success(CrodefNativeBridge.nativeGetStateJson())
                } else {
                    result.error("INIT_FAILED", "Failed to initialize Crodef native core", null)
                }
            }

            "pickSafFolder" -> {
                if (pendingSafResult != null) {
                    result.error("BUSY", "SAF folder picker is already open", null)
                    return
                }
                pendingSafResult = result
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                    addFlags(
                        Intent.FLAG_GRANT_READ_URI_PERMISSION or
                            Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                            Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                            Intent.FLAG_GRANT_PREFIX_URI_PERMISSION
                    )
                }
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQ_PICK_SAF_TREE)
            }

            "hasAllFilesAccess" -> {
                result.success(PosixStorageBridge.hasAllFilesAccess(this))
            }

            "requestAllFilesAccess" -> {
                if (PosixStorageBridge.hasAllFilesAccess(this)) {
                    result.success(true)
                    return
                }
                if (pendingAllFilesResult != null) {
                    result.error("BUSY", "All Files Access settings prompt already active", null)
                    return
                }
                pendingAllFilesResult = result
                val primary = PosixStorageBridge.buildManageAllFilesIntent(this)
                val launched = runCatching {
                    @Suppress("DEPRECATION")
                    startActivityForResult(primary, REQ_ALL_FILES_ACCESS)
                    true
                }.getOrElse {
                    runCatching {
                        @Suppress("DEPRECATION")
                        startActivityForResult(
                            PosixStorageBridge.buildFallbackManageAllFilesIntent(),
                            REQ_ALL_FILES_ACCESS
                        )
                        true
                    }.getOrDefault(false)
                }
                if (!launched) {
                    pendingAllFilesResult = null
                    result.error("UNAVAILABLE", "Cannot open All Files Access settings", null)
                }
            }

            "openSystemFiles" -> {
                val deviceId = call.argument<String>("deviceId")
                val opened = launchSystemFiles(deviceId)
                if (opened) {
                    result.success(true)
                } else {
                    result.error("OPEN_FAILED", "No Android Files app found to open Crodef root", null)
                }
            }

            "startHostService" -> {
                val idleTimeoutMs = (call.argument<Number>("idleTimeoutMs")?.toLong() ?: 0L)
                    .coerceAtLeast(0L)
                CrodefHostService.start(this, idleTimeoutMs)
                result.success(true)
            }

            "stopHostService" -> {
                CrodefHostService.stop(this)
                result.success(true)
            }

            "startNsdDiscovery" -> {
                CrodefNativeBridge.ensureInitialized(this)
                val helper = nsdHelper ?: CrodefNsdHelper(this).also { nsdHelper = it }
                helper.startDiscovery()
                result.success(true)
            }

            "stopNsdDiscovery" -> {
                nsdHelper?.stopDiscovery()
                result.success(true)
            }

            "notifyMountsChanged" -> {
                CrodefNativeBridge.ensureInitialized(this)
                val count = call.argument<Number>("mountedCount")?.toInt()?.coerceAtLeast(0)
                    ?: CrodefNativeBridge.activeMountCount()
                val mirrorCount = CrodefNativeBridge.enabledMirrorCount()
                CrodefNativeBridge.notifyRootsChanged(this)
                CrodefMountTileService.requestListeningState(this)
                CrodefHostService.syncMounts(this, count, mirrorCount)
                result.success(true)
            }

            "getDefaultMirrorRoot" -> {
                @Suppress("DEPRECATION")
                val root = File(Environment.getExternalStorageDirectory(), "Crodef").absolutePath
                result.success(root)
            }

            "openLocalMirrorFolder" -> {
                val path = call.argument<String>("path")?.trim().orEmpty()
                if (path.isEmpty()) {
                    result.success(false)
                } else {
                    result.success(openLocalMirrorFolder(path))
                }
            }

            "scanLocalMirror" -> {
                val paths = call.argument<List<*>>("paths")
                    ?.mapNotNull { it?.toString()?.trim()?.takeIf { p -> p.isNotEmpty() } }
                    .orEmpty()
                if (paths.isNotEmpty()) {
                    MediaScannerConnection.scanFile(
                        applicationContext,
                        paths.toTypedArray(),
                        null,
                        null
                    )
                }
                result.success(true)
            }

            "getAndroidMountPrefs" -> {
                result.success(CrodefMountPrefs.toMap(this))
            }

            "setAndroidMountPrefs" -> {
                call.argument<Boolean>("onlyShowMounted")?.let {
                    CrodefMountPrefs.setOnlyShowMounted(this, it)
                }
                call.argument<Boolean>("webdavAuthRequired")?.let {
                    CrodefMountPrefs.setWebdavAuthRequired(this, it)
                }
                CrodefNativeBridge.notifyRootsChanged(this)
                result.success(CrodefMountPrefs.toMap(this))
            }

            "pinDeviceShortcut" -> {
                val deviceId = call.argument<String>("deviceId")?.trim().orEmpty()
                val deviceName = call.argument<String>("deviceName")?.trim().orEmpty()
                    .ifEmpty { deviceId }
                if (deviceId.isEmpty()) {
                    result.error("INVALID_ARGS", "deviceId must not be empty", null)
                    return
                }
                result.success(pinDeviceShortcut(deviceId, deviceName))
            }

            else -> result.notImplemented()
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_PICK_SAF_TREE -> {
                val res = pendingSafResult
                pendingSafResult = null
                if (res == null) return

                val treeUri: Uri? = if (resultCode == Activity.RESULT_OK) data?.data else null
                if (treeUri == null) {
                    res.success(null)
                    return
                }
                val takeFlags = (data?.flags ?: 0) and
                    (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                val effectiveFlags = if (takeFlags != 0) {
                    takeFlags
                } else {
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                }
                runCatching {
                    contentResolver.takePersistableUriPermission(treeUri, effectiveFlags)
                }.onFailure { err ->
                    res.error("PERMISSION_FAILED", "Failed to persist SAF permission: ${err.message}", null)
                    return
                }

                val displayName = SafStorageBridge(this).resolveTreeDisplayName(treeUri)
                val posixPath = if (PosixStorageBridge.hasAllFilesAccess(this)) {
                    PosixStorageBridge.resolvePosixPath(treeUri.toString())
                } else {
                    null
                }
                res.success(
                    mapOf(
                        "treeUri" to treeUri.toString(),
                        "displayName" to displayName,
                        "posixPath" to posixPath
                    )
                )
            }

            REQ_ALL_FILES_ACCESS -> {
                val res = pendingAllFilesResult
                pendingAllFilesResult = null
                res?.success(PosixStorageBridge.hasAllFilesAccess(this))
            }
        }
    }

    private fun launchSystemFiles(deviceId: String?): Boolean {
        val rootUri = if (!deviceId.isNullOrBlank()) {
            DocumentsContract.buildRootUri(CrodefDocumentsProvider.AUTHORITY, deviceId)
        } else {
            DocumentsContract.buildRootsUri(CrodefDocumentsProvider.AUTHORITY)
        }

        val candidates = listOf(
            Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            },
            Intent(Intent.ACTION_VIEW, rootUri).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            },
            Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                    putExtra(DocumentsContract.EXTRA_INITIAL_URI, rootUri)
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        )

        for (intent in candidates) {
            val started = runCatching {
                startActivity(intent)
                true
            }.getOrDefault(false)
            if (started) {
                return true
            }
        }
        return false
    }

    private fun openLocalMirrorFolder(rawPath: String): Boolean {
        val target = File(rawPath)
        val canonPath = runCatching { target.canonicalPath }.getOrElse { target.absolutePath }
        if (!target.exists() && PosixStorageBridge.hasAllFilesAccess(this)) {
            runCatching { target.mkdirs() }
        }

        val docId = resolveExternalDocumentId(canonPath)
        val documentUri = docId?.let {
            DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", it)
        }
        val treeUri = docId?.let {
            DocumentsContract.buildTreeDocumentUri("com.android.externalstorage.documents", it)
        }

        val candidates = ArrayList<Intent>()

        if (documentUri != null) {
            // 1. Android DocumentsUI / OEM Files directory view
            candidates.add(
                Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(documentUri, DocumentsContract.Document.MIME_TYPE_DIR)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
            // 2. DocumentsUI tree URI view
            if (treeUri != null) {
                candidates.add(
                    Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(treeUri, DocumentsContract.Document.MIME_TYPE_DIR)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                )
            }
            // 3. Generic resource/folder explorer fallback (ZArchiver / Solid Explorer / MiXplorer)
            candidates.add(
                Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(documentUri, "resource/folder")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
            candidates.add(
                Intent(Intent.ACTION_VIEW, documentUri).apply {
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
            // 4. Targeted external explorer packages
            for (pkg in listOf(
                "ru.zdevs.zarchiver",
                "ru.zdevs.zarchiver.pro",
                "me.zhanghai.android.files",
                "com.sec.android.app.myfiles",
                "com.google.android.apps.nbu.files"
            )) {
                candidates.add(
                    Intent(Intent.ACTION_VIEW).apply {
                        setPackage(pkg)
                        setDataAndType(documentUri, "resource/folder")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                )
                candidates.add(
                    Intent(Intent.ACTION_VIEW).apply {
                        setPackage(pkg)
                        setDataAndType(documentUri, DocumentsContract.Document.MIME_TYPE_DIR)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                )
            }
        }

        // 5. Fallback to DocumentsUI tree picker anchored at the folder URI
        candidates.add(
            Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && documentUri != null) {
                    putExtra(DocumentsContract.EXTRA_INITIAL_URI, documentUri)
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        )

        for (intent in candidates) {
            val started = runCatching {
                startActivity(intent)
                true
            }.getOrDefault(false)
            if (started) {
                return true
            }
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun resolveExternalDocumentId(canonPath: String): String? {
        val extRoot = runCatching { Environment.getExternalStorageDirectory().canonicalPath }
            .getOrElse { Environment.getExternalStorageDirectory().absolutePath }
        if (canonPath == extRoot) {
            return "primary:"
        }
        if (canonPath.startsWith("$extRoot/")) {
            val rel = canonPath.removePrefix("$extRoot/").trimStart('/')
            return "primary:$rel"
        }
        if (canonPath.startsWith("/storage/")) {
            val rest = canonPath.removePrefix("/storage/")
            val slash = rest.indexOf('/')
            val vol = if (slash >= 0) rest.substring(0, slash) else rest
            val rel = if (slash >= 0) rest.substring(slash + 1).trimStart('/') else ""
            if (vol.isNotEmpty() && vol != "emulated" && vol != "self") {
                return "$vol:$rel"
            }
        }
        return null
    }

    private fun handleShortcutIntent(intent: Intent?) {
        if (intent?.action != ACTION_OPEN_MOUNTED_DEVICE) return
        val deviceId = intent.getStringExtra(EXTRA_DEVICE_ID)?.trim().orEmpty()
        intent.action = null
        if (deviceId.isEmpty()) return

        val appContext = applicationContext
        shortcutExecutor.execute {
            if (!CrodefNativeBridge.ensureInitialized(appContext)) {
                return@execute
            }
            var mounted = CrodefNativeBridge.isDeviceMounted(deviceId)
            if (!mounted) {
                val authRequired = CrodefMountPrefs.isWebdavAuthRequired(appContext)
                val optsJson = JSONObject().put("webdav_auth_required", authRequired).toString()
                val mountRes = runCatching {
                    CrodefNativeBridge.nativeMountDevice(deviceId, optsJson)
                }.getOrNull()
                val ok = mountRes?.let {
                    runCatching { JSONObject(it).optBoolean("ok", false) }.getOrDefault(false)
                } == true
                mounted = ok || CrodefNativeBridge.isDeviceMounted(deviceId)
            }
            CrodefNativeBridge.syncMountState(appContext)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (mounted || !CrodefMountPrefs.isOnlyShowMounted(appContext)) {
                    if (!launchSystemFiles(deviceId)) {
                        Toast.makeText(
                            this,
                            "Could not open System Files for this device",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                } else {
                    Toast.makeText(
                        this,
                        "Could not mount device \u2014 peer may be offline",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun pinDeviceShortcut(deviceId: String, deviceName: String): Boolean {
        val shortcutManager = getSystemService(ShortcutManager::class.java) ?: return false
        if (!shortcutManager.isRequestPinShortcutSupported) {
            return false
        }
        val shortcutIntent = Intent(this, MainActivity::class.java).apply {
            action = ACTION_OPEN_MOUNTED_DEVICE
            putExtra(EXTRA_DEVICE_ID, deviceId)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val shortcut = ShortcutInfo.Builder(this, "crodef_mount_$deviceId")
            .setShortLabel(deviceName.take(25))
            .setLongLabel("Open $deviceName")
            .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
            .setIntent(shortcutIntent)
            .build()
        return shortcutManager.requestPinShortcut(shortcut, null)
    }

    override fun onDestroy() {
        shortcutExecutor.shutdown()
        nsdHelper?.stopAll()
        nsdHelper = null
        super.onDestroy()
    }
}
