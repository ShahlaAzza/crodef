package dev.crodef.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.DocumentsContract
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Main Flutter entrypoint exposing Android platform capabilities over `MethodChannel("dev.crodef.app/android")`.
 */
class MainActivity : FlutterActivity() {

    private var nsdHelper: CrodefNsdHelper? = null
    private var pendingSafResult: MethodChannel.Result? = null
    private var pendingAllFilesResult: MethodChannel.Result? = null

    companion object {
        const val CHANNEL = "dev.crodef.app/android"
        private const val REQ_PICK_SAF_TREE = 4101
        private const val REQ_ALL_FILES_ACCESS = 4102
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CrodefNativeBridge.ensureInitialized(this)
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

    override fun onDestroy() {
        nsdHelper?.stopAll()
        nsdHelper = null
        super.onDestroy()
    }
}
