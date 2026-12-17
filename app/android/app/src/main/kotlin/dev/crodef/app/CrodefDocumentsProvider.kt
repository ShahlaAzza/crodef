package dev.crodef.app

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Base64
import android.webkit.MimeTypeMap
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileNotFoundException
import java.io.IOException

/**
 * Android Storage Access Framework `DocumentsProvider` (`dev.crodef.app.documents`).
 *
 * Exposes each paired trusted Crodef peer as an independent Root in Android System Files
 * and streams file reads/writes via `StorageManager.openProxyFileDescriptor` + seekable
 * `ProxyFileDescriptorCallback` backed by `crodef-client` over JNI.
 */
class CrodefDocumentsProvider : DocumentsProvider() {

    private var proxyThread: HandlerThread? = null
    private var proxyHandler: Handler? = null
    private val handlerLock = Any()

    companion object {
        const val AUTHORITY = "dev.crodef.app.documents"

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            DocumentsContract.Root.COLUMN_ROOT_ID,
            DocumentsContract.Root.COLUMN_MIME_TYPES,
            DocumentsContract.Root.COLUMN_FLAGS,
            DocumentsContract.Root.COLUMN_ICON,
            DocumentsContract.Root.COLUMN_TITLE,
            DocumentsContract.Root.COLUMN_SUMMARY,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            DocumentsContract.Document.COLUMN_FLAGS,
            DocumentsContract.Document.COLUMN_SIZE
        )

        private const val DOC_PREFIX = "d:"
        private const val B64_FLAGS = Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING

        fun encodeDocumentId(deviceId: String, vpath: String): String {
            val normPath = normalizeVpath(vpath)
            val devPart = Base64.encodeToString(deviceId.toByteArray(Charsets.UTF_8), B64_FLAGS)
            val pathPart = Base64.encodeToString(normPath.toByteArray(Charsets.UTF_8), B64_FLAGS)
            return "$DOC_PREFIX$devPart:$pathPart"
        }

        fun decodeDocumentId(documentId: String): Pair<String, String> {
            if (!documentId.startsWith(DOC_PREFIX)) {
                throw FileNotFoundException("Invalid Crodef documentId: $documentId")
            }
            val rest = documentId.substring(DOC_PREFIX.length)
            val parts = rest.split(':', limit = 2)
            if (parts.size != 2) {
                throw FileNotFoundException("Malformed Crodef documentId: $documentId")
            }
            return try {
                val deviceId = String(Base64.decode(parts[0], B64_FLAGS), Charsets.UTF_8)
                val vpath = normalizeVpath(String(Base64.decode(parts[1], B64_FLAGS), Charsets.UTF_8))
                if (deviceId.isEmpty()) {
                    throw FileNotFoundException("Empty deviceId in documentId")
                }
                deviceId to vpath
            } catch (e: IllegalArgumentException) {
                throw FileNotFoundException("Corrupt base64 in documentId: ${e.message}")
            }
        }

        fun normalizeVpath(vpath: String): String {
            val parts = ArrayList<String>()
            for (seg in vpath.split('/')) {
                if (seg.isEmpty() || seg == ".") continue
                if (seg == "..") {
                    throw SecurityException("Path traversal blocked: $vpath")
                }
                parts.add(seg)
            }
            return if (parts.isEmpty()) "/" else "/" + parts.joinToString("/")
        }

        fun joinVpath(parent: String, childName: String): String {
            if (childName.isEmpty() || childName == "." || childName == ".." ||
                childName.contains('/') || childName.contains('\\') || childName.contains('\u0000')
            ) {
                throw IllegalArgumentException("Invalid child name: $childName")
            }
            val normParent = normalizeVpath(parent)
            return if (normParent == "/") "/$childName" else "$normParent/$childName"
        }

        fun parentVpath(vpath: String): String {
            val norm = normalizeVpath(vpath)
            if (norm == "/") return "/"
            val idx = norm.lastIndexOf('/')
            return if (idx <= 0) "/" else norm.substring(0, idx)
        }
    }

    override fun onCreate(): Boolean {
        val ctx = context ?: return false
        return CrodefNativeBridge.ensureInitialized(ctx)
    }

    override fun shutdown() {
        synchronized(handlerLock) {
            proxyThread?.quitSafely()
            proxyThread = null
            proxyHandler = null
        }
        super.shutdown()
    }

    private fun ensureProxyHandler(): Handler {
        synchronized(handlerLock) {
            proxyHandler?.let { return it }
            val thread = HandlerThread("crodef-documents-proxy").apply { start() }
            val handler = Handler(thread.looper)
            proxyThread = thread
            proxyHandler = handler
            return handler
        }
    }

    private fun ensureBridgeReady(): Context {
        val ctx = context ?: throw IllegalStateException("Provider context unavailable")
        if (!CrodefNativeBridge.ensureInitialized(ctx)) {
            throw IOException("Failed to initialize Crodef native core")
        }
        return ctx
    }

    override fun queryRoots(projection: Array<String>?): Cursor {
        val ctx = ensureBridgeReady()
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val env = JSONObject(CrodefNativeBridge.nativeGetStateJson())
        if (!env.optBoolean("ok", false)) {
            return result
        }
        val data = env.optJSONObject("data") ?: return result
        val devices = data.optJSONArray("trusted_devices") ?: JSONArray()
        val mounts = data.optJSONArray("mounts") ?: JSONArray()
        val mountedDeviceIds = HashSet<String>()
        for (i in 0 until mounts.length()) {
            val mount = mounts.optJSONObject(i) ?: continue
            if (mount.optBoolean("mounted", false)) {
                val devId = mount.optString("device_id")
                if (devId.isNotEmpty()) {
                    mountedDeviceIds.add(devId)
                }
            }
        }
        val onlineDeviceIds = HashSet<String>()
        val discoveredPeers = data.optJSONArray("discovered_peers") ?: JSONArray()
        for (i in 0 until discoveredPeers.length()) {
            val peer = discoveredPeers.optJSONObject(i) ?: continue
            val devId = peer.optString("device_id")
            if (devId.isNotEmpty()) {
                onlineDeviceIds.add(devId)
            }
        }
        val connectedDevices = data.optJSONArray("connected_devices") ?: JSONArray()
        for (i in 0 until connectedDevices.length()) {
            val devId = connectedDevices.optString(i)
            if (devId.isNotEmpty()) {
                onlineDeviceIds.add(devId)
            }
        }
        val clientConnections = data.optJSONArray("client_connections") ?: JSONArray()
        for (i in 0 until clientConnections.length()) {
            val conn = clientConnections.optJSONObject(i) ?: continue
            val devId = conn.optString("device_id")
            if (devId.isNotEmpty() && conn.optString("state").equals("connected", ignoreCase = true)) {
                onlineDeviceIds.add(devId)
            }
        }
        val onlyShowMounted = CrodefMountPrefs.isOnlyShowMounted(ctx)

        for (i in 0 until devices.length()) {
            val dev = devices.optJSONObject(i) ?: continue
            if (dev.optBoolean("revoked", false)) {
                continue
            }
            val deviceId = dev.optString("id")
            if (deviceId.isEmpty()) continue
            val isMounted = mountedDeviceIds.contains(deviceId)
            val isOnline = onlineDeviceIds.contains(deviceId)
            if (onlyShowMounted && !isMounted) {
                continue
            }
            val name = dev.optString("name", deviceId)
            val os = dev.optString("os", "unknown").uppercase()
            val fp = dev.optString("fingerprint", "")
            val baseSummary = if (fp.isNotEmpty()) "$os \u2022 $fp" else os
            val summary = if (isMounted) "Mounted \u2022 $baseSummary" else baseSummary

            var rootFlags = DocumentsContract.Root.FLAG_SUPPORTS_CREATE or
                DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD
            if (isMounted || isOnline) {
                rootFlags = rootFlags or DocumentsContract.Root.FLAG_LOCAL_ONLY
            }

            result.newRow().apply {
                add(DocumentsContract.Root.COLUMN_ROOT_ID, deviceId)
                add(DocumentsContract.Root.COLUMN_MIME_TYPES, "*/*")
                add(DocumentsContract.Root.COLUMN_FLAGS, rootFlags)
                add(DocumentsContract.Root.COLUMN_ICON, R.mipmap.ic_launcher)
                add(DocumentsContract.Root.COLUMN_TITLE, name)
                add(DocumentsContract.Root.COLUMN_SUMMARY, summary)
                add(DocumentsContract.Root.COLUMN_DOCUMENT_ID, encodeDocumentId(deviceId, "/"))
            }
        }
        result.setNotificationUri(
            ctx.contentResolver,
            DocumentsContract.buildRootsUri(AUTHORITY)
        )
        return result
    }

    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        ensureBridgeReady()
        val (deviceId, vpath) = decodeDocumentId(documentId)
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)

        if (vpath == "/") {
            val title = lookupDeviceName(deviceId)
            result.newRow().apply {
                add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, documentId)
                add(
                    DocumentsContract.Document.COLUMN_MIME_TYPE,
                    DocumentsContract.Document.MIME_TYPE_DIR
                )
                add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, title)
                add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, 0L)
                add(DocumentsContract.Document.COLUMN_FLAGS, 0)
                add(DocumentsContract.Document.COLUMN_SIZE, 0L)
            }
            return result
        }

        val statJson = unwrapDataObject(CrodefNativeBridge.nativeClientStat(deviceId, vpath))
        val name = vpath.substringAfterLast('/')
        addMetadataRow(result, deviceId, vpath, name, statJson)
        return result
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?
    ): Cursor {
        val ctx = ensureBridgeReady()
        val (deviceId, parentVpath) = decodeDocumentId(parentDocumentId)
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)

        val entries = unwrapDataArray(CrodefNativeBridge.nativeClientReaddir(deviceId, parentVpath))
        for (i in 0 until entries.length()) {
            val entry = entries.optJSONObject(i) ?: continue
            val name = entry.optString("name")
            if (name.isEmpty()) continue
            val meta = entry.optJSONObject("metadata") ?: JSONObject()
            val childVpath = joinVpath(parentVpath, name)
            addMetadataRow(result, deviceId, childVpath, name, meta)
        }
        result.setNotificationUri(
            ctx.contentResolver,
            DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentDocumentId)
        )
        return result
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?
    ): ParcelFileDescriptor {
        val ctx = ensureBridgeReady()
        val (deviceId, vpath) = decodeDocumentId(documentId)
        if (vpath == "/") {
            throw FileNotFoundException("Cannot open virtual root as a file")
        }

        val parsedMode = ParcelFileDescriptor.parseMode(mode)
        val isWriteMode = (parsedMode and ParcelFileDescriptor.MODE_WRITE_ONLY) != 0 ||
            (parsedMode and ParcelFileDescriptor.MODE_READ_WRITE) != 0
        val truncate = (parsedMode and ParcelFileDescriptor.MODE_TRUNCATE) != 0

        if (isWriteMode && truncate) {
            unwrapOk(CrodefNativeBridge.nativeClientTruncate(deviceId, vpath, 0L))
        }

        val initialMeta = unwrapDataObject(CrodefNativeBridge.nativeClientStat(deviceId, vpath))
        if (initialMeta.optString("kind") == "directory") {
            throw FileNotFoundException("Document is a directory: $vpath")
        }
        val initialSize = initialMeta.optLong("size", 0L).coerceAtLeast(0L)

        val storageManager = ctx.getSystemService(Context.STORAGE_SERVICE) as StorageManager
        val proxyMode = parsedMode and (
            ParcelFileDescriptor.MODE_READ_ONLY or
                ParcelFileDescriptor.MODE_WRITE_ONLY or
                ParcelFileDescriptor.MODE_READ_WRITE
            )

        return storageManager.openProxyFileDescriptor(
            proxyMode,
            CrodefProxyFileCallback(deviceId, vpath, initialSize, ctx),
            ensureProxyHandler()
        )
    }

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String
    ): String {
        val ctx = ensureBridgeReady()
        val (deviceId, parentVpath) = decodeDocumentId(parentDocumentId)
        val childVpath = joinVpath(parentVpath, displayName)
        val isDir = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
        unwrapOk(CrodefNativeBridge.nativeClientCreate(deviceId, childVpath, isDir))
        CrodefNativeBridge.notifyChildrenChanged(ctx, parentDocumentId)
        return encodeDocumentId(deviceId, childVpath)
    }

    override fun deleteDocument(documentId: String) {
        val ctx = ensureBridgeReady()
        val (deviceId, vpath) = decodeDocumentId(documentId)
        if (vpath == "/") {
            throw SecurityException("Cannot delete virtual root")
        }
        unwrapOk(CrodefNativeBridge.nativeClientDelete(deviceId, vpath, true))
        val parentId = encodeDocumentId(deviceId, parentVpath(vpath))
        CrodefNativeBridge.notifyChildrenChanged(ctx, parentId)
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val ctx = ensureBridgeReady()
        val (deviceId, oldVpath) = decodeDocumentId(documentId)
        if (oldVpath == "/") {
            throw SecurityException("Cannot rename virtual root")
        }
        val parent = parentVpath(oldVpath)
        val newVpath = joinVpath(parent, displayName)
        unwrapOk(CrodefNativeBridge.nativeClientRename(deviceId, oldVpath, newVpath))
        CrodefNativeBridge.notifyChildrenChanged(ctx, encodeDocumentId(deviceId, parent))
        return encodeDocumentId(deviceId, newVpath)
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        return runCatching {
            val (parentDev, parentPath) = decodeDocumentId(parentDocumentId)
            val (childDev, childPath) = decodeDocumentId(documentId)
            if (parentDev != childDev) {
                false
            } else if (parentPath == "/") {
                true
            } else {
                childPath == parentPath || childPath.startsWith("$parentPath/")
            }
        }.getOrDefault(false)
    }

    private fun lookupDeviceName(deviceId: String): String {
        val env = runCatching { JSONObject(CrodefNativeBridge.nativeListTrustedDevices()) }
            .getOrNull() ?: return deviceId
        val devices = env.optJSONArray("data") ?: return deviceId
        for (i in 0 until devices.length()) {
            val dev = devices.optJSONObject(i) ?: continue
            if (dev.optString("id") == deviceId) {
                val name = dev.optString("name")
                if (name.isNotEmpty()) return name
            }
        }
        return deviceId
    }

    private fun addMetadataRow(
        cursor: MatrixCursor,
        deviceId: String,
        vpath: String,
        displayName: String,
        meta: JSONObject
    ) {
        val kind = meta.optString("kind", "file")
        val isDir = kind == "directory"
        val readonly = meta.optBoolean("readonly", false)
        val size = if (isDir) 0L else meta.optLong("size", 0L).coerceAtLeast(0L)
        val modifiedMs = meta.optLong("modified_unix", 0L).coerceAtLeast(0L) * 1000L

        val depth = vpath.trim('/').split('/').count { it.isNotEmpty() }
        val isShareMountPoint = depth <= 1

        var flags = 0
        if (!readonly) {
            if (isDir) {
                flags = flags or DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE
            } else {
                flags = flags or DocumentsContract.Document.FLAG_SUPPORTS_WRITE
            }
            if (!isShareMountPoint) {
                flags = flags or
                    DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                    DocumentsContract.Document.FLAG_SUPPORTS_RENAME
            }
        }

        val mimeType = if (isDir) {
            DocumentsContract.Document.MIME_TYPE_DIR
        } else {
            inferMimeType(displayName)
        }

        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, encodeDocumentId(deviceId, vpath))
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, mimeType)
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, displayName)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, modifiedMs)
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(DocumentsContract.Document.COLUMN_SIZE, size)
        }
    }

    private fun inferMimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext.isNotEmpty()) {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)?.let { return it }
        }
        return "application/octet-stream"
    }

    private fun unwrapOk(rawJson: String): JSONObject {
        val env = JSONObject(rawJson)
        if (env.optBoolean("ok", false)) {
            return env
        }
        val err = env.optJSONObject("error")
        val code = err?.optString("code", "EIO") ?: "EIO"
        val msg = err?.optString("message", "Unknown native error") ?: "Unknown native error"
        throw mapCodeToException(code, msg)
    }

    private fun unwrapDataObject(rawJson: String): JSONObject {
        val env = unwrapOk(rawJson)
        return env.optJSONObject("data") ?: JSONObject()
    }

    private fun unwrapDataArray(rawJson: String): JSONArray {
        val env = unwrapOk(rawJson)
        return env.optJSONArray("data") ?: JSONArray()
    }

    private fun mapCodeToException(code: String, message: String): Throwable {
        return when (code) {
            "ENOENT" -> FileNotFoundException(message)
            "EACCES", "EPERM", "UntrustedPeer", "HostKeyMismatch" -> SecurityException(message)
            else -> IOException("[$code] $message")
        }
    }

    private inner class CrodefProxyFileCallback(
        private val deviceId: String,
        private val vpath: String,
        initialSize: Long,
        private val ctx: Context
    ) : ProxyFileDescriptorCallback() {

        @Volatile
        private var cachedSize: Long = initialSize

        @Volatile
        private var mutated: Boolean = false

        override fun onGetSize(): Long {
            return try {
                val meta = unwrapDataObject(CrodefNativeBridge.nativeClientStat(deviceId, vpath))
                val sz = meta.optLong("size", cachedSize).coerceAtLeast(0L)
                cachedSize = sz
                sz
            } catch (e: Throwable) {
                throw toErrnoException("onGetSize", e)
            }
        }

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            if (offset < 0 || size < 0) {
                throw ErrnoException("onRead", OsConstants.EINVAL)
            }
            if (size == 0) {
                return 0
            }
            return try {
                val chunk = CrodefNativeBridge.nativeClientReadAt(deviceId, vpath, offset, size)
                    ?: throw ErrnoException("onRead", OsConstants.EIO)
                if (chunk.isEmpty()) {
                    return 0
                }
                val count = minOf(chunk.size, size, data.size)
                System.arraycopy(chunk, 0, data, 0, count)
                count
            } catch (ee: ErrnoException) {
                throw ee
            } catch (t: Throwable) {
                throw toErrnoException("onRead", t)
            }
        }

        override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
            if (offset < 0 || size < 0) {
                throw ErrnoException("onWrite", OsConstants.EINVAL)
            }
            if (size == 0) {
                return 0
            }
            return try {
                val payload = if (size == data.size) data else data.copyOf(size)
                val written = CrodefNativeBridge.nativeClientWriteAt(deviceId, vpath, offset, payload)
                if (written < 0) {
                    throw ErrnoException("onWrite", -written)
                }
                val newEnd = offset + written
                if (newEnd > cachedSize) {
                    cachedSize = newEnd
                }
                mutated = true
                written
            } catch (ee: ErrnoException) {
                throw ee
            } catch (t: Throwable) {
                throw toErrnoException("onWrite", t)
            }
        }

        override fun onFsync() {
            if (mutated) {
                CrodefNativeBridge.notifyChildrenChanged(
                    ctx,
                    encodeDocumentId(deviceId, parentVpath(vpath))
                )
                mutated = false
            }
        }

        override fun onRelease() {
            if (mutated) {
                CrodefNativeBridge.notifyChildrenChanged(
                    ctx,
                    encodeDocumentId(deviceId, parentVpath(vpath))
                )
                mutated = false
            }
        }

        private fun toErrnoException(fn: String, t: Throwable): ErrnoException {
            val msg = t.message ?: ""
            val errnoRegex = Regex("\\[errno:(\\d+)\\]")
            errnoRegex.find(msg)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let { parsed ->
                return ErrnoException(fn, parsed, t)
            }
            val code = when {
                t is FileNotFoundException || msg.contains("ENOENT") -> OsConstants.ENOENT
                t is SecurityException || msg.contains("EACCES") -> OsConstants.EACCES
                msg.contains("ETIMEDOUT") -> OsConstants.ETIMEDOUT
                msg.contains("EISDIR") -> OsConstants.EISDIR
                msg.contains("ENOTDIR") -> OsConstants.ENOTDIR
                msg.contains("EINVAL") -> OsConstants.EINVAL
                else -> OsConstants.EIO
            }
            return ErrnoException(fn, code, t)
        }
    }
}
