package dev.crodef.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.LruCache
import android.webkit.MimeTypeMap
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.IOException

/**
 * Reverse-JNI Android Storage Access Framework (SAF) host backend.
 *
 * Bridges `crodef-vfs` `HostStorageBackend` operations to `ACTION_OPEN_DOCUMENT_TREE`
 * persistent tree URIs using minimal projections, an LRU `documentId` cache, and
 * `Os.pread`/`Os.pwrite`/`Os.ftruncate` over `ContentResolver.openFileDescriptor`.
 */
class SafStorageBridge(context: Context) {
    private val appContext: Context = context.applicationContext
    private val contentResolver: ContentResolver = appContext.contentResolver
    private val docCache = LruCache<String, DocEntry>(1024)

    data class DocEntry(
        val documentId: String,
        val name: String,
        val isDirectory: Boolean,
        val size: Long,
        val lastModifiedMs: Long,
        val flags: Int
    )

    companion object {
        private val DOC_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            DocumentsContract.Document.COLUMN_FLAGS
        )
    }

    fun resolveTreeDisplayName(treeUri: Uri): String {
        return runCatching {
            val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
            contentResolver.query(
                docUri,
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    cursor.getString(0)?.takeIf { it.isNotBlank() }
                } else {
                    null
                }
            }
        }.getOrNull() ?: (treeUri.lastPathSegment?.substringAfterLast(':') ?: "Shared Folder")
    }

    fun stat(treeUriStr: String, relPath: String): String {
        return wrapJson {
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, relPath)
            metadataJson(entry)
        }
    }

    fun readdir(treeUriStr: String, relPath: String): String {
        return wrapJson {
            val treeUri = Uri.parse(treeUriStr)
            val dirEntry = resolveDoc(treeUri, relPath)
            if (!dirEntry.isDirectory) {
                throw CodedSafException("ENOTDIR", "not a directory: $relPath")
            }
            val children = listChildren(treeUri, dirEntry.documentId)
            val prefix = normalizeRelPath(relPath)
            val arr = JSONArray()
            for (child in children.sortedBy { it.name }) {
                val childRel = if (prefix.isEmpty()) child.name else "$prefix/${child.name}"
                docCache.put(cacheKey(treeUriStr, childRel), child)
                arr.put(
                    JSONObject().apply {
                        put("name", child.name)
                        put("metadata", metadataJson(child))
                    }
                )
            }
            arr
        }
    }

    @Throws(IOException::class)
    fun readAt(treeUriStr: String, relPath: String, offset: Long, len: Int): ByteArray {
        if (offset < 0 || len < 0) {
            throw IOException("[code:EINVAL] negative offset or len")
        }
        return try {
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, relPath)
            if (entry.isDirectory) {
                throw CodedSafException("EISDIR", "cannot read directory: $relPath")
            }
            if (len == 0 || offset >= entry.size) {
                return ByteArray(0)
            }
            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, entry.documentId)
            val pfd = contentResolver.openFileDescriptor(docUri, "r")
                ?: throw CodedSafException("EIO", "failed to open SAF descriptor for read: $relPath")
            pfd.use { fd ->
                val toRead = minOf(len.toLong(), (entry.size - offset).coerceAtLeast(0L)).toInt()
                if (toRead <= 0) {
                    return ByteArray(0)
                }
                val buf = ByteArray(toRead)
                var total = 0
                try {
                    while (total < toRead) {
                        val n = Os.pread(fd.fileDescriptor, buf, total, toRead - total, offset + total)
                        if (n <= 0) {
                            break
                        }
                        total += n
                    }
                } catch (ee: ErrnoException) {
                    if (ee.errno == OsConstants.ESPIPE || ee.errno == OsConstants.EINVAL) {
                        // Fallback for non-seekable virtual DocumentProviders
                        total = readStreamAtOffset(fd.fileDescriptor, offset, buf)
                    } else {
                        throw CodedSafException(errnoToCode(ee.errno), ee.message ?: "pread failed")
                    }
                }
                if (total == buf.size) buf else buf.copyOf(total)
            }
        } catch (e: CodedSafException) {
            throw IOException("[code:${e.code}] ${e.message}", e)
        } catch (e: FileNotFoundException) {
            throw IOException("[code:ENOENT] ${e.message ?: relPath}", e)
        } catch (e: SecurityException) {
            throw IOException("[code:EACCES] ${e.message ?: relPath}", e)
        } catch (e: IOException) {
            throw IOException("[code:EIO] ${e.message ?: relPath}", e)
        } catch (t: Throwable) {
            throw IOException("[code:EIO] ${t.message ?: relPath}", t)
        }
    }

    @Throws(IOException::class)
    fun writeAt(treeUriStr: String, relPath: String, offset: Long, data: ByteArray): Int {
        if (offset < 0) {
            throw IOException("[code:EINVAL] negative write offset")
        }
        return try {
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, relPath)
            if (entry.isDirectory) {
                throw CodedSafException("EISDIR", "cannot write directory: $relPath")
            }
            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, entry.documentId)
            val pfd = contentResolver.openFileDescriptor(docUri, "rw")
                ?: throw CodedSafException("EIO", "failed to open SAF descriptor for write: $relPath")
            val written = pfd.use { fd ->
                var total = 0
                try {
                    while (total < data.size) {
                        val n = Os.pwrite(fd.fileDescriptor, data, total, data.size - total, offset + total)
                        if (n <= 0) {
                            throw CodedSafException("EIO", "short pwrite on SAF file")
                        }
                        total += n
                    }
                } catch (ee: ErrnoException) {
                    throw CodedSafException(errnoToCode(ee.errno), ee.message ?: "pwrite failed")
                }
                total
            }
            evictCache(treeUriStr, relPath)
            written
        } catch (e: CodedSafException) {
            throw IOException("[code:${e.code}] ${e.message}", e)
        } catch (e: FileNotFoundException) {
            throw IOException("[code:ENOENT] ${e.message ?: relPath}", e)
        } catch (e: SecurityException) {
            throw IOException("[code:EACCES] ${e.message ?: relPath}", e)
        } catch (e: IOException) {
            throw IOException("[code:EIO] ${e.message ?: relPath}", e)
        } catch (t: Throwable) {
            throw IOException("[code:EIO] ${t.message ?: relPath}", t)
        }
    }

    fun createFile(treeUriStr: String, relPath: String, truncate: Boolean): String {
        return wrapJson {
            val treeUri = Uri.parse(treeUriStr)
            val (parentRel, leaf) = splitParentAndLeaf(relPath)
            val parentEntry = resolveDoc(treeUri, parentRel)
            if (!parentEntry.isDirectory) {
                throw CodedSafException("ENOTDIR", "parent is not a directory: $parentRel")
            }

            val existing = findChildByName(treeUri, parentEntry.documentId, leaf)
            if (existing != null) {
                if (existing.isDirectory) {
                    throw CodedSafException("EISDIR", "target is a directory: $relPath")
                }
                if (truncate) {
                    truncateDocument(treeUri, existing.documentId, 0L)
                    evictCache(treeUriStr, relPath)
                }
                return@wrapJson JSONObject().put("created", false)
            }

            val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentEntry.documentId)
            val mimeType = inferMimeType(leaf)
            val createdUri = DocumentsContract.createDocument(contentResolver, parentUri, mimeType, leaf)
                ?: throw CodedSafException("EIO", "DocumentsContract.createDocument returned null for $relPath")
            val createdId = DocumentsContract.getDocumentId(createdUri)
            queryDocumentById(treeUri, createdId)?.let {
                docCache.put(cacheKey(treeUriStr, normalizeRelPath(relPath)), it)
            }
            JSONObject().put("created", true)
        }
    }

    fun mkdir(treeUriStr: String, relPath: String): String {
        return wrapJson {
            val treeUri = Uri.parse(treeUriStr)
            val (parentRel, leaf) = splitParentAndLeaf(relPath)
            val parentEntry = resolveDoc(treeUri, parentRel)
            if (!parentEntry.isDirectory) {
                throw CodedSafException("ENOTDIR", "parent is not a directory: $parentRel")
            }
            if (findChildByName(treeUri, parentEntry.documentId, leaf) != null) {
                throw CodedSafException("EEXIST", "path already exists: $relPath")
            }
            val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentEntry.documentId)
            val createdUri = DocumentsContract.createDocument(
                contentResolver,
                parentUri,
                DocumentsContract.Document.MIME_TYPE_DIR,
                leaf
            ) ?: throw CodedSafException("EIO", "DocumentsContract.createDocument mkdir returned null")
            val createdId = DocumentsContract.getDocumentId(createdUri)
            queryDocumentById(treeUri, createdId)?.let {
                docCache.put(cacheKey(treeUriStr, normalizeRelPath(relPath)), it)
            }
            JSONObject().put("created", true)
        }
    }

    fun removeFile(treeUriStr: String, relPath: String): String {
        return wrapJson {
            val norm = normalizeRelPath(relPath)
            if (norm.isEmpty()) {
                throw CodedSafException("EACCES", "cannot remove share root")
            }
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, norm)
            if (entry.isDirectory) {
                throw CodedSafException("EISDIR", "cannot remove directory with remove_file: $relPath")
            }
            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, entry.documentId)
            if (!DocumentsContract.deleteDocument(contentResolver, docUri)) {
                throw CodedSafException("EIO", "deleteDocument failed for $relPath")
            }
            evictCache(treeUriStr, norm)
            JSONObject().put("removed", true)
        }
    }

    fun removeDir(treeUriStr: String, relPath: String): String {
        return wrapJson {
            val norm = normalizeRelPath(relPath)
            if (norm.isEmpty()) {
                throw CodedSafException("EACCES", "cannot remove share root")
            }
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, norm)
            if (!entry.isDirectory) {
                throw CodedSafException("ENOTDIR", "not a directory: $relPath")
            }
            // Enforce POSIX rmdir non-empty check before calling DocumentsContract.deleteDocument,
            // because some Android DocumentProviders delete recursively on deleteDocument().
            if (listChildren(treeUri, entry.documentId).isNotEmpty()) {
                throw CodedSafException("ENOTEMPTY", "directory not empty: $relPath")
            }
            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, entry.documentId)
            if (!DocumentsContract.deleteDocument(contentResolver, docUri)) {
                throw CodedSafException("EIO", "deleteDocument failed for dir $relPath")
            }
            evictSubtreeCache(treeUriStr, norm)
            JSONObject().put("removed", true)
        }
    }

    fun rename(treeUriStr: String, fromRelPath: String, toRelPath: String): String {
        return wrapJson {
            val fromNorm = normalizeRelPath(fromRelPath)
            val toNorm = normalizeRelPath(toRelPath)
            if (fromNorm.isEmpty() || toNorm.isEmpty()) {
                throw CodedSafException("EACCES", "cannot rename share root")
            }
            val (fromParentRel, _) = splitParentAndLeaf(fromNorm)
            val (toParentRel, toLeaf) = splitParentAndLeaf(toNorm)

            val treeUri = Uri.parse(treeUriStr)
            val fromEntry = resolveDoc(treeUri, fromNorm)
            val fromParent = resolveDoc(treeUri, fromParentRel)
            val toParent = resolveDoc(treeUri, toParentRel)
            if (!toParent.isDirectory) {
                throw CodedSafException("ENOTDIR", "destination parent is not a directory")
            }

            // If a destination exists, remove file or fail cleanly for directory collisions.
            findChildByName(treeUri, toParent.documentId, toLeaf)?.let { existingDest ->
                if (existingDest.isDirectory) {
                    throw CodedSafException("EISDIR", "destination is an existing directory: $toRelPath")
                }
                val destUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, existingDest.documentId)
                DocumentsContract.deleteDocument(contentResolver, destUri)
            }

            var currentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, fromEntry.documentId)
            if (fromParent.documentId != toParent.documentId) {
                val fromParentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, fromParent.documentId)
                val toParentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, toParent.documentId)
                currentUri = DocumentsContract.moveDocument(contentResolver, currentUri, fromParentUri, toParentUri)
                    ?: throw CodedSafException("EIO", "moveDocument failed for $fromRelPath -> $toRelPath")
            }
            if (fromEntry.name != toLeaf) {
                DocumentsContract.renameDocument(contentResolver, currentUri, toLeaf)
                    ?: throw CodedSafException("EIO", "renameDocument failed for $fromRelPath -> $toRelPath")
            }
            evictSubtreeCache(treeUriStr, fromNorm)
            evictSubtreeCache(treeUriStr, toNorm)
            JSONObject().put("renamed", true)
        }
    }

    fun truncate(treeUriStr: String, relPath: String, newSize: Long): String {
        return wrapJson {
            if (newSize < 0) {
                throw CodedSafException("EINVAL", "negative truncate size")
            }
            val norm = normalizeRelPath(relPath)
            if (norm.isEmpty()) {
                throw CodedSafException("EISDIR", "cannot truncate share root")
            }
            val treeUri = Uri.parse(treeUriStr)
            val entry = resolveDoc(treeUri, norm)
            if (entry.isDirectory) {
                throw CodedSafException("EISDIR", "cannot truncate directory: $relPath")
            }
            truncateDocument(treeUri, entry.documentId, newSize)
            evictCache(treeUriStr, norm)
            JSONObject().put("truncated", newSize)
        }
    }

    private fun truncateDocument(treeUri: Uri, docId: String, newSize: Long) {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        try {
            val pfd = contentResolver.openFileDescriptor(docUri, "rw")
                ?: throw CodedSafException("EIO", "openFileDescriptor(rw) returned null")
            pfd.use { fd ->
                try {
                    Os.ftruncate(fd.fileDescriptor, newSize)
                } catch (ee: ErrnoException) {
                    if (newSize == 0L) {
                        contentResolver.openFileDescriptor(docUri, "wt")?.close()
                            ?: throw CodedSafException(errnoToCode(ee.errno), ee.message ?: "ftruncate failed")
                    } else {
                        throw CodedSafException(errnoToCode(ee.errno), ee.message ?: "ftruncate failed")
                    }
                }
            }
        } catch (e: CodedSafException) {
            throw e
        } catch (e: SecurityException) {
            throw CodedSafException("EACCES", e.message ?: "SAF permission denied")
        } catch (e: FileNotFoundException) {
            throw CodedSafException("ENOENT", e.message ?: "SAF file not found")
        } catch (e: IOException) {
            throw CodedSafException("EIO", e.message ?: "SAF I/O error")
        }
    }

    private fun resolveDoc(treeUri: Uri, relPath: String): DocEntry {
        val treeStr = treeUri.toString()
        val norm = normalizeRelPath(relPath)
        val key = cacheKey(treeStr, norm)
        docCache.get(key)?.let { cached ->
            queryDocumentById(treeUri, cached.documentId)?.let { fresh ->
                docCache.put(key, fresh)
                return fresh
            }
            docCache.remove(key)
        }

        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val rootEntry = queryDocumentById(treeUri, rootDocId)
            ?: throw CodedSafException("ENOENT", "SAF tree root unavailable: $treeUri")
        docCache.put(cacheKey(treeStr, ""), rootEntry)
        if (norm.isEmpty()) {
            return rootEntry
        }

        var current = rootEntry
        val acc = StringBuilder()
        for (segment in norm.split('/')) {
            if (!current.isDirectory) {
                throw CodedSafException("ENOTDIR", "not a directory while resolving $norm")
            }
            if (acc.isNotEmpty()) acc.append('/')
            acc.append(segment)
            val partialKey = cacheKey(treeStr, acc.toString())
            val next = docCache.get(partialKey)?.let { cached ->
                queryDocumentById(treeUri, cached.documentId)?.also { docCache.put(partialKey, it) }
            } ?: findChildByName(treeUri, current.documentId, segment)?.also {
                docCache.put(partialKey, it)
            } ?: throw CodedSafException("ENOENT", "not found: $norm")
            current = next
        }
        return current
    }

    private fun queryDocumentById(treeUri: Uri, documentId: String): DocEntry? {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, documentId)
        return try {
            contentResolver.query(docUri, DOC_PROJECTION, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) readCursorRow(cursor) else null
            }
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun listChildren(treeUri: Uri, parentDocId: String): List<DocEntry> {
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        val result = ArrayList<DocEntry>()
        contentResolver.query(childrenUri, DOC_PROJECTION, null, null, null)?.use { cursor ->
            while (cursor.moveToNext()) {
                readCursorRow(cursor)?.let { result.add(it) }
            }
        } ?: throw CodedSafException("EIO", "query returned null for $parentDocId")
        return result
    }

    private fun findChildByName(treeUri: Uri, parentDocId: String, name: String): DocEntry? {
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        contentResolver.query(childrenUri, DOC_PROJECTION, null, null, null)?.use { cursor ->
            while (cursor.moveToNext()) {
                val entry = readCursorRow(cursor) ?: continue
                if (entry.name == name) {
                    return entry
                }
            }
        }
        return null
    }

    private fun readCursorRow(cursor: android.database.Cursor): DocEntry? {
        val docId = cursor.getString(0) ?: return null
        val name = cursor.getString(1) ?: return null
        val mime = cursor.getString(2)
        val isDir = mime == DocumentsContract.Document.MIME_TYPE_DIR
        val size = if (isDir || cursor.isNull(3)) 0L else cursor.getLong(3).coerceAtLeast(0L)
        val lastMod = if (cursor.isNull(4)) 0L else cursor.getLong(4).coerceAtLeast(0L)
        val flags = if (cursor.isNull(5)) 0 else cursor.getInt(5)
        return DocEntry(docId, name, isDir, size, lastMod, flags)
    }

    private fun readStreamAtOffset(fd: java.io.FileDescriptor, offset: Long, outBuf: ByteArray): Int {
        FileInputStream(fd).use { fis ->
            var skipped = 0L
            while (skipped < offset) {
                val s = fis.skip(offset - skipped)
                if (s <= 0) {
                    if (fis.read() == -1) return 0
                    skipped += 1
                } else {
                    skipped += s
                }
            }
            var total = 0
            while (total < outBuf.size) {
                val n = fis.read(outBuf, total, outBuf.size - total)
                if (n <= 0) break
                total += n
            }
            return total
        }
    }

    private fun normalizeRelPath(relPath: String): String {
        if (relPath.contains('\u0000') || relPath.contains('\\')) {
            throw CodedSafException("EINVAL", "invalid characters in SAF path")
        }
        val parts = ArrayList<String>()
        for (seg in relPath.split('/')) {
            if (seg.isEmpty() || seg == ".") continue
            if (seg == "..") {
                throw CodedSafException("EACCES", "path traversal blocked in SAF path")
            }
            parts.add(seg)
        }
        return parts.joinToString("/")
    }

    private fun splitParentAndLeaf(relPath: String): Pair<String, String> {
        val norm = normalizeRelPath(relPath)
        if (norm.isEmpty()) {
            throw CodedSafException("EACCES", "cannot modify share root")
        }
        val idx = norm.lastIndexOf('/')
        return if (idx < 0) {
            "" to norm
        } else {
            norm.substring(0, idx) to norm.substring(idx + 1)
        }
    }

    private fun cacheKey(treeUriStr: String, normRelPath: String): String =
        "$treeUriStr\u0000$normRelPath"

    private fun evictCache(treeUriStr: String, relPath: String) {
        val norm = runCatching { normalizeRelPath(relPath) }.getOrNull() ?: return
        docCache.remove(cacheKey(treeUriStr, norm))
    }

    private fun evictSubtreeCache(treeUriStr: String, relPath: String) {
        val norm = runCatching { normalizeRelPath(relPath) }.getOrNull() ?: return
        val prefix = cacheKey(treeUriStr, norm)
        val snapshotKeys = docCache.snapshot().keys
        for (k in snapshotKeys) {
            if (k == prefix || k.startsWith("$prefix/")) {
                docCache.remove(k)
            }
        }
    }

    private fun metadataJson(entry: DocEntry): JSONObject {
        val readonly = if (entry.isDirectory) {
            (entry.flags and DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE) == 0 &&
                (entry.flags and DocumentsContract.Document.FLAG_SUPPORTS_DELETE) == 0
        } else {
            (entry.flags and DocumentsContract.Document.FLAG_SUPPORTS_WRITE) == 0
        }
        val perms = if (entry.isDirectory) {
            if (readonly) 0b101101101 else 0b111101101 // 0555 vs 0755
        } else {
            if (readonly) 0b100100100 else 0b110100100 // 0444 vs 0644
        }
        return JSONObject().apply {
            put("kind", if (entry.isDirectory) "directory" else "file")
            put("size", entry.size)
            put("permissions", perms)
            put("modified_unix", entry.lastModifiedMs / 1000L)
            put("readonly", readonly)
        }
    }

    private fun inferMimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext.isNotEmpty()) {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)?.let { return it }
        }
        return "application/octet-stream"
    }

    private fun wrapJson(block: () -> Any): String {
        return try {
            val data = block()
            JSONObject().apply {
                put("ok", true)
                put("data", data)
            }.toString()
        } catch (e: CodedSafException) {
            errorEnvelope(e.code, e.message ?: "SAF error")
        } catch (e: SecurityException) {
            errorEnvelope("EACCES", e.message ?: "SAF permission denied")
        } catch (e: FileNotFoundException) {
            errorEnvelope("ENOENT", e.message ?: "SAF file not found")
        } catch (e: IllegalArgumentException) {
            errorEnvelope("EINVAL", e.message ?: "invalid SAF URI or argument")
        } catch (e: IOException) {
            errorEnvelope("EIO", e.message ?: "SAF I/O error")
        } catch (t: Throwable) {
            errorEnvelope("EIO", t.message ?: "unexpected SAF backend error")
        }
    }

    private fun errorEnvelope(code: String, message: String): String {
        return JSONObject().apply {
            put("ok", false)
            put(
                "error",
                JSONObject().apply {
                    put("code", code)
                    put("message", message)
                }
            )
        }.toString()
    }

    private fun errnoToCode(errno: Int): String = when (errno) {
        OsConstants.ENOENT -> "ENOENT"
        OsConstants.EACCES, OsConstants.EPERM -> "EACCES"
        OsConstants.EEXIST -> "EEXIST"
        OsConstants.ENOTDIR -> "ENOTDIR"
        OsConstants.EISDIR -> "EISDIR"
        OsConstants.ENOTEMPTY -> "ENOTEMPTY"
        OsConstants.EINVAL -> "EINVAL"
        else -> "EIO"
    }

    private class CodedSafException(val code: String, message: String) : Exception(message)
}
