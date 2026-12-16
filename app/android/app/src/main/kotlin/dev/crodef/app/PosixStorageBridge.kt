package dev.crodef.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.Settings
import java.io.File

/**
 * Optional All Files Access (`MANAGE_EXTERNAL_STORAGE`) helper for high-performance
 * direct POSIX path sharing (`ShareBackend::PosixPath`) on Android.
 */
object PosixStorageBridge {

    fun hasAllFilesAccess(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            context.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    fun buildManageAllFilesIntent(context: Context): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:${context.packageName}")
            )
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
        }
    }

    fun buildFallbackManageAllFilesIntent(): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
        } else {
            Intent(Settings.ACTION_SETTINGS)
        }
    }

    /**
     * Resolves a direct POSIX path (e.g. `/storage/emulated/0/Documents`) or an external-storage
     * SAF tree URI (`content://com.android.externalstorage.documents/tree/primary%3ADocuments`)
     * into a canonical POSIX path when All Files Access mode is used.
     */
    fun resolvePosixPath(pathOrTreeUri: String): String? {
        val trimmed = pathOrTreeUri.trim()
        if (trimmed.isEmpty()) {
            return null
        }
        if (trimmed.startsWith("/")) {
            val file = File(trimmed)
            return runCatching { file.canonicalPath }.getOrElse { file.absolutePath }
        }
        if (trimmed.startsWith("content://")) {
            val uri = Uri.parse(trimmed)
            if (uri.authority == "com.android.externalstorage.documents") {
                val docId = runCatching { DocumentsContract.getTreeDocumentId(uri) }.getOrNull()
                    ?: return null
                val parts = docId.split(':', limit = 2)
                if (parts.size == 2 && parts[0] == "primary") {
                    val base = Environment.getExternalStorageDirectory().absolutePath
                    val rel = parts[1].trimStart('/')
                    val resolved = if (rel.isEmpty()) File(base) else File(base, rel)
                    return runCatching { resolved.canonicalPath }.getOrElse { resolved.absolutePath }
                }
            }
        }
        return null
    }
}
