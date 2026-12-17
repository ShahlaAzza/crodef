package dev.crodef.app

import android.content.Context

/**
 * Android-specific Mounted Storage preferences persisted in `crodef_mount_prefs`.
 */
object CrodefMountPrefs {
    private const val PREFS_NAME = "crodef_mount_prefs"
    private const val KEY_ONLY_SHOW_MOUNTED = "only_show_mounted"
    private const val KEY_WEBDAV_AUTH_REQUIRED = "webdav_auth_required"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isOnlyShowMounted(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ONLY_SHOW_MOUNTED, true)

    fun setOnlyShowMounted(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_ONLY_SHOW_MOUNTED, value).apply()
    }

    fun isWebdavAuthRequired(context: Context): Boolean =
        prefs(context).getBoolean(KEY_WEBDAV_AUTH_REQUIRED, true)

    fun setWebdavAuthRequired(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_WEBDAV_AUTH_REQUIRED, value).apply()
    }

    fun toMap(context: Context): Map<String, Boolean> = mapOf(
        "onlyShowMounted" to isOnlyShowMounted(context),
        "webdavAuthRequired" to isWebdavAuthRequired(context)
    )
}
