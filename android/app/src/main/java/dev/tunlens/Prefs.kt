package dev.tunlens

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

data class SelectedApp(val packageName: String, val uid: Int)

/**
 * Small persistent state shared by the activity and background services. All
 * values live in the same "tunlens" SharedPreferences file.
 */
object Prefs {
    private const val NAME = "tunlens"
    private const val KEY_APPS = "selected_apps"
    private const val KEY_ACTIVE_UIDS = "active_uids"
    private const val KEY_ACTIVE_DNS = "active_dns"
    private const val KEY_CAPTURE_ACTIVE = "capture_active"
    private const val KEY_DNS_CAPTURE = "capture_dns"
    private const val KEY_AUTO_START_BOOT = "auto_start_on_boot"
    private const val KEY_OVERLAY_X = "overlay_x"
    private const val KEY_OVERLAY_Y = "overlay_y"
    private const val KEY_OVERLAY_EXPANDED = "overlay_expanded"
    private const val KEY_BATTERY_ASKED = "battery_asked"
    private const val KEY_OEM_ASKED = "oem_autostart_asked"
    private const val KEY_LAST_ERROR = "last_error"

    fun get(context: Context): SharedPreferences =
        context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    fun loadSelection(context: Context): List<SelectedApp> {
        val raw = get(context).getString(KEY_APPS, null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                val obj = array.optJSONObject(index) ?: return@mapNotNull null
                val pkg = obj.optString("package")
                val uid = obj.optInt("uid", -1)
                if (pkg.isEmpty() || uid < 0) null else SelectedApp(pkg, uid)
            }
        }.getOrDefault(emptyList())
    }

    fun saveSelection(context: Context, apps: List<SelectedApp>) {
        val array = JSONArray()
        apps.sortedBy { it.packageName }.forEach { app ->
            array.put(JSONObject().put("package", app.packageName).put("uid", app.uid))
        }
        get(context).edit().putString(KEY_APPS, array.toString()).apply()
    }

    fun activeUids(context: Context): List<Int> =
        get(context).getStringSet(KEY_ACTIVE_UIDS, emptySet()).orEmpty()
            .mapNotNull { it.toIntOrNull() }

    fun setActiveUids(context: Context, uids: List<Int>) {
        get(context).edit()
            .putStringSet(KEY_ACTIVE_UIDS, uids.map { it.toString() }.toSet())
            .apply()
    }

    fun activeDns(context: Context): Boolean =
        get(context).getBoolean(KEY_ACTIVE_DNS, false)

    fun setActiveDns(context: Context, enabled: Boolean) {
        get(context).edit().putBoolean(KEY_ACTIVE_DNS, enabled).apply()
    }

    fun isCaptureActive(context: Context): Boolean =
        get(context).getBoolean(KEY_CAPTURE_ACTIVE, false)

    fun setCaptureActive(context: Context, active: Boolean) {
        get(context).edit().putBoolean(KEY_CAPTURE_ACTIVE, active).apply()
    }

    fun dnsCaptureEnabled(context: Context): Boolean =
        get(context).getBoolean(KEY_DNS_CAPTURE, false)

    fun setDnsCaptureEnabled(context: Context, enabled: Boolean) {
        get(context).edit().putBoolean(KEY_DNS_CAPTURE, enabled).apply()
    }

    fun autoStartOnBoot(context: Context): Boolean =
        get(context).getBoolean(KEY_AUTO_START_BOOT, false)

    fun setAutoStartOnBoot(context: Context, enabled: Boolean) {
        get(context).edit().putBoolean(KEY_AUTO_START_BOOT, enabled).apply()
    }

    fun overlayX(context: Context): Int = get(context).getInt(KEY_OVERLAY_X, -1)

    fun overlayY(context: Context): Int = get(context).getInt(KEY_OVERLAY_Y, -1)

    fun setOverlayPosition(context: Context, x: Int, y: Int) {
        get(context).edit().putInt(KEY_OVERLAY_X, x).putInt(KEY_OVERLAY_Y, y).apply()
    }

    fun overlayExpanded(context: Context): Boolean =
        get(context).getBoolean(KEY_OVERLAY_EXPANDED, true)

    fun setOverlayExpanded(context: Context, expanded: Boolean) {
        get(context).edit().putBoolean(KEY_OVERLAY_EXPANDED, expanded).apply()
    }

    fun batteryAsked(context: Context): Boolean =
        get(context).getBoolean(KEY_BATTERY_ASKED, false)

    fun markBatteryAsked(context: Context) {
        get(context).edit().putBoolean(KEY_BATTERY_ASKED, true).apply()
    }

    fun oemAutostartAsked(context: Context): Boolean =
        get(context).getBoolean(KEY_OEM_ASKED, false)

    fun markOemAutostartAsked(context: Context) {
        get(context).edit().putBoolean(KEY_OEM_ASKED, true).apply()
    }

    fun lastError(context: Context): String? =
        get(context).getString(KEY_LAST_ERROR, null)

    fun setLastError(context: Context, message: String?) {
        get(context).edit().putString(KEY_LAST_ERROR, message).apply()
    }
}
