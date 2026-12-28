package dev.tunlens

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.util.Locale

/**
 * Best-effort shortcuts to OEM autostart/background-limit screens. These are
 * plain intents, not root; the user flips the switch once. Root hardening in
 * CaptureForegroundService covers the rest.
 */
object OemAutostart {
    private data class Candidate(val pkg: String, val cls: String)

    private fun candidates(): List<Candidate> {
        val manufacturer = Build.MANUFACTURER.lowercase(Locale.US)
        return when {
            manufacturer.contains("xiaomi") || manufacturer.contains("redmi") -> listOf(
                Candidate(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity",
                ),
                Candidate(
                    "com.miui.securitycenter",
                    "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
                ),
            )
            manufacturer.contains("oppo") ||
                manufacturer.contains("realme") ||
                manufacturer.contains("oneplus") -> listOf(
                Candidate(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.permission.startup.StartupAppListActivity",
                ),
                Candidate(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.startupapp.StartupAppListActivity",
                ),
                Candidate(
                    "com.oplus.safecenter",
                    "com.oplus.safecenter.permission.startup.StartupAppListActivity",
                ),
            )
            manufacturer.contains("vivo") || manufacturer.contains("iqoo") -> listOf(
                Candidate("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity"),
                Candidate(
                    "com.vivo.permissionmanager",
                    "com.vivo.permissionmanager.activity.BgStartUpManagerActivity",
                ),
                Candidate("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"),
            )
            manufacturer.contains("samsung") -> listOf(
                Candidate("com.samsung.android.lool", "com.samsung.android.lool.activity.BatteryActivity"),
                Candidate("com.samsung.android.lool", "com.samsung.android.sm.ui.battery.BatteryActivity"),
                Candidate("com.samsung.android.sm_cn", "com.samsung.android.sm.ui.battery.BatteryActivity"),
            )
            manufacturer.contains("huawei") || manufacturer.contains("honor") -> listOf(
                Candidate(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity",
                ),
                Candidate(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.optimize.process.ProtectActivity",
                ),
                Candidate(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity",
                ),
            )
            else -> emptyList()
        }
    }

    private fun isKnownOem(): Boolean = candidates().isNotEmpty()

    /** Open the OEM screen once (only on recognised manufacturers). */
    fun maybeOpenOnce(context: Context) {
        if (!isKnownOem()) return
        if (Prefs.oemAutostartAsked(context)) return
        Prefs.markOemAutostartAsked(context)
        open(context)
    }

    /** Try every candidate component, then fall back to app details. */
    fun open(context: Context): Boolean {
        for (candidate in candidates()) {
            val intent = Intent()
                .setComponent(ComponentName(candidate.pkg, candidate.cls))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { context.startActivity(intent) }.isSuccess) {
                return true
            }
        }
        val fallback = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching { context.startActivity(fallback) }.isSuccess
    }
}
