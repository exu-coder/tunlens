package dev.tunlens

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Control panel for root-mode capture: verify root/iptables, pick packages
 * (and their UIDs), start/stop the foreground service, toggle the overlay, and
 * watch the event log. No layout XML on purpose.
 */
class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var startButton: Button
    private lateinit var dnsButton: Button
    private lateinit var bootButton: Button
    private lateinit var logView: TextView
    private val logLines = ArrayDeque<String>()
    private val clock = SimpleDateFormat("HH:mm:ss", Locale.US)
    private var rootReady = false
    private var environmentChecked = false
    private var environmentError: String? = null
    private var rootDialog: AlertDialog? = null
    private val statusHandler = Handler(Looper.getMainLooper())

    private val onEvent: (CaptureEvent) -> Unit = { event ->
        appendLog(event)
    }

    private val statusTick = object : Runnable {
        override fun run() {
            refreshStatus()
            statusHandler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(buildUi())
        CaptureBus.register(onEvent)
        CaptureBus.recent(MAX_LOG_LINES).forEach { appendLog(it) }
        refreshStatus()
        ensureEnvironment()
    }

    override fun onResume() {
        super.onResume()
        // If the process was killed while capture was active, the watchdog
        // normally restarts it; nudge it when the user comes back to the app.
        if (Prefs.isCaptureActive(this) && !CaptureState.running) {
            Watchdog.ensureRunning(this)
        }
        refreshStatus()
        statusHandler.removeCallbacks(statusTick)
        statusHandler.postDelayed(statusTick, 1000L)
    }

    override fun onPause() {
        statusHandler.removeCallbacks(statusTick)
        super.onPause()
    }

    override fun onDestroy() {
        statusHandler.removeCallbacksAndMessages(null)
        CaptureBus.unregister(onEvent)
        rootDialog?.dismiss()
        rootDialog = null
        super.onDestroy()
    }

    private fun buildUi(): ViewGroup {
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(12))
        }

        val title = TextView(this).apply {
            text = "tunlens ${NativeBridge.version()}"
            textSize = 20f
            setPadding(0, 0, 0, dp(6))
        }

        val blurb = TextView(this).apply {
            text = "Read-only root-mode view of traffic from apps you choose. " +
                "iptables REDIRECT feeds a transparent listener; nothing is modified, blocked or re-sent."
            textSize = 13f
            setPadding(0, 0, 0, dp(14))
        }

        status = TextView(this).apply {
            textSize = 14f
            setPadding(0, 0, 0, dp(12))
        }

        fun button(label: String, onClick: () -> Unit) = Button(this).apply {
            text = label
            setOnClickListener { onClick() }
        }

        val choose = button("Choose apps") { pickApps() }
        startButton = button("Start capture") { toggleCapture() }
        val overlay = button("Overlay") { toggleOverlay() }
        dnsButton = button("DNS: off") { toggleDns() }
        val battery = button("Battery") { requestBatteryExemption(manual = true) }
        val oem = button("OEM autostart") { openOemAutostart() }
        bootButton = button("Boot: off") { toggleBoot() }

        fun row(vararg views: Button) = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            views.forEach {
                addView(it, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            }
        }

        logView = TextView(this).apply {
            text = "No events yet."
            textSize = 11f
            typeface = android.graphics.Typeface.MONOSPACE
            setPadding(dp(8), dp(8), dp(8), dp(8))
        }

        val scroller = ScrollView(this).apply {
            addView(logView)
            setPadding(0, dp(12), 0, 0)
        }

        root.addView(title)
        root.addView(blurb)
        root.addView(status)
        root.addView(row(choose, startButton, overlay))
        root.addView(row(dnsButton, battery, oem))
        root.addView(row(bootButton))
        root.addView(scroller, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        return root
    }

    private fun appendLog(event: CaptureEvent) {
        val line = "${clock.format(Date(event.tsMs))}  ${event.line()}"
        logLines.addLast(line)
        while (logLines.size > MAX_LOG_LINES) logLines.removeFirst()
        logView.text = logLines.joinToString("\n")
    }

    private fun refreshStatus() {
        val selected = Prefs.loadSelection(this).size
        val running = CaptureState.running
        val error = CaptureState.lastError ?: Prefs.lastError(this)
        status.text = when {
            running -> "Capturing $selected app(s) • ${CaptureState.eventCount} events • " +
                "${CaptureState.ratePerSec}/s"
            error != null -> "$selected app(s) selected. Stopped: $error"
            !rootReady -> environmentError ?: "Checking root and iptables…"
            selected == 0 -> "Root ready. No apps selected yet."
            else -> "Root ready. $selected app(s) selected. Not capturing."
        }
        startButton.text = if (running) "Stop capture" else "Start capture"
        dnsButton.text = if (Prefs.dnsCaptureEnabled(this)) "DNS: on" else "DNS: off"
        bootButton.text = if (Prefs.autoStartOnBoot(this)) "Boot: on" else "Boot: off"
    }

    /** Verify root and iptables off the main thread; block on failure. */
    private fun ensureEnvironment() {
        if (environmentChecked) return
        environmentChecked = true
        environmentError = null
        refreshStatus()
        Thread {
            val root = RootShell.isRoot()
            val iptables = root && RootShell.hasIptables()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (root && iptables) {
                    rootReady = true
                    environmentError = null
                    rootDialog?.dismiss()
                    rootDialog = null
                    refreshStatus()
                } else {
                    rootReady = false
                    environmentChecked = false
                    environmentError = if (root) "iptables was not found." else "Root access required."
                    refreshStatus()
                    val message = if (root) {
                        "iptables was not found in PATH. Root mode needs iptables."
                    } else {
                        "tunlens root mode needs su (root). Grant root access, then retry."
                    }
                    showBlockingDialog(message)
                }
            }
        }.start()
    }

    private fun showBlockingDialog(message: String) {
        if (isFinishing || isDestroyed) return
        rootDialog?.dismiss()
        rootDialog = AlertDialog.Builder(this)
            .setTitle("Root required")
            .setMessage(message)
            .setCancelable(false)
            .setPositiveButton("Retry") { _, _ ->
                environmentChecked = false
                rootReady = false
                ensureEnvironment()
            }
            .setNegativeButton("Quit") { _, _ -> finish() }
            .show()
    }

    private data class AppEntry(val packageName: String, val label: String, val uid: Int)

    private fun installedApps(): List<AppEntry> {
        val pm = packageManager
        val packages = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
        return packages.mapNotNull { pkg ->
            val name = pkg.packageName
            if (name == packageName) return@mapNotNull null
            val uid = runCatching { pm.getPackageUid(name, 0) }.getOrNull()
                ?: pkg.applicationInfo?.uid
                ?: return@mapNotNull null
            val label = runCatching { pkg.applicationInfo?.loadLabel(pm)?.toString() }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: name
            AppEntry(name, label, uid)
        }.distinctBy { it.packageName }.sortedBy { it.label.lowercase(Locale.US) }
    }

    private fun pickApps() {
        val apps = installedApps()
        if (apps.isEmpty()) {
            toast("No installed packages visible")
            return
        }
        val selected = Prefs.loadSelection(this).map { it.packageName }.toSet()
        val chosen = apps
            .filter { it.packageName in selected }
            .associate { it.packageName to SelectedApp(it.packageName, it.uid) }
            .toMutableMap()
        val labels = Array<CharSequence>(apps.size) { index ->
            val app = apps[index]
            "${app.label}\n${app.packageName} · uid ${app.uid}"
        }
        val checked = apps.map { it.packageName in chosen }.toBooleanArray()

        AlertDialog.Builder(this)
            .setTitle("Apps to observe (iptables uid owner)")
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                val app = apps[which]
                if (isChecked) {
                    chosen[app.packageName] = SelectedApp(app.packageName, app.uid)
                } else {
                    chosen.remove(app.packageName)
                }
            }
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save") { _, _ ->
                Prefs.saveSelection(this, chosen.values.toList())
                refreshStatus()
                if (CaptureState.running) toast("Restart capture to apply the new app list")
            }
            .show()
    }

    private fun toggleCapture() {
        if (CaptureState.running) {
            startService(
                Intent(this, CaptureForegroundService::class.java)
                    .setAction(CaptureForegroundService.ACTION_STOP)
            )
            status.postDelayed({ refreshStatus() }, 400)
            return
        }
        if (!rootReady) {
            toast("Root access and iptables are required")
            ensureEnvironment()
            return
        }
        val selection = Prefs.loadSelection(this)
        if (selection.isEmpty()) {
            toast("Choose at least one app first")
            return
        }
        if (!CaptureRules.portFree(CaptureRules.DEFAULT_TCP_PORT)) {
            toast("TCP port ${CaptureRules.DEFAULT_TCP_PORT} is already in use")
            return
        }
        if (Prefs.dnsCaptureEnabled(this) &&
            !CaptureRules.udpPortFree(CaptureRules.DEFAULT_DNS_PORT)
        ) {
            toast("UDP port ${CaptureRules.DEFAULT_DNS_PORT} is already in use")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
        }

        CaptureState.lastError = null
        Prefs.setLastError(this, null)
        val intent = Intent(this, CaptureForegroundService::class.java)
            .setAction(CaptureForegroundService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        maybeRequestBatteryExemption()
        OemAutostart.maybeOpenOnce(this)
        status.postDelayed({ refreshStatus() }, 800)
    }

    private fun maybeRequestBatteryExemption() {
        if (Prefs.batteryAsked(this)) return
        val pm = getSystemService(PowerManager::class.java)
        if (pm.isIgnoringBatteryOptimizations(packageName)) return
        requestBatteryExemption(manual = false)
    }

    private fun requestBatteryExemption(manual: Boolean) {
        val pm = getSystemService(PowerManager::class.java)
        if (pm.isIgnoringBatteryOptimizations(packageName)) {
            toast("Already exempt from battery optimization")
            return
        }
        if (!manual && Prefs.batteryAsked(this)) return
        Prefs.markBatteryAsked(this)
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:$packageName"),
        )
        val launched = runCatching { startActivity(direct) }.isSuccess
        if (!launched) {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                .onFailure { toast("Cannot open battery optimization settings") }
        }
    }

    private fun toggleDns() {
        val next = !Prefs.dnsCaptureEnabled(this)
        Prefs.setDnsCaptureEnabled(this, next)
        refreshStatus()
        if (CaptureState.running) toast("Restart capture to apply the DNS setting")
    }

    private fun toggleBoot() {
        val next = !Prefs.autoStartOnBoot(this)
        Prefs.setAutoStartOnBoot(this, next)
        refreshStatus()
        toast(if (next) "Capture will auto-start on boot (root required)" else "Boot auto-start disabled")
    }

    private fun toggleOverlay() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(this)) {
            runCatching {
                startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        Uri.parse("package:$packageName"),
                    )
                )
            }.onFailure { toast("Cannot open overlay permission settings") }
            toast("Grant display-over-apps, then tap Overlay again")
            return
        }
        if (OverlayService.isRunning) {
            startService(Intent(this, OverlayService::class.java).setAction(OverlayService.ACTION_HIDE))
            toast("Overlay stopped")
        } else {
            val intent = Intent(this, OverlayService::class.java).setAction(OverlayService.ACTION_SHOW)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
            toast("Overlay started: drag the header, tap the badge to expand")
        }
    }

    private fun openOemAutostart() {
        if (!OemAutostart.open(this)) toast("No OEM autostart screen found")
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val REQ_NOTIFICATIONS = 1002
        private const val MAX_LOG_LINES = 400
    }
}
