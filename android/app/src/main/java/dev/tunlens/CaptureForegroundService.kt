package dev.tunlens

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.Executors

/**
 * Root-mode capture service. It is a plain foreground service (not VpnService):
 * the Rust transparent listener receives traffic redirected by iptables, while
 * this class owns the rules, notification, wake lock, and OEM hardening.
 */
class CaptureForegroundService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private val stateLock = Any()
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "tunlens-capture").apply { isDaemon = true }
    }

    @Volatile private var active = false
    @Volatile private var starting = false
    @Volatile private var destroyed = false
    @Volatile private var foreground = false

    private var wakeLock: PowerManager.WakeLock? = null
    private var totalEvents = 0L
    private var windowEvents = 0
    private var windowStart = 0L
    private var lastWakeRefresh = 0L
    private var uiFlushScheduled = false

    private val onEvent: (CaptureEvent) -> Unit = {
        totalEvents += 1
        windowEvents += 1
        CaptureState.eventCount = totalEvents
        scheduleFlush()
    }

    private val flushUi = Runnable {
        uiFlushScheduled = false
        if (!active) return@Runnable
        val now = SystemClock.elapsedRealtime()
        if (now - lastWakeRefresh >= WAKE_REFRESH_MS) {
            acquireWakeLock()
        }
        updateNotification()
    }

    /** Once-per-second rate calculation and notification refresh, even when idle. */
    private val statusTicker = object : Runnable {
        override fun run() {
            if (!active) return
            val now = SystemClock.elapsedRealtime()
            val elapsed = now - windowStart
            if (elapsed > 0) {
                CaptureState.ratePerSec = (windowEvents * 1000L / elapsed).toInt()
            }
            windowEvents = 0
            windowStart = now
            updateNotification()
            handler.postDelayed(this, STATUS_TICK_MS)
        }
    }

    /** Reacquire the 10-minute wake lock even when no traffic is flowing. */
    private val wakeHeartbeat = object : Runnable {
        override fun run() {
            if (!active) return
            acquireWakeLock()
            handler.postDelayed(this, WAKE_HEARTBEAT_MS)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createChannel()
        // Must be foreground within 5 s of startForegroundService().
        promoteToForeground(buildNotification("starting…"))
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopAsync()
                return START_NOT_STICKY
            }
            ACTION_START, ACTION_RESTART, null -> {
                startAsync()
                return START_STICKY
            }
            else -> {
                Log.w(TAG, "ignoring intent with action ${intent?.action}")
                return START_STICKY
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Swiping the task away must not stop capture; keep the watchdog armed.
        if (Prefs.isCaptureActive(this)) Watchdog.scheduleAlarm(this)
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        val wasActive = synchronized(stateLock) {
            destroyed = true
            if (active) {
                active = false
                true
            } else {
                false
            }
        }
        handler.removeCallbacksAndMessages(null)
        CaptureBus.unregister(onEvent)
        releaseWakeLock()
        if (wasActive) {
            // Unexpected destruction while capture was active. Remove the rules
            // so traffic is never black-holed to a dead listener, but keep
            // capture_active + the watchdog armed so it can restart us.
            CaptureState.running = false
            CaptureState.ratePerSec = 0
            NativeBridge.stopTransparent()
            val uids = Prefs.activeUids(this)
            val dns = Prefs.activeDns(this)
            runCatching {
                worker.execute {
                    for (uid in uids) {
                        CaptureRules.removeTcp(uid, CaptureRules.DEFAULT_TCP_PORT)
                        if (dns) CaptureRules.removeDns(uid, CaptureRules.DEFAULT_DNS_PORT)
                    }
                    RootShell.run("renice -n 0 -p \$(pidof $packageName) 2>/dev/null", 5)
                }
            }
        }
        stopForegroundCompat()
        worker.shutdown()
        super.onDestroy()
    }

    private fun startAsync() {
        if (active || starting) return
        starting = true
        worker.execute {
            val ok = runCatching { startCapture() }.getOrElse { err ->
                Log.e(TAG, "start failed", err)
                fail("start failed: ${err.message}")
            }
            starting = false
            if (!ok) handler.post { stopSelf() }
        }
    }

    private fun stopAsync() {
        worker.execute {
            runCatching { stopCapture(removeRules = true) }
                .onFailure { Log.e(TAG, "stop failed", it) }
            handler.post { stopSelf() }
        }
    }

    private fun startCapture(): Boolean {
        if (destroyed) return false
        if (active) return true

        val selection = Prefs.loadSelection(this)
        if (selection.isEmpty()) return fail("No apps selected")
        if (!RootShell.isRoot()) return fail("Root is required (su failed)")
        if (!RootShell.hasIptables()) return fail("iptables was not found")

        val uids = selection.map { it.uid }.distinct()
        val dnsEnabled = Prefs.dnsCaptureEnabled(this)

        // Recover from a previous crash before installing fresh rules.
        val staleErrors = CaptureRules.flushStale()
        if (staleErrors.isNotEmpty()) Log.w(TAG, "stale rule cleanup: $staleErrors")

        if (!NativeBridge.startTransparent(CaptureRules.DEFAULT_TCP_PORT)) {
            return fail("Cannot bind 127.0.0.1:${CaptureRules.DEFAULT_TCP_PORT} (port in use?)")
        }
        if (dnsEnabled && !NativeBridge.startTransparentDns(CaptureRules.DEFAULT_DNS_PORT)) {
            NativeBridge.stopTransparent()
            return fail("Cannot bind UDP 127.0.0.1:${CaptureRules.DEFAULT_DNS_PORT}")
        }

        val installedTcp = mutableListOf<Int>()
        val installedDns = mutableListOf<Int>()
        var ruleError: String? = null
        for (uid in uids) {
            val tcp = CaptureRules.addTcp(uid, CaptureRules.DEFAULT_TCP_PORT)
            if (!tcp.ok) {
                ruleError = "TCP redirect for uid $uid failed: ${tcp.summary()}"
                break
            }
            installedTcp += uid
            if (dnsEnabled) {
                val dns = CaptureRules.addDns(uid, CaptureRules.DEFAULT_DNS_PORT)
                if (!dns.ok) {
                    ruleError = "DNS redirect for uid $uid failed: ${dns.summary()}"
                    break
                }
                installedDns += uid
            }
        }

        val aborted = synchronized(stateLock) {
            if (destroyed || ruleError != null) {
                true
            } else {
                active = true
                CaptureState.running = true
                CaptureState.eventCount = 0
                CaptureState.ratePerSec = 0
                CaptureState.activeApps = selection.size
                CaptureState.lastError = null
                Prefs.setLastError(this, null)
                Prefs.setActiveUids(this, uids)
                Prefs.setActiveDns(this, dnsEnabled)
                Prefs.setCaptureActive(this, true)
                false
            }
        }
        if (ruleError != null || aborted) {
            for (uid in installedDns.asReversed()) {
                CaptureRules.removeDns(uid, CaptureRules.DEFAULT_DNS_PORT)
            }
            for (uid in installedTcp.asReversed()) {
                CaptureRules.removeTcp(uid, CaptureRules.DEFAULT_TCP_PORT)
            }
            NativeBridge.stopTransparent()
            return fail(ruleError ?: "service destroyed during start")
        }

        handler.post {
            if (!active) return@post
            totalEvents = 0
            windowEvents = 0
            windowStart = SystemClock.elapsedRealtime()
            CaptureBus.register(onEvent)
            acquireWakeLock()
            handler.removeCallbacks(wakeHeartbeat)
            handler.postDelayed(wakeHeartbeat, WAKE_HEARTBEAT_MS)
            handler.removeCallbacks(statusTicker)
            handler.post(statusTicker)
            updateNotification()
        }

        harden()
        Watchdog.ensureScheduled(this)
        Log.i(TAG, "root capture active: ${selection.size} app(s), uids=$uids, dns=$dnsEnabled")
        return true
    }

    private fun fail(message: String): Boolean {
        Log.w(TAG, message)
        active = false
        CaptureState.running = false
        CaptureState.activeApps = 0
        CaptureState.ratePerSec = 0
        CaptureState.lastError = message
        Prefs.setLastError(this, message)
        Prefs.setCaptureActive(this, false)
        Prefs.setActiveUids(this, emptyList())
        Prefs.setActiveDns(this, false)
        Watchdog.cancel(this)
        NativeBridge.stopTransparent()
        handler.post {
            CaptureBus.unregister(onEvent)
            releaseWakeLock()
            handler.removeCallbacks(wakeHeartbeat)
            handler.removeCallbacks(statusTicker)
            postErrorNotification("Stopped: $message")
        }
        return false
    }

    private fun stopCapture(removeRules: Boolean) {
        val wasActive = active
        active = false
        CaptureState.running = false
        NativeBridge.stopTransparent()

        if (removeRules) {
            val uids = Prefs.activeUids(this)
            val dns = Prefs.activeDns(this)
            for (uid in uids) {
                val tcp = CaptureRules.removeTcp(uid, CaptureRules.DEFAULT_TCP_PORT)
                if (!tcp.ok) Log.w(TAG, "remove TCP rule uid $uid: ${tcp.summary()}")
                if (dns) {
                    val removed = CaptureRules.removeDns(uid, CaptureRules.DEFAULT_DNS_PORT)
                    if (!removed.ok) Log.w(TAG, "remove DNS rule uid $uid: ${removed.summary()}")
                }
            }
        }
        if (wasActive) {
            RootShell.run("renice -n 0 -p \$(pidof $packageName) 2>/dev/null", 5)
        }
        Watchdog.cancel(this)
        Prefs.setCaptureActive(this, false)
        Prefs.setActiveUids(this, emptyList())
        Prefs.setActiveDns(this, false)

        handler.post {
            CaptureBus.unregister(onEvent)
            releaseWakeLock()
            CaptureState.activeApps = 0
            CaptureState.ratePerSec = 0
            handler.removeCallbacks(flushUi)
            handler.removeCallbacks(wakeHeartbeat)
            handler.removeCallbacks(statusTicker)
            uiFlushScheduled = false
            stopForegroundCompat()
        }
    }

    /** Root-side persistence hardening (best effort; failures are logged, not fatal). */
    private fun harden() {
        val commands = listOf(
            "am set-standby-bucket $packageName active",
            "dumpsys deviceidle whitelist +$packageName",
            "cmd deviceidle whitelist +$packageName",
            "renice -n -10 -p \$(pidof $packageName)",
        )
        for (command in commands) {
            val result = RootShell.run(command, 10)
            if (!result.ok) Log.w(TAG, "harden '$command': ${result.summary()}")
        }
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.capture_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setSound(null, null)
            enableVibration(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun promoteToForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        foreground = true
    }

    private fun stopForegroundCompat() {
        if (!foreground) return
        foreground = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun openActivityIntent(): PendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    /** Leave a dismissible failure notification after the FGS goes away. */
    private fun postErrorNotification(message: String) {
        stopForegroundCompat()
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(message)
            .setContentIntent(openActivityIntent())
            .setAutoCancel(true)
            .setShowWhen(true)
            .build()
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        val open = openActivityIntent()
        val stop = PendingIntent.getForegroundService(
            this,
            1,
            Intent(this, CaptureForegroundService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val overlay = PendingIntent.getForegroundService(
            this,
            2,
            Intent(this, OverlayService::class.java).setAction(OverlayService.ACTION_TOGGLE),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_menu_close_clear_cancel,
                    "Stop",
                    stop,
                ).build()
            )
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_menu_view,
                    "Overlay",
                    overlay,
                ).build()
            )
            .build()
    }

    private fun updateNotification() {
        if (!active) return
        val text = "$totalEvents event(s) · ${CaptureState.ratePerSec}/s · " +
            "${CaptureState.activeApps} app(s)"
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun scheduleFlush() {
        if (uiFlushScheduled) return
        uiFlushScheduled = true
        handler.postDelayed(flushUi, FLUSH_INTERVAL_MS)
    }

    private fun acquireWakeLock() {
        if (wakeLock == null) {
            val manager = getSystemService(PowerManager::class.java)
            wakeLock = manager.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "tunlens:capture",
            ).apply {
                setReferenceCounted(false)
            }
        }
        runCatching { wakeLock?.acquire(WAKE_LOCK_TIMEOUT_MS) }
        lastWakeRefresh = SystemClock.elapsedRealtime()
    }

    private fun releaseWakeLock() {
        runCatching {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        }
    }

    companion object {
        private const val TAG = "tunlens"
        const val CHANNEL_ID = "tunlens_capture"
        const val NOTIFICATION_ID = 1
        const val ACTION_START = "dev.tunlens.action.START"
        const val ACTION_STOP = "dev.tunlens.action.STOP"
        const val ACTION_RESTART = "dev.tunlens.action.RESTART"
        private const val WAKE_LOCK_TIMEOUT_MS = 10 * 60 * 1000L
        private const val WAKE_REFRESH_MS = 5 * 1000L
        private const val WAKE_HEARTBEAT_MS = 5 * 60 * 1000L
        private const val FLUSH_INTERVAL_MS = 500L
        private const val STATUS_TICK_MS = 1000L
    }
}
