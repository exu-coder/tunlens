package dev.tunlens

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Floating event list, compact popup, and live badge. Strictly render-only:
 * text and a drag handle, no edit or re-inject actions.
 *
 * It is its own special-use foreground service so it survives separately from
 * capture; it can show last events while capture is stopped.
 */
class OverlayService : Service() {

    private lateinit var windowManager: WindowManager
    private lateinit var lines: TextView
    private var panel: View? = null
    private var badgeView: TextView? = null
    private var popup: View? = null
    private var registered = false
    private var expanded = true
    private var totalEvents = 0L
    private var lastPopupAt = 0L
    private var firstCommand = true

    private val handler = Handler(Looper.getMainLooper())
    private val recent = ArrayDeque<String>()
    private val clock = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val onEvent: (CaptureEvent) -> Unit = { event ->
        recent.addLast(lineFor(event))
        while (recent.size > MAX_LINES) recent.removeFirst()
        if (panel != null) lines.text = recent.joinToString("\n")
        totalEvents = CaptureBus.totalEvents()
        updateBadge()
        maybePopup(event)
    }

    private val hidePopup = Runnable { removePopup() }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(WINDOW_SERVICE) as WindowManager
        createChannel()
        promoteToForeground()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(this)) {
            stopSelf()
            return
        }

        expanded = Prefs.overlayExpanded(this)
        seedRecent()
        if (!showBadge()) {
            stopSelf()
            return
        }
        if (expanded && !showPanel()) {
            stopSelf()
            return
        }
        isRunning = true
        CaptureBus.register(onEvent)
        registered = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        val action = intent?.action
        if (action == ACTION_HIDE) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!isRunning) {
            // onCreate failed to add views (permission revoked or WM rejection).
            stopSelf()
            return START_NOT_STICKY
        }
        when (action) {
            ACTION_SHOW -> setExpanded(true)
            ACTION_TOGGLE -> if (firstCommand) setExpanded(true) else setExpanded(!expanded)
            else -> Unit // sticky restart: keep persisted expansion state
        }
        firstCommand = false
        return START_STICKY
    }

    override fun onDestroy() {
        isRunning = false
        handler.removeCallbacksAndMessages(null)
        if (registered) {
            CaptureBus.unregister(onEvent)
            registered = false
        }
        removePopup()
        removePanel()
        badgeView?.let { runCatching { windowManager.removeView(it) } }
        badgeView = null
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun seedRecent() {
        CaptureBus.recent(MAX_LINES).forEach { recent.addLast(lineFor(it)) }
        totalEvents = CaptureBus.totalEvents()
    }

    private fun lineFor(event: CaptureEvent): String =
        "${clock.format(Date(event.tsMs))}  ${event.line()}"

    private fun setExpanded(value: Boolean) {
        expanded = value
        Prefs.setOverlayExpanded(this, value)
        if (value) {
            if (panel == null) showPanel()
        } else {
            removePanel()
        }
    }

    private fun showBadge(): Boolean {
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val size = dp(42)
        val view = TextView(this).apply {
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            text = badgeText()
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.argb(230, 22, 60, 86))
                setStroke(dp(1), Color.parseColor("#7fd1ff"))
            }
            setOnClickListener { setExpanded(!expanded) }
        }
        val params = WindowManager.LayoutParams(
            size,
            size,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.END
            x = dp(12)
            y = dp(96)
        }
        if (!runCatching { windowManager.addView(view, params) }.isSuccess) return false
        badgeView = view
        return true
    }

    private fun badgeText(): String =
        if (totalEvents > 999) "999+" else totalEvents.toString()

    private fun updateBadge() {
        badgeView?.text = badgeText()
    }

    private fun showPanel(): Boolean {
        if (panel != null) return true
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.argb(226, 16, 20, 24))
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }

        val header = TextView(this).apply {
            text = "tunlens  ⠿"
            setTextColor(Color.parseColor("#7fd1ff"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding(0, dp(2), 0, dp(4))
        }

        lines = TextView(this).apply {
            setTextColor(Color.parseColor("#e6edf3"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            text = if (recent.isEmpty()) "waiting for traffic…" else recent.joinToString("\n")
        }

        val close = TextView(this).apply {
            text = "×"
            setTextColor(Color.parseColor("#ff8f8f"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setPadding(dp(12), 0, dp(4), 0)
            setOnClickListener { setExpanded(false) }
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(header, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(close)
        }
        root.addView(headerRow)
        root.addView(lines, LinearLayout.LayoutParams(dp(260), LinearLayout.LayoutParams.WRAP_CONTENT))

        val savedX = Prefs.overlayX(this)
        val savedY = Prefs.overlayY(this)
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = if (savedX >= 0) savedX else dp(12)
            y = if (savedY >= 0) savedY else dp(120)
        }

        header.setOnTouchListener(object : View.OnTouchListener {
            private var startX = 0
            private var startY = 0
            private var touchX = 0f
            private var touchY = 0f
            private var moved = false

            override fun onTouch(view: View, event: MotionEvent): Boolean {
                when (event.action) {
                    MotionEvent.ACTION_DOWN -> {
                        startX = params.x
                        startY = params.y
                        touchX = event.rawX
                        touchY = event.rawY
                        moved = false
                        return true
                    }
                    MotionEvent.ACTION_MOVE -> {
                        params.x = startX + (event.rawX - touchX).toInt()
                        params.y = startY + (event.rawY - touchY).toInt()
                        moved = true
                        runCatching { windowManager.updateViewLayout(root, params) }
                        return true
                    }
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                        if (moved) {
                            Prefs.setOverlayPosition(this@OverlayService, params.x, params.y)
                        }
                        return true
                    }
                }
                return false
            }
        })

        if (!runCatching { windowManager.addView(root, params) }.isSuccess) return false
        panel = root
        return true
    }

    private fun removePanel() {
        panel?.let { runCatching { windowManager.removeView(it) } }
        panel = null
    }

    private fun maybePopup(event: CaptureEvent) {
        if (event.direction != "client") return
        if (event.op != "client_hello" && event.op != "request") return
        val now = SystemClock.uptimeMillis()
        if (now - lastPopupAt < POPUP_RATE_MS) return
        lastPopupAt = now
        showPopup("${event.host}:${event.port}  ${event.summary}")
    }

    private fun showPopup(text: String) {
        removePopup()
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val view = TextView(this).apply {
            this.text = text
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#e6edf3"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setPadding(dp(10), dp(6), dp(10), dp(6))
            background = GradientDrawable().apply {
                cornerRadius = dp(10).toFloat()
                setColor(Color.argb(235, 16, 20, 24))
                setStroke(dp(1), Color.parseColor("#7fd1ff"))
            }
        }
        val params = WindowManager.LayoutParams(
            dp(220),
            dp(48),
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = dp(64)
        }
        if (runCatching { windowManager.addView(view, params) }.isSuccess) {
            popup = view
            handler.removeCallbacks(hidePopup)
            handler.postDelayed(hidePopup, POPUP_SHOW_MS)
        }
    }

    private fun removePopup() {
        popup?.let { runCatching { windowManager.removeView(it) } }
        popup = null
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.overlay_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setSound(null, null)
            enableVibration(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun promoteToForeground() {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val hide = PendingIntent.getForegroundService(
            this,
            1,
            Intent(this, OverlayService::class.java).setAction(ACTION_HIDE),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.overlay_active))
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_menu_close_clear_cancel,
                    "Hide overlay",
                    hide,
                ).build()
            )
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    companion object {
        @Volatile var isRunning: Boolean = false
            private set

        const val ACTION_SHOW = "dev.tunlens.overlay.SHOW"
        const val ACTION_HIDE = "dev.tunlens.overlay.HIDE"
        const val ACTION_TOGGLE = "dev.tunlens.overlay.TOGGLE"

        private const val CHANNEL_ID = "tunlens_overlay"
        private const val NOTIFICATION_ID = 2
        private const val MAX_LINES = 12
        private const val POPUP_RATE_MS = 2000L
        private const val POPUP_SHOW_MS = 2000L
    }
}
