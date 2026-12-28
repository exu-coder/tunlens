package dev.tunlens

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock

/**
 * OEM task-killer hardening: a persisted 15-minute JobScheduler job plus an
 * exact alarm that wakes out of Doze. Both only restart capture if the user
 * left it active (`capture_active` in SharedPreferences).
 */
object Watchdog {
    const val JOB_ID = 1081
    const val ALARM_REQUEST = 1082
    const val INTERVAL_MS = 15 * 60 * 1000L
    const val ACTION_WATCHDOG = "dev.tunlens.action.WATCHDOG"

    fun ensureScheduled(context: Context) {
        scheduleJob(context)
        scheduleAlarm(context)
    }

    fun cancel(context: Context) {
        runCatching {
            context.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
        }
        runCatching {
            context.getSystemService(AlarmManager::class.java)?.cancel(alarmIntent(context))
        }
    }

    fun scheduleJob(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, WatchdogJobService::class.java))
            .setPeriodic(INTERVAL_MS)
            .setPersisted(true)
            .build()
        runCatching { scheduler.schedule(job) }
    }

    fun scheduleAlarm(context: Context) {
        val manager = context.getSystemService(AlarmManager::class.java) ?: return
        val pending = alarmIntent(context)
        val triggerAt = SystemClock.elapsedRealtime() + INTERVAL_MS
        val exactAllowed =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.S || manager.canScheduleExactAlarms()
        runCatching {
            if (exactAllowed) {
                manager.setExactAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAt,
                    pending,
                )
            } else {
                manager.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAt,
                    pending,
                )
            }
        }
    }

    private fun alarmIntent(context: Context): PendingIntent {
        val intent = Intent(context, WatchdogReceiver::class.java).setAction(ACTION_WATCHDOG)
        return PendingIntent.getBroadcast(
            context,
            ALARM_REQUEST,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    /** Restart the foreground service if capture was active but is not running. */
    fun ensureRunning(context: Context) {
        if (!Prefs.isCaptureActive(context)) return
        if (CaptureState.running) return
        if (Prefs.loadSelection(context).isEmpty()) return
        val intent = Intent(context, CaptureForegroundService::class.java)
            .setAction(CaptureForegroundService.ACTION_RESTART)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }.onFailure { CaptureState.lastError = "watchdog restart failed: ${it.message}" }
    }
}

class WatchdogReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Watchdog.ACTION_WATCHDOG) return
        Watchdog.ensureRunning(context)
        if (Prefs.isCaptureActive(context)) Watchdog.scheduleAlarm(context)
    }
}

class WatchdogJobService : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        Watchdog.ensureRunning(this)
        if (Prefs.isCaptureActive(this)) Watchdog.scheduleAlarm(this)
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean = Prefs.isCaptureActive(this)
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val selection = Prefs.loadSelection(context)
        if (Prefs.autoStartOnBoot(context) && selection.isNotEmpty()) {
            val start = Intent(context, CaptureForegroundService::class.java)
                .setAction(CaptureForegroundService.ACTION_START)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(start)
                } else {
                    context.startService(start)
                }
            }.onFailure { Prefs.setCaptureActive(context, false) }
        } else {
            // Boot cleared iptables; do not let an old active flag trigger a restart.
            Prefs.setCaptureActive(context, false)
            Watchdog.cancel(context)
        }
    }
}
