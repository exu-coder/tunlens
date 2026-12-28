package dev.tunlens

/** Process-local status shared with the activity and notification. */
object CaptureState {
    @Volatile var running: Boolean = false
    @Volatile var eventCount: Long = 0
    @Volatile var ratePerSec: Int = 0
    @Volatile var activeApps: Int = 0
    @Volatile var lastError: String? = null
}
