package dev.gbridge.companion

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.Ringtone
import android.media.RingtoneManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.provider.Settings

enum class AndroidNetworkKind {
    UNKNOWN,
    WIFI,
    CELLULAR,
    ETHERNET,
    OFFLINE,
}

data class PhoneBatteryTelemetry(
    val percent: Int,
    val charging: Boolean,
    val powerSaveMode: Boolean,
)

data class PhoneNetworkTelemetry(
    val kind: AndroidNetworkKind,
    val signalBars: Int,
    val transportLabel: String,
)

data class WirelessDebuggingHint(
    val host: String,
    val connectPort: Int,
    val pairingPort: Int,
    val wirelessDebuggingEnabled: Boolean,
)

/**
 * Pure-JVM testable Phone Hub controls state (Ring Phone, 2-way DND, Wireless Debugging TLS guard)
 * (`FR-HUB-001`, `FR-HUB-002`, `FR-PAIR-003`, `NFR-SEC-007`).
 */
class PhoneHubController {
    private val lock = Any()
    private var ringActive: Boolean = false
    private var dndEnabled: Boolean = false
    private var lastRingDurationSecs: Int = DEFAULT_RING_DURATION_SECS

    fun isRinging(): Boolean = synchronized(lock) { ringActive }

    fun isDndEnabled(): Boolean = synchronized(lock) { dndEnabled }

    fun lastRingDurationSecs(): Int = synchronized(lock) { lastRingDurationSecs }

    fun handleRingCommand(
        active: Boolean,
        requestedDurationSecs: Int,
        startAlarm: () -> Boolean,
        stopAlarm: () -> Unit,
    ): Boolean {
        if (!active) {
            stopAlarm()
            synchronized(lock) { ringActive = false }
            return true
        }
        val clamped =
            if (requestedDurationSecs <= 0) {
                DEFAULT_RING_DURATION_SECS
            } else {
                requestedDurationSecs.coerceIn(MIN_RING_DURATION_SECS, MAX_RING_DURATION_SECS)
            }
        val started = startAlarm()
        synchronized(lock) {
            ringActive = started
            lastRingDurationSecs = clamped
        }
        return started
    }

    fun handleDndSet(
        enabled: Boolean,
        applyOsDnd: (Boolean) -> Boolean,
    ): Boolean {
        val applied = applyOsDnd(enabled)
        if (applied) {
            synchronized(lock) { dndEnabled = enabled }
        }
        return applied
    }

    fun validateWirelessDebuggingHint(hint: WirelessDebuggingHint): Boolean {
        if (!hint.wirelessDebuggingEnabled) return true
        if (hint.host.isBlank()) return false
        if (hint.connectPort == FORBIDDEN_INSECURE_ADB_PORT || hint.pairingPort == FORBIDDEN_INSECURE_ADB_PORT) {
            return false
        }
        return hint.connectPort in 1..65535 || hint.pairingPort in 1..65535
    }

    companion object {
        const val MIN_RING_DURATION_SECS: Int = 5
        const val DEFAULT_RING_DURATION_SECS: Int = 60
        const val MAX_RING_DURATION_SECS: Int = 120
        const val FORBIDDEN_INSECURE_ADB_PORT: Int = 5555
    }
}

/**
 * Android hardware bridge for Phone Hub telemetry, Locate/Ring Phone overriding silent mode via
 * `AudioAttributes.USAGE_ALARM`, 2-way DND policy, and 1-tap Wireless Debugging deep link.
 */
class PhoneHubHardwareBridge(
    private val context: Context,
) {
    private val lock = Any()
    private var activeRingtone: Ringtone? = null

    fun readBattery(): PhoneBatteryTelemetry {
        val manager = context.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val capacity = manager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY).coerceIn(0, 100)
        return PhoneBatteryTelemetry(
            percent = capacity,
            charging = manager.isCharging,
            powerSaveMode = false,
        )
    }

    fun readNetwork(): PhoneNetworkTelemetry {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        return when {
            caps == null -> PhoneNetworkTelemetry(AndroidNetworkKind.OFFLINE, 0, "Offline")
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ->
                PhoneNetworkTelemetry(AndroidNetworkKind.WIFI, 4, "Wi-Fi")
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                PhoneNetworkTelemetry(AndroidNetworkKind.CELLULAR, 3, "Cellular")
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ->
                PhoneNetworkTelemetry(AndroidNetworkKind.ETHERNET, 4, "Ethernet")
            else -> PhoneNetworkTelemetry(AndroidNetworkKind.UNKNOWN, 0, "Connected")
        }
    }

    fun startLocateAlarm(): Boolean =
        synchronized(lock) {
            stopLocateAlarmLocked()
            val uri =
                RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                    ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                    ?: return false
            val ringtone = RingtoneManager.getRingtone(context, uri) ?: return false
            ringtone.audioAttributes =
                AudioAttributes
                    .Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build()
            ringtone.isLooping = true
            ringtone.play()
            activeRingtone = ringtone
            true
        }

    fun stopLocateAlarm() {
        synchronized(lock) { stopLocateAlarmLocked() }
    }

    fun hasDndPolicyAccess(): Boolean {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        return nm.isNotificationPolicyAccessGranted
    }

    fun isDndActive(): Boolean {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        return nm.currentInterruptionFilter != NotificationManager.INTERRUPTION_FILTER_ALL
    }

    fun setDndEnabled(enabled: Boolean): Boolean {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (!nm.isNotificationPolicyAccessGranted) return false
        val filter =
            if (enabled) {
                NotificationManager.INTERRUPTION_FILTER_PRIORITY
            } else {
                NotificationManager.INTERRUPTION_FILTER_ALL
            }
        nm.setInterruptionFilter(filter)
        return true
    }

    fun createDndPolicySettingsIntent(): Intent =
        Intent(Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun createWirelessDebuggingSettingsIntent(): Intent =
        Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private fun stopLocateAlarmLocked() {
        activeRingtone?.let { ringtone ->
            runCatching { ringtone.stop() }
        }
        activeRingtone = null
    }
}
