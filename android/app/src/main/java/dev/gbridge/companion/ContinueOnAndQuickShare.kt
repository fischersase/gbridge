package dev.gbridge.companion

enum class AndroidTransportMode {
    WIFI_LAN,
    USB3_BOOST,
    OFFLINE,
}

enum class QuickShareVisibility {
    OFF,
    PAIRED_DEVICES_ONLY,
    EVERYONE_10_MIN,
}

data class ContinueOnPayload(
    val packageName: String,
    val appLabel: String,
    val title: String,
    val url: String?,
    val observedUnixMs: Long,
)

/**
 * Pure-JVM testable M5 coordinator for Continue On task handoff (`FR-CONT-001`),
 * Quick Share visibility (`FR-QSHARE-003`), and seamless USB 3 Auto-Boost (`FR-PAIR-005`).
 */
class ContinueOnAndQuickShareController {
    private val lock = Any()
    private var continueOnEnabled: Boolean = true
    private var currentTask: ContinueOnPayload? = null
    private var visibility: QuickShareVisibility = QuickShareVisibility.PAIRED_DEVICES_ONLY
    private var transportMode: AndroidTransportMode = AndroidTransportMode.WIFI_LAN
    private var usbMigrations: Int = 0

    fun isContinueOnEnabled(): Boolean = synchronized(lock) { continueOnEnabled }

    fun setContinueOnEnabled(enabled: Boolean) {
        synchronized(lock) {
            continueOnEnabled = enabled
            if (!enabled) currentTask = null
        }
    }

    fun publishForegroundTask(
        packageName: String,
        appLabel: String,
        title: String,
        url: String?,
        observedUnixMs: Long,
    ): ContinueOnPayload? =
        synchronized(lock) {
            if (!continueOnEnabled) return@synchronized null
            if (!AppCatalogEngine.isValidPackageName(packageName)) return@synchronized null
            val safeUrl = url?.trim()?.takeIf { it.isNotEmpty() }
            if (safeUrl != null && !isSafeHttpUrl(safeUrl)) return@synchronized null
            val payload =
                ContinueOnPayload(
                    packageName = packageName.trim(),
                    appLabel = appLabel.trim().ifEmpty { packageName.trim() },
                    title = title.trim(),
                    url = safeUrl,
                    observedUnixMs = observedUnixMs,
                )
            currentTask = payload
            payload
        }

    fun currentTask(): ContinueOnPayload? = synchronized(lock) { currentTask }

    fun visibility(): QuickShareVisibility = synchronized(lock) { visibility }

    fun setVisibility(mode: QuickShareVisibility) {
        synchronized(lock) { visibility = mode }
    }

    fun transportMode(): AndroidTransportMode = synchronized(lock) { transportMode }

    fun usbMigrationCount(): Int = synchronized(lock) { usbMigrations }

    fun onUsbCableChanged(connected: Boolean): AndroidTransportMode =
        synchronized(lock) {
            val next = if (connected) AndroidTransportMode.USB3_BOOST else AndroidTransportMode.WIFI_LAN
            if (next != transportMode) {
                transportMode = next
                usbMigrations += 1
            }
            transportMode
        }

    fun clearOnRevoke() {
        synchronized(lock) {
            currentTask = null
            transportMode = AndroidTransportMode.WIFI_LAN
            usbMigrations = 0
        }
    }

    companion object {
        fun isSafeHttpUrl(raw: String): Boolean {
            if (raw.length > 2048 || raw.any { it.isISOControl() || it == ' ' }) return false
            val lower = raw.lowercase()
            return lower.startsWith("https://") || lower.startsWith("http://")
        }
    }
}
