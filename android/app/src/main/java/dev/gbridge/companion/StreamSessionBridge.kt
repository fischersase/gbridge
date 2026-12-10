package dev.gbridge.companion

enum class AndroidStreamState {
    RUNNING,
    PAUSED_MINIMIZED,
    FLAG_SECURE_PROTECTED,
    HANDED_OFF_TO_PHONE,
    CLOSED,
}

data class ActiveVirtualDisplaySession(
    val sessionId: String,
    val packageName: String,
    val displayId: Int,
    val widthPx: Int,
    val heightPx: Int,
    val dpi: Int,
    val state: AndroidStreamState,
    val detail: String = "",
)

/**
 * Pure-JVM testable Cast My Apps lifecycle tracker handling multi-window virtual displays,
 * honest `FLAG_SECURE` detection, and clean handoff when an app is opened physically on the phone
 * (`FR-STREAM-002`, `FR-STREAM-003`, `FR-STREAM-007`).
 */
class StreamLifecycleTracker(
    private val maxConcurrentWindows: Int = MAX_CONCURRENT_WINDOWS,
) {
    private val lock = Any()
    private val sessions = linkedMapOf<String, ActiveVirtualDisplaySession>()

    fun registerSession(
        sessionId: String,
        packageName: String,
        displayId: Int,
        widthPx: Int,
        heightPx: Int,
        dpi: Int,
    ): ActiveVirtualDisplaySession? =
        synchronized(lock) {
            if (sessionId.isBlank() || !AppCatalogEngine.isValidPackageName(packageName)) {
                return@synchronized null
            }
            val activeCount =
                sessions.values.count {
                    it.state != AndroidStreamState.CLOSED &&
                        it.state != AndroidStreamState.HANDED_OFF_TO_PHONE
                }
            if (sessionId !in sessions && activeCount >= maxConcurrentWindows) {
                return@synchronized null
            }
            val session =
                ActiveVirtualDisplaySession(
                    sessionId = sessionId,
                    packageName = packageName,
                    displayId = displayId,
                    widthPx = widthPx,
                    heightPx = heightPx,
                    dpi = dpi,
                    state = AndroidStreamState.RUNNING,
                )
            sessions[sessionId] = session
            session
        }

    fun markFlagSecure(
        sessionId: String,
        protectedWindow: Boolean,
    ): ActiveVirtualDisplaySession? =
        synchronized(lock) {
            val current = sessions[sessionId] ?: return@synchronized null
            val updated =
                if (protectedWindow) {
                    current.copy(
                        state = AndroidStreamState.FLAG_SECURE_PROTECTED,
                        detail = FLAG_SECURE_NOTICE,
                    )
                } else {
                    current.copy(
                        state = AndroidStreamState.RUNNING,
                        detail = "",
                    )
                }
            sessions[sessionId] = updated
            updated
        }

    /**
     * When the user opens a currently streamed package physically on the phone display (`FR-STREAM-007`),
     * transition matching virtual display sessions to `HANDED_OFF_TO_PHONE` so desktop tears down cleanly.
     */
    fun onPhysicalPhoneForegroundApp(packageName: String): List<ActiveVirtualDisplaySession> =
        synchronized(lock) {
            val affected = mutableListOf<ActiveVirtualDisplaySession>()
            for ((id, sess) in sessions) {
                if (sess.packageName == packageName &&
                    sess.state != AndroidStreamState.CLOSED &&
                    sess.state != AndroidStreamState.HANDED_OFF_TO_PHONE
                ) {
                    val handedOff =
                        sess.copy(
                            state = AndroidStreamState.HANDED_OFF_TO_PHONE,
                            detail = "App opened on physical phone",
                        )
                    sessions[id] = handedOff
                    affected.add(handedOff)
                }
            }
            affected
        }

    fun closeSession(sessionId: String): Boolean = synchronized(lock) { sessions.remove(sessionId) != null }

    fun activeSessions(): List<ActiveVirtualDisplaySession> = synchronized(lock) { sessions.values.toList() }

    fun closeAllOnRevoke() {
        synchronized(lock) { sessions.clear() }
    }

    companion object {
        const val MAX_CONCURRENT_WINDOWS: Int = 6
        const val FLAG_SECURE_NOTICE: String = "Protected content — view on your phone"
    }
}
