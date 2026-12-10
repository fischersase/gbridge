package dev.gbridge.companion

import android.accessibilityservice.AccessibilityService
import android.app.KeyguardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.DisplayMetrics
import android.view.Surface
import android.view.WindowManager
import java.util.ArrayDeque
import java.util.concurrent.Executor

/**
 * Snapshot returned by [LanStreamPort.startOrSwitchApp] and [LanStreamPort.pollFrames].
 */
data class LanStreamPollSnapshot(
    val state: String,
    val latestSeq: Long,
    val width: Int,
    val height: Int,
    val targetPackage: String,
    val batchBytes: ByteArray,
)

/**
 * Pure-JVM interface allowing [LanBridgeDispatcher] to manage zero-click single-window H.264 app streaming.
 */
interface LanStreamPort {
    fun startOrSwitchApp(
        packageName: String,
        maxDimension: Int = 1280,
        bitrateBps: Int = 4_000_000,
    ): LanStreamPollSnapshot

    fun pollFrames(
        afterSeq: Long,
        waitMs: Long = 25L,
    ): LanStreamPollSnapshot

    fun notifyInputDispatched() = Unit

    fun pauseStream()

    fun stopStream()

    fun stopStream(keepUnlockedSession: Boolean) {
        if (!keepUnlockedSession) {
            stopStream()
        } else {
            stopStream()
        }
    }

    fun onPcHeartbeat(): Long = 0L

    fun lockPhoneNow(): Boolean = false

    fun onPhysicalPhoneTakeover() = Unit

    fun isStreaming(): Boolean

    fun isSessionReady(): Boolean = isStreaming()
}

/**
 * Bounded H.264 GOP packet ring producing the exact 19-byte batch header + 13-byte per-packet
 * framing consumed by `InlinePhoneScreen.tsx`.
 */
class H264GopPacketRing(
    initialWidth: Int = 1080,
    initialHeight: Int = 2400,
) {
    data class Packet(
        val seq: Long,
        val isConfig: Boolean,
        val isKeyframe: Boolean,
        val ptsUs: Long,
        val data: ByteArray,
    )

    private val lock = Object()
    private var width: Int = initialWidth
    private var height: Int = initialHeight
    private var latestSeq: Long = 0L
    private var latestConfig: Packet? = null
    private val gopPackets = ArrayDeque<Packet>(64)

    fun updateGeometry(
        newWidth: Int,
        newHeight: Int,
    ) {
        synchronized(lock) {
            if (newWidth > 0 && newHeight > 0 && (width != newWidth || height != newHeight)) {
                width = newWidth
                height = newHeight
                gopPackets.clear()
                lock.notifyAll()
            }
        }
    }

    fun reset() {
        synchronized(lock) {
            latestConfig = null
            gopPackets.clear()
            lock.notifyAll()
        }
    }

    fun clearFramesKeepConfig() {
        synchronized(lock) {
            gopPackets.clear()
            lock.notifyAll()
        }
    }

    fun pushPacket(
        isConfig: Boolean,
        isKeyframe: Boolean,
        ptsUs: Long,
        data: ByteArray,
    ) {
        if (data.isEmpty() || data.size > MAX_SINGLE_PACKET_BYTES) return
        synchronized(lock) {
            latestSeq += 1L
            val pkt =
                Packet(
                    seq = latestSeq,
                    isConfig = isConfig,
                    isKeyframe = isKeyframe,
                    ptsUs = ptsUs,
                    data = data.copyOf(),
                )
            if (isConfig) {
                latestConfig = pkt
            } else {
                if (isKeyframe) {
                    gopPackets.clear()
                }
                while (gopPackets.size >= MAX_GOP_PACKETS) {
                    gopPackets.pollFirst()
                }
                gopPackets.addLast(pkt)
            }
            lock.notifyAll()
        }
    }

    fun pullBatchBytes(
        afterSeq: Long,
        waitMs: Long = 25L,
        displayModeByte: Byte = 0,
    ): Pair<Long, ByteArray> {
        synchronized(lock) {
            if (waitMs > 0L && latestSeq <= afterSeq) {
                runCatching { lock.wait(waitMs.coerceIn(1L, 200L)) }
            }
            val selected = ArrayList<Packet>(gopPackets.size + 1)
            val cfg = latestConfig
            val needInitialGop = afterSeq == 0L
            if (cfg != null && (needInitialGop || cfg.seq > afterSeq)) {
                selected.add(cfg)
            }
            for (pkt in gopPackets) {
                if (needInitialGop || pkt.seq > afterSeq) {
                    selected.add(pkt)
                }
            }

            var totalBytes = 19
            for (p in selected) {
                totalBytes += 13 + p.data.size
            }
            val out = ByteArray(totalBytes)
            writeU64Be(out, 0, latestSeq)
            writeU32Be(out, 8, width)
            writeU32Be(out, 12, height)
            out[16] = displayModeByte
            writeU16Be(out, 17, selected.size)

            var cursor = 19
            for (p in selected) {
                var flags = 0
                if (p.isConfig) flags = flags or 0x01
                if (p.isKeyframe) flags = flags or 0x02
                out[cursor] = flags.toByte()
                writeU64Be(out, cursor + 1, p.ptsUs)
                writeU32Be(out, cursor + 9, p.data.size)
                System.arraycopy(p.data, 0, out, cursor + 13, p.data.size)
                cursor += 13 + p.data.size
            }
            return latestSeq to out
        }
    }

    fun currentDims(): Pair<Int, Int> = synchronized(lock) { width to height }

    fun currentSeq(): Long = synchronized(lock) { latestSeq }

    fun hasKeyframe(): Boolean = synchronized(lock) { gopPackets.any { it.isKeyframe } }

    companion object {
        private const val MAX_GOP_PACKETS = 90
        private const val MAX_SINGLE_PACKET_BYTES = 4 * 1024 * 1024

        private fun writeU16Be(
            buf: ByteArray,
            off: Int,
            v: Int,
        ) {
            buf[off] = ((v ushr 8) and 0xFF).toByte()
            buf[off + 1] = (v and 0xFF).toByte()
        }

        private fun writeU32Be(
            buf: ByteArray,
            off: Int,
            v: Int,
        ) {
            buf[off] = ((v ushr 24) and 0xFF).toByte()
            buf[off + 1] = ((v ushr 16) and 0xFF).toByte()
            buf[off + 2] = ((v ushr 8) and 0xFF).toByte()
            buf[off + 3] = (v and 0xFF).toByte()
        }

        private fun writeU64Be(
            buf: ByteArray,
            off: Int,
            v: Long,
        ) {
            buf[off] = ((v ushr 56) and 0xFF).toByte()
            buf[off + 1] = ((v ushr 48) and 0xFF).toByte()
            buf[off + 2] = ((v ushr 40) and 0xFF).toByte()
            buf[off + 3] = ((v ushr 32) and 0xFF).toByte()
            buf[off + 4] = ((v ushr 24) and 0xFF).toByte()
            buf[off + 5] = ((v ushr 16) and 0xFF).toByte()
            buf[off + 6] = ((v ushr 8) and 0xFF).toByte()
            buf[off + 7] = (v and 0xFF).toByte()
        }
    }
}

/**
 * Pure-JVM single-window selector & AOSP 333ms scheduler (`v5.0.0`):
 * - Selects ONLY the target application's `TYPE_APPLICATION` window(s) (or an active system
 *   permission/chooser sheet opened on top of it), strictly excluding `TYPE_ACCESSIBILITY_OVERLAY`
 *   (our `#000000` OLED Privacy Curtain) and launcher home screens.
 */
class SingleWindowCaptureStateMachine(
    private val minIntervalMs: Long = DEFAULT_CAPTURE_INTERVAL_MS,
) {
    var state: String = STATE_IDLE
        private set

    var lastCaptureAttemptElapsedMs: Long = 0L
        private set

    fun selectBestApplicationWindow(
        windows: List<InteractiveWindowDescriptor>,
        targetPackage: String,
        companionPackage: String = "dev.gbridge.companion",
        homePackages: Set<String> = CompanionControlAccessibilityService.DEFAULT_HOME_PACKAGES,
        allowNonLauncherForegroundFallback: Boolean = false,
    ): InteractiveWindowDescriptor? {
        val cleanTarget = targetPackage.trim()
        val appWindows =
            windows.filter { w ->
                w.windowType == CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION &&
                    w.windowType != CompanionControlAccessibilityService.WINDOW_TYPE_ACCESSIBILITY_OVERLAY &&
                    w.width > 16 &&
                    w.height > 16 &&
                    w.packageName != companionPackage
            }
        if (appWindows.isEmpty()) return null

        if (cleanTarget.isNotEmpty()) {
            val matching = appWindows.filter { it.packageName == cleanTarget }
            if (matching.isNotEmpty()) {
                return pickPrimaryMainWindow(matching)
            }
            // Allow system permission / Play Games / account chooser dialogs spawned directly on top of the target app
            val systemDialogPackages =
                setOf(
                    "com.google.android.gms",
                    "com.google.android.play.games",
                    "com.google.android.permissioncontroller",
                    "com.android.permissioncontroller",
                    "com.google.android.intentresolver",
                    "com.android.intentresolver",
                    "com.google.android.documentsui",
                    "com.android.documentsui",
                    "android",
                )
            val topSystemDialog =
                appWindows
                    .filter { it.packageName in systemDialogPackages }
                    .maxByOrNull { it.layer }
            if (topSystemDialog != null) {
                return topSystemDialog
            }
            // Games (Unity/Unreal/OpenGL/Vulkan with null Accessibility root), WebAPKs/TWAs (opening Chrome/CustomTabs),
            // or trampoline launcher activities: once the 250ms launch transition has passed, pick the topmost
            // non-home-launcher TYPE_APPLICATION window instead of waiting forever!
            if (allowNonLauncherForegroundFallback) {
                val excluded = homePackages + setOf(companionPackage, "com.android.systemui")
                val foregroundCandidates =
                    appWindows.filter { w ->
                        val pkg = w.packageName
                        pkg == null || pkg !in excluded
                    }
                if (foregroundCandidates.isNotEmpty()) {
                    val maxArea = foregroundCandidates.maxOf { it.area }.coerceAtLeast(1L)
                    val substantial =
                        foregroundCandidates.filter {
                            it.width >= MIN_SUBSTANTIAL_WINDOW_PX &&
                                it.height >= MIN_SUBSTANTIAL_WINDOW_PX &&
                                it.area * 100L >= maxArea * 20L
                        }
                    val pool = substantial.ifEmpty { foregroundCandidates }
                    return pool.maxWithOrNull(
                        compareBy<InteractiveWindowDescriptor> { it.isFocused }
                            .thenBy { it.layer }
                            .thenBy { it.area },
                    )
                }
            }
        }
        return null
    }

    /**
     * Picks the primary application surface while ensuring tiny higher-layer sub-windows
     * (such as Android text-selection teardrop handles, magnifier loupes, or floating
     * `"Copy | Share"` ActionMode popups) NEVER replace the main app window with a black frame.
     */
    private fun pickPrimaryMainWindow(candidates: List<InteractiveWindowDescriptor>): InteractiveWindowDescriptor? {
        if (candidates.isEmpty()) return null
        val maxArea = candidates.maxOf { it.area }.coerceAtLeast(1L)
        val substantial =
            candidates.filter {
                it.width >= MIN_SUBSTANTIAL_WINDOW_PX &&
                    it.height >= MIN_SUBSTANTIAL_WINDOW_PX &&
                    it.area * 100L >= maxArea * 20L
            }
        val pool = substantial.ifEmpty { candidates }
        return pool.maxWithOrNull(
            compareBy<InteractiveWindowDescriptor> { it.layer }.thenBy { it.area },
        )
    }

    /**
     * Returns `true` when the target app currently has floating sub-windows or system dialogs
     * layered above its main window (e.g., text-selection handles, `"Copy | Select All"` popup
     * toolbars, dropdown menus, or permission sheets). In this state, single-window capture
     * (`takeScreenshotOfWindow`) cannot composite multiple window layers at once, so the streamer
     * switches to transparent-dimmed display capture to composite app + handles + toolbar cleanly.
     */
    fun hasOverlaySubWindows(
        windows: List<InteractiveWindowDescriptor>,
        targetPackage: String,
        companionPackage: String = "dev.gbridge.companion",
    ): Boolean {
        val cleanTarget = targetPackage.trim()
        if (cleanTarget.isEmpty()) return false
        val appWindows =
            windows.filter { w ->
                w.windowType == CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION &&
                    w.windowType != CompanionControlAccessibilityService.WINDOW_TYPE_ACCESSIBILITY_OVERLAY &&
                    w.width > 16 &&
                    w.height > 16 &&
                    w.packageName != companionPackage
            }
        val matching = appWindows.filter { it.packageName == cleanTarget }
        if (matching.size > 1) {
            return true
        }
        val mainWin = pickPrimaryMainWindow(matching) ?: return false
        return appWindows.any { w ->
            w.windowId != mainWin.windowId && w.layer > mainWin.layer
        }
    }

    fun computeDelayUntilNextCaptureMs(nowElapsedMs: Long): Long {
        if (lastCaptureAttemptElapsedMs <= 0L) return 0L
        val elapsed = (nowElapsedMs - lastCaptureAttemptElapsedMs).coerceAtLeast(0L)
        return if (elapsed >= minIntervalMs) 0L else (minIntervalMs - elapsed)
    }

    fun evaluatePreCaptureReadiness(
        capturePortReady: Boolean,
        deviceLocked: Boolean,
    ): String {
        state =
            when {
                !capturePortReady -> STATE_ACCESSIBILITY_REQUIRED
                deviceLocked -> STATE_PHONE_LOCKED
                state == STATE_SECURE_WINDOW -> STATE_SECURE_WINDOW
                else -> STATE_STREAMING
            }
        return state
    }

    fun markCaptureDispatched(nowElapsedMs: Long) {
        lastCaptureAttemptElapsedMs = nowElapsedMs
    }

    fun onCaptureSucceeded(): String {
        state = STATE_STREAMING
        return state
    }

    fun onCaptureFailed(
        errorCode: Int,
        nowElapsedMs: Long,
    ): Pair<String, Long> =
        when (errorCode) {
            AccessibilityService.ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT -> {
                lastCaptureAttemptElapsedMs = nowElapsedMs
                val keepState = if (state == STATE_IDLE) STATE_STREAMING else state
                state = keepState
                keepState to minIntervalMs
            }
            AccessibilityService.ERROR_TAKE_SCREENSHOT_SECURE_WINDOW -> {
                state = STATE_SECURE_WINDOW
                STATE_SECURE_WINDOW to STANDBY_RETRY_INTERVAL_MS
            }
            DisclosureGatedWindowCapturePort.ERROR_DISCLOSURE_NOT_ACCEPTED,
            DisclosureGatedWindowCapturePort.ERROR_SERVICE_NOT_CONNECTED,
            -> {
                state = STATE_ACCESSIBILITY_REQUIRED
                STATE_ACCESSIBILITY_REQUIRED to STANDBY_RETRY_INTERVAL_MS
            }
            else -> {
                val keepState = if (state == STATE_IDLE) STATE_STREAMING else state
                keepState to WINDOW_TRANSITION_RETRY_MS
            }
        }

    fun markStopped() {
        state = STATE_IDLE
        lastCaptureAttemptElapsedMs = 0L
    }

    fun markPhoneTakeover() {
        state = STATE_PHONE_TAKEOVER
        lastCaptureAttemptElapsedMs = 0L
    }

    companion object {
        const val STATE_IDLE: String = "idle"
        const val STATE_STREAMING: String = "streaming"
        const val STATE_PHONE_LOCKED: String = "phone_locked"
        const val STATE_SECURE_WINDOW: String = "secure_window"
        const val STATE_ACCESSIBILITY_REQUIRED: String = "accessibility_required"
        const val STATE_PHONE_TAKEOVER: String = "phone_takeover"

        const val DEFAULT_CAPTURE_INTERVAL_MS: Long = 334L
        const val MIN_SUBSTANTIAL_WINDOW_PX: Int = 220
        const val WINDOW_TRANSITION_RETRY_MS: Long = 160L
        const val STANDBY_RETRY_INTERVAL_MS: Long = 520L
    }
}

/**
 * Pure-JVM Smart Auto-Lock state machine (`v5.1.0`):
 * Keeps the phone seamlessly unlocked across PC app switches once unlocked, while guaranteeing the
 * phone NEVER stays unlocked indefinitely:
 * 1. Auto-locks after [idleLockTimeoutMs] (default 15 minutes) without PC app interaction.
 * 2. Auto-locks after [heartbeatLossTimeoutMs] (default 25 seconds) if the paired Windows PC is
 *    locked, suspended, closed, or unreachable while in standby.
 * 3. Immediately yields and deactivates on physical phone touch, power button, or explicit PC lock.
 */
class UnlockedPcSessionPolicy(
    private val idleLockTimeoutMs: Long = DEFAULT_IDLE_LOCK_TIMEOUT_MS,
    private val heartbeatLossTimeoutMs: Long = DEFAULT_HEARTBEAT_LOSS_TIMEOUT_MS,
) {
    var active: Boolean = false
        private set

    var lastUserActivityElapsedMs: Long = 0L
        private set

    var lastPcHeartbeatElapsedMs: Long = 0L
        private set

    fun activate(nowElapsedMs: Long) {
        active = true
        lastUserActivityElapsedMs = nowElapsedMs
        lastPcHeartbeatElapsedMs = nowElapsedMs
    }

    fun recordUserActivity(nowElapsedMs: Long) {
        if (!active) return
        lastUserActivityElapsedMs = nowElapsedMs
        lastPcHeartbeatElapsedMs = nowElapsedMs
    }

    fun recordPcHeartbeat(nowElapsedMs: Long) {
        if (!active) return
        lastPcHeartbeatElapsedMs = nowElapsedMs
    }

    fun deactivate() {
        active = false
        lastUserActivityElapsedMs = 0L
        lastPcHeartbeatElapsedMs = 0L
    }

    fun shouldAutoLock(
        nowElapsedMs: Long,
        streamActive: Boolean,
    ): Boolean {
        if (!active) return false
        val idleElapsed = (nowElapsedMs - lastUserActivityElapsedMs).coerceAtLeast(0L)
        if (idleElapsed >= idleLockTimeoutMs) {
            return true
        }
        val hbElapsed = (nowElapsedMs - lastPcHeartbeatElapsedMs).coerceAtLeast(0L)
        if (!streamActive && hbElapsed >= heartbeatLossTimeoutMs) {
            return true
        }
        return false
    }

    fun remainingIdleSeconds(nowElapsedMs: Long): Long {
        if (!active) return 0L
        val remMs = (idleLockTimeoutMs - (nowElapsedMs - lastUserActivityElapsedMs)).coerceAtLeast(0L)
        return (remMs + 999L) / 1_000L
    }

    companion object {
        const val DEFAULT_IDLE_LOCK_TIMEOUT_MS: Long = 15L * 60_000L
        const val DEFAULT_HEARTBEAT_LOSS_TIMEOUT_MS: Long = 25_000L
    }
}

/**
 * Zero-Click Single-Window Streamer (`v5.0.0`):
 * - **0** clicks on the phone when launching or switching apps on Windows!
 * - **0** `MediaProjection` prompts and **0** green screen-sharing status-bar chips!
 * - Captures ONLY the target app's window via `takeScreenshotOfWindow` underneath a `#000000`
 *   OLED Privacy Curtain, and shuts down to **0.0 Hz (0%)** immediately when closed/minimized.
 */
class SingleWindowZeroClickStreamer(
    private val appContext: Context,
    private val capturePortProvider: () -> CompanionWindowCapturePort,
) : LanStreamPort {
    private val ring = H264GopPacketRing()
    private val stateLock = Any()
    private val machine = SingleWindowCaptureStateMachine()
    private val unlockedPolicy = UnlockedPcSessionPolicy()
    private val scalePaint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val watchdogHandler = Handler(android.os.Looper.getMainLooper())

    @Volatile
    private var workerThread: HandlerThread? = null

    @Volatile
    private var workerHandler: Handler? = null

    @Volatile
    private var workerExecutor: Executor? = null

    @Volatile
    private var encoder: MediaCodec? = null

    @Volatile
    private var inputSurface: Surface? = null

    @Volatile
    private var baseCanvasBitmap: Bitmap? = null

    @Volatile
    private var currentEncWidth: Int = 0

    @Volatile
    private var currentEncHeight: Int = 0

    @Volatile
    private var targetPackage: String = ""

    @Volatile
    private var pendingLaunchOnUnlock: Boolean = false

    @Volatile
    private var requestedMaxDim: Int = 1280

    @Volatile
    private var requestedBitrate: Int = 4_000_000

    @Volatile
    private var captureInFlight: Boolean = false

    @Volatile
    private var loopActive: Boolean = false

    @Volatile
    private var forceNextFrameSync: Boolean = true

    @Volatile
    private var turboSurfaceAttached: Boolean = false

    @Volatile
    private var currentEncoderFps: Int = 15

    @Volatile
    private var launchStartedElapsedMs: Long = 0L

    @Volatile
    private var consecutiveWindowCaptureFailures: Int = 0

    private val captureTickRunnable =
        Runnable {
            runCaptureTick()
        }

    private val standbyWatchdogRunnable =
        object : Runnable {
            override fun run() {
                val shouldLock: Boolean
                val keepPolling: Boolean
                synchronized(stateLock) {
                    if (!unlockedPolicy.active || loopActive) {
                        return
                    }
                    if (isDeviceCurrentlyLocked()) {
                        unlockedPolicy.deactivate()
                        capturePortProvider().setPrivacyCurtainVisible(false)
                        return
                    }
                    val now = SystemClock.elapsedRealtime()
                    shouldLock = unlockedPolicy.shouldAutoLock(now, streamActive = false)
                    keepPolling = !shouldLock
                }
                if (shouldLock) {
                    lockPhoneNow()
                } else if (keepPolling) {
                    watchdogHandler.postDelayed(this, STANDBY_WATCHDOG_INTERVAL_MS)
                }
            }
        }

    override fun isStreaming(): Boolean = loopActive && machine.state == SingleWindowCaptureStateMachine.STATE_STREAMING

    override fun isSessionReady(): Boolean = capturePortProvider().isCaptureReady()

    override fun startOrSwitchApp(
        packageName: String,
        maxDimension: Int,
        bitrateBps: Int,
    ): LanStreamPollSnapshot {
        val cleanPkg = packageName.trim()
        synchronized(stateLock) {
            val switchingPkg = targetPackage != cleanPkg
            targetPackage = cleanPkg
            requestedMaxDim = maxDimension.coerceIn(640, 1920)
            requestedBitrate = bitrateBps.coerceIn(1_000_000, 12_000_000)
            ensureWorkerAndEncoderLocked()
            if (switchingPkg) {
                baseCanvasBitmap?.eraseColor(Color.BLACK)
            }
            ring.clearFramesKeepConfig()
            forceNextFrameSync = true
            launchStartedElapsedMs = SystemClock.elapsedRealtime()
            consecutiveWindowCaptureFailures = 0

            val port = capturePortProvider()
            val locked = isDeviceCurrentlyLocked()
            val turboReady = HighHzTurboProjectionController.isTurboReady()
            val desiredFps = if (turboReady) 60 else 15
            val (rawW, rawH) = readDefaultDisplayRawSize()
            val (encW, encH) = computeAlignedTargetDims(rawW, rawH, requestedMaxDim)
            if (encoder == null ||
                inputSurface == null ||
                encW != currentEncWidth ||
                encH != currentEncHeight ||
                desiredFps != currentEncoderFps
            ) {
                reconfigureEncoderLocked(encW, encH, desiredFps)
            }

            // Never treat 60Hz MediaProjection (`turboReady`) as a substitute for `port.isCaptureReady()`:
            // if CompanionControlAccessibilityService is unbound (e.g. after a sideload APK update on
            // Android 15/16), streaming video without Accessibility leaves the user staring at a dead,
            // unclickable screen (`input_ready == false`)! Report `accessibility_required` honestly.
            val preState =
                machine.evaluatePreCaptureReadiness(
                    capturePortReady = port.isCaptureReady(),
                    deviceLocked = locked,
                )

            if (cleanPkg.isNotEmpty()) {
                if (port.isCaptureReady() && !locked) {
                    pendingLaunchOnUnlock = false
                    unlockedPolicy.activate(SystemClock.elapsedRealtime())
                    watchdogHandler.removeCallbacks(standbyWatchdogRunnable)
                    val surface = inputSurface
                    if (turboReady && surface != null &&
                        HighHzTurboProjectionController.attachEncoderSurface(encW, encH, readDefaultDisplayDpi(), surface)
                    ) {
                        turboSurfaceAttached = true
                        machine.onCaptureSucceeded()
                        port.setPrivacyCurtainMode(true, transparentDimOnly = true)
                    } else {
                        turboSurfaceAttached = false
                        HighHzTurboProjectionController.detachEncoderSurface()
                        port.setPrivacyCurtainMode(true, transparentDimOnly = false)
                    }
                    port.wakeAndLaunchApp(cleanPkg)
                    LanAudioCaptureController.startForTargetApp(appContext, cleanPkg)
                } else {
                    turboSurfaceAttached = false
                    HighHzTurboProjectionController.detachEncoderSurface()
                    pendingLaunchOnUnlock = true
                    port.setPrivacyCurtainMode(false, transparentDimOnly = false)
                    if (port.isCaptureReady() && preState == SingleWindowCaptureStateMachine.STATE_PHONE_LOCKED) {
                        port.wakeAndLaunchApp("")
                    }
                }
            } else {
                turboSurfaceAttached = false
                HighHzTurboProjectionController.detachEncoderSurface()
                pendingLaunchOnUnlock = false
                port.setPrivacyCurtainMode(false, transparentDimOnly = false)
            }

            loopActive = true
            if (!turboSurfaceAttached) {
                scheduleNextTickLocked(delayMs = 35L)
            } else {
                requestImmediateSyncFrame()
                scheduleNextTickLocked(delayMs = 200L)
            }
            return snapshotNow(afterSeq = 0L, waitMs = 0L)
        }
    }

    override fun pollFrames(
        afterSeq: Long,
        waitMs: Long,
    ): LanStreamPollSnapshot = snapshotNow(afterSeq, waitMs)

    override fun notifyInputDispatched() {
        synchronized(stateLock) {
            val now = SystemClock.elapsedRealtime()
            unlockedPolicy.recordUserActivity(now)
            if (!loopActive) return
            if (turboSurfaceAttached) {
                requestImmediateSyncFrame()
                return
            }
            val delay = machine.computeDelayUntilNextCaptureMs(now)
            scheduleNextTickLocked(delayMs = delay.coerceAtLeast(8L))
        }
    }

    /**
     * Immediately stops all window capture (0.0 Hz). When [keepUnlockedSession] is true and the
     * user's unlocked PC session is still active, keeps the touchable `#000000` OLED standby curtain
     * active (0% capture) so the next app on PC opens without re-unlocking, guarded by the 15-min
     * inactivity + 25s PC-heartbeat-loss auto-lock watchdog.
     */
    override fun pauseStream() {
        stopStream(keepUnlockedSession = true)
    }

    override fun stopStream() {
        stopStream(keepUnlockedSession = false)
    }

    override fun stopStream(keepUnlockedSession: Boolean) {
        LanAudioCaptureController.stopCapture(appContext)
        HighHzTurboProjectionController.detachEncoderSurface()
        val port = capturePortProvider()
        val keepStandbyCurtain: Boolean
        synchronized(stateLock) {
            turboSurfaceAttached = false
            loopActive = false
            pendingLaunchOnUnlock = false
            targetPackage = ""
            teardownAllLocked()
            machine.markStopped()
            val now = SystemClock.elapsedRealtime()
            keepStandbyCurtain =
                keepUnlockedSession &&
                unlockedPolicy.active &&
                port.isCaptureReady() &&
                !isDeviceCurrentlyLocked() &&
                !unlockedPolicy.shouldAutoLock(now, streamActive = false)
            if (keepStandbyCurtain) {
                unlockedPolicy.recordPcHeartbeat(now)
            } else {
                unlockedPolicy.deactivate()
            }
        }
        watchdogHandler.removeCallbacks(standbyWatchdogRunnable)
        if (keepStandbyCurtain) {
            port.setPrivacyCurtainMode(true, transparentDimOnly = false)
            watchdogHandler.postDelayed(standbyWatchdogRunnable, STANDBY_WATCHDOG_INTERVAL_MS)
        } else {
            port.setPrivacyCurtainMode(false, transparentDimOnly = false)
        }
    }

    override fun onPhysicalPhoneTakeover() {
        LanAudioCaptureController.stopCapture(appContext)
        HighHzTurboProjectionController.detachEncoderSurface()
        val port = capturePortProvider()
        port.setPrivacyCurtainMode(false, transparentDimOnly = false)
        watchdogHandler.removeCallbacks(standbyWatchdogRunnable)
        synchronized(stateLock) {
            turboSurfaceAttached = false
            unlockedPolicy.deactivate()
            if (!loopActive && machine.state == SingleWindowCaptureStateMachine.STATE_IDLE) {
                return
            }
            loopActive = false
            pendingLaunchOnUnlock = false
            targetPackage = ""
            teardownAllLocked()
            machine.markPhoneTakeover()
        }
    }

    override fun onPcHeartbeat(): Long {
        val shouldAutoLock: Boolean
        val remaining: Long
        synchronized(stateLock) {
            val now = SystemClock.elapsedRealtime()
            if (!unlockedPolicy.active || isDeviceCurrentlyLocked()) {
                unlockedPolicy.deactivate()
                return 0L
            }
            unlockedPolicy.recordPcHeartbeat(now)
            shouldAutoLock = unlockedPolicy.shouldAutoLock(now, streamActive = loopActive)
            remaining = unlockedPolicy.remainingIdleSeconds(now)
        }
        if (shouldAutoLock) {
            lockPhoneNow()
            return 0L
        }
        return remaining
    }

    override fun lockPhoneNow(): Boolean {
        LanAudioCaptureController.stopCapture(appContext)
        HighHzTurboProjectionController.detachEncoderSurface()
        val port = capturePortProvider()
        watchdogHandler.removeCallbacks(standbyWatchdogRunnable)
        synchronized(stateLock) {
            turboSurfaceAttached = false
            loopActive = false
            pendingLaunchOnUnlock = false
            targetPackage = ""
            unlockedPolicy.deactivate()
            teardownAllLocked()
            machine.markStopped()
        }
        return port.lockScreenNow()
    }

    private fun runCaptureTick() {
        val port: CompanionWindowCapturePort
        val exec: Executor
        val activeTargetPkg: String
        val sinceLaunchMs: Long
        val useDisplayFallbackForSurfaceView: Boolean
        synchronized(stateLock) {
            if (!loopActive) return
            port = capturePortProvider()
            val now = SystemClock.elapsedRealtime()
            sinceLaunchMs = (now - launchStartedElapsedMs).coerceAtLeast(0L)
            if (turboSurfaceAttached) {
                if (!HighHzTurboProjectionController.isTurboReady()) {
                    turboSurfaceAttached = false
                    port.setPrivacyCurtainMode(true, transparentDimOnly = false)
                } else {
                    val (rawW, rawH) = readDefaultDisplayRawSize()
                    val (encW, encH) = computeAlignedTargetDims(rawW, rawH, requestedMaxDim)
                    if (encW != currentEncWidth || encH != currentEncHeight) {
                        // Target app rotated Portrait <-> Landscape (e.g. fullscreen game): resize 60Hz encoder & VirtualDisplay!
                        if (reconfigureEncoderLocked(encW, encH, 60)) {
                            val newSurf = inputSurface
                            if (newSurf != null &&
                                HighHzTurboProjectionController.attachEncoderSurface(encW, encH, readDefaultDisplayDpi(), newSurf)
                            ) {
                                turboSurfaceAttached = true
                            } else {
                                turboSurfaceAttached = false
                                port.setPrivacyCurtainMode(true, transparentDimOnly = false)
                            }
                        }
                    } else if (!ring.hasKeyframe() && sinceLaunchMs in 220L..1_350L) {
                        // Static screen immediately after launch: nudge SurfaceFlinger to emit an instant keyframe!
                        HighHzTurboProjectionController.nudgeVirtualDisplay()
                        requestImmediateSyncFrame()
                    } else if (!ring.hasKeyframe() && sinceLaunchMs > 1_350L && port.isCaptureReady()) {
                        // Safety net: if MediaProjection token stalled on Android 15/16, fall back to Accessibility capture
                        HighHzTurboProjectionController.detachEncoderSurface()
                        turboSurfaceAttached = false
                        port.setPrivacyCurtainMode(true, transparentDimOnly = false)
                    }
                    if (turboSurfaceAttached) {
                        scheduleNextTickLocked(220L)
                        return
                    }
                }
            }
            if (captureInFlight) {
                scheduleNextTickLocked(80L)
                return
            }
            val locked = isDeviceCurrentlyLocked()
            val preState =
                machine.evaluatePreCaptureReadiness(
                    capturePortReady = port.isCaptureReady(),
                    deviceLocked = locked,
                )
            if (preState == SingleWindowCaptureStateMachine.STATE_ACCESSIBILITY_REQUIRED ||
                preState == SingleWindowCaptureStateMachine.STATE_PHONE_LOCKED
            ) {
                port.setPrivacyCurtainVisible(false)
                scheduleNextTickLocked(SingleWindowCaptureStateMachine.STANDBY_RETRY_INTERVAL_MS)
                return
            }

            if (pendingLaunchOnUnlock && targetPackage.isNotEmpty()) {
                pendingLaunchOnUnlock = false
                launchStartedElapsedMs = now
                consecutiveWindowCaptureFailures = 0
                unlockedPolicy.activate(now)
                watchdogHandler.removeCallbacks(standbyWatchdogRunnable)
                val turboReady = HighHzTurboProjectionController.isTurboReady()
                val surface = inputSurface
                if (turboReady && surface != null) {
                    val (rawW, rawH) = readDefaultDisplayRawSize()
                    val (encW, encH) = computeAlignedTargetDims(rawW, rawH, requestedMaxDim)
                    if (currentEncoderFps != 60 || encW != currentEncWidth || encH != currentEncHeight) {
                        reconfigureEncoderLocked(encW, encH, 60)
                    }
                    val activeSurf = inputSurface
                    if (activeSurf != null &&
                        HighHzTurboProjectionController.attachEncoderSurface(encW, encH, readDefaultDisplayDpi(), activeSurf)
                    ) {
                        turboSurfaceAttached = true
                        machine.onCaptureSucceeded()
                        port.setPrivacyCurtainMode(true, transparentDimOnly = true)
                        port.wakeAndLaunchApp(targetPackage)
                        scheduleNextTickLocked(200L)
                        return
                    }
                }
                port.setPrivacyCurtainMode(true, transparentDimOnly = false)
                port.wakeAndLaunchApp(targetPackage)
                scheduleNextTickLocked(120L)
                return
            }

            val waitMore = machine.computeDelayUntilNextCaptureMs(now)
            if (waitMore > 0L) {
                scheduleNextTickLocked(waitMore)
                return
            }

            if (workerExecutor == null) {
                ensureWorkerAndEncoderLocked()
            }
            exec = workerExecutor ?: return
            activeTargetPkg = targetPackage
            useDisplayFallbackForSurfaceView = consecutiveWindowCaptureFailures >= 2
        }

        val (dispW, dispH) = readDefaultDisplayRawSize()
        if (port.supportsSingleWindowCapture() && activeTargetPkg.isNotEmpty() && !useDisplayFallbackForSurfaceView) {
            val interactiveWindows = port.listInteractiveWindows()
            val selectedWin =
                machine.selectBestApplicationWindow(
                    windows = interactiveWindows,
                    targetPackage = activeTargetPkg,
                    companionPackage = appContext.packageName,
                    homePackages = port.homeLauncherPackages(),
                    allowNonLauncherForegroundFallback = sinceLaunchMs >= 260L,
                )
            if (selectedWin == null) {
                if (sinceLaunchMs >= 900L) {
                    // Pure SurfaceView/Vulkan app without an interactive Accessibility window entry:
                    // switch curtain to transparent dim-only and capture DEFAULT_DISPLAY so it never hangs!
                    port.setPrivacyCurtainMode(true, transparentDimOnly = true)
                    if (!port.isTransparentCaptureSafe()) {
                        synchronized(stateLock) {
                            if (loopActive) scheduleNextTickLocked(24L)
                        }
                        return
                    }
                    dispatchFallbackDisplayCapture(port, exec, activeTargetPkg, dispW, dispH)
                    return
                }
                // Target app window is still launching; wait briefly without capturing the home screen!
                synchronized(stateLock) {
                    if (loopActive) {
                        scheduleNextTickLocked(SingleWindowCaptureStateMachine.WINDOW_TRANSITION_RETRY_MS)
                    }
                }
                return
            }

            // Whenever floating sub-windows are open over the target app (e.g., text-selection
            // teardrop handles, magnifier, floating "Copy | Share" ActionMode toolbar, or dropdowns),
            // composite all layers cleanly via transparent-dimmed DEFAULT_DISPLAY capture so the
            // screen never blanks out during text selection!
            if (machine.hasOverlaySubWindows(interactiveWindows, activeTargetPkg, appContext.packageName)) {
                port.setPrivacyCurtainMode(true, transparentDimOnly = true)
                if (!port.isTransparentCaptureSafe()) {
                    synchronized(stateLock) {
                        if (loopActive) scheduleNextTickLocked(24L)
                    }
                    return
                }
                dispatchFallbackDisplayCapture(port, exec, activeTargetPkg, dispW, dispH)
                return
            }

            port.setPrivacyCurtainMode(true, transparentDimOnly = false)
            synchronized(stateLock) {
                if (!loopActive) return
                captureInFlight = true
                machine.markCaptureDispatched(SystemClock.elapsedRealtime())
            }

            port.captureWindowById(
                windowId = selectedWin.windowId,
                executor = exec,
                onSuccess = { screenshot ->
                    synchronized(stateLock) { consecutiveWindowCaptureFailures = 0 }
                    handleCapturedWindowScreenshot(screenshot, selectedWin, dispW, dispH)
                },
                onError = { errorCode ->
                    handleCaptureError(errorCode, fromPerWindowCapture = true)
                },
            )
        } else {
            if (useDisplayFallbackForSurfaceView) {
                port.setPrivacyCurtainMode(true, transparentDimOnly = true)
            }
            dispatchFallbackDisplayCapture(port, exec, activeTargetPkg, dispW, dispH)
        }
    }

    private fun dispatchFallbackDisplayCapture(
        port: CompanionWindowCapturePort,
        exec: Executor,
        activeTargetPkg: String,
        dispW: Int,
        dispH: Int,
    ) {
        synchronized(stateLock) {
            if (!loopActive) return
            captureInFlight = true
            machine.markCaptureDispatched(SystemClock.elapsedRealtime())
        }
        port.captureFallbackDisplay(
            executor = exec,
            onSuccess = { screenshot ->
                val fullDesc =
                    InteractiveWindowDescriptor(
                        windowId = -1,
                        windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                        packageName = activeTargetPkg,
                        layer = 0,
                        left = 0,
                        top = 0,
                        right = dispW,
                        bottom = dispH,
                        isFocused = true,
                    )
                handleCapturedWindowScreenshot(screenshot, fullDesc, dispW, dispH)
            },
            onError = { errorCode ->
                handleCaptureError(errorCode, fromPerWindowCapture = false)
            },
        )
    }

    private fun handleCaptureError(
        errorCode: Int,
        fromPerWindowCapture: Boolean = false,
    ) {
        synchronized(stateLock) {
            captureInFlight = false
            if (!loopActive) return
            if (fromPerWindowCapture &&
                errorCode != AccessibilityService.ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT &&
                errorCode != AccessibilityService.ERROR_TAKE_SCREENSHOT_SECURE_WINDOW &&
                errorCode != DisclosureGatedWindowCapturePort.ERROR_DISCLOSURE_NOT_ACCEPTED &&
                errorCode != DisclosureGatedWindowCapturePort.ERROR_SERVICE_NOT_CONNECTED
            ) {
                consecutiveWindowCaptureFailures += 1
            }
            val (_, retryDelay) = machine.onCaptureFailed(errorCode, SystemClock.elapsedRealtime())
            scheduleNextTickLocked(retryDelay)
        }
    }

    private fun handleCapturedWindowScreenshot(
        screenshot: AccessibilityService.ScreenshotResult,
        winDesc: InteractiveWindowDescriptor,
        dispW: Int,
        dispH: Int,
    ) {
        val hwBuffer = screenshot.hardwareBuffer
        try {
            val bmp = Bitmap.wrapHardwareBuffer(hwBuffer, screenshot.colorSpace)
            if (bmp != null) {
                synchronized(stateLock) {
                    if (loopActive) {
                        val targetDims = computeAlignedTargetDims(dispW, dispH, requestedMaxDim)
                        if (encoder == null ||
                            inputSurface == null ||
                            targetDims.first != currentEncWidth ||
                            targetDims.second != currentEncHeight
                        ) {
                            reconfigureEncoderLocked(targetDims.first, targetDims.second)
                        }
                        val surface = inputSurface
                        if (surface != null) {
                            if (forceNextFrameSync) {
                                requestImmediateSyncFrame()
                                forceNextFrameSync = false
                            }
                            drawWindowBitmapToEncoderSurfaceLocked(
                                windowBitmap = bmp,
                                winDesc = winDesc,
                                dispW = dispW,
                                dispH = dispH,
                                surface = surface,
                                dstW = currentEncWidth,
                                dstH = currentEncHeight,
                            )
                            machine.onCaptureSucceeded()
                        }
                    }
                }
            }
        } finally {
            runCatching { hwBuffer.close() }
            synchronized(stateLock) {
                captureInFlight = false
                if (loopActive) {
                    val delay = machine.computeDelayUntilNextCaptureMs(SystemClock.elapsedRealtime())
                    scheduleNextTickLocked(delay.coerceAtLeast(16L))
                }
            }
        }
    }

    private fun drawWindowBitmapToEncoderSurfaceLocked(
        windowBitmap: Bitmap,
        winDesc: InteractiveWindowDescriptor,
        dispW: Int,
        dispH: Int,
        surface: Surface,
        dstW: Int,
        dstH: Int,
    ) {
        val scaleX = dstW.toFloat() / dispW.coerceAtLeast(1).toFloat()
        val scaleY = dstH.toFloat() / dispH.coerceAtLeast(1).toFloat()
        val dstRect =
            RectF(
                (winDesc.left * scaleX).coerceIn(0f, dstW.toFloat()),
                (winDesc.top * scaleY).coerceIn(0f, dstH.toFloat()),
                (winDesc.right * scaleX).coerceIn(0f, dstW.toFloat()),
                (winDesc.bottom * scaleY).coerceIn(0f, dstH.toFloat()),
            )
        val isFullWindow =
            winDesc.width >= (dispW * 85) / 100 && winDesc.height >= (dispH * 80) / 100
        val srcRect = Rect(0, 0, windowBitmap.width, windowBitmap.height)
        val fullDst = Rect(0, 0, dstW, dstH)

        // Fast zero-copy GPU path: draw HardwareBuffer Bitmap directly onto HardwareCanvas (0 CPU copies!)
        if (isFullWindow) {
            val drewZeroCopyHw =
                runCatching {
                    val hwCanvas = surface.lockHardwareCanvas()
                    try {
                        hwCanvas.drawColor(Color.BLACK)
                        hwCanvas.drawBitmap(windowBitmap, srcRect, dstRect, scalePaint)
                    } finally {
                        surface.unlockCanvasAndPost(hwCanvas)
                    }
                }.isSuccess
            if (drewZeroCopyHw) {
                return
            }
        }

        var composite = baseCanvasBitmap
        if (composite == null || composite.width != dstW || composite.height != dstH) {
            composite?.recycle()
            composite = Bitmap.createBitmap(dstW, dstH, Bitmap.Config.ARGB_8888)
            composite.eraseColor(Color.BLACK)
            baseCanvasBitmap = composite
        }

        val swCopy = windowBitmap.copy(Bitmap.Config.ARGB_8888, false)
        if (swCopy != null) {
            try {
                val backingCanvas = android.graphics.Canvas(composite)
                // Always clear the full backing frame to solid black so partial window resizes
                // (such as soft-keyboard / IME popups in WhatsApp) never leave stale white ghost bars!
                backingCanvas.drawColor(Color.BLACK)
                backingCanvas.drawBitmap(swCopy, srcRect, dstRect, scalePaint)
            } finally {
                swCopy.recycle()
            }
        }
        val drewHw =
            runCatching {
                val canvas = surface.lockHardwareCanvas()
                try {
                    canvas.drawBitmap(composite, null, fullDst, null)
                } finally {
                    surface.unlockCanvasAndPost(canvas)
                }
            }.isSuccess

        if (!drewHw) {
            runCatching {
                val canvas = surface.lockCanvas(null)
                try {
                    canvas.drawBitmap(composite, null, fullDst, null)
                } finally {
                    surface.unlockCanvasAndPost(canvas)
                }
            }
        }
    }

    private fun ensureWorkerAndEncoderLocked() {
        var handler = workerHandler
        if (workerThread == null || handler == null) {
            val thread = HandlerThread("gbridge-singlewin-avc").also { it.start() }
            handler = Handler(thread.looper)
            workerThread = thread
            workerHandler = handler
            workerExecutor = Executor { cmd -> handler.post(cmd) }
        }
        if (encoder == null || inputSurface == null) {
            val (rawW, rawH) = readDefaultDisplayRawSize()
            val (encW, encH) = computeAlignedTargetDims(rawW, rawH, requestedMaxDim)
            reconfigureEncoderLocked(encW, encH)
        }
    }

    private fun reconfigureEncoderLocked(
        encWidth: Int,
        encHeight: Int,
        frameRate: Int = 15,
    ): Boolean {
        val handler = workerHandler ?: return false
        HighHzTurboProjectionController.detachEncoderSurface()
        runCatching { encoder?.stop() }
        runCatching { encoder?.release() }
        encoder = null
        runCatching { inputSurface?.release() }
        inputSurface = null

        ring.reset()
        ring.updateGeometry(encWidth, encHeight)
        val safeFps = frameRate.coerceIn(15, 60)

        val pair =
            runCatching {
                val format =
                    MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, encWidth, encHeight).apply {
                        setInteger(
                            MediaFormat.KEY_COLOR_FORMAT,
                            MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface,
                        )
                        setInteger(
                            MediaFormat.KEY_BIT_RATE,
                            if (safeFps >= 60) maxOf(requestedBitrate, 6_000_000) else requestedBitrate,
                        )
                        setInteger(MediaFormat.KEY_FRAME_RATE, safeFps)
                        setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1)
                        setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0)
                        setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                        setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 33_333L)
                    }
                val codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                codec.setCallback(
                    object : MediaCodec.Callback() {
                        override fun onInputBufferAvailable(
                            mc: MediaCodec,
                            index: Int,
                        ) = Unit

                        override fun onOutputBufferAvailable(
                            mc: MediaCodec,
                            index: Int,
                            info: MediaCodec.BufferInfo,
                        ) {
                            handleEncodedBuffer(mc, index, info)
                        }

                        override fun onError(
                            mc: MediaCodec,
                            e: MediaCodec.CodecException,
                        ) = Unit

                        override fun onOutputFormatChanged(
                            mc: MediaCodec,
                            newFormat: MediaFormat,
                        ) {
                            extractFormatConfigPacket(newFormat)?.let { spsPps ->
                                ring.pushPacket(
                                    isConfig = true,
                                    isKeyframe = false,
                                    ptsUs = 0L,
                                    data = spsPps,
                                )
                            }
                        }
                    },
                    handler,
                )
                codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                val surface = codec.createInputSurface()
                codec.start()
                codec to surface
            }.getOrNull() ?: return false

        encoder = pair.first
        inputSurface = pair.second
        currentEncWidth = encWidth
        currentEncHeight = encHeight
        currentEncoderFps = safeFps
        requestImmediateSyncFrame()
        return true
    }

    private fun handleEncodedBuffer(
        codec: MediaCodec,
        index: Int,
        info: MediaCodec.BufferInfo,
    ) {
        try {
            if (info.size > 0) {
                val outBuf = codec.getOutputBuffer(index)
                if (outBuf != null) {
                    val copy = ByteArray(info.size)
                    outBuf.position(info.offset)
                    outBuf.limit(info.offset + info.size)
                    outBuf.get(copy)
                    val isCfg = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                    val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                    ring.pushPacket(
                        isConfig = isCfg,
                        isKeyframe = isKey,
                        ptsUs = info.presentationTimeUs.coerceAtLeast(0L),
                        data = copy,
                    )
                }
            }
        } finally {
            runCatching { codec.releaseOutputBuffer(index, false) }
        }
    }

    private fun extractFormatConfigPacket(format: MediaFormat): ByteArray? {
        val sps = format.getByteBuffer("csd-0") ?: return null
        val pps = format.getByteBuffer("csd-1")
        val spsBytes = ByteArray(sps.remaining()).also { sps.duplicate().get(it) }
        val ppsBytes =
            if (pps != null) {
                ByteArray(pps.remaining()).also { pps.duplicate().get(it) }
            } else {
                ByteArray(0)
            }
        val combined = ByteArray(spsBytes.size + ppsBytes.size)
        System.arraycopy(spsBytes, 0, combined, 0, spsBytes.size)
        if (ppsBytes.isNotEmpty()) {
            System.arraycopy(ppsBytes, 0, combined, spsBytes.size, ppsBytes.size)
        }
        return combined.takeIf { it.isNotEmpty() }
    }

    private fun requestImmediateSyncFrame() {
        runCatching {
            val b = Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) }
            encoder?.setParameters(b)
        }
    }

    private fun scheduleNextTickLocked(delayMs: Long) {
        val handler = workerHandler ?: return
        handler.removeCallbacks(captureTickRunnable)
        handler.postDelayed(captureTickRunnable, delayMs.coerceAtLeast(0L))
    }

    private fun teardownAllLocked() {
        workerHandler?.removeCallbacks(captureTickRunnable)
        captureInFlight = false
        runCatching { encoder?.stop() }
        runCatching { encoder?.release() }
        encoder = null
        runCatching { inputSurface?.release() }
        inputSurface = null
        baseCanvasBitmap?.recycle()
        baseCanvasBitmap = null
        runCatching { workerThread?.quitSafely() }
        workerThread = null
        workerHandler = null
        workerExecutor = null
        ring.reset()
    }

    private fun isDeviceCurrentlyLocked(): Boolean {
        val km = appContext.getSystemService(KeyguardManager::class.java)
        return km?.isDeviceLocked == true
    }

    private fun readDefaultDisplayRawSize(): Pair<Int, Int> {
        val wm = appContext.getSystemService(WindowManager::class.java)
        val maxBounds = runCatching { wm?.maximumWindowMetrics?.bounds }.getOrNull()
        if (maxBounds != null && maxBounds.width() > 0 && maxBounds.height() > 0) {
            return maxBounds.width() to maxBounds.height()
        }
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm?.defaultDisplay?.getRealMetrics(metrics)
        val w = metrics.widthPixels.takeIf { it > 0 } ?: 1080
        val h = metrics.heightPixels.takeIf { it > 0 } ?: 2400
        return w to h
    }

    private fun readDefaultDisplayDpi(): Int {
        val wm = appContext.getSystemService(WindowManager::class.java)
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm?.defaultDisplay?.getRealMetrics(metrics)
        return (metrics.densityDpi.takeIf { it > 0 } ?: 420).coerceIn(120, 640)
    }

    private fun snapshotNow(
        afterSeq: Long,
        waitMs: Long,
    ): LanStreamPollSnapshot {
        val st = machine.state
        val pkg = targetPackage
        val (seq, batch) = ring.pullBatchBytes(afterSeq = afterSeq, waitMs = waitMs, displayModeByte = 0)
        val (w, h) = ring.currentDims()
        return LanStreamPollSnapshot(
            state = st,
            latestSeq = seq,
            width = w,
            height = h,
            targetPackage = pkg,
            batchBytes = batch,
        )
    }

    companion object {
        private const val STANDBY_WATCHDOG_INTERVAL_MS: Long = 2_500L

        fun computeAlignedTargetDims(
            rawWidth: Int,
            rawHeight: Int,
            maxDimension: Int,
        ): Pair<Int, Int> {
            val safeW = rawWidth.coerceAtLeast(320)
            val safeH = rawHeight.coerceAtLeast(320)
            val longest = maxOf(safeW, safeH)
            val scale =
                if (longest > maxDimension) {
                    maxDimension.toDouble() / longest.toDouble()
                } else {
                    1.0
                }
            val scaledW = (((safeW * scale).toInt() + 4) / 8 * 8).coerceAtLeast(320)
            val scaledH = (((safeH * scale).toInt() + 4) / 8 * 8).coerceAtLeast(320)
            return scaledW to scaledH
        }
    }
}
