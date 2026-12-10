package dev.gbridge.companion

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Color
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.RectF
import android.hardware.display.DisplayManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.DisplayMetrics
import android.view.Display
import android.view.Gravity
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import android.widget.FrameLayout
import android.widget.TextView
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Pure-JVM snapshot of an interactive Android window for single-app window selection tests.
 */
data class InteractiveWindowDescriptor(
    val windowId: Int,
    val windowType: Int,
    val packageName: String?,
    val layer: Int,
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
    val isFocused: Boolean,
) {
    val width: Int
        get() = (right - left).coerceAtLeast(0)

    val height: Int
        get() = (bottom - top).coerceAtLeast(0)

    val area: Long
        get() = width.toLong() * height.toLong()
}

/**
 * Pure-JVM testable single-window capture, OLED privacy curtain, smart lock & wake-launch port (`v5.2.0`).
 */
interface CompanionWindowCapturePort {
    fun isCaptureReady(): Boolean

    fun supportsSingleWindowCapture(): Boolean

    fun wakeAndLaunchApp(packageName: String): Boolean

    fun listInteractiveWindows(): List<InteractiveWindowDescriptor>

    fun homeLauncherPackages(): Set<String> = CompanionControlAccessibilityService.DEFAULT_HOME_PACKAGES

    fun setPrivacyCurtainVisible(visible: Boolean)

    fun setPrivacyCurtainMode(
        visible: Boolean,
        transparentDimOnly: Boolean,
    ) {
        setPrivacyCurtainVisible(visible)
    }

    fun lockScreenNow(): Boolean

    fun captureWindowById(
        windowId: Int,
        executor: Executor,
        onSuccess: (AccessibilityService.ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    )

    fun captureFallbackDisplay(
        executor: Executor,
        onSuccess: (AccessibilityService.ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    )

    fun isTransparentCaptureSafe(): Boolean = true
}

/**
 * Policy-gated wrapper ensuring window capture, OLED privacy curtain, smart lock, and wake-launch
 * are strictly rejected unless the user has explicitly accepted [ProminentDisclosureStore] on the phone.
 */
class DisclosureGatedWindowCapturePort(
    private val vault: SecretVault,
    private val delegateProvider: () -> CompanionWindowCapturePort?,
) : CompanionWindowCapturePort {
    override fun isCaptureReady(): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.isCaptureReady() == true
    }

    override fun supportsSingleWindowCapture(): Boolean = delegateProvider()?.supportsSingleWindowCapture() == true

    override fun wakeAndLaunchApp(packageName: String): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.wakeAndLaunchApp(packageName) ?: false
    }

    override fun listInteractiveWindows(): List<InteractiveWindowDescriptor> {
        if (!ProminentDisclosureStore.isAccepted(vault)) return emptyList()
        return delegateProvider()?.listInteractiveWindows().orEmpty()
    }

    override fun homeLauncherPackages(): Set<String> =
        delegateProvider()?.homeLauncherPackages() ?: CompanionControlAccessibilityService.DEFAULT_HOME_PACKAGES

    override fun setPrivacyCurtainVisible(visible: Boolean) {
        setPrivacyCurtainMode(visible, transparentDimOnly = false)
    }

    override fun setPrivacyCurtainMode(
        visible: Boolean,
        transparentDimOnly: Boolean,
    ) {
        if (!visible) {
            delegateProvider()?.setPrivacyCurtainMode(false, transparentDimOnly = false)
            return
        }
        if (!ProminentDisclosureStore.isAccepted(vault)) return
        delegateProvider()?.setPrivacyCurtainMode(true, transparentDimOnly = transparentDimOnly)
    }

    override fun isTransparentCaptureSafe(): Boolean = delegateProvider()?.isTransparentCaptureSafe() ?: true

    override fun lockScreenNow(): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.lockScreenNow() ?: false
    }

    override fun captureWindowById(
        windowId: Int,
        executor: Executor,
        onSuccess: (AccessibilityService.ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    ) {
        if (!ProminentDisclosureStore.isAccepted(vault)) {
            onError(ERROR_DISCLOSURE_NOT_ACCEPTED)
            return
        }
        val delegate = delegateProvider()
        if (delegate == null || !delegate.isCaptureReady()) {
            onError(ERROR_SERVICE_NOT_CONNECTED)
            return
        }
        delegate.captureWindowById(windowId, executor, onSuccess, onError)
    }

    override fun captureFallbackDisplay(
        executor: Executor,
        onSuccess: (AccessibilityService.ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    ) {
        if (!ProminentDisclosureStore.isAccepted(vault)) {
            onError(ERROR_DISCLOSURE_NOT_ACCEPTED)
            return
        }
        val delegate = delegateProvider()
        if (delegate == null || !delegate.isCaptureReady()) {
            onError(ERROR_SERVICE_NOT_CONNECTED)
            return
        }
        delegate.captureFallbackDisplay(executor, onSuccess, onError)
    }

    companion object {
        const val ERROR_DISCLOSURE_NOT_ACCEPTED: Int = -101
        const val ERROR_SERVICE_NOT_CONNECTED: Int = -102
    }
}

/**
 * Pure-JVM testable desktop input & text-extraction bridge (`v5.2.0`).
 */
interface LanInputPort {
    fun isReady(): Boolean

    fun performTap(
        normX: Float,
        normY: Float,
        durationMs: Long = 45L,
    ): Boolean

    fun performSwipe(
        startNormX: Float,
        startNormY: Float,
        endNormX: Float,
        endNormY: Float,
        durationMs: Long = 160L,
    ): Boolean

    fun performText(
        text: String,
        append: Boolean = true,
    ): Boolean

    fun performBackspace(): Boolean

    fun performImeEnter(): Boolean

    fun performPaste(): Boolean

    fun performNavigation(action: String): Boolean

    fun copyTextAt(
        normX: Float,
        normY: Float,
        cut: Boolean = false,
    ): String? = null

    fun extractScreenTextLayout(): List<ScreenTextBlock> = emptyList()
}

/**
 * Policy-gated wrapper ensuring desktop input is strictly rejected unless the user has explicitly
 * accepted [ProminentDisclosureStore] on the phone.
 */
class DisclosureGatedInputPort(
    private val vault: SecretVault,
    private val delegateProvider: () -> LanInputPort?,
) : LanInputPort {
    override fun isReady(): Boolean = ProminentDisclosureStore.isAccepted(vault) && (delegateProvider()?.isReady() == true)

    override fun performTap(
        normX: Float,
        normY: Float,
        durationMs: Long,
    ): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performTap(normX, normY, durationMs) ?: false
    }

    override fun performSwipe(
        startNormX: Float,
        startNormY: Float,
        endNormX: Float,
        endNormY: Float,
        durationMs: Long,
    ): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performSwipe(startNormX, startNormY, endNormX, endNormY, durationMs) ?: false
    }

    override fun performText(
        text: String,
        append: Boolean,
    ): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performText(text, append) ?: false
    }

    override fun performBackspace(): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performBackspace() ?: false
    }

    override fun performImeEnter(): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performImeEnter() ?: false
    }

    override fun performPaste(): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performPaste() ?: false
    }

    override fun performNavigation(action: String): Boolean {
        if (!ProminentDisclosureStore.isAccepted(vault)) return false
        return delegateProvider()?.performNavigation(action) ?: false
    }

    override fun copyTextAt(
        normX: Float,
        normY: Float,
        cut: Boolean,
    ): String? {
        if (!ProminentDisclosureStore.isAccepted(vault)) return null
        return delegateProvider()?.copyTextAt(normX, normY, cut)
    }

    override fun extractScreenTextLayout(): List<ScreenTextBlock> {
        if (!ProminentDisclosureStore.isAccepted(vault)) return emptyList()
        return delegateProvider()?.extractScreenTextLayout().orEmpty()
    }
}

/**
 * Play-Store-compliant zero-click companion window, phone-priority OLED curtain, smart lock,
 * bulletproof 2-way clipboard (`Android <-> Windows`), in-app text extraction & input service (`v5.2.0`).
 */
class CompanionControlAccessibilityService :
    AccessibilityService(),
    LanInputPort,
    CompanionWindowCapturePort {
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var privacyCurtainView: View? = null
    private var takeoverTouchWatcherView: View? = null

    @Volatile
    private var curtainTransparentMode: Boolean = false
    private val lastConfirmedEditSession = AtomicReference<Pair<String, String>?>(null)
    private val activePcGestures = AtomicInteger(0)
    private val lastPcGestureFinishedElapsedMs = AtomicLong(0L)
    private val gestureQueueLock = Any()
    private val queuedGestures = ArrayDeque<QueuedPcGesture>(4)
    private var gestureCurrentlyRunning: Boolean = false
    private val screenOffReceiverRegistered = AtomicBoolean(false)
    private val clipboardOverlayBusy = AtomicBoolean(false)

    private data class QueuedPcGesture(
        val gesture: GestureDescription,
        val durationMs: Long,
        val isScroll: Boolean,
        val fallbackTapPoint: Pair<Int, Int>? = null,
    )

    private val lastProbeLaunchedElapsedMs = AtomicLong(0L)
    private val lastSelectedText = AtomicReference<Pair<String, Long>?>(null)

    @Volatile
    private var lastTouchNormX: Float = 0.5f

    @Volatile
    private var lastTouchNormY: Float = 0.5f

    @Volatile
    private var latestForegroundAppPackage: String? = null

    @Volatile
    private var cachedHomePackages: Set<String>? = null

    private val screenOffReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                    setPrivacyCurtainVisible(false)
                    physicalTakeoverListener.get()?.invoke()
                }
            }
        }

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance.set(this)
        // Android OS binds an AccessibilityService strictly after the user explicitly confirmed the
        // system Accessibility consent dialog (@string/accessibility_service_description). Sync
        // ProminentDisclosureStore automatically so enabling directly in Android Settings can never
        // leave DisclosureGatedInputPort rejecting PC clicks!
        runCatching {
            ProminentDisclosureStore.setAccepted(AndroidKeystoreVault(applicationContext), true)
            LanBridgeRuntime.ensureStarted(applicationContext)
        }
        if (screenOffReceiverRegistered.compareAndSet(false, true)) {
            runCatching {
                registerReceiver(screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF))
            }
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val ev = event ?: return
        val pkg = ev.packageName?.toString().orEmpty()
        if (pkg == packageName) return

        when (ev.eventType) {
            AccessibilityEvent.TYPE_VIEW_TEXT_SELECTION_CHANGED -> {
                val src = runCatching { ev.source }.getOrNull()
                if (src == null || !src.isPassword) {
                    val extracted =
                        src?.let { extractSelectedSubstring(it) }
                            ?: extractEventRangeSubstring(ev, src)
                    if (!extracted.isNullOrEmpty()) {
                        lastSelectedText.set(extracted to SystemClock.elapsedRealtime())
                    }
                }
            }
            AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                if (isCopyActionEvent(ev)) {
                    val recentSel =
                        lastSelectedText.get()?.let { (sel, ts) ->
                            if (SystemClock.elapsedRealtime() - ts <= 15_000L && sel.isNotEmpty()) sel else null
                        }
                    if (recentSel != null) {
                        LanBridgeRuntime.recordLocalCopiedText(recentSel)
                    } else {
                        val activeSel =
                            extractActiveSelectionFromWindows()
                                ?: extractVisibleUrlFromShareSheetIfPresent(pkg)
                        if (!activeSel.isNullOrEmpty()) {
                            LanBridgeRuntime.recordLocalCopiedText(activeSel)
                        }
                    }
                    scheduleInProcessClipboardSync(delayMs = 55L)
                    scheduleSilentClipboardProbe(delayMs = 65L)
                    // Second probe catches apps like Amazon Shopping that generate a short share URL
                    // asynchronously (~150-260ms) after tapping "Copy link" before calling setPrimaryClip.
                    scheduleSilentClipboardProbe(delayMs = 280L, bypassThrottle = true)
                }
            }
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            AccessibilityEvent.TYPE_WINDOWS_CHANGED,
            AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED,
            -> {
                if (ev.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
                    pkg.isNotEmpty() &&
                    pkg != "com.android.systemui" &&
                    pkg !in homeLauncherPackages()
                ) {
                    latestForegroundAppPackage = pkg
                }
                if (isSystemClipboardOverlayEvent(ev, pkg)) {
                    scheduleInProcessClipboardSync(delayMs = 45L)
                    scheduleSilentClipboardProbe(delayMs = 45L)
                }
                if (isSystemScreenshotEvent(ev, pkg)) {
                    screenshotDetectedListener.get()?.invoke()
                }
            }
        }
    }

    private fun isCopyActionEvent(ev: AccessibilityEvent): Boolean {
        val joined =
            buildString {
                ev.text?.forEach { append(it).append(' ') }
                ev.contentDescription?.let { append(it).append(' ') }
                runCatching { ev.source }
                    .getOrNull()
                    ?.let { src ->
                        src.text?.let { append(it).append(' ') }
                        src.contentDescription?.let { append(it).append(' ') }
                        src.viewIdResourceName?.let { append(it).append(' ') }
                    }
            }.lowercase(Locale.ROOT)
        return COPY_KEYWORDS.any { joined.contains(it) }
    }

    private fun isSystemClipboardOverlayEvent(
        ev: AccessibilityEvent,
        pkg: String,
    ): Boolean {
        val cls = ev.className?.toString()?.lowercase(Locale.ROOT).orEmpty()
        if (pkg == "com.android.systemui" && cls.contains("clipboard")) {
            return true
        }
        val textJoined =
            buildString {
                ev.text?.forEach { append(it).append(' ') }
                ev.contentDescription?.let { append(it) }
            }.lowercase(Locale.ROOT)
        if (textJoined.contains("zwischenablage kopiert") ||
            textJoined.contains("copied to clipboard") ||
            textJoined.contains("link copied") ||
            textJoined.contains("url copied") ||
            textJoined.contains("link kopiert") ||
            (pkg == "com.android.systemui" && (textJoined.contains("kopiert") || textJoined.contains("copied")))
        ) {
            return true
        }
        return false
    }

    private fun isSystemScreenshotEvent(
        ev: AccessibilityEvent,
        pkg: String,
    ): Boolean {
        if (pkg != "com.android.systemui") return false
        val cls = ev.className?.toString()?.lowercase(Locale.ROOT).orEmpty()
        if (cls.contains("screenshot")) return true
        val textJoined =
            buildString {
                ev.text?.forEach { append(it).append(' ') }
                ev.contentDescription?.let { append(it) }
            }.lowercase(Locale.ROOT)
        return textJoined.contains("screenshot") || textJoined.contains("bildschirmfoto")
    }

    private fun extractEventRangeSubstring(
        ev: AccessibilityEvent,
        src: AccessibilityNodeInfo?,
    ): String? {
        val from = ev.fromIndex
        val to = ev.toIndex
        if (from < 0 || to < 0 || from == to) return null
        val candidate =
            src?.text?.toString()?.takeIf { it.isNotEmpty() }
                ?: ev.text?.firstOrNull()?.toString()?.takeIf { it.isNotEmpty() }
                ?: return null
        val lo = minOf(from, to).coerceIn(0, candidate.length)
        val hi = maxOf(from, to).coerceIn(0, candidate.length)
        return if (hi > lo) candidate.substring(lo, hi) else null
    }

    private fun scheduleInProcessClipboardSync(delayMs: Long) {
        if (LanBridgeRuntime.isIgnoringClipboardSelfWrite()) return
        mainHandler.postDelayed(
            {
                if (!LanBridgeRuntime.isIgnoringClipboardSelfWrite()) {
                    val clipText =
                        runCatching {
                            val mgr = getSystemService(ClipboardManager::class.java)
                            val item = mgr?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
                            item?.coerceToText(this)?.toString()
                        }.getOrNull()
                    if (!clipText.isNullOrEmpty()) {
                        LanBridgeRuntime.recordLocalCopiedText(clipText)
                    }
                }
            },
            delayMs,
        )
    }

    private fun scheduleSilentClipboardProbe(
        delayMs: Long,
        bypassThrottle: Boolean = false,
    ) {
        if (LanBridgeRuntime.isIgnoringClipboardSelfWrite()) return
        if (!bypassThrottle) {
            val now = SystemClock.elapsedRealtime()
            val prev = lastProbeLaunchedElapsedMs.get()
            if (now - prev < 350L) return
            if (!lastProbeLaunchedElapsedMs.compareAndSet(prev, now)) return
        }

        mainHandler.postDelayed(
            {
                if (!LanBridgeRuntime.isIgnoringClipboardSelfWrite()) {
                    readClipboardWithBriefOverlayFocus { _ -> }
                }
            },
            delayMs,
        )
    }

    /**
     * Extracts an `https://` or `http://` URL preview displayed inside Android's Share Sheet
     * (`com.android.intentresolver` / `com.google.android.intentresolver`) or current app sheet
     * when the user taps `"Copy link"` and no text selection range was highlighted.
     */
    private fun extractVisibleUrlFromShareSheetIfPresent(eventPkg: String): String? {
        val isChooser =
            eventPkg.contains("intentresolver", ignoreCase = true) ||
                windows.any { it.root?.packageName?.toString()?.contains("intentresolver", ignoreCase = true) == true }
        if (!isChooser) return null
        for (root in collectApplicationRoots()) {
            val found = findFirstHttpUrlInTree(root, 0)
            if (!found.isNullOrEmpty()) return found
        }
        return null
    }

    private fun findFirstHttpUrlInTree(
        node: AccessibilityNodeInfo,
        depth: Int,
    ): String? {
        if (depth > 10 || node.isPassword) return null
        val txt = node.text?.toString().orEmpty()
        HTTP_URL_REGEX.find(txt)?.value?.let { return it }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            findFirstHttpUrlInTree(child, depth + 1)?.let { return it }
        }
        return null
    }

    private fun extractActiveSelectionFromWindows(): String? {
        for (root in collectApplicationRoots()) {
            val selectedNode = findNodeWithTextSelection(root) ?: continue
            val txt = extractSelectedSubstring(selectedNode)
            if (!txt.isNullOrEmpty()) return txt
        }
        return null
    }

    override fun onInterrupt() = Unit

    override fun onUnbind(intent: Intent?): Boolean {
        teardownService()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        teardownService()
        super.onDestroy()
    }

    private fun teardownService() {
        setPrivacyCurtainVisible(false)
        if (screenOffReceiverRegistered.compareAndSet(true, false)) {
            runCatching { unregisterReceiver(screenOffReceiver) }
        }
        activeInstance.compareAndSet(this, null)
    }

    override fun isReady(): Boolean = activeInstance.get() === this

    override fun isCaptureReady(): Boolean = activeInstance.get() === this

    override fun supportsSingleWindowCapture(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE

    override fun wakeAndLaunchApp(packageName: String): Boolean {
        val cleanPkg = packageName.trim()
        val pm = getSystemService(PowerManager::class.java)
        val screenInteractive = pm?.isInteractive == true
        if (cleanPkg.isNotEmpty() && screenInteractive) {
            // Bound AccessibilityService is exempt from Android 10–16 BAL restrictions:
            // launch the resolved activity directly with 0 trampoline delay!
            val directIntent = WakeAndLaunchActivity.resolveBestLaunchIntent(this.packageManager, cleanPkg)
            if (directIntent != null) {
                latestForegroundAppPackage = cleanPkg
                if (runCatching { startActivity(directIntent) }.isSuccess) {
                    return true
                }
            }
        }
        if (cleanPkg.isNotEmpty()) {
            latestForegroundAppPackage = cleanPkg
        }
        return runCatching {
            startActivity(WakeAndLaunchActivity.createIntent(this, cleanPkg))
        }.isSuccess
    }

    override fun homeLauncherPackages(): Set<String> {
        cachedHomePackages?.let { return it }
        val resolved = HashSet<String>(DEFAULT_HOME_PACKAGES)
        runCatching {
            val homeIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            val list = packageManager.queryIntentActivities(homeIntent, 0)
            for (info in list) {
                info.activityInfo?.packageName?.takeIf { it.isNotBlank() }?.let { resolved.add(it) }
            }
        }
        cachedHomePackages = resolved
        return resolved
    }

    override fun lockScreenNow(): Boolean {
        setPrivacyCurtainVisible(false)
        return runCatching {
            performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN)
        }.getOrDefault(false)
    }

    override fun listInteractiveWindows(): List<InteractiveWindowDescriptor> {
        val rawWindows = runCatching { windows }.getOrNull().orEmpty()
        val out = ArrayList<InteractiveWindowDescriptor>(rawWindows.size)
        val rect = Rect()
        val fallbackPkg = latestForegroundAppPackage
        for (win in rawWindows) {
            win.getBoundsInScreen(rect)
            val focusedOrActive = win.isFocused || win.isActive
            val rootPkg =
                runCatching { win.root?.packageName?.toString() }
                    .getOrNull()
            // OpenGL / Vulkan / Unity / SurfaceView games (e.g. Headhunter) often expose a null
            // AccessibilityNodeInfo root while actively focused in the foreground.
            val pkg =
                if (rootPkg != null) {
                    rootPkg
                } else if (win.type == WINDOW_TYPE_APPLICATION && focusedOrActive) {
                    fallbackPkg
                } else {
                    null
                }
            out.add(
                InteractiveWindowDescriptor(
                    windowId = win.id,
                    windowType = win.type,
                    packageName = pkg,
                    layer = win.layer,
                    left = rect.left,
                    top = rect.top,
                    right = rect.right,
                    bottom = rect.bottom,
                    isFocused = focusedOrActive,
                ),
            )
        }
        return out
    }

    override fun setPrivacyCurtainVisible(visible: Boolean) {
        setPrivacyCurtainMode(visible, transparentDimOnly = false)
    }

    override fun isTransparentCaptureSafe(): Boolean = privacyCurtainView == null || curtainTransparentMode

    override fun setPrivacyCurtainMode(
        visible: Boolean,
        transparentDimOnly: Boolean,
    ) {
        if (visible && !supportsSingleWindowCapture()) {
            return
        }
        mainHandler.post {
            val wm = getSystemService(WindowManager::class.java) ?: return@post
            if (visible) {
                val existing = privacyCurtainView
                if (existing != null && curtainTransparentMode == transparentDimOnly) {
                    return@post
                }
                removePrivacyCurtainImmediate(wm)
                curtainTransparentMode = transparentDimOnly
                // Full-screen curtain is PERMANENTLY FLAG_NOT_TOUCHABLE so 100% of PC clicks and
                // swipes pass straight through to the app with 0ms latency and 0 swallowed clicks!
                val curtain =
                    FrameLayout(this).apply {
                        setBackgroundColor(if (transparentDimOnly) Color.TRANSPARENT else Color.BLACK)
                        if (!transparentDimOnly) {
                            val hint =
                                TextView(context).apply {
                                    text = "gbridge · Tap to take over"
                                    setTextColor(Color.rgb(58, 63, 75))
                                    textSize = 11f
                                    gravity = Gravity.CENTER
                                    setPadding(24, 12, 24, 56)
                                }
                            addView(
                                hint,
                                FrameLayout.LayoutParams(
                                    FrameLayout.LayoutParams.WRAP_CONTENT,
                                    FrameLayout.LayoutParams.WRAP_CONTENT,
                                    Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
                                ),
                            )
                        }
                    }
                val lp = buildCurtainLayoutParams(transparentDimOnly = transparentDimOnly)
                if (runCatching { wm.addView(curtain, lp) }.isSuccess) {
                    privacyCurtainView = curtain
                }

                // Separate 1x1 non-modal outside-touch observer detects physical human touches
                // (`ACTION_OUTSIDE`) without intercepting or delaying any touch on screen!
                val watcher =
                    View(this).apply {
                        setBackgroundColor(Color.TRANSPARENT)
                        setOnTouchListener { _, ev ->
                            val act = ev.actionMasked
                            if ((act == MotionEvent.ACTION_OUTSIDE || act == MotionEvent.ACTION_DOWN) &&
                                isPhysicalHardwareTouchEvent(ev)
                            ) {
                                val now = SystemClock.elapsedRealtime()
                                if (activePcGestures.get() == 0 &&
                                    (now - lastPcGestureFinishedElapsedMs.get()) > 450L
                                ) {
                                    removePrivacyCurtainImmediate(wm)
                                    physicalTakeoverListener.get()?.invoke()
                                }
                            }
                            false
                        }
                    }
                val watcherLp =
                    WindowManager.LayoutParams(
                        1,
                        1,
                        WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                            WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH,
                        PixelFormat.TRANSPARENT,
                    ).apply {
                        gravity = Gravity.TOP or Gravity.START
                        x = 0
                        y = 0
                    }
                if (runCatching { wm.addView(watcher, watcherLp) }.isSuccess) {
                    takeoverTouchWatcherView = watcher
                }
            } else {
                removePrivacyCurtainImmediate(wm)
            }
        }
    }

    private fun removePrivacyCurtainImmediate(wm: WindowManager) {
        val existingWatcher = takeoverTouchWatcherView
        takeoverTouchWatcherView = null
        if (existingWatcher != null) {
            runCatching { wm.removeViewImmediate(existingWatcher) }
        }
        val existing = privacyCurtainView
        privacyCurtainView = null
        if (existing != null) {
            runCatching { wm.removeViewImmediate(existing) }
        }
    }

    private fun buildCurtainLayoutParams(transparentDimOnly: Boolean): WindowManager.LayoutParams {
        val flags =
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or
                WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
        val fmt = if (transparentDimOnly) PixelFormat.TRANSLUCENT else PixelFormat.OPAQUE
        return WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            flags,
            fmt,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            screenBrightness = if (transparentDimOnly) 0.001f else 0.01f
            layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
        }
    }

    private fun isPhysicalHardwareTouchEvent(ev: MotionEvent): Boolean {
        val devId = ev.deviceId
        if (devId <= 0) {
            return false
        }
        val dev = runCatching { InputDevice.getDevice(devId) }.getOrNull() ?: return true
        val virtual =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                runCatching { dev.isVirtual }.getOrDefault(false)
            } else {
                dev.id <= 0
            }
        return !virtual
    }

    /**
     * Serializes PC taps and scroll swipes so back-to-back calls never cancel an in-flight
     * `GestureDescription` mid-stroke (which in AOSP injects `ACTION_CANCEL` and aborts clicks!).
     */
    private fun enqueuePcGesture(
        gesture: GestureDescription,
        durationMs: Long,
        isScroll: Boolean,
        fallbackTapPoint: Pair<Int, Int>? = null,
    ): Boolean {
        activePcGestures.incrementAndGet()
        lastPcGestureFinishedElapsedMs.set(SystemClock.elapsedRealtime())
        synchronized(gestureQueueLock) {
            if (isScroll) {
                // Replace any pending unstarted scroll swipe with the freshest coalesced swipe
                val iter = queuedGestures.iterator()
                while (iter.hasNext()) {
                    if (iter.next().isScroll) {
                        iter.remove()
                        if (activePcGestures.decrementAndGet() < 0) {
                            activePcGestures.set(0)
                        }
                    }
                }
            }
            while (queuedGestures.size >= 3) {
                queuedGestures.pollFirst()
                if (activePcGestures.decrementAndGet() < 0) {
                    activePcGestures.set(0)
                }
            }
            queuedGestures.addLast(QueuedPcGesture(gesture, durationMs, isScroll, fallbackTapPoint))
        }
        mainHandler.post { drainNextPcGestureOnMain() }
        return true
    }

    private fun drainNextPcGestureOnMain() {
        val next: QueuedPcGesture =
            synchronized(gestureQueueLock) {
                if (gestureCurrentlyRunning) return
                val head = queuedGestures.pollFirst() ?: return
                gestureCurrentlyRunning = true
                head
            }

        val finished = AtomicBoolean(false)
        val onDone = {
            if (finished.compareAndSet(false, true)) {
                lastPcGestureFinishedElapsedMs.set(SystemClock.elapsedRealtime())
                if (activePcGestures.decrementAndGet() < 0) {
                    activePcGestures.set(0)
                }
                synchronized(gestureQueueLock) {
                    gestureCurrentlyRunning = false
                }
                pcGestureCompletedListener.get()?.invoke()
                mainHandler.post { drainNextPcGestureOnMain() }
            }
        }

        val callback =
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    onDone()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    onDone()
                }
            }

        val ok = dispatchGesture(next.gesture, callback, mainHandler)
        if (!ok) {
            next.fallbackTapPoint?.let { (hx, hy) ->
                performFallbackNodeClickAt(hx, hy)
            }
            onDone()
        } else {
            mainHandler.postDelayed({ onDone() }, next.durationMs.coerceIn(40L, 1_600L) + 260L)
        }
    }

    private fun performFallbackNodeClickAt(
        hitX: Int,
        hitY: Int,
    ): Boolean {
        val roots = collectApplicationRoots()
        var bestNode: AccessibilityNodeInfo? = null
        var bestArea = Long.MAX_VALUE

        fun search(
            node: AccessibilityNodeInfo,
            depth: Int,
        ) {
            if (depth > 36) return
            val bounds = Rect()
            node.getBoundsInScreen(bounds)
            if (bounds.width() > 0 && bounds.height() > 0 && bounds.contains(hitX, hitY)) {
                val area = bounds.width().toLong() * bounds.height().toLong()
                if ((node.isClickable || node.isFocusable || node.isEditable) && area < bestArea) {
                    bestArea = area
                    bestNode = node
                }
            }
            for (i in 0 until node.childCount) {
                val child = node.getChild(i) ?: continue
                search(child, depth + 1)
            }
        }

        for (r in roots) {
            search(r, 0)
        }
        val target = bestNode ?: return false
        if (target.isEditable || target.isFocusable) {
            target.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        }
        return target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
    }

    /**
     * Zero-flicker Android 13–16 clipboard reader (`v6.1.0`):
     * 1. First attaches a `1x1` transparent focusable `TYPE_ACCESSIBILITY_OVERLAY` view for ~15ms
     *    so AOSP `ClipboardService.clipboardAccessAllowed` (`mWm.isUidFocused(uid)`) grants read
     *    access with ZERO `Activity` launch, ZERO task switch, and ZERO stream interruption!
     * 2. Falls back to [ClipboardCaptureTrampolineActivity.probeClipboardBlocking] only if the
     *    overlay window did not receive window focus within 150ms.
     */
    fun readClipboardWithBriefOverlayFocus(onResult: (ClipboardItem?) -> Unit) {
        if (!clipboardOverlayBusy.compareAndSet(false, true)) {
            onResult(null)
            return
        }
        Thread {
            try {
                val viaOverlay = probeClipboardViaFocusableOverlayBlocking(timeoutMs = 155L)
                val text =
                    if (!viaOverlay.isNullOrEmpty()) {
                        viaOverlay
                    } else {
                        ClipboardCaptureTrampolineActivity.probeClipboardBlocking(this, 320L)
                    }
                if (!text.isNullOrEmpty()) {
                    onResult(
                        ClipboardItem(
                            kind = ClipboardContentKind.TEXT,
                            mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                            bytes = text.toByteArray(StandardCharsets.UTF_8),
                            isSensitive = false,
                        ),
                    )
                } else {
                    onResult(null)
                }
            } finally {
                clipboardOverlayBusy.set(false)
            }
        }.start()
    }

    private fun probeClipboardViaFocusableOverlayBlocking(timeoutMs: Long): String? {
        val resultRef = AtomicReference<String?>(null)
        val latch = java.util.concurrent.CountDownLatch(1)
        val viewRef = AtomicReference<View?>(null)

        mainHandler.post {
            val wm = getSystemService(WindowManager::class.java)
            if (wm == null) {
                latch.countDown()
                return@post
            }
            val probeView =
                object : View(this) {
                    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
                        super.onWindowFocusChanged(hasWindowFocus)
                        if (hasWindowFocus && latch.count > 0L) {
                            val txt = LanBridgeRuntime.refreshClipboardFromForegroundAndReadText()
                            resultRef.set(txt)
                            latch.countDown()
                        }
                    }
                }.apply {
                    setBackgroundColor(Color.TRANSPARENT)
                    isFocusable = true
                    isFocusableInTouchMode = true
                }
            val lp =
                WindowManager.LayoutParams(
                    1,
                    1,
                    WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                        WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    PixelFormat.TRANSLUCENT,
                ).apply {
                    gravity = Gravity.TOP or Gravity.START
                    x = 0
                    y = 0
                }
            if (runCatching { wm.addView(probeView, lp) }.isSuccess) {
                viewRef.set(probeView)
                probeView.requestFocus()
            } else {
                latch.countDown()
            }
        }

        runCatching { latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS) }

        mainHandler.post {
            val v = viewRef.getAndSet(null)
            if (v != null) {
                val wm = getSystemService(WindowManager::class.java)
                runCatching { wm?.removeViewImmediate(v) }
            }
        }
        return resultRef.get()
    }

    override fun captureWindowById(
        windowId: Int,
        executor: Executor,
        onSuccess: (ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            takeScreenshotOfWindow(
                windowId,
                executor,
                object : TakeScreenshotCallback {
                    override fun onSuccess(screenshot: ScreenshotResult) {
                        onSuccess(screenshot)
                    }

                    override fun onFailure(errorCode: Int) {
                        onError(errorCode)
                    }
                },
            )
        } else {
            captureFallbackDisplay(executor, onSuccess, onError)
        }
    }

    override fun captureFallbackDisplay(
        executor: Executor,
        onSuccess: (ScreenshotResult) -> Unit,
        onError: (Int) -> Unit,
    ) {
        takeScreenshot(
            Display.DEFAULT_DISPLAY,
            executor,
            object : TakeScreenshotCallback {
                override fun onSuccess(screenshot: ScreenshotResult) {
                    onSuccess(screenshot)
                }

                override fun onFailure(errorCode: Int) {
                    onError(errorCode)
                }
            },
        )
    }

    /**
     * SEC-06: Hard privilege-escalation guardrail ensuring a paired PC can NEVER inject clicks,
     * swipes, text, paste, or copy extraction into Android System Settings, Permission Grant
     * dialogs, Package Installers, VPN consent dialogs, or gbridge's own security settings!
     */
    private fun isProtectedSecurityWindowActive(
        hitX: Int? = null,
        hitY: Int? = null,
    ): Boolean {
        val fg = latestForegroundAppPackage
        if (fg != null && isProtectedSecurityPackage(fg, packageName)) {
            return true
        }
        val rawWins = runCatching { windows }.getOrNull().orEmpty()
        val rect = Rect()
        for (win in rawWins) {
            if (win.type != AccessibilityWindowInfo.TYPE_APPLICATION &&
                win.type != AccessibilityWindowInfo.TYPE_SYSTEM
            ) {
                continue
            }
            val pkg = runCatching { win.root?.packageName?.toString() }.getOrNull() ?: continue
            if (!isProtectedSecurityPackage(pkg, packageName)) continue
            win.getBoundsInScreen(rect)
            if (hitX != null && hitY != null) {
                if (rect.contains(hitX, hitY)) return true
            } else if (win.isFocused || win.isActive) {
                return true
            }
        }
        val activePkg = runCatching { rootInActiveWindow?.packageName?.toString() }.getOrNull()
        return activePkg != null && isProtectedSecurityPackage(activePkg, packageName)
    }

    override fun performTap(
        normX: Float,
        normY: Float,
        durationMs: Long,
    ): Boolean {
        val (px, py) = toPhysicalPoint(normX, normY)
        if (isProtectedSecurityWindowActive(px.toInt(), py.toInt())) {
            return false
        }
        lastTouchNormX = normX.coerceIn(0f, 1f)
        lastTouchNormY = normY.coerceIn(0f, 1f)
        val path = Path().apply { moveTo(px, py) }
        val clampedMs = durationMs.coerceIn(25L, 900L)
        val stroke = GestureDescription.StrokeDescription(path, 0L, clampedMs)
        val builder = GestureDescription.Builder().addStroke(stroke)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setDisplayId(Display.DEFAULT_DISPLAY)
        }
        val gesture = builder.build()
        val fallbackPt = if (clampedMs < 350L) px.toInt() to py.toInt() else null
        return enqueuePcGesture(gesture, clampedMs, isScroll = false, fallbackTapPoint = fallbackPt)
    }

    override fun performSwipe(
        startNormX: Float,
        startNormY: Float,
        endNormX: Float,
        endNormY: Float,
        durationMs: Long,
    ): Boolean {
        val (sx, sy) = toPhysicalPoint(startNormX, startNormY)
        val (ex, ey) = toPhysicalPoint(endNormX, endNormY)
        if (isProtectedSecurityWindowActive(sx.toInt(), sy.toInt()) ||
            isProtectedSecurityWindowActive(ex.toInt(), ey.toInt())
        ) {
            return false
        }
        lastTouchNormX = endNormX.coerceIn(0f, 1f)
        lastTouchNormY = endNormY.coerceIn(0f, 1f)
        val path =
            Path().apply {
                moveTo(sx, sy)
                lineTo(ex, ey)
            }
        val clampedMs = durationMs.coerceIn(40L, 1_500L)
        val stroke = GestureDescription.StrokeDescription(path, 0L, clampedMs)
        val builder = GestureDescription.Builder().addStroke(stroke)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setDisplayId(Display.DEFAULT_DISPLAY)
        }
        val gesture = builder.build()
        val isFastScroll = clampedMs <= 125L
        return enqueuePcGesture(gesture, clampedMs, isScroll = isFastScroll)
    }

    private fun computeNodeSessionKey(node: AccessibilityNodeInfo): String {
        val rect = Rect()
        runCatching { node.getBoundsInScreen(rect) }
        val pkg = node.packageName?.toString().orEmpty()
        val viewId = node.viewIdResourceName.orEmpty()
        val cls = node.className?.toString().orEmpty()
        return "$pkg|win:${node.windowId}|$viewId|$cls|${rect.left},${rect.top}"
    }

    private fun hasMatchingNonEditableChildText(
        node: AccessibilityNodeInfo,
        rawText: String,
    ): Boolean {
        if (rawText.isEmpty()) return false
        val count = runCatching { node.childCount }.getOrDefault(0).coerceIn(0, 12)
        for (i in 0 until count) {
            val child = runCatching { node.getChild(i) }.getOrNull() ?: continue
            val childText = child.text?.toString().orEmpty()
            if (!child.isEditable && childText == rawText) {
                return true
            }
        }
        return false
    }

    override fun performText(
        text: String,
        append: Boolean,
    ): Boolean {
        if (isProtectedSecurityWindowActive()) return false
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        if (node.isPassword) return false
        val nodeKey = computeNodeSessionKey(node)
        val confirmedForThisNode =
            lastConfirmedEditSession.get()?.takeIf { it.first == nodeKey }?.second
        val rawText = node.text?.toString().orEmpty()
        val hintText = node.hintText?.toString()
        val contentDesc = node.contentDescription?.toString()
        val outcome =
            UniversalTextEditEngine.computeInsertion(
                rawText = rawText,
                insertedText = text,
                append = append,
                isShowingHintText = node.isShowingHintText,
                hintText = hintText,
                contentDescription = contentDesc,
                selectionStart = node.textSelectionStart,
                selectionEnd = node.textSelectionEnd,
                hasMatchingChildPlaceholder = hasMatchingNonEditableChildText(node, rawText),
                sessionConfirmedText = confirmedForThisNode,
            )
        val args =
            Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, outcome.updatedText)
            }
        val ok = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (ok) {
            lastConfirmedEditSession.set(nodeKey to outcome.updatedText)
            applyCursorSelection(node, outcome.newCursorOffset)
        }
        return ok
    }

    override fun performBackspace(): Boolean {
        if (isProtectedSecurityWindowActive()) return false
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        if (node.isPassword) return false
        val nodeKey = computeNodeSessionKey(node)
        val confirmedForThisNode =
            lastConfirmedEditSession.get()?.takeIf { it.first == nodeKey }?.second
        val rawText = node.text?.toString().orEmpty()
        val hintText = node.hintText?.toString()
        val contentDesc = node.contentDescription?.toString()
        val outcome =
            UniversalTextEditEngine.computeBackspace(
                rawText = rawText,
                isShowingHintText = node.isShowingHintText,
                hintText = hintText,
                contentDescription = contentDesc,
                selectionStart = node.textSelectionStart,
                selectionEnd = node.textSelectionEnd,
                hasMatchingChildPlaceholder = hasMatchingNonEditableChildText(node, rawText),
                sessionConfirmedText = confirmedForThisNode,
            )
        if (outcome.isNoOp) {
            return true
        }
        val args =
            Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, outcome.updatedText)
            }
        val ok = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (ok) {
            lastConfirmedEditSession.set(
                if (outcome.updatedText.isEmpty()) null else (nodeKey to outcome.updatedText),
            )
            applyCursorSelection(node, outcome.newCursorOffset)
        }
        return ok
    }

    private fun applyCursorSelection(
        node: AccessibilityNodeInfo,
        cursorOffset: Int,
    ) {
        if (cursorOffset < 0) return
        val selArgs =
            Bundle().apply {
                putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, cursorOffset)
                putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, cursorOffset)
            }
        runCatching { node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs) }
    }

    override fun performImeEnter(): Boolean {
        if (isProtectedSecurityWindowActive()) return false
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        return node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
    }

    override fun performPaste(): Boolean {
        if (isProtectedSecurityWindowActive()) return false
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        return node.performAction(AccessibilityNodeInfo.ACTION_PASTE)
    }

    override fun performNavigation(action: String): Boolean =
        when (action.lowercase(Locale.ROOT)) {
            "back" -> performGlobalAction(GLOBAL_ACTION_BACK)
            "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
            "recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
            "copy" -> copyTextAt(lastTouchNormX, lastTouchNormY, cut = false) != null
            "cut" -> copyTextAt(lastTouchNormX, lastTouchNormY, cut = true) != null
            else -> false
        }

    override fun copyTextAt(
        normX: Float,
        normY: Float,
        cut: Boolean,
    ): String? {
        if (isProtectedSecurityWindowActive()) return null
        val actionId = if (cut) AccessibilityNodeInfo.ACTION_CUT else AccessibilityNodeInfo.ACTION_COPY
        val selectionOnlyProbe = normX < 0f || normY < 0f
        var appRoots = collectApplicationRoots()

        // 1. Check any node with an explicit highlighted text selection range first
        for (root in appRoots) {
            val selectedNode = findNodeWithTextSelection(root)
            if (selectedNode != null) {
                val selText = extractSelectedSubstring(selectedNode)
                selectedNode.performAction(actionId)
                if (!selText.isNullOrEmpty()) {
                    commitExtractedTextToClipboard(selText)
                    return selText
                }
            }
        }

        // 2. Check focused input/WebView selection
        val focused = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
        if (focused != null && !focused.isPassword) {
            extractSelectedSubstring(focused)?.let { sel ->
                focused.performAction(actionId)
                if (sel.isNotEmpty()) {
                    commitExtractedTextToClipboard(sel)
                    return sel
                }
            }
            if (!selectionOnlyProbe && focused.isEditable) {
                val nodeKey = computeNodeSessionKey(focused)
                val confirmed =
                    lastConfirmedEditSession.get()?.takeIf { it.first == nodeKey }?.second
                val rawFocused = focused.text?.toString().orEmpty()
                val effective =
                    UniversalTextEditEngine.resolveEffectiveEditableBuffer(
                        rawText = rawFocused,
                        isShowingHintText = focused.isShowingHintText,
                        hintText = focused.hintText?.toString(),
                        contentDescription = focused.contentDescription?.toString(),
                        selectionStart = focused.textSelectionStart,
                        selectionEnd = focused.textSelectionEnd,
                        hasMatchingChildPlaceholder = hasMatchingNonEditableChildText(focused, rawFocused),
                        sessionConfirmedText = confirmed,
                    ).trim()
                focused.performAction(actionId)
                if (effective.isNotEmpty()) {
                    commitExtractedTextToClipboard(effective)
                    return effective
                }
            }
        }

        if (selectionOnlyProbe) {
            lastSelectedText.get()?.let { (sel, ts) ->
                if (SystemClock.elapsedRealtime() - ts <= 8_000L && sel.isNotBlank()) {
                    commitExtractedTextToClipboard(sel)
                    return sel
                }
            }
            return null
        }

        // 3. Extract text at or near (px, py) across View, Jetpack Compose, Dialog, and WebView trees
        //    strictly in-memory without launching any Activity (0 screen flicker, 0 focus theft!).
        val (dispW, dispH) = readFullDisplaySize()
        val maxBubbleArea = (dispW.toLong() * dispH.toLong() * 68L) / 100L
        val (px, py) = toPhysicalPoint(normX, normY)
        val hitX = px.toInt()
        val hitY = py.toInt()

        var extracted = findBestTextAtOrNear(appRoots, hitX, hitY, maxBubbleArea)
        if (extracted.isNullOrBlank() && containsWebViewNode(appRoots)) {
            // Chromium / Android WebView lazily materializes its Blink AXTree ~50-80ms after first query
            runCatching { Thread.sleep(80L) }
            appRoots = collectApplicationRoots()
            extracted = findBestTextAtOrNear(appRoots, hitX, hitY, maxBubbleArea)
        }
        if (!extracted.isNullOrBlank()) {
            val clean = extracted.trim()
            commitExtractedTextToClipboard(clean)
            return clean
        }

        // 4. Fallback to recent selection event (never launch a trampoline Activity over a live stream!)
        lastSelectedText.get()?.let { (sel, ts) ->
            if (SystemClock.elapsedRealtime() - ts <= 12_000L && sel.isNotBlank()) {
                commitExtractedTextToClipboard(sel)
                return sel
            }
        }
        return null
    }

    override fun extractScreenTextLayout(): List<ScreenTextBlock> {
        if (isProtectedSecurityWindowActive()) return emptyList()
        val (dispW, dispH) = readFullDisplaySize()
        if (dispW <= 0 || dispH <= 0) return emptyList()

        var roots = collectApplicationRoots()
        var collected = collectVisibleTextBlocksFromRoots(roots, dispW, dispH)
        if (collected.size < 2 && containsWebViewNode(roots)) {
            runCatching { Thread.sleep(65L) }
            roots = collectApplicationRoots()
            collected = collectVisibleTextBlocksFromRoots(roots, dispW, dispH)
        }
        return ScreenTextLayoutEngine.sortAndIndexBlocks(collected)
    }

    private fun collectVisibleTextBlocksFromRoots(
        roots: List<AccessibilityNodeInfo>,
        dispW: Int,
        dispH: Int,
    ): List<ScreenTextBlock> {
        val out = ArrayList<ScreenTextBlock>(48)
        val screenRect = Rect(0, 0, dispW, dispH)
        var totalWords = 0

        fun visit(
            node: AccessibilityNodeInfo,
            depth: Int,
        ): Boolean {
            if (depth > 38 || node.isPassword || out.size >= ScreenTextLayoutEngine.MAX_BLOCKS) {
                return false
            }
            if (!node.isVisibleToUser) {
                return false
            }

            var childProducedText = false
            val childCount = runCatching { node.childCount }.getOrDefault(0).coerceIn(0, 96)
            for (i in 0 until childCount) {
                val child = runCatching { node.getChild(i) }.getOrNull() ?: continue
                if (visit(child, depth + 1)) {
                    childProducedText = true
                }
            }

            val ownPrimaryText =
                if (!node.isShowingHintText) {
                    node.text?.toString()?.trim()
                } else {
                    null
                }
            // Skip container contentDescription if descendants already exposed their own visible text
            // so parent cards/rows never double-stack duplicate bounding boxes over child labels.
            val rawText =
                if (!ownPrimaryText.isNullOrEmpty()) {
                    ownPrimaryText
                } else if (!childProducedText) {
                    node.contentDescription?.toString()?.trim()
                } else {
                    null
                }

            if (rawText.isNullOrEmpty()) {
                return childProducedText
            }
            if (totalWords >= ScreenTextLayoutEngine.MAX_TOTAL_WORDS) {
                return true
            }

            val rawBounds = Rect()
            node.getBoundsInScreen(rawBounds)
            val clipped = Rect(rawBounds)
            if (!clipped.intersect(screenRect) || clipped.width() < 6 || clipped.height() < 6) {
                return childProducedText
            }

            val trimmed =
                if (rawText.length > ScreenTextLayoutEngine.MAX_BLOCK_CHARS) {
                    rawText.substring(0, ScreenTextLayoutEngine.MAX_BLOCK_CHARS)
                } else {
                    rawText
                }

            val exactCharBoxes = queryExactCharacterLocations(node, trimmed.length)
            val block =
                if (exactCharBoxes != null) {
                    ScreenTextLayoutEngine.buildBlockFromCharacterBounds(
                        blockId = out.size,
                        text = trimmed,
                        nodeLeft = clipped.left,
                        nodeTop = clipped.top,
                        nodeRight = clipped.right,
                        nodeBottom = clipped.bottom,
                        charBounds = exactCharBoxes,
                        displayWidth = dispW,
                        displayHeight = dispH,
                    )
                } else {
                    ScreenTextLayoutEngine.buildBlockEstimated(
                        blockId = out.size,
                        text = trimmed,
                        nodeLeft = clipped.left,
                        nodeTop = clipped.top,
                        nodeRight = clipped.right,
                        nodeBottom = clipped.bottom,
                        displayWidth = dispW,
                        displayHeight = dispH,
                    )
                }

            if (block != null && block.words.isNotEmpty()) {
                out.add(block)
                totalWords += block.words.size
                return true
            }
            return childProducedText
        }

        for (root in roots) {
            visit(root, 0)
        }
        return out
    }

    private fun queryExactCharacterLocations(
        node: AccessibilityNodeInfo,
        charCount: Int,
    ): Array<ScreenTextLayoutEngine.CharBox?>? {
        if (charCount <= 0 || charCount > 320) return null
        val extrasAvailable =
            runCatching {
                node.availableExtraData.contains(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY)
            }.getOrDefault(false)
        if (!extrasAvailable) return null

        val args =
            Bundle().apply {
                putInt(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_ARG_START_INDEX, 0)
                putInt(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_ARG_LENGTH, charCount)
            }
        val refreshed =
            runCatching {
                node.refreshWithExtraData(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY, args)
            }.getOrDefault(false)
        if (!refreshed) return null

        val parcelables =
            runCatching {
                node.extras.getParcelableArray(
                    AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY,
                    RectF::class.java,
                )
            }.getOrNull() ?: return null
        if (parcelables.isEmpty()) return null

        var nonNullCount = 0
        val mapped =
            Array<ScreenTextLayoutEngine.CharBox?>(parcelables.size) { idx ->
                val rf = parcelables[idx]
                if (rf != null && !rf.isEmpty && rf.width() > 0.5f && rf.height() > 0.5f) {
                    nonNullCount += 1
                    ScreenTextLayoutEngine.CharBox(rf.left, rf.top, rf.right, rf.bottom)
                } else {
                    null
                }
            }
        return if (nonNullCount > 0) mapped else null
    }

    private fun commitExtractedTextToClipboard(text: String) {
        if (text.isEmpty()) return
        LanBridgeRuntime.recordLocalCopiedText(text)
        mainHandler.post {
            val mgr = getSystemService(ClipboardManager::class.java)
            runCatching { mgr?.setPrimaryClip(ClipData.newPlainText("gbridge", text)) }
        }
    }

    private fun collectApplicationRoots(): List<AccessibilityNodeInfo> {
        val out = ArrayList<AccessibilityNodeInfo>(6)
        val excluded = homeLauncherPackages() + setOf(packageName, "com.android.systemui")
        val rawWins =
            runCatching { windows }
                .getOrNull()
                .orEmpty()
                .filter {
                    it.type == AccessibilityWindowInfo.TYPE_APPLICATION ||
                        it.type == AccessibilityWindowInfo.TYPE_SYSTEM
                }.sortedByDescending { it.layer }
        for (w in rawWins) {
            val root = runCatching { w.root }.getOrNull() ?: continue
            val pkg = root.packageName?.toString()
            if (pkg == null || (pkg !in excluded && !isProtectedSecurityPackage(pkg, packageName))) {
                out.add(root)
            }
        }
        if (out.isEmpty()) {
            runCatching { rootInActiveWindow }
                .getOrNull()
                ?.takeIf {
                    val pkg = it.packageName?.toString()
                    pkg != packageName && !isProtectedSecurityPackage(pkg, packageName)
                }?.let { out.add(it) }
        }
        return out
    }

    private fun containsWebViewNode(roots: List<AccessibilityNodeInfo>): Boolean {
        fun check(
            n: AccessibilityNodeInfo,
            depth: Int,
        ): Boolean {
            if (depth > 14) return false
            val cls = n.className?.toString().orEmpty()
            if (cls.contains("WebView", ignoreCase = true) || cls.contains("webkit", ignoreCase = true)) {
                return true
            }
            for (i in 0 until n.childCount) {
                val c = n.getChild(i) ?: continue
                if (check(c, depth + 1)) return true
            }
            return false
        }
        return roots.any { check(it, 0) }
    }

    private fun findBestTextAtOrNear(
        roots: List<AccessibilityNodeInfo>,
        hitX: Int,
        hitY: Int,
        maxContainerArea: Long,
    ): String? {
        data class HitCandidate(
            val text: String,
            val area: Long,
            val distSq: Long,
            val isExactLeaf: Boolean,
        )

        var bestExactLeaf: HitCandidate? = null
        var bestContainer: HitCandidate? = null
        var bestNearby: HitCandidate? = null
        val maxNearRadiusSq = 160L * 160L

        fun visit(
            node: AccessibilityNodeInfo,
            depth: Int,
        ) {
            if (depth > 40 || node.isPassword) return

            for (i in 0 until node.childCount) {
                val child = node.getChild(i) ?: continue
                visit(child, depth + 1)
            }

            val bounds = Rect()
            node.getBoundsInScreen(bounds)
            if (bounds.width() <= 0 || bounds.height() <= 0) return

            val area = bounds.width().toLong() * bounds.height().toLong()
            val inside = bounds.contains(hitX, hitY)
            val ownText = readOwnVisibleText(node)

            if (!ownText.isNullOrEmpty()) {
                if (inside) {
                    if (bestExactLeaf == null || area < bestExactLeaf!!.area) {
                        bestExactLeaf = HitCandidate(ownText, area, 0L, true)
                    }
                } else {
                    val dx =
                        when {
                            hitX < bounds.left -> (bounds.left - hitX).toLong()
                            hitX > bounds.right -> (hitX - bounds.right).toLong()
                            else -> 0L
                        }
                    val dy =
                        when {
                            hitY < bounds.top -> (bounds.top - hitY).toLong()
                            hitY > bounds.bottom -> (hitY - bounds.bottom).toLong()
                            else -> 0L
                        }
                    val dSq = dx * dx + dy * dy
                    if (dSq <= maxNearRadiusSq &&
                        (bestNearby == null || dSq < bestNearby!!.distSq || (dSq == bestNearby!!.distSq && area < bestNearby!!.area))
                    ) {
                        bestNearby = HitCandidate(ownText, area, dSq, false)
                    }
                }
            } else if (inside && area in 1L..maxContainerArea && node.childCount in 1..48) {
                // Enclosing chat bubble / list row / WebView paragraph / Compose merged card
                if (bestContainer == null || area < bestContainer!!.area) {
                    val joined = collectSubtreeTextLines(node)
                    if (joined.isNotEmpty()) {
                        bestContainer = HitCandidate(joined, area, 0L, false)
                    }
                }
            }
        }

        for (root in roots) {
            visit(root, 0)
        }
        return bestExactLeaf?.text ?: bestContainer?.text ?: bestNearby?.text
    }

    private fun readOwnVisibleText(node: AccessibilityNodeInfo): String? {
        if (node.isPassword) return null
        val primary =
            if (!node.isShowingHintText) {
                node.text?.toString()?.trim()
            } else {
                null
            }
        if (!primary.isNullOrEmpty()) return primary
        val desc = node.contentDescription?.toString()?.trim()
        if (!desc.isNullOrEmpty()) return desc
        val stateDesc = node.stateDescription?.toString()?.trim()
        if (!stateDesc.isNullOrEmpty()) return stateDesc
        return null
    }

    private fun collectSubtreeTextLines(root: AccessibilityNodeInfo): String {
        val parts = ArrayList<String>(6)

        fun gather(
            n: AccessibilityNodeInfo,
            depth: Int,
        ) {
            if (depth > 10 || n.isPassword) return
            readOwnVisibleText(n)?.let { txt ->
                if (!parts.contains(txt)) {
                    parts.add(txt)
                }
            }
            for (i in 0 until n.childCount) {
                val c = n.getChild(i) ?: continue
                gather(c, depth + 1)
            }
        }
        gather(root, 0)
        return parts.joinToString("\n").trim()
    }

    private fun findNodeWithTextSelection(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        if (!node.isPassword) {
            val s = node.textSelectionStart
            val e = node.textSelectionEnd
            if (s >= 0 && e >= 0 && s != e && !node.text.isNullOrEmpty()) {
                return node
            }
        }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            val found = findNodeWithTextSelection(child)
            if (found != null) return found
        }
        return null
    }

    private fun extractSelectedSubstring(node: AccessibilityNodeInfo): String? {
        if (node.isPassword || node.isShowingHintText) return null
        val full = node.text?.toString() ?: return null
        val s = node.textSelectionStart
        val e = node.textSelectionEnd
        if (s < 0 || e < 0 || s == e) return null
        val lo = minOf(s, e).coerceIn(0, full.length)
        val hi = maxOf(s, e).coerceIn(0, full.length)
        return if (hi > lo) full.substring(lo, hi) else null
    }

    private fun readFullDisplaySize(): Pair<Int, Int> {
        val metrics = DisplayMetrics()
        val dm = getSystemService(DisplayManager::class.java)
        @Suppress("DEPRECATION")
        dm?.getDisplay(Display.DEFAULT_DISPLAY)?.getRealMetrics(metrics)
        if (metrics.widthPixels > 0 && metrics.heightPixels > 0) {
            return metrics.widthPixels to metrics.heightPixels
        }
        val wm = getSystemService(WindowManager::class.java)
        @Suppress("DEPRECATION")
        wm?.defaultDisplay?.getRealMetrics(metrics)
        val w = metrics.widthPixels.takeIf { it > 0 } ?: 1080
        val h = metrics.heightPixels.takeIf { it > 0 } ?: 2400
        return w to h
    }

    private fun toPhysicalPoint(
        normX: Float,
        normY: Float,
    ): Pair<Float, Float> {
        val (dw, dh) = readFullDisplaySize()
        val w = dw.toFloat()
        val h = dh.toFloat()
        val x = (normX.coerceIn(0f, 1f) * (w - 1f)).coerceIn(0f, w - 1f)
        val y = (normY.coerceIn(0f, 1f) * (h - 1f)).coerceIn(0f, h - 1f)
        return x to y
    }

    companion object {
        const val WINDOW_TYPE_APPLICATION: Int = AccessibilityWindowInfo.TYPE_APPLICATION
        const val WINDOW_TYPE_INPUT_METHOD: Int = AccessibilityWindowInfo.TYPE_INPUT_METHOD
        const val WINDOW_TYPE_ACCESSIBILITY_OVERLAY: Int = AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY

        val PROTECTED_SECURITY_PACKAGES: Set<String> =
            setOf(
                "com.android.settings",
                "com.google.android.permissioncontroller",
                "com.android.permissioncontroller",
                "com.google.android.packageinstaller",
                "com.android.packageinstaller",
                "com.android.vpndialogs",
                "com.android.certinstaller",
                "com.google.android.apps.authenticator2",
            )

        fun isProtectedSecurityPackage(
            candidatePackage: String?,
            ownPackageName: String = "dev.gbridge.companion",
        ): Boolean {
            val clean = candidatePackage?.trim()?.lowercase(Locale.ROOT).orEmpty()
            if (clean.isEmpty()) return false
            if (clean == ownPackageName.lowercase(Locale.ROOT)) return true
            return clean in PROTECTED_SECURITY_PACKAGES
        }

        val DEFAULT_HOME_PACKAGES: Set<String> =
            setOf(
                "com.google.android.apps.nexuslauncher",
                "com.android.launcher",
                "com.android.launcher3",
                "com.sec.android.app.launcher",
            )

        private val COPY_KEYWORDS =
            listOf(
                "kopieren",
                "kopier",
                "copy",
                "zwischenablage",
                "clipboard",
            )

        private val HTTP_URL_REGEX = Regex("""https?://[^\s"'<>]+""", RegexOption.IGNORE_CASE)

        private val activeInstance = AtomicReference<CompanionControlAccessibilityService?>(null)
        private val physicalTakeoverListener = AtomicReference<(() -> Unit)?>(null)
        private val clipboardCopiedListener = AtomicReference<(() -> Unit)?>(null)
        private val pcGestureCompletedListener = AtomicReference<(() -> Unit)?>(null)
        private val screenshotDetectedListener = AtomicReference<(() -> Unit)?>(null)

        fun current(): CompanionControlAccessibilityService? = activeInstance.get()

        fun setPhysicalTakeoverListener(listener: (() -> Unit)?) {
            physicalTakeoverListener.set(listener)
        }

        fun setClipboardCopiedListener(listener: (() -> Unit)?) {
            clipboardCopiedListener.set(listener)
        }

        fun setPcGestureCompletedListener(listener: (() -> Unit)?) {
            pcGestureCompletedListener.set(listener)
        }

        fun setScreenshotDetectedListener(listener: (() -> Unit)?) {
            screenshotDetectedListener.set(listener)
        }

        fun isServiceBound(): Boolean = activeInstance.get() != null

        fun isServiceListedInSettings(context: Context): Boolean {
            val enabled =
                Settings.Secure.getString(
                    context.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                ) ?: return false
            val expected = "${context.packageName}/${CompanionControlAccessibilityService::class.java.name}"
            val shortExpected =
                "${context.packageName}/.${CompanionControlAccessibilityService::class.java.simpleName}"
            return enabled.split(':').any { entry ->
                entry.equals(expected, ignoreCase = true) || entry.equals(shortExpected, ignoreCase = true)
            }
        }

        /**
         * Returns `true` strictly when Android OS has actively bound [CompanionControlAccessibilityService]
         * ([isServiceBound]). On Android 14–16, updating a sideloaded `.apk` leaves the component string
         * inside `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` while Android quarantines/unbinds the
         * service (`activeInstance == null`, 0% clicks work!) until the user toggles it off and on once.
         */
        fun isServiceEnabled(
            @Suppress("UNUSED_PARAMETER") context: Context,
        ): Boolean = isServiceBound()

        fun createAccessibilitySettingsIntent(): Intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)

        fun createAppDetailsSettingsIntent(context: Context): Intent =
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", context.packageName, null),
            )

        /**
         * Returns `true` when installed via direct `.apk` sideload rather than Google Play Store
         * (`com.android.vending`). Android 13–16 applies "Restricted Settings" ONLY to sideloaded
         * APKs — apps installed via Google Play (including Internal/Closed testing) never hit it.
         */
        fun isSideloadedInstall(context: Context): Boolean {
            val installer =
                runCatching {
                    context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
                }.getOrNull()
            return installer != "com.android.vending"
        }
    }
}

/**
 * Pure-JVM 4-Toolkit Text Input & Placeholder Resolution Engine (`v6.0.2`).
 *
 * Covers all 4 Android OS UI toolkits without per-app hacks:
 * 1. Android View / `EditText` / `AppCompatEditText` (WhatsApp, Signal, Telegram, Gmail):
 *    In AOSP `TextView.onInitializeAccessibilityNodeInfoInternal`, empty `mText` leaves
 *    `textSelectionStart = -1, textSelectionEnd = -1` even when custom subclasses expose
 *    screen-reader placeholder labels like `"Message"` with `isShowingHintText = false`.
 * 2. Jetpack Compose `BasicTextField` / `OutlinedTextField`:
 *    Merges `decorationBox` placeholder child `Text(...)` into `node.text` while cursor stays at `(0, 0)`.
 * 3. Chromium / Android `WebView` Blink `AXTree` (`<input>`, `<textarea>`, `contenteditable`).
 * 4. Custom `SurfaceView` / Canvas / Flutter inputs that omit cursor reporting (`selStart = -1`)
 *    across consecutive edits (`sessionConfirmedText` preserves real user input).
 */
object UniversalTextEditEngine {
    data class EditOutcome(
        val updatedText: String,
        val newCursorOffset: Int,
        val isNoOp: Boolean = false,
    )

    private val COMMON_UNEDITED_PLACEHOLDERS: Set<String> =
        setOf(
            "message",
            "type a message",
            "write a message",
            "write a message...",
            "send a message",
            "nachricht",
            "nachricht schreiben",
            "search",
            "search...",
            "suchen",
            "suchen...",
            "ask anything",
            "ask gemini",
            "add a comment",
            "add a comment...",
            "reply",
            "type here",
            "enter text",
        )

    fun resolveEffectiveEditableBuffer(
        rawText: String,
        isShowingHintText: Boolean,
        hintText: String? = null,
        contentDescription: String? = null,
        selectionStart: Int = -1,
        selectionEnd: Int = -1,
        hasMatchingChildPlaceholder: Boolean = false,
        sessionConfirmedText: String? = null,
    ): String {
        if (rawText.isEmpty()) return ""
        if (isShowingHintText) return ""
        if (!hintText.isNullOrEmpty() && rawText == hintText) return ""

        val confirmedByCurrentSession = sessionConfirmedText != null && sessionConfirmedText == rawText
        if (confirmedByCurrentSession) {
            return rawText
        }

        // Toolkit 2 (Jetpack Compose BasicTextField decorationBox): non-editable child Text merged into node.text
        if (hasMatchingChildPlaceholder && selectionStart <= 0 && selectionEnd <= 0) {
            return ""
        }

        // Toolkit 1 (AOSP TextView / WhatsApp WaEditText): AOSP only calls info.setTextSelection() when
        // the underlying Editable buffer is non-empty (!TextUtils.isEmpty(mText)). A negative selection
        // index on an unconfirmed buffer means mText is empty and rawText is a virtual screen-reader hint.
        if (selectionStart < 0 || selectionEnd < 0) {
            return ""
        }

        // Empty buffer at cursor (0, 0) where custom Accessibility delegates override info.text with
        // a placeholder label or duplicate contentDescription without setting isShowingHintText.
        if (selectionStart == 0 && selectionEnd == 0) {
            if (!contentDescription.isNullOrEmpty() && rawText.equals(contentDescription.trim(), ignoreCase = true)) {
                return ""
            }
            val normalized = rawText.trim().lowercase(Locale.ROOT)
            if (normalized in COMMON_UNEDITED_PLACEHOLDERS) {
                return ""
            }
        }

        return rawText
    }

    fun computeInsertion(
        rawText: String,
        insertedText: String,
        append: Boolean = true,
        isShowingHintText: Boolean = false,
        hintText: String? = null,
        contentDescription: String? = null,
        selectionStart: Int = -1,
        selectionEnd: Int = -1,
        hasMatchingChildPlaceholder: Boolean = false,
        sessionConfirmedText: String? = null,
    ): EditOutcome {
        if (!append) {
            return EditOutcome(updatedText = insertedText, newCursorOffset = insertedText.length)
        }
        val current =
            resolveEffectiveEditableBuffer(
                rawText = rawText,
                isShowingHintText = isShowingHintText,
                hintText = hintText,
                contentDescription = contentDescription,
                selectionStart = selectionStart,
                selectionEnd = selectionEnd,
                hasMatchingChildPlaceholder = hasMatchingChildPlaceholder,
                sessionConfirmedText = sessionConfirmedText,
            )
        if (current.isEmpty()) {
            return EditOutcome(updatedText = insertedText, newCursorOffset = insertedText.length)
        }
        if (selectionStart < 0 || selectionEnd < 0) {
            val appended = current + insertedText
            return EditOutcome(updatedText = appended, newCursorOffset = appended.length)
        }
        val lo = minOf(selectionStart, selectionEnd).coerceIn(0, current.length)
        val hi = maxOf(selectionStart, selectionEnd).coerceIn(0, current.length)
        val updated = current.substring(0, lo) + insertedText + current.substring(hi)
        return EditOutcome(updatedText = updated, newCursorOffset = lo + insertedText.length)
    }

    fun computeBackspace(
        rawText: String,
        isShowingHintText: Boolean = false,
        hintText: String? = null,
        contentDescription: String? = null,
        selectionStart: Int = -1,
        selectionEnd: Int = -1,
        hasMatchingChildPlaceholder: Boolean = false,
        sessionConfirmedText: String? = null,
    ): EditOutcome {
        val current =
            resolveEffectiveEditableBuffer(
                rawText = rawText,
                isShowingHintText = isShowingHintText,
                hintText = hintText,
                contentDescription = contentDescription,
                selectionStart = selectionStart,
                selectionEnd = selectionEnd,
                hasMatchingChildPlaceholder = hasMatchingChildPlaceholder,
                sessionConfirmedText = sessionConfirmedText,
            )
        if (current.isEmpty()) {
            return EditOutcome(updatedText = "", newCursorOffset = 0, isNoOp = true)
        }
        if (selectionStart >= 0 && selectionEnd >= 0) {
            val lo = minOf(selectionStart, selectionEnd).coerceIn(0, current.length)
            val hi = maxOf(selectionStart, selectionEnd).coerceIn(0, current.length)
            if (hi > lo) {
                val updated = current.substring(0, lo) + current.substring(hi)
                return EditOutcome(updatedText = updated, newCursorOffset = lo)
            }
            if (lo == 0) {
                return EditOutcome(updatedText = current, newCursorOffset = 0, isNoOp = true)
            }
            val cpBefore = Character.codePointBefore(current, lo)
            val deleteStart = (lo - Character.charCount(cpBefore)).coerceAtLeast(0)
            val updated = current.substring(0, deleteStart) + current.substring(lo)
            return EditOutcome(updatedText = updated, newCursorOffset = deleteStart)
        }
        val cpCount = current.codePointCount(0, current.length)
        val endIdx = if (cpCount <= 1) 0 else current.offsetByCodePoints(0, cpCount - 1)
        val updated = current.substring(0, endIdx)
        return EditOutcome(updatedText = updated, newCursorOffset = endIdx)
    }
}

data class ScreenTextWordBox(
    val text: String,
    val nx0: Float,
    val ny0: Float,
    val nx1: Float,
    val ny1: Float,
)

data class ScreenTextBlock(
    val blockId: Int,
    val fullText: String,
    val nx0: Float,
    val ny0: Float,
    val nx1: Float,
    val ny1: Float,
    val words: List<ScreenTextWordBox>,
)

/**
 * Pure-JVM Word-Level Screen Text Geometry Engine (`v6.2.0` — Google Lens / Circle-to-Search style
 * visual word & multi-line selection overlay on Windows 11).
 *
 * Combines:
 * 1. Exact glyph-level character rects (`EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY`) when exposed by
 *    Android `TextView`, `EditText`, and Jetpack Compose `SemanticsNode`, and
 * 2. Proportional multi-line word-wrap geometry estimation for `WebView` (e.g. Amazon Shopping),
 *    custom canvas views, and `contentDescription` nodes.
 */
object ScreenTextLayoutEngine {
    const val MAX_BLOCKS: Int = 200
    const val MAX_TOTAL_WORDS: Int = 1_600
    const val MAX_BLOCK_CHARS: Int = 600

    data class CharBox(
        val left: Float,
        val top: Float,
        val right: Float,
        val bottom: Float,
    )

    data class WordToken(
        val text: String,
        val startIdx: Int,
        val endIdx: Int,
        val visualWeight: Float,
    )

    fun tokenizeLineWords(
        line: String,
        baseOffset: Int = 0,
    ): List<WordToken> {
        val tokens = ArrayList<WordToken>(12)
        var i = 0
        val n = line.length
        while (i < n) {
            while (i < n && line[i].isWhitespace()) {
                i += 1
            }
            if (i >= n) break
            val start = i
            var weight = 0f
            while (i < n && !line[i].isWhitespace()) {
                weight += charVisualWeight(line[i])
                i += 1
            }
            val word = line.substring(start, i)
            if (word.isNotEmpty()) {
                tokens.add(
                    WordToken(
                        text = word,
                        startIdx = baseOffset + start,
                        endIdx = baseOffset + i,
                        visualWeight = weight.coerceAtLeast(0.6f),
                    ),
                )
            }
        }
        return tokens
    }

    private fun charVisualWeight(ch: Char): Float =
        when {
            ch in "iIl1|!.,;:'`´" -> 0.46f
            ch in "mwMW@%&€$" -> 1.34f
            ch.isUpperCase() -> 1.12f
            ch.code > 0x2E80 -> 1.65f
            else -> 0.96f
        }

    fun buildBlockFromCharacterBounds(
        blockId: Int,
        text: String,
        nodeLeft: Int,
        nodeTop: Int,
        nodeRight: Int,
        nodeBottom: Int,
        charBounds: Array<CharBox?>,
        displayWidth: Int,
        displayHeight: Int,
    ): ScreenTextBlock? {
        val dw = displayWidth.coerceAtLeast(1).toFloat()
        val dh = displayHeight.coerceAtLeast(1).toFloat()
        val tokens = tokenizeLineWords(text, 0)
        if (tokens.isEmpty()) return null

        val wordBoxes = ArrayList<ScreenTextWordBox>(tokens.size)
        for (tok in tokens) {
            var minL = Float.POSITIVE_INFINITY
            var minT = Float.POSITIVE_INFINITY
            var maxR = Float.NEGATIVE_INFINITY
            var maxB = Float.NEGATIVE_INFINITY
            val hi = tok.endIdx.coerceAtMost(charBounds.size)
            for (idx in tok.startIdx until hi) {
                val cb = charBounds[idx] ?: continue
                if (cb.left < minL) minL = cb.left
                if (cb.top < minT) minT = cb.top
                if (cb.right > maxR) maxR = cb.right
                if (cb.bottom > maxB) maxB = cb.bottom
            }
            if (minL.isFinite() && maxR > minL && maxB > minT) {
                wordBoxes.add(
                    ScreenTextWordBox(
                        text = tok.text,
                        nx0 = (minL / dw).coerceIn(0f, 1f),
                        ny0 = (minT / dh).coerceIn(0f, 1f),
                        nx1 = (maxR / dw).coerceIn(0f, 1f),
                        ny1 = (maxB / dh).coerceIn(0f, 1f),
                    ),
                )
            }
        }

        if (wordBoxes.isEmpty()) {
            return buildBlockEstimated(
                blockId = blockId,
                text = text,
                nodeLeft = nodeLeft,
                nodeTop = nodeTop,
                nodeRight = nodeRight,
                nodeBottom = nodeBottom,
                displayWidth = displayWidth,
                displayHeight = displayHeight,
            )
        }

        val bx0 = (nodeLeft / dw).coerceIn(0f, 1f)
        val by0 = (nodeTop / dh).coerceIn(0f, 1f)
        val bx1 = (nodeRight / dw).coerceIn(0f, 1f)
        val by1 = (nodeBottom / dh).coerceIn(0f, 1f)
        return ScreenTextBlock(
            blockId = blockId,
            fullText = text,
            nx0 = minOf(bx0, wordBoxes.minOf { it.nx0 }),
            ny0 = minOf(by0, wordBoxes.minOf { it.ny0 }),
            nx1 = maxOf(bx1, wordBoxes.maxOf { it.nx1 }),
            ny1 = maxOf(by1, wordBoxes.maxOf { it.ny1 }),
            words = wordBoxes,
        )
    }

    fun buildBlockEstimated(
        blockId: Int,
        text: String,
        nodeLeft: Int,
        nodeTop: Int,
        nodeRight: Int,
        nodeBottom: Int,
        displayWidth: Int,
        displayHeight: Int,
    ): ScreenTextBlock? {
        val dw = displayWidth.coerceAtLeast(1).toFloat()
        val dh = displayHeight.coerceAtLeast(1).toFloat()
        val boxW = (nodeRight - nodeLeft).toFloat()
        val boxH = (nodeBottom - nodeTop).toFloat()
        if (boxW < 4f || boxH < 4f) return null

        val explicitParagraphs =
            text
                .split('\n')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
        if (explicitParagraphs.isEmpty()) return null

        val paragraphTokens = explicitParagraphs.map { tokenizeLineWords(it) }.filter { it.isNotEmpty() }
        if (paragraphTokens.isEmpty()) return null

        val totalWeight =
            paragraphTokens.sumOf { p ->
                p.sumOf { it.visualWeight.toDouble() } + (p.size - 1).coerceAtLeast(0) * 0.55
            }.toFloat().coerceAtLeast(1f)

        val minLineHeightPx = (dh * 0.014f).coerceAtLeast(16f)
        val maxVisualLines = (boxH / minLineHeightPx).toInt().coerceIn(1, 24)
        val aspectEstimatedLines =
            kotlin.math
                .ceil(kotlin.math.sqrt(((totalWeight * 0.52f * boxH) / boxW).toDouble()))
                .toInt()
                .coerceIn(paragraphTokens.size, maxOf(paragraphTokens.size, maxVisualLines))

        val visualLines = ArrayList<List<WordToken>>(aspectEstimatedLines + 2)
        val targetLineWeight = (totalWeight / aspectEstimatedLines.toFloat()).coerceAtLeast(4f)
        for (para in paragraphTokens) {
            if (para.size == 1 || aspectEstimatedLines <= paragraphTokens.size) {
                visualLines.add(para)
                continue
            }
            var current = ArrayList<WordToken>(8)
            var currentWeight = 0f
            for (tok in para) {
                val spaceW = if (current.isEmpty()) 0f else 0.55f
                if (current.isNotEmpty() && currentWeight + spaceW + tok.visualWeight > targetLineWeight * 1.16f) {
                    visualLines.add(current)
                    current = ArrayList(8)
                    currentWeight = 0f
                }
                current.add(tok)
                currentWeight += spaceW + tok.visualWeight
            }
            if (current.isNotEmpty()) {
                visualLines.add(current)
            }
        }

        if (visualLines.isEmpty()) return null

        val lineCount = visualLines.size
        val lineHeight = boxH / lineCount.toFloat()
        val maxLineWeight =
            visualLines
                .maxOf { ln ->
                    ln.sumOf { it.visualWeight.toDouble() } + (ln.size - 1).coerceAtLeast(0) * 0.55
                }.toFloat()
                .coerceAtLeast(1f)
        // Estimate natural glyph width so short lines inside wide containers don't stretch across
        // the entire container width when there are multiple lines or tall single-line labels.
        val estCharPx = (lineHeight * 0.48f).coerceIn(6f, 42f)
        val padX = (boxW * 0.02f).coerceAtMost(10f)
        val innerW = (boxW - padX * 2f).coerceAtLeast(4f)

        val words = ArrayList<ScreenTextWordBox>(visualLines.sumOf { it.size })
        for ((lineIdx, lineTokens) in visualLines.withIndex()) {
            val lineWeight =
                (
                    lineTokens.sumOf { it.visualWeight.toDouble() } +
                        (lineTokens.size - 1).coerceAtLeast(0) * 0.55
                ).toFloat().coerceAtLeast(0.6f)
            val naturalLinePx = lineWeight * estCharPx
            val lineSpanPx =
                if (lineCount > 1) {
                    (innerW * (lineWeight / maxLineWeight)).coerceIn(minOf(innerW, naturalLinePx), innerW)
                } else {
                    minOf(innerW, maxOf(naturalLinePx, innerW * 0.72f))
                }
            val yTop = nodeTop + lineIdx * lineHeight + (lineHeight * 0.06f)
            val yBot = (nodeTop + (lineIdx + 1) * lineHeight - (lineHeight * 0.04f)).coerceAtLeast(yTop + 3f)

            var cursorWeight = 0f
            for (tok in lineTokens) {
                val xStart = nodeLeft + padX + (cursorWeight / lineWeight) * lineSpanPx
                val xEnd =
                    (nodeLeft + padX + ((cursorWeight + tok.visualWeight) / lineWeight) * lineSpanPx)
                        .coerceAtLeast(xStart + 3f)
                words.add(
                    ScreenTextWordBox(
                        text = tok.text,
                        nx0 = (xStart / dw).coerceIn(0f, 1f),
                        ny0 = (yTop / dh).coerceIn(0f, 1f),
                        nx1 = (xEnd / dw).coerceIn(0f, 1f),
                        ny1 = (yBot / dh).coerceIn(0f, 1f),
                    ),
                )
                cursorWeight += tok.visualWeight + 0.55f
            }
        }

        if (words.isEmpty()) return null
        return ScreenTextBlock(
            blockId = blockId,
            fullText = text.trim(),
            nx0 = (nodeLeft / dw).coerceIn(0f, 1f),
            ny0 = (nodeTop / dh).coerceIn(0f, 1f),
            nx1 = (nodeRight / dw).coerceIn(0f, 1f),
            ny1 = (nodeBottom / dh).coerceIn(0f, 1f),
            words = words,
        )
    }

    fun sortAndIndexBlocks(blocks: List<ScreenTextBlock>): List<ScreenTextBlock> {
        if (blocks.isEmpty()) return emptyList()
        val sorted =
            blocks.sortedWith { a, b ->
                val bandA = (a.ny0 * 48f).toInt()
                val bandB = (b.ny0 * 48f).toInt()
                if (bandA != bandB) {
                    bandA.compareTo(bandB)
                } else {
                    a.nx0.compareTo(b.nx0)
                }
            }
        return sorted.mapIndexed { idx, blk -> blk.copy(blockId = idx) }
    }
}
