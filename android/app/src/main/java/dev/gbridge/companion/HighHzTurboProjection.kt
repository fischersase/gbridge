package dev.gbridge.companion

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.DisplayMetrics
import android.view.Surface
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicLong

/**
 * Optional Dormant 60 Hz (`60 fps`) Hardware Turbo Controller (`v5.2.0`).
 *
 * Android 14–16 hard-caps `AccessibilityService.takeScreenshotOfWindow` in `system_server` at
 * `333 ms` (`3.0 Hz`). Users who want fluid `60 Hz` (`60 fps`, `< 20 ms` latency) can tap
 * **"60-Hz-Turbo"** once in the `gbridge` Pixel app:
 * - Creates **one** `VirtualDisplay` with `surface = null` (**`0.0 Hz` idle — 0 frames, 0% CPU/GPU**
 *   whenever no app is open on Windows!).
 * - When an app is clicked on Windows, [attachEncoderSurface] connects the H.264 hardware encoder
 *   `Surface` dynamically via `VirtualDisplay.setSurface(surface)` with **0 taps on the phone**!
 * - When closed, minimized, or touched on the phone, [detachEncoderSurface] sets `surface = null`
 *   immediately (`0.0 Hz`).
 */
object HighHzTurboProjectionController {
    private const val VAULT_KEY_PREFER_60HZ = "prefer_60hz_turbo_default_v53"
    private val lock = Any()
    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }

    @Volatile
    private var projection: MediaProjection? = null

    @Volatile
    private var virtualDisplay: VirtualDisplay? = null

    @Volatile
    private var attachedSurface: Surface? = null

    @Volatile
    private var attachedWidth: Int = 1080

    @Volatile
    private var attachedHeight: Int = 2400

    @Volatile
    private var attachedDpi: Int = 420

    /**
     * 60 Hz mode is enabled **by default (`true`)** unless the user explicitly toggles it off.
     */
    fun isPreferred60Hz(vault: SecretVault): Boolean {
        val raw = vault.getBytes(VAULT_KEY_PREFER_60HZ) ?: return true
        return raw.isEmpty() || raw[0] != 0.toByte()
    }

    fun setPreferred60Hz(
        vault: SecretVault,
        enabled: Boolean,
    ) {
        vault.putBytes(VAULT_KEY_PREFER_60HZ, byteArrayOf(if (enabled) 1 else 0))
    }

    fun createConsentIntent(context: Context): Intent? {
        val mgr = context.getSystemService(MediaProjectionManager::class.java) ?: return null
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            mgr.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay())
        } else {
            mgr.createScreenCaptureIntent()
        }
    }

    fun isTurboReady(): Boolean = synchronized(lock) { projection != null && virtualDisplay != null }

    fun currentProjection(): MediaProjection? = synchronized(lock) { projection }

    fun activateFromForegroundService(
        context: Context,
        resultCode: Int,
        resultData: Intent,
    ): Boolean {
        val appCtx = context.applicationContext
        val mgr = appCtx.getSystemService(MediaProjectionManager::class.java) ?: return false
        val wm = appCtx.getSystemService(WindowManager::class.java)
        val maxBounds = runCatching { wm?.maximumWindowMetrics?.bounds }.getOrNull()
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm?.defaultDisplay?.getRealMetrics(metrics)
        val initW = (maxBounds?.width()?.takeIf { it > 0 } ?: metrics.widthPixels.takeIf { it > 0 } ?: 1080).coerceAtLeast(320)
        val initH = (maxBounds?.height()?.takeIf { it > 0 } ?: metrics.heightPixels.takeIf { it > 0 } ?: 2400).coerceAtLeast(320)
        val initDpi = (metrics.densityDpi.takeIf { it > 0 } ?: 420).coerceIn(120, 640)

        synchronized(lock) {
            releaseLocked()
            val mp = runCatching { mgr.getMediaProjection(resultCode, resultData) }.getOrNull() ?: return false
            val callback =
                object : MediaProjection.Callback() {
                    override fun onStop() {
                        synchronized(lock) {
                            releaseLocked()
                        }
                        TurboProjectionForegroundService.stop(appCtx)
                    }
                }
            mp.registerCallback(callback, mainHandler)
            val vd =
                runCatching {
                    mp.createVirtualDisplay(
                        "gbridge-60hz-turbo",
                        initW,
                        initH,
                        initDpi,
                        DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                        // 0.0 Hz dormant until an app is actively open on Windows
                        null,
                        null,
                        mainHandler,
                    )
                }.getOrNull()
            if (vd == null) {
                runCatching { mp.stop() }
                return false
            }
            projection = mp
            virtualDisplay = vd
            return true
        }
    }

    fun attachEncoderSurface(
        width: Int,
        height: Int,
        dpi: Int,
        surface: Surface,
    ): Boolean {
        synchronized(lock) {
            val vd = virtualDisplay ?: return false
            if (projection == null) return false
            val safeW = width.coerceAtLeast(320)
            val safeH = height.coerceAtLeast(320)
            val safeDpi = dpi.coerceIn(120, 640)
            return runCatching {
                vd.setSurface(null)
                vd.resize(safeW, safeH, safeDpi)
                vd.setSurface(surface)
                attachedSurface = surface
                attachedWidth = safeW
                attachedHeight = safeH
                attachedDpi = safeDpi
                true
            }.getOrDefault(false)
        }
    }

    /**
     * Forces `SurfaceFlinger` to immediately push a fresh buffer into `VirtualDisplay` when an
     * app opens onto a completely static screen with zero dirty regions.
     */
    fun nudgeVirtualDisplay() {
        synchronized(lock) {
            val vd = virtualDisplay ?: return
            val surf = attachedSurface ?: return
            if (projection == null) return
            runCatching {
                val altDpi = if (attachedDpi < 600) attachedDpi + 1 else attachedDpi - 1
                vd.resize(attachedWidth, attachedHeight, altDpi)
                vd.resize(attachedWidth, attachedHeight, attachedDpi)
                vd.setSurface(surf)
            }
        }
    }

    fun detachEncoderSurface() {
        synchronized(lock) {
            attachedSurface = null
            runCatching { virtualDisplay?.setSurface(null) }
        }
    }

    fun stopTurbo(context: Context) {
        synchronized(lock) {
            releaseLocked()
        }
        TurboProjectionForegroundService.stop(context.applicationContext)
    }

    private fun releaseLocked() {
        LanAudioCaptureController.stopCapture(null)
        attachedSurface = null
        runCatching { virtualDisplay?.setSurface(null) }
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        val mp = projection
        projection = null
        if (mp != null) {
            runCatching { mp.stop() }
        }
    }
}

/**
 * Android 14–16 compliant Foreground Service (`foregroundServiceType="mediaProjection"`) hosting
 * the dormant `VirtualDisplay` session when the user explicitly toggles on **60-Hz-Turbo**.
 */
class TurboProjectionForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        if (intent?.action == ACTION_STOP) {
            HighHzTurboProjectionController.detachEncoderSurface()
            stopSelf()
            return START_NOT_STICKY
        }

        ensureChannel()
        val hasAudioPerm = LanAudioCaptureController.isRecordAudioGranted(applicationContext)
        val primaryFgsTypes =
            if (hasAudioPerm) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION or
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            }
        val fgsOk =
            runCatching {
                startForeground(
                    NOTIFICATION_ID,
                    buildNotification(),
                    primaryFgsTypes,
                )
            }.recoverCatching {
                startForeground(
                    NOTIFICATION_ID,
                    buildNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
                )
            }.isSuccess
        if (!fgsOk) {
            stopSelf()
            return START_NOT_STICKY
        }

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED) ?: Activity.RESULT_CANCELED
        val resultData: Intent? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent?.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent?.getParcelableExtra(EXTRA_RESULT_DATA)
            }

        if (resultCode != Activity.RESULT_OK || resultData == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        val activated =
            HighHzTurboProjectionController.activateFromForegroundService(
                context = applicationContext,
                resultCode = resultCode,
                resultData = resultData,
            )
        if (!activated) {
            stopSelf()
            return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        HighHzTurboProjectionController.detachEncoderSurface()
        super.onDestroy()
    }

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch =
            NotificationChannel(
                CHANNEL_ID,
                "gbridge 60-Hz-Turbo",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(): Notification {
        val openApp =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        return NotificationCompat
            .Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_gbridge)
            .setContentTitle(getString(R.string.turbo_notification_title))
            .setContentText(getString(R.string.turbo_notification_body))
            .setOngoing(true)
            .setContentIntent(openApp)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "gbridge_turbo_60hz_channel"
        private const val NOTIFICATION_ID = 1004
        private const val ACTION_START = "dev.gbridge.companion.ACTION_START_TURBO_60HZ"
        private const val ACTION_STOP = "dev.gbridge.companion.ACTION_STOP_TURBO_60HZ"
        private const val EXTRA_RESULT_CODE = "dev.gbridge.companion.EXTRA_TURBO_RESULT_CODE"
        private const val EXTRA_RESULT_DATA = "dev.gbridge.companion.EXTRA_TURBO_RESULT_DATA"

        fun startWithConsent(
            context: Context,
            resultCode: Int,
            resultData: Intent,
        ) {
            val intent =
                Intent(context, TurboProjectionForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_RESULT_CODE, resultCode)
                    putExtra(EXTRA_RESULT_DATA, resultData)
                }
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, TurboProjectionForegroundService::class.java))
            }
        }
    }
}

/**
 * Translucent 1-tap consent trampoline (`v6.3.0`) launched automatically when an app stream or
 * PC Audio toggle requests `60 Hz + PC Audio` after an APK update or phone reboot.
 * Throttled so dismissing it never spams the user.
 */
class TurboAutoConsentActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!LanAudioCaptureController.isRecordAudioGranted(this)) {
            requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), REQ_RECORD_AUDIO)
        } else {
            proceedToProjectionOrFinish()
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_RECORD_AUDIO) {
            proceedToProjectionOrFinish()
        }
    }

    private fun proceedToProjectionOrFinish() {
        if (!HighHzTurboProjectionController.isTurboReady()) {
            val intent = HighHzTurboProjectionController.createConsentIntent(this)
            if (intent != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQ_PROJECTION)
                return
            }
        }
        finish()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?,
    ) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PROJECTION && resultCode == RESULT_OK && data != null) {
            HighHzTurboProjectionController.setPreferred60Hz(AndroidKeystoreVault(applicationContext), true)
            TurboProjectionForegroundService.startWithConsent(applicationContext, resultCode, data)
        }
        finish()
    }

    companion object {
        private const val REQ_RECORD_AUDIO = 6301
        private const val REQ_PROJECTION = 6302
        private const val AUTO_PROMPT_COOLDOWN_MS = 45_000L
        private val lastPromptElapsedMs = AtomicLong(0L)

        fun requestIfNeeded(
            context: Context,
            forcePrompt: Boolean,
        ) {
            val appCtx = context.applicationContext
            val km = appCtx.getSystemService(KeyguardManager::class.java)
            if (km?.isDeviceLocked == true) return
            val vault = AndroidKeystoreVault(appCtx)
            if (!forcePrompt && !HighHzTurboProjectionController.isPreferred60Hz(vault)) {
                return
            }
            val now = SystemClock.elapsedRealtime()
            val prev = lastPromptElapsedMs.get()
            if (!forcePrompt && prev > 0L && (now - prev) < AUTO_PROMPT_COOLDOWN_MS) {
                return
            }
            lastPromptElapsedMs.set(now)
            val intent =
                Intent(appCtx, TurboAutoConsentActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                }
            runCatching { appCtx.startActivity(intent) }
        }
    }
}
