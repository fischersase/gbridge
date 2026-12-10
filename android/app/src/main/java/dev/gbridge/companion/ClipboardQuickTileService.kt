package dev.gbridge.companion

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import androidx.activity.ComponentActivity
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Android Quick Settings tile enabling 1-tap `Pixel -> Windows` clipboard push without ADB.
 */
class ClipboardQuickTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            state = Tile.STATE_INACTIVE
            label = getString(R.string.quick_tile_clipboard_label)
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val intent =
            Intent(applicationContext, ClipboardCaptureTrampolineActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi =
                PendingIntent.getActivity(
                    applicationContext,
                    2088,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}

/**
 * Sub-25ms transparent focus trampoline invoked either silently by
 * [CompanionControlAccessibilityService] whenever a copy occurs on Android 10–16 (where background
 * apps cannot read `ClipboardManager.primaryClip` without Activity focus) or manually via
 * [ClipboardQuickTileService].
 */
class ClipboardCaptureTrampolineActivity : ComponentActivity() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var silentMode: Boolean = false
    private var capturedOnce: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        silentMode = intent?.getBooleanExtra(EXTRA_SILENT, false) == true
        if (silentMode) {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
        super.onCreate(savedInstanceState)
        window?.apply {
            addFlags(
                android.view.WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                    android.view.WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE,
            )
            clearFlags(android.view.WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            setLayout(1, 1)
        }
        runCatching { LanBridgeRuntime.ensureStarted(applicationContext) }
        scheduleGuaranteedDismiss()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        capturedOnce = false
        silentMode = intent.getBooleanExtra(EXTRA_SILENT, false)
        scheduleGuaranteedDismiss()
    }

    private fun scheduleGuaranteedDismiss() {
        mainHandler.postDelayed(
            {
                if (!isFinishing) {
                    tryCaptureAndFinish(allowEmptyFinish = true)
                }
            },
            140L,
        )
    }

    override fun onResume() {
        super.onResume()
        mainHandler.postDelayed(
            {
                if (!capturedOnce && !isFinishing) {
                    tryCaptureAndFinish(allowEmptyFinish = true)
                }
            },
            35L,
        )
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && !capturedOnce) {
            tryCaptureAndFinish(allowEmptyFinish = true)
        }
    }

    private fun tryCaptureAndFinish(allowEmptyFinish: Boolean) {
        if (capturedOnce) return
        val text = LanBridgeRuntime.refreshClipboardFromForegroundAndReadText()
        if (text.isNullOrEmpty() && !allowEmptyFinish) {
            return
        }
        capturedOnce = true
        pendingProbeLatch.getAndSet(null)?.let { pair ->
            pair.first.set(text)
            pair.second.countDown()
        }
        if (!silentMode) {
            Toast.makeText(this, getString(R.string.quick_tile_clipboard_sent), Toast.LENGTH_SHORT).show()
        }
        finish()
        if (silentMode) {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }

    companion object {
        const val EXTRA_SILENT: String = "dev.gbridge.companion.EXTRA_CLIPBOARD_PROBE_SILENT"
        private val pendingProbeLatch =
            AtomicReference<Pair<AtomicReference<String?>, CountDownLatch>?>(null)

        fun createSilentProbeIntent(context: Context): Intent =
            Intent(context, ClipboardCaptureTrampolineActivity::class.java).apply {
                putExtra(EXTRA_SILENT, true)
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
            }

        /**
         * Launches the sub-60ms 1x1 silent Activity probe from an AccessibilityService/worker thread
         * and waits up to [timeoutMs] for the foreground clipboard read to finish.
         */
        fun probeClipboardBlocking(
            context: Context,
            timeoutMs: Long = 220L,
        ): String? {
            val holder = AtomicReference<String?>(null)
            val latch = CountDownLatch(1)
            pendingProbeLatch.set(holder to latch)
            val started =
                runCatching {
                    context.startActivity(createSilentProbeIntent(context))
                }.isSuccess
            if (!started) {
                pendingProbeLatch.compareAndSet(holder to latch, null)
                return null
            }
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            return holder.get()
        }
    }
}
