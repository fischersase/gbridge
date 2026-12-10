package dev.gbridge.companion

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Automatically restarts [CompanionForegroundService] after phone reboot once at least one
 * desktop PC has been enrolled, so the Pixel drive, clipboard, and app launcher work 24/7
 * without manually reopening the Android app.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent?,
    ) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED &&
            intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        runCatching {
            val appCtx = context.applicationContext
            val disp = LanBridgeRuntime.ensureStarted(appCtx)
            if (disp.pairedClientCount() > 0) {
                CompanionForegroundService.start(appCtx, disp.phoneDeviceId)
            }
        }
    }
}
