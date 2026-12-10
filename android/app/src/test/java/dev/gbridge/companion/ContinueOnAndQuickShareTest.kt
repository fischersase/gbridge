package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ContinueOnAndQuickShareTest {
    @Test
    fun validatesSafeContinueOnUrlsAndRespectsOptInToggle() {
        val ctrl = ContinueOnAndQuickShareController()
        val ok =
            ctrl.publishForegroundTask(
                packageName = "com.android.chrome",
                appLabel = "Chrome",
                title = "gbridge Docs",
                url = "https://github.com/fischersase/gbridge",
                observedUnixMs = 1_000L,
            )
        assertNotNull(ok)
        assertEquals("https://github.com/fischersase/gbridge", ctrl.currentTask()?.url)

        // Rejects unsafe javascript:/file: schemes
        assertNull(
            ctrl.publishForegroundTask(
                packageName = "com.android.chrome",
                appLabel = "Chrome",
                title = "XSS",
                url = "javascript:alert(1)",
                observedUnixMs = 2_000L,
            ),
        )

        // Opting out clears active Continue On state immediately
        ctrl.setContinueOnEnabled(false)
        assertNull(ctrl.currentTask())
    }

    @Test
    fun defaultsQuickShareToPairedOnlyAndMigratesUsbSeamlessly() {
        val ctrl = ContinueOnAndQuickShareController()
        assertEquals(QuickShareVisibility.PAIRED_DEVICES_ONLY, ctrl.visibility())
        assertEquals(AndroidTransportMode.WIFI_LAN, ctrl.transportMode())

        assertEquals(AndroidTransportMode.USB3_BOOST, ctrl.onUsbCableChanged(true))
        assertEquals(1, ctrl.usbMigrationCount())
        assertEquals(AndroidTransportMode.WIFI_LAN, ctrl.onUsbCableChanged(false))
        assertEquals(2, ctrl.usbMigrationCount())
    }
}
