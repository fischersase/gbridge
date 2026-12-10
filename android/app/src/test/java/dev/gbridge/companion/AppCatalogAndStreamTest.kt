package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppCatalogAndStreamTest {
    @Test
    fun appCatalogSearchesPinnedRecentAndComputesIncrementalDiff() {
        val engine = AppCatalogEngine()
        val diff1 =
            engine.replaceAll(
                listOf(
                    LaunchableAppInfo("com.whatsapp", "WhatsApp", byteArrayOf(1, 2), lastLaunchedUnixMs = 100L),
                    LaunchableAppInfo("org.thoughtcrime.securesms", "Signal", byteArrayOf(3), pinned = true),
                    LaunchableAppInfo("dev.gbridge.companion", "Self", byteArrayOf()),
                    LaunchableAppInfo("bad;pkg", "Injected", byteArrayOf()),
                ),
            )

        assertEquals(2, engine.count())
        assertEquals(2, diff1.upserted.size)
        assertTrue(diff1.removedPackages.isEmpty())

        val ordered = engine.search("")
        assertEquals("Signal", ordered[0].label)
        assertEquals("WhatsApp", ordered[1].label)
        assertEquals(1, engine.search("what").size)

        // Incremental uninstall diff removes Signal while preserving WhatsApp pin
        assertTrue(engine.setPinned("com.whatsapp", true))
        val diff2 =
            engine.replaceAll(
                listOf(
                    LaunchableAppInfo("com.whatsapp", "WhatsApp", byteArrayOf(1, 2)),
                ),
            )
        assertEquals(listOf("org.thoughtcrime.securesms"), diff2.removedPackages)
        assertTrue(engine.search("whatsapp").single().pinned)
    }

    @Test
    fun streamTrackerSupportsMultiWindowFlagSecureAndPhysicalPhoneHandoff() {
        val tracker = StreamLifecycleTracker(maxConcurrentWindows = 3)
        assertNotNull(tracker.registerSession("s1", "com.whatsapp", 2, 540, 1080, 320))
        assertNotNull(tracker.registerSession("s2", "com.android.chrome", 3, 900, 1200, 320))
        assertNotNull(tracker.registerSession("s3", "com.example.bank", 4, 540, 1080, 320))
        assertNull(tracker.registerSession("s4", "com.spotify.music", 5, 540, 1080, 320))

        val secured = tracker.markFlagSecure("s3", true)!!
        assertEquals(AndroidStreamState.FLAG_SECURE_PROTECTED, secured.state)
        assertEquals(StreamLifecycleTracker.FLAG_SECURE_NOTICE, secured.detail)

        // Opening WhatsApp on physical phone cleanly hands off desktop session (`FR-STREAM-007`)
        val handedOff = tracker.onPhysicalPhoneForegroundApp("com.whatsapp")
        assertEquals(1, handedOff.size)
        assertEquals(AndroidStreamState.HANDED_OFF_TO_PHONE, handedOff[0].state)

        // Revocation closes all active streams immediately (`FR-PAIR-006`)
        tracker.closeAllOnRevoke()
        assertTrue(tracker.activeSessions().isEmpty())
        assertFalse(tracker.closeSession("s1"))
    }
}
