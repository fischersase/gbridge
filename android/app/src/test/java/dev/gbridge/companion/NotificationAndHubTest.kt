package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationAndHubTest {
    @Test
    fun otpExtractorMatchesEnglishAndGermanCodesAndRejectsFalsePositives() {
        assertEquals("482917", OtpCodeExtractor.extract("Google", "G-482917 is your Google verification code."))
        assertEquals("739201", OtpCodeExtractor.extract("GitHub", "Your sign-in verification code is 739201."))
        assertEquals("847291", OtpCodeExtractor.extract("Sparkasse", "Ihr Sicherheitscode lautet 847-291."))
        assertEquals("482917", OtpCodeExtractor.extract("PayPal", "Einmalcode: 482 917 — nicht teilen!"))
        assertEquals("9042", OtpCodeExtractor.extract("Signal", "Use 4-digit PIN 9042 to verify login"))

        assertNull(OtpCodeExtractor.extract("Parcel", "Your package 482917 arrives today."))
        assertNull(OtpCodeExtractor.extract("Security Receipt", "Login charge €4829 or 1250 EUR confirmed."))
        assertNull(
            OtpCodeExtractor.extract(
                "Security Alert",
                "Call +491704829172 or visit https://example.com/verify/482917",
            ),
        )
        assertNull(OtpCodeExtractor.extract("Login Alert", "Signed in on 2026-12-01 in year 2026."))
    }

    @Test
    fun notificationEngineFiltersOngoingMutedAppsAndDispatchesInlineReply() {
        val engine = NotificationMirrorEngine()
        val ongoing =
            MirroredNotificationRecord(
                key = "k-ongoing",
                packageName = "com.android.systemui",
                appLabel = "System UI",
                title = "Charging",
                body = "85%",
                postedUnixMs = 1_000L,
                ongoing = true,
                actions = emptyList(),
                detectedOtp = null,
            )
        assertNull(engine.onPosted(ongoing))

        val chat =
            MirroredNotificationRecord(
                key = "k-chat",
                packageName = "com.whatsapp",
                appLabel = "WhatsApp",
                title = "Alex",
                body = "Dein Sicherheitscode: 641 820",
                postedUnixMs = 2_000L,
                ongoing = false,
                actions =
                    listOf(
                        NotificationActionRecord(
                            actionId = "action-0",
                            label = "Reply",
                            supportsInlineReply = true,
                            replyPlaceholder = "Message...",
                        ),
                    ),
                detectedOtp = null,
            )
        val stored = engine.onPosted(chat)!!
        assertEquals("641820", stored.detectedOtp)
        assertFalse("toString must redact notification body", stored.toString().contains("641 820"))

        var repliedPayload = ""
        val sent =
            engine.handleInlineReply("k-chat", "action-0", "  On my way! ") { actionId, text ->
                repliedPayload = "$actionId:$text"
                true
            }
        assertTrue(sent)
        assertEquals("action-0:On my way!", repliedPayload)
        assertFalse(engine.handleInlineReply("k-chat", "action-0", "   ") { _, _ -> true })

        engine.setPackageMuted("com.whatsapp", true)
        assertTrue(engine.activeNotifications().isEmpty())
    }

    @Test
    fun hubControllerHandlesRingDndAndForbidsInsecurePort5555() {
        val hub = PhoneHubController()
        var alarmRunning = false

        assertTrue(
            hub.handleRingCommand(
                active = true,
                requestedDurationSecs = 300,
                startAlarm = {
                    alarmRunning = true
                    true
                },
                stopAlarm = { alarmRunning = false },
            ),
        )
        assertTrue(hub.isRinging())
        assertTrue(alarmRunning)
        assertEquals(PhoneHubController.MAX_RING_DURATION_SECS, hub.lastRingDurationSecs())

        assertTrue(
            hub.handleRingCommand(
                active = false,
                requestedDurationSecs = 0,
                startAlarm = { true },
                stopAlarm = { alarmRunning = false },
            ),
        )
        assertFalse(hub.isRinging())
        assertFalse(alarmRunning)

        assertTrue(hub.handleDndSet(true) { true })
        assertTrue(hub.isDndEnabled())
        assertFalse(hub.handleDndSet(false) { false })
        assertTrue(hub.isDndEnabled())

        assertFalse(
            hub.validateWirelessDebuggingHint(
                WirelessDebuggingHint("192.168.1.42", 5555, 0, true),
            ),
        )
        assertTrue(
            hub.validateWirelessDebuggingHint(
                WirelessDebuggingHint("192.168.1.42", 41235, 0, true),
            ),
        )
    }
}
