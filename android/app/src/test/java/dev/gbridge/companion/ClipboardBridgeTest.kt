package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class ClipboardBridgeTest {
    @Test
    fun hundredAlternatingCopiesProduceZeroEchoLoops() {
        val pcPort = InMemoryClipboardPort()
        val phonePort = InMemoryClipboardPort()
        val pc = ClipboardSyncEngine("dev-pc", pcPort)
        val phone = ClipboardSyncEngine("dev-pixel", phonePort)

        for (round in 0 until 100) {
            val nowMs = 1_760_000_000_000L + round * 15L
            val text = "clipboard-sync-$round"
            val bytes = text.toByteArray(StandardCharsets.UTF_8)
            val sender = if (round % 2 == 0) pc else phone
            val receiver = if (round % 2 == 0) phone else pc
            val receiverPort = if (round % 2 == 0) phonePort else pcPort

            val emitted =
                sender.onLocalCopy(
                    ClipboardItem(
                        kind = ClipboardContentKind.TEXT,
                        mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                        bytes = bytes,
                        isSensitive = false,
                    ),
                    nowMs,
                )
            assertTrue("Expected EmitOffer at round $round", emitted is LocalClipboardDecision.EmitOffer)
            val offer = (emitted as LocalClipboardDecision.EmitOffer).offer

            val applied = receiver.onRemoteOffer(offer, nowMs)
            assertTrue("Expected Applied at round $round", applied is RemoteClipboardDecision.Applied)
            assertEquals(text, String(receiverPort.readCurrent()!!.bytes, StandardCharsets.UTF_8))

            // OS echo callback immediately after remote write MUST be suppressed (0 loops)
            val echo =
                receiver.onLocalCopy(
                    ClipboardItem(
                        kind = ClipboardContentKind.TEXT,
                        mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                        bytes = bytes,
                        isSensitive = false,
                    ),
                    nowMs + 5L,
                )
            assertEquals(LocalClipboardDecision.SuppressedEcho, echo)
        }

        assertEquals(50L, pc.sentCount())
        assertEquals(50L, pc.receivedCount())
        assertEquals(50L, pc.suppressedLoopCount())
        assertEquals(50L, phone.sentCount())
        assertEquals(50L, phone.receivedCount())
        assertEquals(50L, phone.suppressedLoopCount())
    }

    @Test
    fun extraIsSensitiveDropsPasswordWithZeroOffersAndRedactedToString() {
        val port = InMemoryClipboardPort()
        val engine = ClipboardSyncEngine("dev-pixel", port)
        val secret = "SuperSecret-Pixel-Pass!42"
        val item =
            ClipboardItem(
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                bytes = secret.toByteArray(StandardCharsets.UTF_8),
                isSensitive = true,
            )

        assertFalse("toString must redact clipboard text", item.toString().contains(secret))
        assertEquals(LocalClipboardDecision.DroppedSensitive, engine.onLocalCopy(item, 1_000L))
        assertEquals(1L, engine.suppressedSensitiveCount())
        assertEquals(0L, engine.sentCount())
    }

    @Test
    fun lazyImageAnnouncesWithoutInlinePayloadAndRejectsCorruptedDigest() {
        val port = InMemoryClipboardPort()
        val sender = ClipboardSyncEngine("dev-pixel", port)
        val receiver = ClipboardSyncEngine("dev-pc", InMemoryClipboardPort())
        val png = ByteArray(1024) { (it % 251).toByte() }

        val emitted =
            sender.onLocalCopy(
                ClipboardItem(
                    kind = ClipboardContentKind.IMAGE,
                    mimeType = "image/png",
                    bytes = png,
                    isSensitive = false,
                ),
                2_000L,
            )
        val offer = (emitted as LocalClipboardDecision.EmitOffer).offer
        assertNull("Images must not embed inline payload", offer.inlinePayload)

        val remoteDecision = receiver.onRemoteOffer(offer, 2_000L)
        assertTrue(remoteDecision is RemoteClipboardDecision.NeedsLazyFetch)

        // Tampered inline text digest is rejected
        val badTextOffer =
            ClipboardOfferRecord(
                offerId = "bad-1",
                originDeviceId = "dev-pixel",
                originSeq = 99L,
                sha256 = ByteArray(32) { 0x11.toByte() },
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                byteSize = 5L,
                inlinePayload = "hello".toByteArray(StandardCharsets.UTF_8),
            )
        assertTrue(receiver.onRemoteOffer(badTextOffer, 2_100L) is RemoteClipboardDecision.Rejected)
    }
}
