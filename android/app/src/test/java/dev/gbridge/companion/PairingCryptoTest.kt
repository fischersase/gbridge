package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingCryptoTest {
    @Test
    fun matchesRustDeterministicCrossPlatformVector() {
        // Must stay byte-for-byte identical to `core/crates/gbridge-crypto/src/pairing.rs`
        // (`deterministic_cross_platform_test_vector`).
        val secret = ByteArray(32) { 0x42.toByte() }
        val peerA =
            PeerPairingContribution(
                ed25519PublicKey = ByteArray(32) { 0x11.toByte() },
                x25519EphemeralPublicKey = ByteArray(32) { 0x22.toByte() },
                nonce = ByteArray(16) { 0x33.toByte() },
            )
        val peerB =
            PeerPairingContribution(
                ed25519PublicKey = ByteArray(32) { 0xAA.toByte() },
                x25519EphemeralPublicKey = ByteArray(32) { 0xBB.toByte() },
                nonce = ByteArray(16) { 0xCC.toByte() },
            )

        val txAB = PairingCrypto.deriveSasAndConfirmKey(secret, peerA, peerB)
        val txBA = PairingCrypto.deriveSasAndConfirmKey(secret, peerB, peerA)

        assertEquals("347 599", txAB.sasCode)
        assertEquals(txAB.sasCode, txBA.sasCode)

        val macA = txAB.computeConfirmMac(peerA.ed25519PublicKey)
        val macB = txBA.computeConfirmMac(peerB.ed25519PublicKey)
        assertEquals(
            "a9ab257a22159e48963c045288e7fda9b7fb06540823214ca0fd9a7c47b6f0e3",
            bytesToHex(macA),
        )
        assertEquals(
            "0446e7a0fd307f5793b993f65f74981dad412c9fcc3da49eea34f65d6c86b79c",
            bytesToHex(macB),
        )

        assertTrue(txBA.verifyPeerMac(peerA.ed25519PublicKey, macA))
        assertTrue(txAB.verifyPeerMac(peerB.ed25519PublicKey, macB))

        // Tampering with a single bit of the confirmation MAC must fail verification.
        val tamperedMac = macA.copyOf()
        tamperedMac[0] = (tamperedMac[0].toInt() xor 0x01).toByte()
        assertFalse(txBA.verifyPeerMac(peerA.ed25519PublicKey, tamperedMac))

        // Fingerprint short device ID matches Rust's `DeviceFingerprint::short_device_id`.
        val fpA = DeviceFingerprint.fromEd25519PublicKey(peerA.ed25519PublicKey)
        assertEquals("02d449a31fbb267c", fpA.shortDeviceId())
        assertEquals(
            "02d449a31fbb267c8f352e9968a79e3e5fc95c1bbeaa502fd6454ebde5a4bedc",
            fpA.toHex(),
        )
    }

    @Test
    fun qrPayloadRoundTripsAndRejectsTamperedDeviceId() {
        val ed = ByteArray(32) { 0x11.toByte() }
        val x = ByteArray(32) { 0x22.toByte() }
        val nonce = ByteArray(16) { 0x33.toByte() }
        val deviceId = DeviceFingerprint.fromEd25519PublicKey(ed).shortDeviceId()

        val payload =
            PairingQrPayload(
                version = 1,
                deviceId = deviceId,
                ed25519PublicKey = ed,
                x25519EphemeralPublicKey = x,
                nonce = nonce,
                endpointHint = "192.168.1.10:42420",
            )
        val uri = payload.toUri()
        assertTrue(uri.startsWith("gbridge://pair/v1?"))

        val parsed = PairingQrPayload.parseUri(uri).getOrThrow()
        assertEquals(payload, parsed)

        // Tampered `id` must be rejected because `id` is bound to SHA-256(ed).
        val tampered = uri.replaceFirst(deviceId, "0000000000000000")
        assertTrue(PairingQrPayload.parseUri(tampered).isFailure)

        // Wrong URI scheme must be rejected.
        assertTrue(PairingQrPayload.parseUri("https://example.invalid/pair").isFailure)
    }

    @Test
    fun ephemeralX25519PairingAgreesOnSasAndDetectsMitm() {
        val desktopEd = ByteArray(32) { (it + 1).toByte() }
        val pixelEd = ByteArray(32) { (it + 65).toByte() }
        val mitmEd = ByteArray(32) { (it + 129).toByte() }

        val desktopSession = EphemeralPairingSession.start(desktopEd)
        val pixelSession = EphemeralPairingSession.start(pixelEd)
        val mitmSession = EphemeralPairingSession.start(mitmEd)

        val desktopPub = desktopSession.localContribution()
        val pixelPub = pixelSession.localContribution()

        val desktopTx = desktopSession.complete(pixelPub)
        val pixelTx = pixelSession.complete(desktopPub)

        assertEquals(desktopTx.sasCode, pixelTx.sasCode)
        assertEquals(7, desktopTx.sasCode.length)
        assertEquals(' ', desktopTx.sasCode[3])

        val desktopMac = desktopTx.computeConfirmMac(desktopEd)
        val pixelMac = pixelTx.computeConfirmMac(pixelEd)
        assertTrue(pixelTx.verifyPeerMac(desktopEd, desktopMac))
        assertTrue(desktopTx.verifyPeerMac(pixelEd, pixelMac))

        // MITM session computes a forged confirmation MAC that must be rejected.
        val mitmTx = mitmSession.complete(desktopPub)
        val forgedMac = mitmTx.computeConfirmMac(pixelEd)
        assertFalse(desktopTx.verifyPeerMac(pixelEd, forgedMac))
        assertFalse(desktopTx.toString().contains("confirmKey"))
    }
}
