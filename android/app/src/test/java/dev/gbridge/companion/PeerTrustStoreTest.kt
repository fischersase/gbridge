package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PeerTrustStoreTest {
    @Test
    fun pinsPersistsAndRevokesPeersImmediately() {
        val vault = InMemorySecretVault()
        val store = PeerTrustStore(vault)
        val originalDeviceId = store.localDeviceId()
        assertEquals(16, originalDeviceId.length)

        val fp = DeviceFingerprint.fromEd25519PublicKey(ByteArray(32) { 0x55.toByte() })
        val desktop =
            PairedDesktop(
                deviceId = fp.shortDeviceId(),
                fingerprintHex = fp.toHex(),
                displayName = "Workstation Linux",
                pinnedAtEpochMs = 1_700_000_000_000L,
            )

        store.pinPeer(desktop)
        assertTrue(store.isTrusted(fp.toHex()))

        // Reload from the same encrypted vault -> identity and pinned peer survive restart.
        val reloaded = PeerTrustStore(vault)
        assertEquals(originalDeviceId, reloaded.localDeviceId())
        assertTrue(reloaded.isTrusted(fp.toHex()))
        assertEquals("Workstation Linux", reloaded.listPeers().single().displayName)

        // Revocation immediately clears trust in memory and persisted storage (`FR-PAIR-006`).
        assertTrue(reloaded.revokePeer(fp.toHex()))
        assertFalse(reloaded.isTrusted(fp.toHex()))
        assertTrue(reloaded.listPeers().isEmpty())

        val afterRevokeReload = PeerTrustStore(vault)
        assertFalse(afterRevokeReload.isTrusted(fp.toHex()))
        assertTrue(afterRevokeReload.listPeers().isEmpty())
    }

    @Test
    fun pairingControllerAbortsOnMismatchThenPairsAndRevokes() {
        val vault = InMemorySecretVault()
        val store = PeerTrustStore(vault)
        val controller = PairingController(store, clockEpochMs = { 42L })

        val ed = ByteArray(32) { 0x11.toByte() }
        val x = ByteArray(32) { 0x22.toByte() }
        val nonce = ByteArray(16) { 0x33.toByte() }
        val qr =
            PairingQrPayload(
                version = 1,
                deviceId = DeviceFingerprint.fromEd25519PublicKey(ed).shortDeviceId(),
                ed25519PublicKey = ed,
                x25519EphemeralPublicKey = x,
                nonce = nonce,
            )

        // Invalid URI enters Error state without touching trust store.
        val errState = controller.startFromQrUri("not-a-uri", "Desktop")
        assertTrue(errState is PairingUiState.Error)
        assertTrue(store.listPeers().isEmpty())

        // Valid QR enters VerifySas; rejecting SAS aborts cleanly with zero persisted keys.
        val verifyState = controller.startFromQrUri(qr.toUri(), "ThinkPad")
        assertTrue(verifyState is PairingUiState.VerifySas)
        val abortState = controller.rejectSasMismatch()
        assertEquals(PairingUiState.Aborted, abortState)
        assertTrue(store.listPeers().isEmpty())

        // Re-running and confirming SAS pins the desktop peer; revocation clears it.
        assertTrue(controller.startFromQrUri(qr.toUri(), "ThinkPad") is PairingUiState.VerifySas)
        val pairedState = controller.confirmSasMatch()
        assertTrue(pairedState is PairingUiState.Paired)
        val peer = (pairedState as PairingUiState.Paired).peer
        assertEquals("ThinkPad", peer.displayName)
        assertTrue(store.isTrusted(peer.fingerprintHex))

        assertTrue(controller.revokeDesktop(peer.fingerprintHex))
        assertFalse(store.isTrusted(peer.fingerprintHex))
    }

    @Test
    fun unifiedEnglishStringResourcesAreCompleteAndNonBlank() {
        val enFile = File("src/main/res/values/strings.xml")
        val deFile = File("src/main/res/values-de/strings.xml")
        assertTrue("Expected EN strings.xml at ${enFile.absolutePath}", enFile.exists())
        assertFalse("Unified international English UI must not carry values-de override", deFile.exists())

        val keyRegex = Regex("""<string\s+name="([^"]+)">([^<]+)</string>""")
        val enEntries =
            keyRegex.findAll(enFile.readText()).associate { it.groupValues[1] to it.groupValues[2] }

        assertTrue(enEntries.isNotEmpty())
        assertTrue(enEntries.containsKey("consent_legal_checkbox"))
        assertTrue(enEntries.containsKey("legal_dialog_body"))
        for ((key, value) in enEntries) {
            assertTrue("EN string '$key' must be non-blank", value.isNotBlank())
        }
    }
}
