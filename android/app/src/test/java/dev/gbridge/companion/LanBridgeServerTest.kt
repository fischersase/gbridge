package dev.gbridge.companion

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files

class LanBridgeServerTest {
    @Test
    fun hkdfAndCounterGcmVectorsMatchRustByteForByte() {
        val dh = ByteArray(32) { 0x11 }
        val cRand = ByteArray(16) { 0x22 }
        val sRand = ByteArray(16) { 0x33 }
        val cEd = ByteArray(32) { 0x44 }
        val sEd = ByteArray(32) { 0x55 }

        val keys = LanBridgeCrypto.deriveSessionKeys(dh, cRand, sRand, cEd, sEd)
        assertEquals(
            "928098f531a1b3e6b8d8459590be75dc27c5508df218be7fcae14b7e327209a5",
            LanBridgeCrypto.toHex(keys.c2sKey),
        )
        assertEquals(
            "d528420bf586a1a38403b9503e0291d17323c63548e8f7a598b1455df226f40d",
            LanBridgeCrypto.toHex(keys.s2cKey),
        )
        assertEquals("fac4876a", LanBridgeCrypto.toHex(keys.c2sSalt))
        assertEquals("f0534913", LanBridgeCrypto.toHex(keys.s2cSalt))
        assertEquals(
            LanBridgeCrypto.computeShieldCode(cEd, sEd),
            LanBridgeCrypto.computeShieldCode(sEd, cEd),
        )

        val plain = "hello pixel".toByteArray(StandardCharsets.UTF_8)
        val sealed0 =
            LanBridgeCrypto.sealCounterGcm(
                keys.c2sKey,
                keys.c2sSalt,
                0L,
                LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                cEd,
                plain,
            )
        val opened0 =
            LanBridgeCrypto.openCounterGcm(
                keys.c2sKey,
                keys.c2sSalt,
                0L,
                LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                cEd,
                sealed0,
            )
        assertArrayEquals(plain, opened0)

        // Replay of seq=0 when expecting seq=1 is rejected:
        assertNull(
            LanBridgeCrypto.openCounterGcm(
                keys.c2sKey,
                keys.c2sSalt,
                1L,
                LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                cEd,
                sealed0,
            ),
        )
        // Direction reflection is rejected:
        assertNull(
            LanBridgeCrypto.openCounterGcm(
                keys.c2sKey,
                keys.c2sSalt,
                0L,
                LanBridgeCrypto.DIR_SERVER_TO_CLIENT,
                cEd,
                sealed0,
            ),
        )
    }

    @Test
    fun fullOneTapEnrollmentForwardSecretHandshakeClipboardAndDirectRootVfs() {
        val tempRoot = Files.createTempDirectory("pixel-directroot").toFile()
        try {
            File(tempRoot, "DCIM/Camera").mkdirs()
            File(tempRoot, "DCIM/Camera/IMG_0001.jpg").writeBytes("jpeg-bytes".toByteArray())

            val clipPort = InMemoryClipboardPort()
            val clipEngine = ClipboardSyncEngine("pixel-id", clipPort)
            val serverVault = InMemorySecretVault()
            val clientVault = InMemorySecretVault()
            val clientId = LanBridgeCrypto.loadOrCreateIdentity(clientVault)

            var promptedShield: String? = null
            val disp =
                LanBridgeDispatcher(
                    modelNameProvider = { "Google Pixel 10 Pro" },
                    vault = serverVault,
                    fileServerProvider = { CompanionFileServer(tempRoot, "Google Pixel 10 Pro") },
                    appsProvider = {
                        listOf(
                            LaunchableAppInfo("com.spotify.music", "Spotify", byteArrayOf(1, 2, 3, 4)),
                        )
                    },
                    infoProvider = {
                        mapOf(
                            "battery_percent" to 92,
                            "charging" to true,
                            "network_label" to "Wi-Fi 7",
                            "dnd_enabled" to false,
                            "storage_granted" to true,
                        )
                    },
                    onRing = { true },
                    onDnd = { true },
                    clipboardEngine = clipEngine,
                    onEnrollmentPrompt = { req -> promptedShield = req.shieldCode },
                )

            // 1. Unpinned ClientHello BEFORE enrollment must be rejected with FRAME_AUTH_ERR:
            val unauthConn = disp.newConnectionSession()
            val eph0 = LanBridgeCrypto.generateX25519()
            val rand0 = ByteArray(16) { 0x05 }
            val sig0 =
                clientId.sign(
                    LanBridgeCrypto.DOMAIN_CLIENT_HELLO,
                    clientId.publicKeyRaw,
                    eph0.publicKeyRaw,
                    rand0,
                )
            val hello0 =
                byteArrayOf(LanBridgeCrypto.FRAME_V2_HELLO) +
                    LanBridgeCrypto.concat(clientId.publicKeyRaw, eph0.publicKeyRaw, rand0, sig0)
            assertEquals(LanBridgeCrypto.FRAME_AUTH_ERR, unauthConn.handleFrame(hello0)[0])

            // 2. Client requests 1-Tap Enrollment:
            val enrollNonce = ByteArray(16) { 0x09 }
            val enrollSig =
                clientId.sign(
                    LanBridgeCrypto.DOMAIN_ENROLL_REQ,
                    clientId.publicKeyRaw,
                    enrollNonce,
                    disp.serverIdentity.publicKeyRaw,
                )
            val enrollJson =
                JSONObject()
                    .put("client_ed25519_pub_hex", clientId.publicKeyHex)
                    .put("client_name", "Windows 11 PC")
                    .put("nonce_hex", LanBridgeCrypto.toHex(enrollNonce))
                    .put("sig_hex", LanBridgeCrypto.toHex(enrollSig))
                    .toString()
                    .toByteArray(StandardCharsets.UTF_8)
            val enrollResp =
                disp.newConnectionSession().handleFrame(
                    byteArrayOf(LanBridgeCrypto.FRAME_V2_ENROLL_REQ) + enrollJson,
                )
            assertEquals(LanBridgeCrypto.FRAME_V2_ENROLL_RESP, enrollResp[0])
            val pendingObj = JSONObject(String(enrollResp.copyOfRange(1, enrollResp.size), StandardCharsets.UTF_8))
            assertEquals("pending_approval", pendingObj.getString("status"))
            assertNotNull(promptedShield)

            // User taps "Allow" on Pixel 10 Pro:
            assertTrue(disp.approvePendingEnrollment())

            // Poll confirms mutual Ed25519 approval signature:
            val pollSig =
                clientId.sign(
                    LanBridgeCrypto.DOMAIN_ENROLL_POLL,
                    clientId.publicKeyRaw,
                    enrollNonce,
                )
            val pollJson =
                JSONObject()
                    .put("client_ed25519_pub_hex", clientId.publicKeyHex)
                    .put("nonce_hex", LanBridgeCrypto.toHex(enrollNonce))
                    .put("sig_hex", LanBridgeCrypto.toHex(pollSig))
                    .toString()
                    .toByteArray(StandardCharsets.UTF_8)
            val pollResp =
                disp.newConnectionSession().handleFrame(
                    byteArrayOf(LanBridgeCrypto.FRAME_V2_ENROLL_POLL) + pollJson,
                )
            val pollObj = JSONObject(String(pollResp.copyOfRange(1, pollResp.size), StandardCharsets.UTF_8))
            assertEquals("approved", pollObj.getString("status"))
            val serverEnrollSig = LanBridgeCrypto.fromHex(pollObj.getString("server_sig_hex"))!!
            assertTrue(
                LanBridgeCrypto.verifyEd25519(
                    disp.serverIdentity.publicKeyRaw,
                    serverEnrollSig,
                    LanBridgeCrypto.DOMAIN_ENROLL_OK,
                    clientId.publicKeyRaw,
                    disp.serverIdentity.publicKeyRaw,
                    enrollNonce,
                ),
            )

            // 3. Establish forward-secret X25519 + Ed25519 session:
            val conn = disp.newConnectionSession()
            val cEph = LanBridgeCrypto.generateX25519()
            val cRand = ByteArray(16) { 0x12 }
            val cSig =
                clientId.sign(
                    LanBridgeCrypto.DOMAIN_CLIENT_HELLO,
                    clientId.publicKeyRaw,
                    cEph.publicKeyRaw,
                    cRand,
                )
            val sHelloFrame =
                conn.handleFrame(
                    byteArrayOf(LanBridgeCrypto.FRAME_V2_HELLO) +
                        LanBridgeCrypto.concat(clientId.publicKeyRaw, cEph.publicKeyRaw, cRand, cSig),
                )
            assertEquals(LanBridgeCrypto.FRAME_V2_SERVER_HELLO, sHelloFrame[0])
            val sBody = sHelloFrame.copyOfRange(1, sHelloFrame.size)
            val sEdPub = sBody.copyOfRange(0, 32)
            val sEphPub = sBody.copyOfRange(32, 64)
            val sRand = sBody.copyOfRange(64, 80)
            val sSig = sBody.copyOfRange(80, 144)
            assertTrue(
                LanBridgeCrypto.verifyEd25519(
                    sEdPub,
                    sSig,
                    LanBridgeCrypto.DOMAIN_SERVER_HELLO,
                    clientId.publicKeyRaw,
                    sEdPub,
                    cEph.publicKeyRaw,
                    sEphPub,
                    cRand,
                    sRand,
                ),
            )
            val dh = LanBridgeCrypto.computeX25519SharedSecret(cEph.privateKey, sEphPub)!!
            val keys = LanBridgeCrypto.deriveSessionKeys(dh, cRand, sRand, clientId.publicKeyRaw, sEdPub)

            fun sendRpc(
                seq: Long,
                jsonReq: String,
                bin: ByteArray = ByteArray(0),
            ): Pair<JSONObject, ByteArray> {
                val plain = LanBridgeCrypto.packEnvelope(jsonReq, bin)
                val sealed =
                    LanBridgeCrypto.sealCounterGcm(
                        keys.c2sKey,
                        keys.c2sSalt,
                        seq,
                        LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                        clientId.publicKeyRaw,
                        plain,
                    )
                val resp = conn.handleFrame(byteArrayOf(LanBridgeCrypto.FRAME_V2_DATA) + sealed)
                assertEquals(LanBridgeCrypto.FRAME_V2_DATA, resp[0])
                val opened =
                    LanBridgeCrypto.openCounterGcm(
                        keys.s2cKey,
                        keys.s2cSalt,
                        seq,
                        LanBridgeCrypto.DIR_SERVER_TO_CLIENT,
                        clientId.publicKeyRaw,
                        resp.copyOfRange(1, resp.size),
                    )!!
                val (hdr, outBin) = LanBridgeCrypto.unpackEnvelope(opened)!!
                return JSONObject(hdr) to outBin
            }

            // seq=0: DirectRoot vfs_readdir("") returns real DCIM folder (no pseudo folders!)
            val (dirJson, _) = sendRpc(0L, """{"op":"vfs_readdir","path":""}""")
            assertTrue(dirJson.getBoolean("ok"))
            assertEquals("DCIM", dirJson.getJSONArray("entries").getJSONObject(0).getString("name"))

            // seq=1: clipboard_set from PC -> Pixel
            val (clipSetJson, _) =
                sendRpc(
                    1L,
                    """{"op":"clipboard_set","kind":"text","mime_type":"text/plain;charset=utf-8"}""",
                    "Copied on Windows".toByteArray(StandardCharsets.UTF_8),
                )
            assertTrue(clipSetJson.getBoolean("ok"))
            assertEquals(
                "Copied on Windows",
                String(clipPort.readCurrent()!!.bytes, StandardCharsets.UTF_8),
            )

            // seq=2: Sensitive password on Pixel MUST NOT leak over clipboard_get!
            clipPort.writeCurrent(
                ClipboardItem(
                    ClipboardContentKind.TEXT,
                    "text/plain",
                    "SuperSecretPassword!".toByteArray(StandardCharsets.UTF_8),
                    isSensitive = true,
                ),
            )
            val (sensJson, sensBytes) = sendRpc(2L, """{"op":"clipboard_get"}""")
            assertFalse(sensJson.getBoolean("has_item"))
            assertEquals(0, sensBytes.size)
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun bouncyCastleProviderBacksEd25519AndX25519Deterministically() {
        assertEquals("BC", LanBridgeCrypto.jcaProvider.name)

        val vault = InMemorySecretVault()
        val id1 = LanBridgeCrypto.loadOrCreateIdentity(vault)
        val id2 = LanBridgeCrypto.loadOrCreateIdentity(vault)
        assertArrayEquals(id1.publicKeyRaw, id2.publicKeyRaw)

        val msg = "pixel-10-pro-bc-check".toByteArray(StandardCharsets.UTF_8)
        val sig = id1.sign(LanBridgeCrypto.DOMAIN_CLIENT_HELLO, msg)
        assertTrue(
            LanBridgeCrypto.verifyEd25519(
                id2.publicKeyRaw,
                sig,
                LanBridgeCrypto.DOMAIN_CLIENT_HELLO,
                msg,
            ),
        )

        val ephA = LanBridgeCrypto.generateX25519()
        val ephB = LanBridgeCrypto.generateX25519()
        val secretAB = LanBridgeCrypto.computeX25519SharedSecret(ephA.privateKey, ephB.publicKeyRaw)
        val secretBA = LanBridgeCrypto.computeX25519SharedSecret(ephB.privateKey, ephA.publicKeyRaw)
        assertNotNull(secretAB)
        assertArrayEquals(secretAB, secretBA)
    }
}
