package dev.gbridge.companion

import android.provider.DocumentsContract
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
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.Base64

class StoreModeStreamingAndSafTest {
    @Test
    fun safDocumentTreeVfsSupportsCrudAndBlocksTraversalAndPrivatePaths() {
        val backend = InMemorySafTreeBackend()
        val vfs = SafDocumentTreeVfsServer(backend, volumeLabel = "Google Pixel 10 Pro")

        assertTrue(vfs.mkdir("DCIM") is VfsOpResult.Ok)
        assertTrue(vfs.mkdir("DCIM/Camera") is VfsOpResult.Ok)
        val created = vfs.createFile("DCIM/Camera/PXL_01.jpg", exclusive = true)
        assertTrue(created is VfsOpResult.Ok)

        val payload = "pixel-camera-jpeg-bytes".toByteArray(StandardCharsets.UTF_8)
        val wr = vfs.writeRange("DCIM/Camera/PXL_01.jpg", 0L, payload, truncateAfter = true)
        assertTrue(wr is VfsOpResult.Ok)

        val rd = vfs.readRange("DCIM/Camera/PXL_01.jpg", 6L, 6)
        assertTrue(rd is VfsOpResult.Ok)
        assertEquals("camera", String((rd as VfsOpResult.Ok).value.data, StandardCharsets.UTF_8))

        val recent = vfs.listRecentMedia(10)
        assertTrue(recent is VfsOpResult.Ok)
        assertEquals(1, (recent as VfsOpResult.Ok).value.size)
        assertEquals("DCIM/Camera/PXL_01.jpg", recent.value.first().path)

        // Cross-folder move inside SAF tree
        assertTrue(vfs.mkdir("Download") is VfsOpResult.Ok)
        assertTrue(vfs.rename("DCIM/Camera/PXL_01.jpg", "Download/Moved.jpg") is VfsOpResult.Ok)
        val movedRead = vfs.readRange("Download/Moved.jpg", 0L, 64)
        assertTrue(movedRead is VfsOpResult.Ok)
        assertArrayEquals(payload, (movedRead as VfsOpResult.Ok).value.data)

        // Security sandbox checks
        val traversal = vfs.stat("../etc/passwd")
        assertTrue(traversal is VfsOpResult.Err)
        assertEquals(VfsErrorCode.PERMISSION_DENIED, (traversal as VfsOpResult.Err).code)

        val privateAndroid = vfs.readDir("Android/data")
        assertTrue(privateAndroid is VfsOpResult.Err)
        assertEquals(VfsErrorCode.PERMISSION_DENIED, (privateAndroid as VfsOpResult.Err).code)
    }

    @Test
    fun lanBridgeDispatcherExportsMultiSplitApksInBoundedChunksAndBlocksInvalidRequests() {
        val tmpDir = Files.createTempDirectory("gbridge-apk-export-test").toFile()
        try {
            val baseApk = File(tmpDir, "base.apk")
            val arm64Split = File(tmpDir, "split_config.arm64_v8a.apk")
            val baseBytes = ByteArray(70_000) { idx -> (idx % 251).toByte() }
            val splitBytes = "arm64-native-lib-payload".toByteArray(StandardCharsets.UTF_8)
            baseApk.writeBytes(baseBytes)
            arm64Split.writeBytes(splitBytes)

            val fakeApkSource =
                object : ApkPackageSource {
                    override fun inspectPackage(packageName: String): AppApkManifest? {
                        if (packageName != "com.cabify.rider") return null
                        return AppApkManifest(
                            packageName = "com.cabify.rider",
                            versionCode = 42001L,
                            exportable = true,
                            isSystemApp = false,
                            splits =
                                listOf(
                                    ApkSplitFileEntry("base", "base.apk", baseApk.length()),
                                    ApkSplitFileEntry(
                                        "config.arm64_v8a",
                                        "split_config.arm64_v8a.apk",
                                        arm64Split.length(),
                                    ),
                                ),
                        )
                    }

                    override fun readSplitRange(
                        packageName: String,
                        splitIndex: Int,
                        offset: Long,
                        length: Int,
                    ): ApkChunkReadResult? {
                        if (packageName != "com.cabify.rider") return null
                        val file =
                            when (splitIndex) {
                                0 -> baseApk
                                1 -> arm64Split
                                else -> return null
                            }
                        return ApkPackageSource.readFileRangeBounded(file, offset, length)
                    }
                }

            val dispatcher =
                LanBridgeDispatcher(
                    modelNameProvider = { "Google Pixel 10 Pro" },
                    vault = InMemorySecretVault(),
                    fileServerProvider = { null },
                    appsProvider = {
                        listOf(
                            LaunchableAppInfo(
                                packageName = "com.cabify.rider",
                                label = "Cabify",
                                iconPng = byteArrayOf(1, 2, 3),
                                versionCode = 42001L,
                                apkExportable = true,
                            ),
                        )
                    },
                    infoProvider = { mapOf("battery_percent" to 92) },
                    onRing = { true },
                    onDnd = { true },
                    apkPackageSourceProvider = { fakeApkSource },
                )

            val (listJson, _) =
                dispatcher.dispatchRpcOp(
                    JSONObject().put("op", "list_apps").toString(),
                    ByteArray(0),
                )
            assertTrue(listJson.getBoolean("ok"))
            val appObj = listJson.getJSONArray("apps").getJSONObject(0)
            assertEquals("com.cabify.rider", appObj.getString("package_name"))
            assertEquals(42001L, appObj.getLong("version_code"))
            assertTrue(appObj.getBoolean("apk_exportable"))

            val (manifestJson, _) =
                dispatcher.dispatchRpcOp(
                    JSONObject()
                        .put("op", "app_apk_manifest")
                        .put("package_name", "com.cabify.rider")
                        .toString(),
                    ByteArray(0),
                )
            // SEC-12: Legacy v4.0 APK extraction RPCs must be permanently disabled
            assertFalse(manifestJson.getBoolean("ok"))
            assertEquals("apk_export_disabled", manifestJson.getString("error"))

            val (chunkJson, _) =
                dispatcher.dispatchRpcOp(
                    JSONObject()
                        .put("op", "app_apk_read_chunk")
                        .put("package_name", "com.cabify.rider")
                        .put("split_index", 0)
                        .put("offset", 0L)
                        .put("length", 32_768)
                        .toString(),
                    ByteArray(0),
                )
            assertFalse(chunkJson.getBoolean("ok"))
            assertEquals("apk_export_disabled", chunkJson.getString("error"))

            // Bounded file range helper itself remains unit-verified for safe offsets
            val directSlice = ApkPackageSource.readFileRangeBounded(baseApk, 0L, 32_768)!!
            assertEquals(32_768, directSlice.bytes.size)

            // Invalid package traversal must be rejected immediately
            val (badPkgJson, _) =
                dispatcher.dispatchRpcOp(
                    JSONObject()
                        .put("op", "app_apk_manifest")
                        .put("package_name", "../etc/passwd")
                        .toString(),
                    ByteArray(0),
                )
            assertFalse(badPkgJson.getBoolean("ok"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun googleOidcSealedAutoEnrollApprovesSameAccountAndBlocksDifferentOrReplayedTokens() {
        val rsaKp =
            KeyPairGenerator
                .getInstance("RSA")
                .apply { initialize(2048) }
                .generateKeyPair()
        val rsaPub = rsaKp.public as RSAPublicKey
        val urlEnc = Base64.getUrlEncoder().withoutPadding()
        val nB64 = urlEnc.encodeToString(unsignedBigIntBytes(rsaPub.modulus.toByteArray()))
        val eB64 = urlEnc.encodeToString(unsignedBigIntBytes(rsaPub.publicExponent.toByteArray()))
        val jwk = GoogleRsaJwk(kid = "goog-test-kid-1", nB64Url = nB64, eB64Url = eB64)

        val phoneVault = InMemorySecretVault()
        val dispatcher =
            LanBridgeDispatcher(
                modelNameProvider = { "Google Pixel 10 Pro" },
                vault = phoneVault,
                fileServerProvider = { null },
                appsProvider = { emptyList() },
                infoProvider = { emptyMap() },
                onRing = { true },
                onDnd = { true },
                oidcJwksProvider = { listOf(jwk) },
                allowedOidcAudiencesProvider = { setOf("1234567890-desktop.apps.googleusercontent.com") },
            )
        dispatcher.setGoogleAccount("109876543210123456789", "sebastian@example.com")
        assertNotNull(dispatcher.discoveryOidcTagHex())

        val clientIdentity = LanBridgeCrypto.loadOrCreateIdentity(InMemorySecretVault())
        val nowSec = System.currentTimeMillis() / 1000L

        fun signJwt(
            sub: String,
            boundPub: ByteArray,
        ): String {
            val headerJson =
                JSONObject()
                    .put("alg", "RS256")
                    .put("typ", "JWT")
                    .put("kid", jwk.kid)
                    .toString()
            val claimsJson =
                JSONObject()
                    .put("iss", "https://accounts.google.com")
                    .put("sub", sub)
                    .put("aud", "1234567890-desktop.apps.googleusercontent.com")
                    .put("email", "sebastian@example.com")
                    .put("email_verified", true)
                    .put("iat", nowSec - 10L)
                    .put("exp", nowSec + 3600L)
                    .put("nonce", GoogleOidcVerifier.computeKeyBoundNonce(boundPub))
                    .toString()
            val signingInput =
                "${urlEnc.encodeToString(headerJson.toByteArray(StandardCharsets.UTF_8))}." +
                    urlEnc.encodeToString(claimsJson.toByteArray(StandardCharsets.UTF_8))
            val sig =
                Signature.getInstance("SHA256withRSA").run {
                    initSign(rsaKp.private)
                    update(signingInput.toByteArray(StandardCharsets.US_ASCII))
                    sign()
                }
            return "$signingInput.${urlEnc.encodeToString(sig)}"
        }

        // 1. Replay attempt: valid token bound to DIFFERENT device key must NOT auto-approve
        val otherDevice = LanBridgeCrypto.loadOrCreateIdentity(InMemorySecretVault())
        val stolenJwt = signJwt("109876543210123456789", otherDevice.publicKeyRaw)
        val nonce1 = dispatcher.randomBytes(16)
        val sealedStolen =
            GoogleOidcVerifier.sealOidcEnrollmentProof(
                rawIdToken = stolenJwt,
                email = "sebastian@example.com",
                clientEdPub32 = clientIdentity.publicKeyRaw,
                enrollNonce16 = nonce1,
                phoneEdPub32 = dispatcher.serverIdentity.publicKeyRaw,
                phoneEnrollX25519Pub32 = dispatcher.enrollX25519PublicKeyRaw,
            )!!
        val sig1 =
            clientIdentity.sign(
                LanBridgeCrypto.DOMAIN_ENROLL_REQ,
                clientIdentity.publicKeyRaw,
                nonce1,
                dispatcher.serverIdentity.publicKeyRaw,
            )
        val req1 =
            JSONObject()
                .put("client_ed25519_pub_hex", clientIdentity.publicKeyHex)
                .put("client_name", "Attacker PC")
                .put("nonce_hex", LanBridgeCrypto.toHex(nonce1))
                .put("sig_hex", LanBridgeCrypto.toHex(sig1))
                .put("oidc_eph_x25519_pub_hex", sealedStolen.ephX25519PubHex)
                .put("oidc_iv_hex", sealedStolen.ivHex)
                .put("oidc_sealed_hex", sealedStolen.sealedHex)
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
        val resp1Frame = dispatcher.handleEnrollRequest(req1)
        val resp1 = JSONObject(String(resp1Frame.copyOfRange(1, resp1Frame.size), StandardCharsets.UTF_8))
        assertEquals("pending_approval", resp1.getString("status"))
        assertFalse(dispatcher.isClientPinned(clientIdentity.publicKeyRaw))

        // 2. Genuine same-account key-bound token -> immediately auto-approved with zero clicks!
        val validJwt = signJwt("109876543210123456789", clientIdentity.publicKeyRaw)
        val nonce2 = dispatcher.randomBytes(16)
        val sealedValid =
            GoogleOidcVerifier.sealOidcEnrollmentProof(
                rawIdToken = validJwt,
                email = "sebastian@example.com",
                clientEdPub32 = clientIdentity.publicKeyRaw,
                enrollNonce16 = nonce2,
                phoneEdPub32 = dispatcher.serverIdentity.publicKeyRaw,
                phoneEnrollX25519Pub32 = dispatcher.enrollX25519PublicKeyRaw,
            )!!
        val sig2 =
            clientIdentity.sign(
                LanBridgeCrypto.DOMAIN_ENROLL_REQ,
                clientIdentity.publicKeyRaw,
                nonce2,
                dispatcher.serverIdentity.publicKeyRaw,
            )
        val req2 =
            JSONObject()
                .put("client_ed25519_pub_hex", clientIdentity.publicKeyHex)
                .put("client_name", "Sebastians Windows 11 PC")
                .put("nonce_hex", LanBridgeCrypto.toHex(nonce2))
                .put("sig_hex", LanBridgeCrypto.toHex(sig2))
                .put("oidc_eph_x25519_pub_hex", sealedValid.ephX25519PubHex)
                .put("oidc_iv_hex", sealedValid.ivHex)
                .put("oidc_sealed_hex", sealedValid.sealedHex)
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
        val resp2Frame = dispatcher.handleEnrollRequest(req2)
        val resp2 = JSONObject(String(resp2Frame.copyOfRange(1, resp2Frame.size), StandardCharsets.UTF_8))
        assertEquals("approved", resp2.getString("status"))
        assertTrue(dispatcher.isClientPinned(clientIdentity.publicKeyRaw))
    }

    private fun unsignedBigIntBytes(raw: ByteArray): ByteArray =
        if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw

    @Test
    fun mainManifestCompliesWithPlayStoreApi36ZeroMediaProjectionAndZeroUnusedListeners() {
        val candidates =
            listOf(
                File("src/main/AndroidManifest.xml"),
                File("app/src/main/AndroidManifest.xml"),
            )
        val mainManifest = candidates.firstOrNull { it.exists() }
        assertTrue("main AndroidManifest.xml must exist", mainManifest != null)
        val xml = mainManifest!!.readText(StandardCharsets.UTF_8)
        assertFalse(
            "Play Store main manifest must NEVER declare MANAGE_EXTERNAL_STORAGE",
            xml.contains("MANAGE_EXTERNAL_STORAGE"),
        )
        assertFalse(
            "Manifest must NEVER declare unused BIND_NOTIFICATION_LISTENER_SERVICE",
            xml.contains("BIND_NOTIFICATION_LISTENER_SERVICE"),
        )
        assertFalse(
            "Manifest must NEVER declare unused ACCESS_NOTIFICATION_POLICY",
            xml.contains("ACCESS_NOTIFICATION_POLICY"),
        )
        assertTrue(
            "Manifest must declare CompanionControlAccessibilityService",
            xml.contains("CompanionControlAccessibilityService"),
        )
        assertTrue(
            "Manifest must declare optional 60Hz TurboProjectionForegroundService",
            xml.contains("TurboProjectionForegroundService"),
        )

        val fullCandidates =
            listOf(
                File("src/full/AndroidManifest.xml"),
                File("app/src/full/AndroidManifest.xml"),
            )
        val fullManifest = fullCandidates.firstOrNull { it.exists() }
        assertTrue("full flavor AndroidManifest.xml must exist", fullManifest != null)
        val fullXml = fullManifest!!.readText(StandardCharsets.UTF_8)
        assertTrue(
            "Full GitHub APK manifest must declare MANAGE_EXTERNAL_STORAGE so All Files Access toggle is clickable",
            fullXml.contains("MANAGE_EXTERNAL_STORAGE"),
        )
        assertTrue(
            "Full GitHub APK manifest must declare REQUEST_INSTALL_PACKAGES for in-app self-updates",
            fullXml.contains("REQUEST_INSTALL_PACKAGES"),
        )
    }

    @Test
    fun singleWindowSelectorIsolatesTargetAppIgnoresOledCurtainAndGatesOnProminentDisclosure() {
        val sm = SingleWindowCaptureStateMachine()
        val windows =
            listOf(
                InteractiveWindowDescriptor(
                    windowId = 10,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.google.android.apps.nexuslauncher",
                    layer = 1,
                    left = 0,
                    top = 0,
                    right = 1080,
                    bottom = 2400,
                    isFocused = false,
                ),
                InteractiveWindowDescriptor(
                    windowId = 20,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.chess",
                    layer = 3,
                    left = 0,
                    top = 0,
                    right = 1080,
                    bottom = 2400,
                    isFocused = true,
                ),
                InteractiveWindowDescriptor(
                    windowId = 21,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.chess",
                    layer = 4,
                    left = 120,
                    top = 800,
                    right = 960,
                    bottom = 1600,
                    isFocused = true,
                ),
                InteractiveWindowDescriptor(
                    windowId = 99,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_ACCESSIBILITY_OVERLAY,
                    packageName = "dev.gbridge.companion",
                    layer = 99,
                    left = 0,
                    top = 0,
                    right = 1080,
                    bottom = 2400,
                    isFocused = false,
                ),
            )

        val picked = sm.selectBestApplicationWindow(windows, "com.chess")
        assertEquals(21, picked?.windowId)

        // When target app window hasn't opened yet, must NOT leak the Nexus Launcher home screen!
        assertEquals(null, sm.selectBestApplicationWindow(windows, "com.spotify.music"))

        val vault = InMemorySecretVault()
        var curtainState = false
        val fakePort =
            object : CompanionWindowCapturePort {
                override fun isCaptureReady(): Boolean = true

                override fun supportsSingleWindowCapture(): Boolean = true

                override fun wakeAndLaunchApp(packageName: String): Boolean = true

                override fun listInteractiveWindows(): List<InteractiveWindowDescriptor> = windows

                override fun setPrivacyCurtainVisible(visible: Boolean) {
                    curtainState = visible
                }

                override fun lockScreenNow(): Boolean = true

                override fun captureWindowById(
                    windowId: Int,
                    executor: java.util.concurrent.Executor,
                    onSuccess: (android.accessibilityservice.AccessibilityService.ScreenshotResult) -> Unit,
                    onError: (Int) -> Unit,
                ) = Unit

                override fun captureFallbackDisplay(
                    executor: java.util.concurrent.Executor,
                    onSuccess: (android.accessibilityservice.AccessibilityService.ScreenshotResult) -> Unit,
                    onError: (Int) -> Unit,
                ) = Unit
            }

        val gated = DisclosureGatedWindowCapturePort(vault) { fakePort }
        assertFalse(gated.isCaptureReady())
        gated.setPrivacyCurtainVisible(true)
        assertFalse("OLED curtain must stay off before disclosure consent", curtainState)

        ProminentDisclosureStore.setAccepted(vault, true)
        assertTrue(gated.isCaptureReady())
        gated.setPrivacyCurtainVisible(true)
        assertTrue("OLED curtain activates once disclosure is accepted", curtainState)
        gated.setPrivacyCurtainVisible(false)
        assertFalse("OLED curtain turns off immediately on close", curtainState)
    }

    @Test
    fun unlockedPcSessionPolicyEnforces15MinIdleAndHeartbeatLossAndPhoneTakeover() {
        val policy =
            UnlockedPcSessionPolicy(
                idleLockTimeoutMs = 15L * 60_000L,
                heartbeatLossTimeoutMs = 25_000L,
            )
        assertFalse(policy.shouldAutoLock(nowElapsedMs = 1_000L, streamActive = false))

        policy.activate(nowElapsedMs = 10_000L)
        assertTrue(policy.active)
        assertFalse(policy.shouldAutoLock(nowElapsedMs = 20_000L, streamActive = false))

        // Heartbeat keeps standby alive across app switches within 15 minutes
        policy.recordPcHeartbeat(nowElapsedMs = 30_000L)
        assertFalse(policy.shouldAutoLock(nowElapsedMs = 50_000L, streamActive = false))

        // Heartbeat loss > 25s (laptop lid closed / Win+L) triggers immediate auto-lock in standby
        assertTrue(policy.shouldAutoLock(nowElapsedMs = 56_000L, streamActive = false))

        // User activity resets the 15-minute inactivity countdown
        policy.recordUserActivity(nowElapsedMs = 60_000L)
        assertFalse(policy.shouldAutoLock(nowElapsedMs = 60_000L + 14L * 60_000L, streamActive = true))
        assertTrue(policy.shouldAutoLock(nowElapsedMs = 60_000L + 15L * 60_000L, streamActive = true))

        // Physical phone takeover transitions capture state machine immediately
        val machine = SingleWindowCaptureStateMachine()
        machine.markPhoneTakeover()
        assertEquals(SingleWindowCaptureStateMachine.STATE_PHONE_TAKEOVER, machine.state)

        // Remote clipboard item written from Windows must NEVER echo back even after 2s window expires
        val phonePort = InMemoryClipboardPort()
        val phoneClip = ClipboardSyncEngine("dev-pixel", phonePort)
        val winBytes = "copied-on-windows-11".toByteArray(StandardCharsets.UTF_8)
        val winOffer =
            ClipboardOfferRecord(
                offerId = "pc-1",
                originDeviceId = "pc-v2",
                originSeq = 1L,
                sha256 = ClipboardSyncEngine.sha256(winBytes),
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                byteSize = winBytes.size.toLong(),
                inlinePayload = winBytes,
            )
        assertTrue(phoneClip.onRemoteOffer(winOffer, 1_000L) is RemoteClipboardDecision.Applied)
        assertEquals(
            "Remote Windows item must stay suppressed even 30s later until a new local Android copy happens",
            LocalClipboardDecision.SuppressedEcho,
            phoneClip.pushManualBaseMode(31_000L),
        )

        val localAndroidBytes = "copied-on-pixel-10-pro".toByteArray(StandardCharsets.UTF_8)
        phonePort.writeCurrent(
            ClipboardItem(
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                bytes = localAndroidBytes,
                isSensitive = false,
            ),
        )
        val localEmit = phoneClip.pushManualBaseMode(32_000L)
        assertTrue("New local Android copy must emit immediately to Windows", localEmit is LocalClipboardDecision.EmitOffer)
    }

    @Test
    fun default60HzPreferenceGameWindowFallbackAndInstantBidirectionalScreenshotSync() {
        val vault = InMemorySecretVault()
        // 1. 60 Hz must be ON by default out-of-the-box!
        assertTrue(
            "60 Hz mode must default to true",
            HighHzTurboProjectionController.isPreferred60Hz(vault),
        )
        HighHzTurboProjectionController.setPreferred60Hz(vault, false)
        assertFalse(HighHzTurboProjectionController.isPreferred60Hz(vault))
        HighHzTurboProjectionController.setPreferred60Hz(vault, true)
        assertTrue(HighHzTurboProjectionController.isPreferred60Hz(vault))

        // 2. OpenGL/Unity/Vulkan game window (e.g. Headhunter) with null Accessibility root or WebAPK fallback
        val sm = SingleWindowCaptureStateMachine()
        val gameWindows =
            listOf(
                InteractiveWindowDescriptor(
                    windowId = 1,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.google.android.apps.nexuslauncher",
                    layer = 1,
                    left = 0,
                    top = 0,
                    right = 1080,
                    bottom = 2400,
                    isFocused = false,
                ),
                InteractiveWindowDescriptor(
                    windowId = 42,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = null,
                    layer = 4,
                    left = 0,
                    top = 0,
                    right = 2400,
                    bottom = 1080,
                    isFocused = true,
                ),
            )
        assertEquals(
            null,
            sm.selectBestApplicationWindow(
                windows = gameWindows,
                targetPackage = "com.headhunter.game",
                allowNonLauncherForegroundFallback = false,
            ),
        )
        val selectedGame =
            sm.selectBestApplicationWindow(
                windows = gameWindows,
                targetPackage = "com.headhunter.game",
                allowNonLauncherForegroundFallback = true,
            )
        assertEquals(42, selectedGame?.windowId)

        // 3. Instant bidirectional Screenshot Sync (`screenshot_wait_next` + `screenshot_push` anti-echo)
        val savedFromPc = ArrayList<Pair<String, ByteArray>>()
        val ssEngine = ScreenshotSyncEngine()
        val disp =
            LanBridgeDispatcher(
                modelNameProvider = { "Google Pixel 10 Pro" },
                vault = vault,
                fileServerProvider = { null },
                appsProvider = { emptyList() },
                infoProvider = { emptyMap() },
                onRing = { true },
                onDnd = { true },
                screenshotEngine = ssEngine,
                onIncomingPcScreenshot = { name, _, bytes ->
                    ssEngine.rememberRemoteWrittenHash(ScreenshotSyncEngine.sha256Hex(bytes))
                    savedFromPc.add(name to bytes)
                    true
                },
            )

        val pcPng = ByteArray(1_024) { idx -> (idx and 0xFF).toByte() }
        val (pushResp, _) =
            disp.dispatchRpcOp(
                JSONObject()
                    .put("op", "screenshot_push")
                    .put("file_name", "Screenshot_2026-12-09.png")
                    .put("mime_type", "image/png")
                    .toString(),
                pcPng,
            )
        assertTrue(pushResp.getBoolean("ok"))
        assertEquals(1, savedFromPc.size)
        // Must NOT echo back if FileObserver sees the file written from Windows!
        assertEquals(
            null,
            ssEngine.publishLocalScreenshot("Screenshot_2026-12-09.png", "image/png", pcPng, 10_000L),
        )
        assertEquals(
            null,
            ssEngine.publishLocalScreenshot("Screenshot_PC_20261209.png", "image/png", ByteArray(800) { 7 }, 10_000L),
        )

        // Local Pixel screenshot wakes long-polling Windows client immediately
        val pixelPng = ByteArray(1_400) { idx -> ((idx * 3 + 17) and 0xFF).toByte() }
        Thread {
            Thread.sleep(55L)
            ssEngine.publishLocalScreenshot("Screenshot_20261209-110500.png", "image/png", pixelPng)
        }.start()

        val (waitResp, outBinary) =
            disp.dispatchRpcOp(
                JSONObject()
                    .put("op", "screenshot_wait_next")
                    .put("after_seq", 0L)
                    .put("wait_ms", 2_000L)
                    .toString(),
                ByteArray(0),
            )
        assertTrue(waitResp.getBoolean("ok"))
        assertTrue(waitResp.getBoolean("has_screenshot"))
        assertEquals("Screenshot_20261209-110500.png", waitResp.getString("file_name"))
        assertEquals(pixelPng.size, outBinary.size)
    }

    @Test
    fun unboundAccessibilityAfterApkUpdateReportsInputNotReadyAndNeverPretendsBound() {
        assertFalse(
            "Unbound AccessibilityService in JVM/quarantined state must never claim isServiceBound()",
            CompanionControlAccessibilityService.isServiceBound(),
        )
        val sm = SingleWindowCaptureStateMachine()
        assertEquals(
            SingleWindowCaptureStateMachine.STATE_ACCESSIBILITY_REQUIRED,
            sm.evaluatePreCaptureReadiness(capturePortReady = false, deviceLocked = false),
        )

        val vault = InMemorySecretVault()
        ProminentDisclosureStore.setAccepted(vault, true)
        val gatedInput = DisclosureGatedInputPort(vault) { null }
        val disp =
            LanBridgeDispatcher(
                modelNameProvider = { "Google Pixel 10 Pro" },
                vault = vault,
                fileServerProvider = { null },
                appsProvider = { emptyList() },
                infoProvider = { emptyMap() },
                onRing = { true },
                onDnd = { true },
                inputPortProvider = { gatedInput },
            )
        val (tapResp, _) =
            disp.dispatchRpcOp(
                JSONObject()
                    .put("op", "stream_input")
                    .put("kind", "tap")
                    .put("nx", 0.5)
                    .put("ny", 0.5)
                    .put("duration_ms", 65L)
                    .toString(),
                ByteArray(0),
            )
        assertFalse(tapResp.getBoolean("ok"))
        assertFalse(tapResp.getBoolean("input_ready"))
    }

    @Test
    fun enterpriseSecurityHardeningBlocksDecompressionBombsSystemUiInjectionAndInstantRevocation() {
        // 1. SEC-05: 48-byte crafted PNG header claiming 32768 x 32768 (4.29 GB RGBA bomb) MUST be rejected!
        val pngBomb =
            byteArrayOf(
                0x89.toByte(),
                0x50,
                0x4E,
                0x47,
                0x0D,
                0x0A,
                0x1A,
                0x0A,
                0x00,
                0x00,
                0x00,
                0x0D,
                0x49,
                0x48,
                0x44,
                0x52,
                0x00,
                0x00,
                0x80.toByte(),
                0x00,
                0x00,
                0x00,
                0x80.toByte(),
                0x00,
                0x08,
                0x06,
                0x00,
                0x00,
                0x00,
            ) + ByteArray(64)
        assertNull(ScreenshotSyncEngine.detectVerifiedImageMimeAndBounds(pngBomb))
        assertNull(ScreenshotSyncEngine.validateSafeImageHeader(pngBomb))

        // Valid 640x480 PNG header passes cleanly
        val validPngHeader =
            byteArrayOf(
                0x89.toByte(),
                0x50,
                0x4E,
                0x47,
                0x0D,
                0x0A,
                0x1A,
                0x0A,
                0x00,
                0x00,
                0x00,
                0x0D,
                0x49,
                0x48,
                0x44,
                0x52,
                0x00,
                0x00,
                0x02,
                0x80.toByte(),
                0x00,
                0x00,
                0x01,
                0xE0.toByte(),
                0x08,
                0x06,
                0x00,
                0x00,
                0x00,
            ) + ByteArray(64)
        assertEquals("image/png", ScreenshotSyncEngine.validateSafeImageHeader(validPngHeader))

        // 2. SEC-06: Protected Android System Settings / PermissionController / PackageInstaller blocked
        assertTrue(CompanionControlAccessibilityService.isProtectedSecurityPackage("com.android.settings"))
        assertTrue(CompanionControlAccessibilityService.isProtectedSecurityPackage("com.google.android.permissioncontroller"))
        assertTrue(CompanionControlAccessibilityService.isProtectedSecurityPackage("com.google.android.packageinstaller"))
        assertTrue(CompanionControlAccessibilityService.isProtectedSecurityPackage("dev.gbridge.companion"))
        assertFalse(CompanionControlAccessibilityService.isProtectedSecurityPackage("com.whatsapp"))

        // 3. SEC-04 & SEC-13: Enrollment prompt key-binding & instant revocation of live encrypted sessions
        var revokedCallbackCount = 0
        val disp =
            LanBridgeDispatcher(
                modelNameProvider = { "Google Pixel 10 Pro" },
                vault = InMemorySecretVault(),
                fileServerProvider = { null },
                appsProvider = { emptyList() },
                infoProvider = { emptyMap() },
                onRing = { true },
                onDnd = { true },
                onClientsRevoked = { revokedCallbackCount += 1 },
            )
        val legitClient = LanBridgeCrypto.loadOrCreateIdentity(InMemorySecretVault())
        val attackerClient = LanBridgeCrypto.loadOrCreateIdentity(InMemorySecretVault())

        val n1 = disp.randomBytes(16)
        val s1 = legitClient.sign(LanBridgeCrypto.DOMAIN_ENROLL_REQ, legitClient.publicKeyRaw, n1, disp.serverIdentity.publicKeyRaw)
        val req1 =
            JSONObject()
                .put("client_ed25519_pub_hex", legitClient.publicKeyHex)
                .put("client_name", "Legit PC")
                .put("nonce_hex", LanBridgeCrypto.toHex(n1))
                .put("sig_hex", LanBridgeCrypto.toHex(s1))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
        disp.newConnectionSession().handleFrame(byteArrayOf(LanBridgeCrypto.FRAME_V2_ENROLL_REQ) + req1)

        // Attacker racing to overwrite pendingEnrollment while user is reading Shield Code MUST be rejected!
        val n2 = disp.randomBytes(16)
        val s2 = attackerClient.sign(LanBridgeCrypto.DOMAIN_ENROLL_REQ, attackerClient.publicKeyRaw, n2, disp.serverIdentity.publicKeyRaw)
        val req2 =
            JSONObject()
                .put("client_ed25519_pub_hex", attackerClient.publicKeyHex)
                .put("client_name", "Spoofed PC")
                .put("nonce_hex", LanBridgeCrypto.toHex(n2))
                .put("sig_hex", LanBridgeCrypto.toHex(s2))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
        val raceResp = disp.newConnectionSession().handleFrame(byteArrayOf(LanBridgeCrypto.FRAME_V2_ENROLL_REQ) + req2)
        val raceJson = JSONObject(String(raceResp.copyOfRange(1, raceResp.size), StandardCharsets.UTF_8))
        assertFalse(raceJson.getBoolean("ok"))
        assertEquals("enrollment_busy", raceJson.getString("error"))

        // Mismatched Shield Code or PubKey on approvePendingEnrollment MUST fail
        assertFalse(disp.approvePendingEnrollment(attackerClient.publicKeyHex, "00•00"))
        val pending = disp.currentPendingEnrollment()!!
        assertTrue(disp.approvePendingEnrollment(pending.clientEd25519PubHex, pending.shieldCode))

        // Open an authenticated session, then revoke -> next encrypted frame MUST immediately fail with FRAME_AUTH_ERR!
        val liveSession = disp.newConnectionSession()
        val cEph = LanBridgeCrypto.generateX25519()
        val cRand = ByteArray(16) { 0x33 }
        val cSig = legitClient.sign(LanBridgeCrypto.DOMAIN_CLIENT_HELLO, legitClient.publicKeyRaw, cEph.publicKeyRaw, cRand)
        val sHello =
            liveSession.handleFrame(
                byteArrayOf(LanBridgeCrypto.FRAME_V2_HELLO) +
                    LanBridgeCrypto.concat(legitClient.publicKeyRaw, cEph.publicKeyRaw, cRand, cSig),
            )
        assertEquals(LanBridgeCrypto.FRAME_V2_SERVER_HELLO, sHello[0])
        assertTrue(liveSession.isAuthenticated())
        val sBody = sHello.copyOfRange(1, sHello.size)
        val dh = LanBridgeCrypto.computeX25519SharedSecret(cEph.privateKey, sBody.copyOfRange(32, 64))!!
        val keys =
            LanBridgeCrypto.deriveSessionKeys(
                dh,
                cRand,
                sBody.copyOfRange(64, 80),
                legitClient.publicKeyRaw,
                sBody.copyOfRange(0, 32),
            )

        disp.clearAllClients()
        assertEquals(1, revokedCallbackCount)
        val sealedAfterRevoke =
            LanBridgeCrypto.sealCounterGcm(
                keys.c2sKey,
                keys.c2sSalt,
                0L,
                LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                legitClient.publicKeyRaw,
                LanBridgeCrypto.packEnvelope("""{"op":"get_info"}"""),
            )
        val postRevokeResp = liveSession.handleFrame(byteArrayOf(LanBridgeCrypto.FRAME_V2_DATA) + sealedAfterRevoke)
        assertEquals(LanBridgeCrypto.FRAME_AUTH_ERR, postRevokeResp[0])
        assertFalse(liveSession.isAuthenticated())
    }

    private class InMemorySafTreeBackend : SafTreeBackend {
        private data class Entry(
            var id: String,
            var parentId: String?,
            var name: String,
            val isDir: Boolean,
            val mime: String,
            var bytes: ByteArray = ByteArray(0),
            var modifiedMs: Long = System.currentTimeMillis(),
        )

        override val rootDocId: String = "root"
        private var nextId = 1
        private val nodes =
            linkedMapOf(
                "root" to Entry("root", null, "", true, DocumentsContract.Document.MIME_TYPE_DIR),
            )

        override fun listChildren(parentDocId: String): List<SafDocNode> =
            nodes.values
                .filter { it.parentId == parentDocId }
                .map {
                    SafDocNode(
                        docId = it.id,
                        name = it.name,
                        isDirectory = it.isDir,
                        size = it.bytes.size.toLong(),
                        lastModifiedMs = it.modifiedMs,
                        mimeType = it.mime,
                    )
                }

        override fun createDocument(
            parentDocId: String,
            mimeType: String,
            displayName: String,
        ): SafDocNode? {
            if (!nodes.containsKey(parentDocId)) return null
            val id = "doc-${nextId++}"
            val isDir = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
            val entry = Entry(id, parentDocId, displayName, isDir, mimeType)
            nodes[id] = entry
            return SafDocNode(id, displayName, isDir, 0L, entry.modifiedMs, mimeType)
        }

        override fun deleteDocument(docId: String): Boolean {
            if (docId == rootDocId) return false
            val children = nodes.values.filter { it.parentId == docId }.map { it.id }
            children.forEach { deleteDocument(it) }
            return nodes.remove(docId) != null
        }

        override fun renameDocument(
            docId: String,
            newDisplayName: String,
        ): String? {
            val e = nodes[docId] ?: return null
            e.name = newDisplayName
            return e.id
        }

        override fun readRange(
            docId: String,
            offset: Long,
            length: Int,
        ): VfsOpResult<VfsReadChunk> {
            val e = nodes[docId] ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "missing")
            if (offset >= e.bytes.size || length == 0) {
                return VfsOpResult.Ok(VfsReadChunk(ByteArray(0), true))
            }
            val end = minOf(e.bytes.size.toLong(), offset + length).toInt()
            val slice = e.bytes.copyOfRange(offset.toInt(), end)
            return VfsOpResult.Ok(VfsReadChunk(slice, end >= e.bytes.size))
        }

        override fun writeRange(
            docId: String,
            offset: Long,
            data: ByteArray,
            truncateAfter: Boolean,
        ): VfsOpResult<VfsWriteResult> {
            val e = nodes[docId] ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "missing")
            val end = (offset + data.size).toInt()
            val targetLen = if (truncateAfter) end else maxOf(e.bytes.size, end)
            val next = ByteArray(targetLen)
            System.arraycopy(e.bytes, 0, next, 0, minOf(e.bytes.size, targetLen))
            System.arraycopy(data, 0, next, offset.toInt(), data.size)
            e.bytes = next
            e.modifiedMs = System.currentTimeMillis()
            return VfsOpResult.Ok(VfsWriteResult(data.size, next.size.toLong()))
        }

        override fun truncate(
            docId: String,
            size: Long,
        ): VfsOpResult<Unit> {
            val e = nodes[docId] ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "missing")
            e.bytes = e.bytes.copyOf(size.toInt())
            return VfsOpResult.Ok(Unit)
        }

        override fun statFs(volumeLabel: String): VfsStatFs = VfsStatFs(128_000_000_000L, 64_000_000_000L, 64_000_000_000L, volumeLabel)
    }

    @Test
    fun privacyConsentEnforcesZeroByteOptOutDefaultAndFeedbackGibberishTriage() =
        kotlinx.coroutines.runBlocking {
            val vault = InMemorySecretVault()

            // 1. Default state: legalAccepted = false, analyticsOptIn = false, cohortId = null, 0 bytes built
            val initial = PrivacyAndTelemetryManager.loadConsent(vault)
            assertFalse(initial.legalAccepted)
            assertFalse(initial.analyticsOptIn)
            assertNull(initial.cohortId)
            assertNull(PrivacyAndTelemetryManager.buildOptInTelemetryBatchJson(vault, "android_app_opened"))

            // 2. Accepting legal policy WITHOUT ticking analytics opt-in still emits 0 bytes and no cohortId
            val legalOnly =
                PrivacyAndTelemetryManager.updateConsent(
                    vault = vault,
                    legalAccepted = true,
                    analyticsOptIn = false,
                )
            assertTrue(legalOnly.legalAccepted)
            assertFalse(legalOnly.analyticsOptIn)
            assertNull(legalOnly.cohortId)
            assertNull(PrivacyAndTelemetryManager.buildOptInTelemetryBatchJson(vault, "android_app_opened"))

            // 3. Opting in generates a 32-hex pseudonymous cohortId and accepts ONLY whitelisted event names
            val optedIn =
                PrivacyAndTelemetryManager.updateConsent(
                    vault = vault,
                    legalAccepted = true,
                    analyticsOptIn = true,
                )
            assertTrue(optedIn.analyticsOptIn)
            assertEquals(32, optedIn.cohortId?.length)
            assertNull(PrivacyAndTelemetryManager.buildOptInTelemetryBatchJson(vault, "unlisted_private_event"))
            val batch = PrivacyAndTelemetryManager.buildOptInTelemetryBatchJson(vault, "android_app_opened")
            assertTrue(batch != null && batch.contains("\"optInConfirmed\":true"))

            // 4. GDPR Art. 17 erasure wipes cohortId and disables opt-in immediately
            val erased = PrivacyAndTelemetryManager.eraseDiagnosticDataAsync(vault)
            assertFalse(erased.analyticsOptIn)
            assertNull(erased.cohortId)
            assertNull(PrivacyAndTelemetryManager.buildOptInTelemetryBatchJson(vault, "android_app_opened"))

            // 5. Feedback triage asks for confirmation on short/gibberish text and accepts on forceSubmit
            val shortRes =
                PrivacyAndTelemetryManager
                    .submitFeedbackAsync(
                        vault = vault,
                        deviceId = "pixel10",
                        kind = "bug",
                        message = "asdf",
                        forceSubmit = false,
                    ).getOrThrow()
            assertEquals("needs_confirmation", shortRes.status)

            val forcedRes =
                PrivacyAndTelemetryManager
                    .submitFeedbackAsync(
                        vault = vault,
                        deviceId = "pixel10",
                        kind = "idea",
                        message = "Automatic two-way screenshot synchronization to Windows is super helpful!",
                        forceSubmit = false,
                    ).getOrThrow()
            assertEquals("accepted", forcedRes.status)
        }

    @Test
    fun fourToolkitTextEditorStripsWhatsappMessagePlaceholderAndEditsAtCursor() {
        // Toolkit 1 (Android View / WhatsApp WaEditText): exposes "Message" with isShowingHintText = false
        // and negative selection (-1, -1) or (0, 0) when the underlying Editable buffer is empty.
        val backOnEmptyHint =
            UniversalTextEditEngine.computeBackspace(
                rawText = "Message",
                isShowingHintText = false,
                hintText = null,
                selectionStart = -1,
                selectionEnd = -1,
            )
        assertTrue("Backspace on empty WhatsApp placeholder must be a no-op (never 'Messag'!)", backOnEmptyHint.isNoOp)
        assertEquals("", backOnEmptyHint.updatedText)

        val typedWhatsapp =
            UniversalTextEditEngine.computeInsertion(
                rawText = "Message",
                insertedText = "this is a test",
                append = true,
                isShowingHintText = false,
                hintText = null,
                selectionStart = 0,
                selectionEnd = 0,
            )
        assertEquals("this is a test", typedWhatsapp.updatedText)
        assertEquals(14, typedWhatsapp.newCursorOffset)

        // Toolkit 2 (Jetpack Compose BasicTextField decorationBox): non-editable child Text("Ask Gemini")
        // merged into node.text while cursor sits at (0, 0).
        val typedCompose =
            UniversalTextEditEngine.computeInsertion(
                rawText = "Ask Gemini",
                insertedText = "Hello",
                append = true,
                isShowingHintText = false,
                selectionStart = 0,
                selectionEnd = 0,
                hasMatchingChildPlaceholder = true,
            )
        assertEquals("Hello", typedCompose.updatedText)
        assertEquals(5, typedCompose.newCursorOffset)

        // Toolkit 3 (Chromium / WebView <textarea>): mid-string cursor insertion & range selection replacement
        val midInsert =
            UniversalTextEditEngine.computeInsertion(
                rawText = "helo world",
                insertedText = "l",
                append = true,
                isShowingHintText = false,
                selectionStart = 3,
                selectionEnd = 3,
            )
        assertEquals("hello world", midInsert.updatedText)
        assertEquals(4, midInsert.newCursorOffset)

        val replaceRange =
            UniversalTextEditEngine.computeInsertion(
                rawText = "hello world",
                insertedText = "gbridge",
                append = true,
                isShowingHintText = false,
                selectionStart = 6,
                selectionEnd = 11,
            )
        assertEquals("hello gbridge", replaceRange.updatedText)
        assertEquals(13, replaceRange.newCursorOffset)

        val deleteRange =
            UniversalTextEditEngine.computeBackspace(
                rawText = "hello world",
                isShowingHintText = false,
                selectionStart = 5,
                selectionEnd = 11,
            )
        assertEquals("hello", deleteRange.updatedText)
        assertEquals(5, deleteRange.newCursorOffset)

        // Toolkit 4 (SurfaceView / Custom Canvas input without cursor reporting: selStart = -1):
        // sessionConfirmedText ensures real user input is preserved across consecutive keystrokes!
        val stroke1 =
            UniversalTextEditEngine.computeInsertion(
                rawText = "",
                insertedText = "A",
                selectionStart = -1,
                selectionEnd = -1,
                sessionConfirmedText = null,
            )
        assertEquals("A", stroke1.updatedText)
        val stroke2 =
            UniversalTextEditEngine.computeInsertion(
                rawText = "A",
                insertedText = "B",
                selectionStart = -1,
                selectionEnd = -1,
                sessionConfirmedText = stroke1.updatedText,
            )
        assertEquals("AB", stroke2.updatedText)
    }

    @Test
    fun textSelectionPopupSubWindowNeverReplacesMainAppWindowWithBlackScreen() {
        val sm = SingleWindowCaptureStateMachine()
        val amazonWithSelectionHandles =
            listOf(
                // Main 1080x2400 Amazon Shopping window at layer 2
                InteractiveWindowDescriptor(
                    windowId = 30,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.amazon.mShop.android.shopping",
                    layer = 2,
                    left = 0,
                    top = 0,
                    right = 1080,
                    bottom = 2400,
                    isFocused = true,
                ),
                // Green teardrop text-selection handle PopupWindow (120x120) at higher layer 10
                InteractiveWindowDescriptor(
                    windowId = 31,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.amazon.mShop.android.shopping",
                    layer = 10,
                    left = 210,
                    top = 740,
                    right = 330,
                    bottom = 860,
                    isFocused = false,
                ),
                // Floating "Copy | Share | Select All" ActionMode toolbar (520x132) at layer 11
                InteractiveWindowDescriptor(
                    windowId = 32,
                    windowType = CompanionControlAccessibilityService.WINDOW_TYPE_APPLICATION,
                    packageName = "com.amazon.mShop.android.shopping",
                    layer = 11,
                    left = 180,
                    top = 580,
                    right = 700,
                    bottom = 712,
                    isFocused = false,
                ),
            )

        val picked =
            sm.selectBestApplicationWindow(
                amazonWithSelectionHandles,
                "com.amazon.mShop.android.shopping",
            )
        assertEquals(
            "Tiny teardrop handle or Copy toolbar must NEVER replace main app window!",
            30,
            picked?.windowId,
        )
        assertTrue(
            "Overlay sub-windows must trigger composited display capture so text selection never blanks out",
            sm.hasOverlaySubWindows(amazonWithSelectionHandles, "com.amazon.mShop.android.shopping"),
        )
    }

    @Test
    fun pcTransferEngineQueuesAmazonUrlsAndChunkedFilesAndSanitizesTraversalNames() {
        val engine = PcTransferEngine()

        // 1. Amazon Share -> "Send to Windows PC" extracts clean HTTPS URL and strips trailing punctuation
        val urlItem =
            engine.enqueueUrlOrTextShare(
                "Check this out on Amazon: https://amzn.eu/d/0815AbCd.",
            )
        assertTrue(urlItem != null)
        assertEquals(PcTransferEngine.KIND_URL, urlItem?.kind)
        assertEquals("https://amzn.eu/d/0815AbCd", urlItem?.url)

        // Dangerous non-HTTP schemes must NEVER be classified as auto-open browser URLs
        assertNull(PcTransferEngine.extractSafeHttpUrl("javascript:alert(1)"))
        assertNull(PcTransferEngine.extractSafeHttpUrl("file:///etc/passwd"))

        // 2. Android Files app -> Share -> "Send to Windows PC" stages arbitrary file, sanitizes filename,
        // streams chunks over RPC, and deletes staged file upon pc_inbox_ack!
        val tmp = File.createTempFile("gbridge_test_share_", ".pdf")
        val payload = ByteArray(300 * 1024) { idx -> (idx % 251).toByte() }
        tmp.writeBytes(payload)

        val fileItem = engine.enqueueStagedFile("../../CON:Quarterly_Report.pdf", "application/pdf", tmp)
        assertTrue(fileItem != null)
        assertEquals("CON_Quarterly_Report.pdf", fileItem?.fileName)
        assertEquals("_CON.pdf", PcTransferEngine.sanitizeTransferFileName("../../CON.pdf"))
        assertEquals(payload.size.toLong(), fileItem?.byteSize)

        val chunk1 = engine.readFileChunk(fileItem!!.id, 0L, 200 * 1024)!!
        val chunk2 = engine.readFileChunk(fileItem.id, 200L * 1024L, 200 * 1024)!!
        assertEquals(200 * 1024, chunk1.size)
        assertEquals(100 * 1024, chunk2.size)
        assertTrue((chunk1 + chunk2).contentEquals(payload))

        assertTrue(engine.ackItem(fileItem.id))
        assertFalse("Staged file must be deleted immediately on ack", tmp.exists())

        // 3. Manifest declares invisible SendToPcShareActivity for */* single & multi-file shares
        val manifest =
            listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml"))
                .first { it.exists() }
                .readText(StandardCharsets.UTF_8)
        assertTrue(manifest.contains("SendToPcShareActivity"))
        assertTrue(manifest.contains("android.intent.action.SEND_MULTIPLE"))
        assertTrue(manifest.contains("android:mimeType=\"*/*\""))
        assertTrue(
            "Manifest must use NoActionBar Theme.Gbridge.App so Android 15/16 Edge-to-Edge never overlaps top header",
            manifest.contains("@style/Theme.Gbridge.App") && !manifest.contains("Theme.DeviceDefault.DayNight"),
        )

        val mainActivitySrc =
            listOf(
                File("src/main/java/dev/gbridge/companion/MainActivity.kt"),
                File("app/src/main/java/dev/gbridge/companion/MainActivity.kt"),
            ).first { it.exists() }.readText(StandardCharsets.UTF_8)
        assertTrue(mainActivitySrc.contains("enableEdgeToEdge("))
        assertTrue(mainActivitySrc.contains(".safeDrawingPadding()"))
    }

    @Test
    fun screenTextLayoutEngineAndPcmAudioRingSupportVisualSelectionAndMultitasking() {
        // 1. Exact character-location rects (`EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY`) produce exact word boxes
        val exactText = "PETKIT €749.99"
        val charBoxes =
            Array<ScreenTextLayoutEngine.CharBox?>(exactText.length) { idx ->
                val x0 = 100f + idx * 24f
                ScreenTextLayoutEngine.CharBox(x0, 300f, x0 + 22f, 344f)
            }
        val exactBlock =
            ScreenTextLayoutEngine.buildBlockFromCharacterBounds(
                blockId = 0,
                text = exactText,
                nodeLeft = 100,
                nodeTop = 300,
                nodeRight = 460,
                nodeBottom = 344,
                charBounds = charBoxes,
                displayWidth = 1080,
                displayHeight = 2400,
            )!!
        assertEquals(2, exactBlock.words.size)
        assertEquals("PETKIT", exactBlock.words[0].text)
        assertEquals("€749.99", exactBlock.words[1].text)
        assertTrue(exactBlock.words[0].nx1 <= exactBlock.words[1].nx0)

        // 2. Multi-line WebView fallback wraps Amazon product title across visual lines cleanly
        val wrapped =
            ScreenTextLayoutEngine.buildBlockEstimated(
                blockId = 1,
                text = "PETKIT PUROBOT Ultra Self-Cleaning Cat Litter Box",
                nodeLeft = 60,
                nodeTop = 1100,
                nodeRight = 480,
                nodeBottom = 1220,
                displayWidth = 1080,
                displayHeight = 2400,
            )!!
        assertEquals(7, wrapped.words.size)
        assertTrue("Multi-line title should wrap onto >= 2 Y bands", wrapped.words.last().ny0 > wrapped.words.first().ny0)

        // 3. PcmAudioPacketRing batches 48kHz 16-bit stereo chunks without loss
        val audioRing = PcmAudioPacketRing()
        val c1 = ByteArray(3840) { 0x11 }
        val c2 = ByteArray(3840) { 0x22 }
        audioRing.pushChunk(c1)
        audioRing.pushChunk(c2)
        val (seq, batch) = audioRing.pullBatch(afterSeq = 0L, waitMs = 1L)
        assertEquals(2L, seq)
        assertEquals(7680, batch.size)

        // 4. AudioPlaybackCapture always includes USAGE_MEDIA + USAGE_GAME + USAGE_UNKNOWN (so targetUid > 0
        // never produces a zero-match AudioRecord), manifest declares mediaProjection|microphone FGS, and
        // physical phone touch deterministically transitions into STATE_PHONE_TAKEOVER.
        val usages = LanAudioCaptureController.requiredPlaybackCaptureUsages().toList()
        assertTrue(usages.contains(android.media.AudioAttributes.USAGE_MEDIA))
        assertTrue(usages.contains(android.media.AudioAttributes.USAGE_GAME))
        assertTrue(usages.contains(android.media.AudioAttributes.USAGE_UNKNOWN))

        val manifest =
            listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml"))
                .first { it.exists() }
                .readText(StandardCharsets.UTF_8)
        assertTrue(manifest.contains("android.permission.FOREGROUND_SERVICE_MICROPHONE"))
        assertTrue(manifest.contains("android:foregroundServiceType=\"mediaProjection|microphone\""))
        assertTrue(manifest.contains("TurboAutoConsentActivity"))

        val sm = SingleWindowCaptureStateMachine()
        sm.markPhoneTakeover()
        assertEquals(SingleWindowCaptureStateMachine.STATE_PHONE_TAKEOVER, sm.state)
    }
}
