package dev.gbridge.companion

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * State-of-the-art Zero-Trust LAN cryptography (`LanBridgeV2`):
 * - Long-term pinned Ed25519 device identities (stored encrypted inside [SecretVault]).
 * - Per-connection Perfect Forward Secrecy via ephemeral X25519 ECDH signed by both Ed25519 keys.
 * - HKDF-SHA256 directional session keys (`c2s_key`, `s2c_key`, `c2s_salt`, `s2c_salt`).
 * - Monotonic 64-bit sequence counter AES-256-GCM framing defeating replay, reflection, and reorder.
 */
object LanBridgeCrypto {
    const val KEY_BYTES: Int = 32
    const val GCM_IV_BYTES: Int = 12
    const val GCM_TAG_BITS: Int = 128
    const val MAX_PRE_AUTH_FRAME_BYTES: Int = 16 * 1024
    const val MAX_FRAME_BYTES: Int = 20 * 1024 * 1024
    const val MAX_FRAMES_PER_SESSION_KEY: Long = 1_000_000L
    const val MAX_SESSION_AGE_MS: Long = 60L * 60L * 1000L

    const val FRAME_AUTH_ERR: Byte = 0x1F
    const val FRAME_V2_ENROLL_REQ: Byte = 0x21
    const val FRAME_V2_ENROLL_POLL: Byte = 0x22
    const val FRAME_V2_HELLO: Byte = 0x23
    const val FRAME_V2_SERVER_HELLO: Byte = 0x24
    const val FRAME_V2_DATA: Byte = 0x25
    const val FRAME_V2_ENROLL_TOKEN: Byte = 0x26
    const val FRAME_V2_ENROLL_RESP: Byte = 0x27

    const val DIR_CLIENT_TO_SERVER: Byte = 0x01
    const val DIR_SERVER_TO_CLIENT: Byte = 0x02

    // RFC 8410 SubjectPublicKeyInfo ASN.1 DER headers for raw 32-byte Ed25519 and X25519 public keys.
    private val ED25519_SPKI_PREFIX =
        byteArrayOf(
            0x30,
            0x2a,
            0x30,
            0x05,
            0x06,
            0x03,
            0x2b,
            0x65,
            0x70,
            0x03,
            0x21,
            0x00,
        )
    private val X25519_SPKI_PREFIX =
        byteArrayOf(
            0x30,
            0x2a,
            0x30,
            0x05,
            0x06,
            0x03,
            0x2b,
            0x65,
            0x6e,
            0x03,
            0x21,
            0x00,
        )

    // Dedicated BouncyCastle JCA provider instance (never looked up by string name "BC" because
    // Android registers a stripped system "BC" provider lacking Ed25519/X25519).
    val jcaProvider: Provider = BouncyCastleProvider()

    private val HKDF_INFO_PREFIX = "gbridge-lan-v2-keys".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_ENROLL_REQ: ByteArray = "gbridge-v2-enroll-req".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_ENROLL_POLL: ByteArray = "gbridge-v2-enroll-poll".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_ENROLL_OK: ByteArray = "gbridge-v2-enroll-ok".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_ENROLL_TOKEN: ByteArray = "gbridge-v2-enroll-tok".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_CLIENT_HELLO: ByteArray = "gbridge-v2-c-hello".toByteArray(StandardCharsets.US_ASCII)
    val DOMAIN_SERVER_HELLO: ByteArray = "gbridge-v2-s-hello".toByteArray(StandardCharsets.US_ASCII)

    class Ed25519Identity(
        val privateKey: PrivateKey,
        val publicKeyRaw: ByteArray,
    ) {
        val publicKeyHex: String = toHex(publicKeyRaw)
        val deviceId: String = DeviceFingerprint.fromEd25519PublicKey(publicKeyRaw).shortDeviceId()

        fun sign(vararg parts: ByteArray): ByteArray {
            val signer = Signature.getInstance("Ed25519", jcaProvider)
            signer.initSign(privateKey)
            for (p in parts) {
                signer.update(p)
            }
            return signer.sign()
        }
    }

    data class EphemeralX25519(
        val privateKey: PrivateKey,
        val publicKeyRaw: ByteArray,
    )

    data class V2SessionKeys(
        val c2sKey: ByteArray,
        val s2cKey: ByteArray,
        val c2sSalt: ByteArray,
        val s2cSalt: ByteArray,
    ) {
        fun zeroize() {
            c2sKey.fill(0)
            s2cKey.fill(0)
            c2sSalt.fill(0)
            s2cSalt.fill(0)
        }
    }

    fun loadOrCreateIdentity(vault: SecretVault): Ed25519Identity {
        val savedPub = vault.getBytes(VAULT_ED25519_PUB)
        val savedPriv = vault.getBytes(VAULT_ED25519_PRIV_PKCS8)
        if (savedPub != null && savedPub.size == 32 && savedPriv != null) {
            val priv =
                runCatching {
                    KeyFactory
                        .getInstance("Ed25519", jcaProvider)
                        .generatePrivate(PKCS8EncodedKeySpec(savedPriv))
                }.getOrNull()
            if (priv != null) {
                return Ed25519Identity(priv, savedPub)
            }
        }
        val kp: KeyPair = KeyPairGenerator.getInstance("Ed25519", jcaProvider).generateKeyPair()
        val spki = kp.public.encoded
        require(spki.size == ED25519_SPKI_PREFIX.size + 32) {
            "Unexpected Ed25519 SPKI size: ${spki.size}"
        }
        val rawPub = spki.copyOfRange(ED25519_SPKI_PREFIX.size, spki.size)
        val pkcs8 = kp.private.encoded
        vault.putBytes(VAULT_ED25519_PUB, rawPub)
        vault.putBytes(VAULT_ED25519_PRIV_PKCS8, pkcs8)
        return Ed25519Identity(kp.private, rawPub)
    }

    fun verifyEd25519(
        rawPublicKey32: ByteArray,
        signature64: ByteArray,
        vararg parts: ByteArray,
    ): Boolean {
        if (rawPublicKey32.size != 32 || signature64.size != 64) return false
        return try {
            val spki = ByteArray(ED25519_SPKI_PREFIX.size + 32)
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.size)
            System.arraycopy(rawPublicKey32, 0, spki, ED25519_SPKI_PREFIX.size, 32)
            val pubKey: PublicKey =
                KeyFactory
                    .getInstance("Ed25519", jcaProvider)
                    .generatePublic(X509EncodedKeySpec(spki))
            val verifier = Signature.getInstance("Ed25519", jcaProvider)
            verifier.initVerify(pubKey)
            for (p in parts) {
                verifier.update(p)
            }
            verifier.verify(signature64)
        } catch (_: Exception) {
            false
        }
    }

    fun generateX25519(): EphemeralX25519 {
        val kp = KeyPairGenerator.getInstance("X25519", jcaProvider).generateKeyPair()
        val spki = kp.public.encoded
        require(spki.size == X25519_SPKI_PREFIX.size + 32) { "Unexpected X25519 SPKI length" }
        val raw = spki.copyOfRange(X25519_SPKI_PREFIX.size, spki.size)
        return EphemeralX25519(kp.private, raw)
    }

    fun computeX25519SharedSecret(
        localPrivate: PrivateKey,
        peerPublicRaw32: ByteArray,
    ): ByteArray? {
        if (peerPublicRaw32.size != 32) return null
        return try {
            val spki = ByteArray(X25519_SPKI_PREFIX.size + 32)
            System.arraycopy(X25519_SPKI_PREFIX, 0, spki, 0, X25519_SPKI_PREFIX.size)
            System.arraycopy(peerPublicRaw32, 0, spki, X25519_SPKI_PREFIX.size, 32)
            val peerPub =
                KeyFactory
                    .getInstance("X25519", jcaProvider)
                    .generatePublic(X509EncodedKeySpec(spki))
            val ka = KeyAgreement.getInstance("X25519", jcaProvider)
            ka.init(localPrivate)
            ka.doPhase(peerPub, true)
            val secret = ka.generateSecret()
            var nonZero = 0
            for (b in secret) {
                nonZero = nonZero or (b.toInt() and 0xFF)
            }
            if (secret.size != 32 || nonZero == 0) null else secret
        } catch (_: Exception) {
            null
        }
    }

    fun deriveSessionKeys(
        dhSecret32: ByteArray,
        clientRandom16: ByteArray,
        serverRandom16: ByteArray,
        clientEdPub32: ByteArray,
        serverEdPub32: ByteArray,
    ): V2SessionKeys {
        require(dhSecret32.size == 32 && clientRandom16.size == 16 && serverRandom16.size == 16)
        require(clientEdPub32.size == 32 && serverEdPub32.size == 32)

        val salt = concat(clientRandom16, serverRandom16)
        val prk = hmacSha256(salt, dhSecret32)
        return try {
            val info = concat(HKDF_INFO_PREFIX, clientEdPub32, serverEdPub32)
            val okm = hkdfExpandSha256(prk, info, 72)
            try {
                V2SessionKeys(
                    c2sKey = okm.copyOfRange(0, 32),
                    s2cKey = okm.copyOfRange(32, 64),
                    c2sSalt = okm.copyOfRange(64, 68),
                    s2cSalt = okm.copyOfRange(68, 72),
                )
            } finally {
                okm.fill(0)
            }
        } finally {
            prk.fill(0)
        }
    }

    fun sealCounterGcm(
        key32: ByteArray,
        salt4: ByteArray,
        seq: Long,
        direction: Byte,
        clientEdPub32: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val seqBytes = ByteBuffer.allocate(8).putLong(seq).array()
        val iv = ByteArray(GCM_IV_BYTES)
        System.arraycopy(salt4, 0, iv, 0, 4)
        System.arraycopy(seqBytes, 0, iv, 4, 8)

        val aad = ByteArray(1 + 8 + 32)
        aad[0] = direction
        System.arraycopy(seqBytes, 0, aad, 1, 8)
        System.arraycopy(clientEdPub32, 0, aad, 9, 32)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)

        val out = ByteArray(8 + ciphertext.size)
        System.arraycopy(seqBytes, 0, out, 0, 8)
        System.arraycopy(ciphertext, 0, out, 8, ciphertext.size)
        return out
    }

    fun openCounterGcm(
        key32: ByteArray,
        salt4: ByteArray,
        expectedSeq: Long,
        direction: Byte,
        clientEdPub32: ByteArray,
        wireBody: ByteArray,
    ): ByteArray? {
        if (wireBody.size < 8 + 16) return null
        val gotSeq = ByteBuffer.wrap(wireBody, 0, 8).long
        if (gotSeq != expectedSeq) return null

        val seqBytes = wireBody.copyOfRange(0, 8)
        val iv = ByteArray(GCM_IV_BYTES)
        System.arraycopy(salt4, 0, iv, 0, 4)
        System.arraycopy(seqBytes, 0, iv, 4, 8)

        val aad = ByteArray(1 + 8 + 32)
        aad[0] = direction
        System.arraycopy(seqBytes, 0, aad, 1, 8)
        System.arraycopy(clientEdPub32, 0, aad, 9, 32)

        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            cipher.doFinal(wireBody, 8, wireBody.size - 8)
        } catch (_: Exception) {
            null
        }
    }

    fun computeShieldCode(
        pubA32: ByteArray,
        pubB32: ByteArray,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        if (compareLex(pubA32, pubB32) <= 0) {
            md.update(pubA32)
            md.update(pubB32)
        } else {
            md.update(pubB32)
            md.update(pubA32)
        }
        val d = md.digest()
        return String.format(Locale.US, "%02X•%02X", d[0].toInt() and 0xFF, d[1].toInt() and 0xFF)
    }

    fun hmacSha256(
        key: ByteArray,
        vararg parts: ByteArray,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) {
            mac.update(p)
        }
        return mac.doFinal()
    }

    private fun hkdfExpandSha256(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        val result = ByteArray(length)
        var prev = ByteArray(0)
        var offset = 0
        var counter = 1
        val mac = Mac.getInstance("HmacSHA256")
        val spec = SecretKeySpec(prk, "HmacSHA256")
        while (offset < length) {
            mac.init(spec)
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            val take = minOf(prev.size, length - offset)
            System.arraycopy(prev, 0, result, offset, take)
            offset += take
            counter++
        }
        return result
    }

    fun constantTimeEquals(
        a: ByteArray,
        b: ByteArray,
    ): Boolean = MessageDigest.isEqual(a, b)

    fun packEnvelope(
        headerJson: String,
        binaryPayload: ByteArray = ByteArray(0),
    ): ByteArray {
        val jsonBytes = headerJson.toByteArray(StandardCharsets.UTF_8)
        val buf = ByteBuffer.allocate(4 + jsonBytes.size + binaryPayload.size)
        buf.putInt(jsonBytes.size)
        buf.put(jsonBytes)
        buf.put(binaryPayload)
        return buf.array()
    }

    fun unpackEnvelope(raw: ByteArray): Pair<String, ByteArray>? {
        if (raw.size < 4) return null
        val jsonLen = ByteBuffer.wrap(raw, 0, 4).int
        if (jsonLen < 0 || jsonLen > raw.size - 4) return null
        val json = String(raw, 4, jsonLen, StandardCharsets.UTF_8)
        val binary = raw.copyOfRange(4 + jsonLen, raw.size)
        return json to binary
    }

    fun toHex(bytes: ByteArray): String = bytesToHex(bytes)

    fun fromHex(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.isEmpty() || clean.length % 2 != 0) return null
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun concat(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, pos, a.size)
            pos += a.size
        }
        return out
    }

    private fun compareLex(
        a: ByteArray,
        b: ByteArray,
    ): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val av = a[i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av.compareTo(bv)
        }
        return a.size.compareTo(b.size)
    }

    private const val VAULT_ED25519_PUB = "lan_v2_ed25519_pub"
    private const val VAULT_ED25519_PRIV_PKCS8 = "lan_v2_ed25519_priv_pkcs8"
}

/**
 * Pending 1-Tap PC enrollment request awaiting user confirmation on the Google Pixel.
 */
data class PendingEnrollmentRequest(
    val clientEd25519Pub: ByteArray,
    val clientEd25519PubHex: String,
    val clientName: String,
    val shieldCode: String,
    val googleEmailHint: String?,
    val requestedAtMs: Long,
) {
    fun isExpired(nowMs: Long = System.currentTimeMillis()): Boolean = nowMs - requestedAtMs > ENROLL_TTL_MS

    companion object {
        const val ENROLL_TTL_MS: Long = 90_000L
    }
}

/**
 * Stateful per-TCP-connection handler maintaining forward-secret X25519 session keys and
 * strict 64-bit monotonic sequence numbers (`0, 1, 2, ...`).
 */
class LanBridgeConnectionSession(
    private val dispatcher: LanBridgeDispatcher,
) {
    private var clientEdPub32: ByteArray? = null
    private var sessionKeys: LanBridgeCrypto.V2SessionKeys? = null
    private var expectedSeq: Long = 0L
    private var establishedAtMs: Long = 0L

    fun isAuthenticated(): Boolean = sessionKeys != null && clientEdPub32 != null

    fun handleFrame(frame: ByteArray): ByteArray {
        if (frame.isEmpty()) return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        val kind = frame[0]
        val body = frame.copyOfRange(1, frame.size)
        return when (kind) {
            LanBridgeCrypto.FRAME_V2_ENROLL_REQ -> dispatcher.handleEnrollRequest(body)
            LanBridgeCrypto.FRAME_V2_ENROLL_POLL -> dispatcher.handleEnrollPoll(body)
            LanBridgeCrypto.FRAME_V2_ENROLL_TOKEN -> dispatcher.handleTokenEnrollment(body)
            LanBridgeCrypto.FRAME_V2_HELLO -> handleClientHello(body)
            LanBridgeCrypto.FRAME_V2_DATA -> handleEncryptedData(body)
            else -> byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        }
    }

    fun close() {
        sessionKeys?.zeroize()
        sessionKeys = null
        clientEdPub32 = null
    }

    private fun handleClientHello(body: ByteArray): ByteArray {
        // [client_ed_pub (32)][client_x25519_eph (32)][client_random (16)][client_sig (64)] = 144 bytes
        if (body.size != 144) return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        val cEdPub = body.copyOfRange(0, 32)
        val cEphPub = body.copyOfRange(32, 64)
        val cRand = body.copyOfRange(64, 80)
        val cSig = body.copyOfRange(80, 144)

        if (!dispatcher.isClientPinned(cEdPub)) {
            return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        }
        val validSig =
            LanBridgeCrypto.verifyEd25519(
                cEdPub,
                cSig,
                LanBridgeCrypto.DOMAIN_CLIENT_HELLO,
                cEdPub,
                cEphPub,
                cRand,
            )
        if (!validSig) return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)

        val sEph = LanBridgeCrypto.generateX25519()
        val dh =
            LanBridgeCrypto.computeX25519SharedSecret(sEph.privateKey, cEphPub)
                ?: return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        val sRand = dispatcher.randomBytes(16)
        val sEd = dispatcher.serverIdentity

        val keys =
            try {
                LanBridgeCrypto.deriveSessionKeys(dh, cRand, sRand, cEdPub, sEd.publicKeyRaw)
            } finally {
                dh.fill(0)
            }

        val sSig =
            sEd.sign(
                LanBridgeCrypto.DOMAIN_SERVER_HELLO,
                cEdPub,
                sEd.publicKeyRaw,
                cEphPub,
                sEph.publicKeyRaw,
                cRand,
                sRand,
            )

        sessionKeys?.zeroize()
        clientEdPub32 = cEdPub
        sessionKeys = keys
        expectedSeq = 0L
        establishedAtMs = System.currentTimeMillis()

        val respBody = LanBridgeCrypto.concat(sEd.publicKeyRaw, sEph.publicKeyRaw, sRand, sSig)
        return wrapFrame(LanBridgeCrypto.FRAME_V2_SERVER_HELLO, respBody)
    }

    private fun handleEncryptedData(body: ByteArray): ByteArray {
        val keys = sessionKeys ?: return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        val cEdPub = clientEdPub32 ?: return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        // SEC-13: Re-verify trust pin on every single encrypted frame & enforce PFS re-keying bounds
        if (!dispatcher.isClientPinned(cEdPub)) {
            close()
            return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
        }
        val seq = expectedSeq
        if (seq >= LanBridgeCrypto.MAX_FRAMES_PER_SESSION_KEY ||
            (establishedAtMs > 0L && (System.currentTimeMillis() - establishedAtMs) > LanBridgeCrypto.MAX_SESSION_AGE_MS)
        ) {
            close()
            return byteArrayOf(0x1E)
        }

        val plaintext =
            LanBridgeCrypto.openCounterGcm(
                key32 = keys.c2sKey,
                salt4 = keys.c2sSalt,
                expectedSeq = seq,
                direction = LanBridgeCrypto.DIR_CLIENT_TO_SERVER,
                clientEdPub32 = cEdPub,
                wireBody = body,
            ) ?: run {
                close()
                return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
            }

        expectedSeq = seq + 1L
        val (headerJson, binaryIn) =
            LanBridgeCrypto.unpackEnvelope(plaintext) ?: run {
                close()
                return byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR)
            }

        val (respJson, binaryOut) = dispatcher.dispatchRpcOp(headerJson, binaryIn)
        val plainOut = LanBridgeCrypto.packEnvelope(respJson.toString(), binaryOut)
        val sealed =
            LanBridgeCrypto.sealCounterGcm(
                key32 = keys.s2cKey,
                salt4 = keys.s2cSalt,
                seq = seq,
                direction = LanBridgeCrypto.DIR_SERVER_TO_CLIENT,
                clientEdPub32 = cEdPub,
                plaintext = plainOut,
            )
        return wrapFrame(LanBridgeCrypto.FRAME_V2_DATA, sealed)
    }

    private fun wrapFrame(
        kind: Byte,
        body: ByteArray,
    ): ByteArray {
        val out = ByteArray(1 + body.size)
        out[0] = kind
        System.arraycopy(body, 0, out, 1, body.size)
        return out
    }
}

/**
 * Pure-JVM testable `LanBridgeV2` dispatcher supporting 1-Tap approval, 256-bit QR token
 * enrollment, Google account matching, 2-way clipboard sync, real app icons, and DirectRoot VFS.
 */
class LanBridgeDispatcher(
    private val modelNameProvider: () -> String,
    private val vault: SecretVault,
    private val fileServerProvider: () -> VfsStoragePort?,
    private val appsProvider: () -> List<LaunchableAppInfo>,
    private val infoProvider: () -> Map<String, Any>,
    private val onRing: (Boolean) -> Boolean,
    private val onDnd: (Boolean) -> Boolean,
    private val clipboardEngine: ClipboardSyncEngine = ClipboardSyncEngine("pixel", InMemoryClipboardPort()),
    private val onEnrollmentPrompt: (PendingEnrollmentRequest) -> Unit = {},
    private val streamPortProvider: () -> LanStreamPort? = { null },
    private val inputPortProvider: () -> LanInputPort? = { null },
    private val apkPackageSourceProvider: () -> ApkPackageSource? = { null },
    val screenshotEngine: ScreenshotSyncEngine = ScreenshotSyncEngine(),
    val pcTransferEngine: PcTransferEngine = PcTransferEngine(),
    private val onIncomingPcDownloadChunk: (String, String, String, Long, ByteArray, Boolean) -> Pair<Boolean, String> =
        { _, name, _, _, _, _ -> true to PcTransferEngine.sanitizeTransferFileName(name) },
    private val onIncomingPcScreenshot: (String, String, ByteArray) -> Boolean = { _, _, bytes ->
        if (bytes.size in ScreenshotSyncEngine.MIN_SCREENSHOT_BYTES..ScreenshotSyncEngine.MAX_SCREENSHOT_BYTES) {
            screenshotEngine.rememberRemoteWrittenHash(ScreenshotSyncEngine.sha256Hex(bytes))
            true
        } else {
            false
        }
    },
    private val oidcJwksProvider: (Boolean) -> List<GoogleRsaJwk> = { force ->
        GoogleOidcVerifier.fetchOrGetCachedGoogleJwks(forceRefresh = force)
    },
    private val allowedOidcAudiencesProvider: () -> Set<String> = {
        GoogleOidcVerifier.defaultAllowedAudiences()
    },
    private val audioContextProvider: () -> Context? = { null },
    private val onClientsRevoked: () -> Unit = {},
) {
    private val rng = SecureRandom()
    val serverIdentity: LanBridgeCrypto.Ed25519Identity = LanBridgeCrypto.loadOrCreateIdentity(vault)
    private val enrollX25519: LanBridgeCrypto.EphemeralX25519 = LanBridgeCrypto.generateX25519()
    private val pinnedClients = ConcurrentHashMap<String, String>() // pubKeyHex -> displayName
    private val pendingEnrollment = AtomicReference<PendingEnrollmentRequest?>(null)
    private val remoteClipSeq = AtomicLong(1L)
    private val enrollWindowLock = Any()
    private var enrollWindowStartedMs: Long = 0L
    private var enrollRequestsInWindow: Int = 0

    @Volatile
    private var enrollmentToken32: ByteArray = ByteArray(32).also { rng.nextBytes(it) }

    @Volatile
    private var signedInGoogleSub: String? = null

    @Volatile
    private var signedInGoogleEmail: String? = null

    init {
        loadPinnedClients()
        loadGoogleIdentity()
    }

    val phoneDeviceId: String
        get() = serverIdentity.deviceId

    val phonePublicKeyHex: String
        get() = serverIdentity.publicKeyHex

    val enrollX25519PublicKeyHex: String
        get() = LanBridgeCrypto.toHex(enrollX25519.publicKeyRaw)

    val enrollX25519PublicKeyRaw: ByteArray
        get() = enrollX25519.publicKeyRaw.copyOf()

    fun discoveryOidcTagHex(): String? {
        val sub = signedInGoogleSub ?: return null
        return GoogleOidcVerifier.computeDiscoveryTagHex(sub, serverIdentity.publicKeyRaw)
    }

    fun newConnectionSession(): LanBridgeConnectionSession = LanBridgeConnectionSession(this)

    fun randomBytes(len: Int): ByteArray = ByteArray(len).also { rng.nextBytes(it) }

    fun enrollmentTokenHex(): String = LanBridgeCrypto.toHex(enrollmentToken32)

    fun rotateEnrollmentToken(): String {
        val next = ByteArray(32).also { rng.nextBytes(it) }
        enrollmentToken32 = next
        return LanBridgeCrypto.toHex(next)
    }

    fun setGoogleAccount(
        sub: String?,
        email: String?,
    ) {
        signedInGoogleSub = sub?.trim()?.takeIf { it.isNotEmpty() }
        signedInGoogleEmail = email?.trim()?.takeIf { it.isNotEmpty() }
        if (signedInGoogleSub != null && signedInGoogleEmail != null) {
            val payload = "$signedInGoogleSub\n$signedInGoogleEmail".toByteArray(StandardCharsets.UTF_8)
            vault.putBytes(GOOGLE_ACCOUNT_VAULT_KEY, payload)
        } else {
            vault.delete(GOOGLE_ACCOUNT_VAULT_KEY)
        }
    }

    fun googleAccountEmail(): String? = signedInGoogleEmail

    fun googleAccountSub(): String? = signedInGoogleSub

    fun currentPendingEnrollment(): PendingEnrollmentRequest? {
        val cur = pendingEnrollment.get() ?: return null
        if (cur.isExpired()) {
            pendingEnrollment.compareAndSet(cur, null)
            return null
        }
        return cur
    }

    fun approvePendingEnrollment(
        expectedClientPubHex: String? = null,
        expectedShieldCode: String? = null,
    ): Boolean {
        val cur = currentPendingEnrollment() ?: return false
        if (expectedClientPubHex != null &&
            !cur.clientEd25519PubHex.equals(expectedClientPubHex.trim(), ignoreCase = true)
        ) {
            return false
        }
        if (expectedShieldCode != null && cur.shieldCode != expectedShieldCode.trim()) {
            return false
        }
        if (!pendingEnrollment.compareAndSet(cur, null)) {
            return false
        }
        pinnedClients[cur.clientEd25519PubHex] = cur.clientName
        persistPinnedClients()
        return true
    }

    fun declinePendingEnrollment() {
        pendingEnrollment.set(null)
    }

    fun pairedClientCount(): Int = pinnedClients.size

    fun pairedClientNames(): List<String> = pinnedClients.values.toList()

    fun isClientPinned(clientEdPub32: ByteArray): Boolean {
        val hex = LanBridgeCrypto.toHex(clientEdPub32).lowercase()
        return pinnedClients.containsKey(hex)
    }

    fun clearAllClients() {
        pinnedClients.clear()
        pendingEnrollment.set(null)
        vault.delete(CLIENTS_V2_VAULT_KEY)
        rotateEnrollmentToken()
        onClientsRevoked()
    }

    internal fun handleEnrollRequest(body: ByteArray): ByteArray {
        val req =
            runCatching { JSONObject(String(body, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return enrollError("malformed_json")
        val cPub = LanBridgeCrypto.fromHex(req.optString("client_ed25519_pub_hex", ""))
        val nonce = LanBridgeCrypto.fromHex(req.optString("nonce_hex", ""))
        val sig = LanBridgeCrypto.fromHex(req.optString("sig_hex", ""))
        val clientName = req.optString("client_name", "Windows PC").take(48).ifBlank { "Windows PC" }
        val emailHint = req.optString("google_email", "").trim().takeIf { it.isNotEmpty() }
        val ephHex = req.optString("oidc_eph_x25519_pub_hex", "").trim()
        val ivHex = req.optString("oidc_iv_hex", "").trim()
        val sealedHex = req.optString("oidc_sealed_hex", "").trim()

        if (cPub == null || cPub.size != 32 || nonce == null || nonce.size != 16 || sig == null || sig.size != 64) {
            return enrollError("invalid_fields")
        }
        val sigOk =
            LanBridgeCrypto.verifyEd25519(
                cPub,
                sig,
                LanBridgeCrypto.DOMAIN_ENROLL_REQ,
                cPub,
                nonce,
                serverIdentity.publicKeyRaw,
            )
        if (!sigOk) return enrollError("invalid_signature")

        val cPubHex = LanBridgeCrypto.toHex(cPub).lowercase()
        val shield = LanBridgeCrypto.computeShieldCode(cPub, serverIdentity.publicKeyRaw)

        // Auto-approve if already trusted OR if client presents an X25519-sealed, Google-RS256-signed,
        // Ed25519-key-bound OIDC `id_token` matching the Google Account `sub` signed in on this phone.
        val localSub = signedInGoogleSub
        var resolvedEmailHint = emailHint
        val verifiedSameGoogleSub =
            if (localSub != null && ephHex.length == 64 && ivHex.length == 24 && sealedHex.length >= 32) {
                val unsealed =
                    GoogleOidcVerifier.unsealOidcEnrollmentProof(
                        proof = SealedOidcEnrollmentProof(ephHex, ivHex, sealedHex),
                        clientEdPub32 = cPub,
                        enrollNonce16 = nonce,
                        phoneEdPub32 = serverIdentity.publicKeyRaw,
                        phoneEnrollX25519Private = enrollX25519.privateKey,
                    )
                if (unsealed != null) {
                    val (clientIdToken, sealedEmail) = unsealed
                    if (sealedEmail.isNotEmpty()) {
                        resolvedEmailHint = sealedEmail
                    }
                    val allowedAuds = allowedOidcAudiencesProvider()
                    var verified =
                        GoogleOidcVerifier.verifyKeyBoundIdToken(
                            rawIdToken = clientIdToken,
                            jwks = oidcJwksProvider(false),
                            expectedAudience = null,
                            boundEd25519Pub32 = cPub,
                            allowedAudiences = allowedAuds,
                            allowRefreshedDesktopTokenWithoutNonce = true,
                        )
                    if (verified.isFailure) {
                        verified =
                            GoogleOidcVerifier.verifyKeyBoundIdToken(
                                rawIdToken = clientIdToken,
                                jwks = oidcJwksProvider(true),
                                expectedAudience = null,
                                boundEd25519Pub32 = cPub,
                                allowedAudiences = allowedAuds,
                                allowRefreshedDesktopTokenWithoutNonce = true,
                            )
                    }
                    val remoteSub = verified.getOrNull()?.sub
                    remoteSub != null &&
                        LanBridgeCrypto.constantTimeEquals(
                            localSub.toByteArray(StandardCharsets.UTF_8),
                            remoteSub.toByteArray(StandardCharsets.UTF_8),
                        )
                } else {
                    false
                }
            } else {
                false
            }

        if (pinnedClients.containsKey(cPubHex) || verifiedSameGoogleSub) {
            pinnedClients[cPubHex] = clientName
            persistPinnedClients()
            return buildApprovedResponse(cPub, nonce)
        }

        // SEC-04: Never let an unauthenticated neighbor overwrite an active pending prompt for a
        // different client key, and rate-limit unapproved enrollment prompts (max 4 / 60s)!
        val activePending = currentPendingEnrollment()
        if (activePending != null && activePending.clientEd25519PubHex != cPubHex) {
            return enrollError("enrollment_busy")
        }
        val nowMs = System.currentTimeMillis()
        synchronized(enrollWindowLock) {
            if (nowMs - enrollWindowStartedMs > 60_000L) {
                enrollWindowStartedMs = nowMs
                enrollRequestsInWindow = 0
            }
            if (activePending == null && enrollRequestsInWindow >= 4) {
                return enrollError("enrollment_rate_limited")
            }
            if (activePending == null) {
                enrollRequestsInWindow += 1
            }
        }

        val pending =
            PendingEnrollmentRequest(
                clientEd25519Pub = cPub,
                clientEd25519PubHex = cPubHex,
                clientName = clientName,
                shieldCode = shield,
                googleEmailHint = resolvedEmailHint,
                requestedAtMs = nowMs,
            )
        pendingEnrollment.set(pending)
        onEnrollmentPrompt(pending)

        val resp =
            JSONObject()
                .put("ok", true)
                .put("status", "pending_approval")
                .put("shield_code", shield)
                .put("phone_id", phoneDeviceId)
                .put("phone_ed25519_pub_hex", serverIdentity.publicKeyHex)
                .put("model_name", modelNameProvider())
        return wrapFrame(LanBridgeCrypto.FRAME_V2_ENROLL_RESP, resp.toString().toByteArray(StandardCharsets.UTF_8))
    }

    internal fun handleEnrollPoll(body: ByteArray): ByteArray {
        val req =
            runCatching { JSONObject(String(body, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return enrollError("malformed_json")
        val cPub = LanBridgeCrypto.fromHex(req.optString("client_ed25519_pub_hex", ""))
        val nonce = LanBridgeCrypto.fromHex(req.optString("nonce_hex", ""))
        val sig = LanBridgeCrypto.fromHex(req.optString("sig_hex", ""))
        if (cPub == null || cPub.size != 32 || nonce == null || nonce.size != 16 || sig == null || sig.size != 64) {
            return enrollError("invalid_fields")
        }
        val sigOk =
            LanBridgeCrypto.verifyEd25519(
                cPub,
                sig,
                LanBridgeCrypto.DOMAIN_ENROLL_POLL,
                cPub,
                nonce,
            )
        if (!sigOk) return enrollError("invalid_signature")

        val cPubHex = LanBridgeCrypto.toHex(cPub).lowercase()
        if (pinnedClients.containsKey(cPubHex)) {
            return buildApprovedResponse(cPub, nonce)
        }

        val cur = currentPendingEnrollment()
        val status = if (cur?.clientEd25519PubHex == cPubHex) "pending_approval" else "declined_or_expired"
        val resp = JSONObject().put("ok", true).put("status", status)
        return wrapFrame(LanBridgeCrypto.FRAME_V2_ENROLL_RESP, resp.toString().toByteArray(StandardCharsets.UTF_8))
    }

    internal fun handleTokenEnrollment(body: ByteArray): ByteArray {
        val req =
            runCatching { JSONObject(String(body, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return enrollError("malformed_json")
        val cPub = LanBridgeCrypto.fromHex(req.optString("client_ed25519_pub_hex", ""))
        val nonce = LanBridgeCrypto.fromHex(req.optString("nonce_hex", ""))
        val tokenHmac = LanBridgeCrypto.fromHex(req.optString("token_hmac_hex", ""))
        val sig = LanBridgeCrypto.fromHex(req.optString("sig_hex", ""))
        val clientName = req.optString("client_name", "Windows PC").take(48).ifBlank { "Windows PC" }
        if (cPub == null || cPub.size != 32 || nonce == null || nonce.size != 16 ||
            tokenHmac == null || tokenHmac.size != 32 || sig == null || sig.size != 64
        ) {
            return enrollError("invalid_fields")
        }

        val sigOk =
            LanBridgeCrypto.verifyEd25519(
                cPub,
                sig,
                LanBridgeCrypto.DOMAIN_ENROLL_TOKEN,
                cPub,
                nonce,
                tokenHmac,
            )
        if (!sigOk) return enrollError("invalid_signature")

        val expectedHmac = LanBridgeCrypto.hmacSha256(enrollmentToken32, cPub, nonce, serverIdentity.publicKeyRaw)
        if (!LanBridgeCrypto.constantTimeEquals(expectedHmac, tokenHmac)) {
            return enrollError("invalid_token")
        }

        pinnedClients[LanBridgeCrypto.toHex(cPub).lowercase()] = clientName
        persistPinnedClients()
        // One-time use token rotation after successful optical QR enrollment:
        rotateEnrollmentToken()
        return buildApprovedResponse(cPub, nonce)
    }

    private fun buildApprovedResponse(
        clientEdPub32: ByteArray,
        nonce16: ByteArray,
    ): ByteArray {
        val serverSig =
            serverIdentity.sign(
                LanBridgeCrypto.DOMAIN_ENROLL_OK,
                clientEdPub32,
                serverIdentity.publicKeyRaw,
                nonce16,
            )
        val resp =
            JSONObject()
                .put("ok", true)
                .put("status", "approved")
                .put("phone_id", phoneDeviceId)
                .put("phone_ed25519_pub_hex", serverIdentity.publicKeyHex)
                .put("model_name", modelNameProvider())
                .put("server_sig_hex", LanBridgeCrypto.toHex(serverSig))
        return wrapFrame(LanBridgeCrypto.FRAME_V2_ENROLL_RESP, resp.toString().toByteArray(StandardCharsets.UTF_8))
    }

    internal fun dispatchRpcOp(
        headerJson: String,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        val req =
            runCatching { JSONObject(headerJson) }.getOrNull()
                ?: return JSONObject().put("ok", false).put("error", "bad_json") to ByteArray(0)
        return when (req.optString("op", "")) {
            "get_info" -> {
                val out = JSONObject().put("ok", true).put("model_name", modelNameProvider())
                for ((k, v) in infoProvider()) {
                    out.put(k, v)
                }
                signedInGoogleEmail?.let { out.put("google_email", it) }
                out to ByteArray(0)
            }
            "list_apps" -> {
                val arr = JSONArray()
                val encoder = Base64.getEncoder()
                for (app in appsProvider()) {
                    arr.put(
                        JSONObject()
                            .put("package_name", app.packageName)
                            .put("label", app.label)
                            .put("icon_png_b64", encoder.encodeToString(app.iconPng))
                            .put("version_code", app.versionCode)
                            .put("apk_exportable", app.apkExportable),
                    )
                }
                JSONObject().put("ok", true).put("apps", arr) to ByteArray(0)
            }
            // SEC-12: Legacy v4.0 APK extraction endpoints are permanently disabled to minimize attack surface
            "app_apk_manifest", "app_apk_read_chunk" ->
                JSONObject().put("ok", false).put("error", "apk_export_disabled") to ByteArray(0)
            "set_ring" -> {
                val active = req.optBoolean("active", false)
                JSONObject().put("ok", onRing(active)).put("ring_active", active) to ByteArray(0)
            }
            "set_dnd" -> {
                val enabled = req.optBoolean("enabled", false)
                JSONObject().put("ok", onDnd(enabled)).put("dnd_enabled", enabled) to ByteArray(0)
            }
            "clipboard_get" -> handleClipboardGet()
            "clipboard_set" -> handleClipboardSet(req, binaryIn)
            "screenshot_wait_next" -> handleScreenshotWaitNext(req)
            "screenshot_push" -> handleScreenshotPush(req, binaryIn)
            "pc_inbox_list" -> handlePcInboxList()
            "pc_inbox_read_chunk" -> handlePcInboxReadChunk(req)
            "pc_inbox_ack" -> handlePcInboxAck(req)
            "phone_downloads_write_chunk" -> handlePhoneDownloadsWriteChunk(req, binaryIn)
            "stream_start" -> handleStreamStart(req)
            "stream_poll" -> handleStreamPoll(req)
            "stream_input" -> handleStreamInput(req, binaryIn)
            "stream_pause" -> handleStreamStop(req)
            "stream_stop" -> handleStreamStop(req)
            "audio_poll" -> handleAudioPoll(req)
            "audio_set_enabled" -> handleAudioSetEnabled(req)
            "media_control" -> handleMediaControl(req)
            "session_heartbeat" -> handleSessionHeartbeat()
            "lock_phone" -> handleLockPhone()
            else -> dispatchVfsOp(req, binaryIn)
        }
    }

    private fun handleStreamStart(req: JSONObject): Pair<JSONObject, ByteArray> {
        val stream =
            streamPortProvider()
                ?: return JSONObject().put("ok", false).put("error", "stream_unavailable") to ByteArray(0)
        val pkg = req.optString("package_name", "").trim()
        val maxSize = req.optInt("max_size", 1280)
        val bitrate = req.optInt("bitrate", 4_000_000)
        val snap = stream.startOrSwitchApp(pkg, maxSize, bitrate)
        return streamSnapshotJson(snap) to snap.batchBytes
    }

    private fun handleStreamPoll(req: JSONObject): Pair<JSONObject, ByteArray> {
        val stream =
            streamPortProvider()
                ?: return JSONObject().put("ok", false).put("error", "stream_unavailable") to ByteArray(0)
        val afterSeq = req.optLong("after_seq", 0L)
        val waitMs = req.optLong("wait_ms", 25L)
        val snap = stream.pollFrames(afterSeq, waitMs)
        return streamSnapshotJson(snap) to snap.batchBytes
    }

    private fun handleStreamStop(req: JSONObject): Pair<JSONObject, ByteArray> {
        val keepUnlocked = req.optBoolean("keep_unlocked", true)
        streamPortProvider()?.stopStream(keepUnlocked)
        return JSONObject()
            .put("ok", true)
            .put("state", SingleWindowCaptureStateMachine.STATE_IDLE) to ByteArray(0)
    }

    private fun handleAudioPoll(req: JSONObject): Pair<JSONObject, ByteArray> {
        val afterSeq = req.optLong("after_seq", 0L)
        val waitMs = req.optLong("wait_ms", 22L)
        val snap = LanAudioCaptureController.pollAudio(audioContextProvider(), afterSeq, waitMs)
        val json =
            JSONObject()
                .put("ok", true)
                .put("state", snap.state)
                .put("sample_rate", snap.sampleRate)
                .put("channels", snap.channels)
                .put("latest_seq", snap.latestSeq)
        return json to snap.pcmBytes
    }

    private fun handleAudioSetEnabled(req: JSONObject): Pair<JSONObject, ByteArray> {
        val enabled = req.optBoolean("enabled", true)
        val ctx = audioContextProvider()
        val state =
            if (ctx != null) {
                LanAudioCaptureController.setPcAudioEnabled(ctx, enabled)
            } else {
                LanAudioCaptureController.STATE_IDLE
            }
        return JSONObject()
            .put("ok", true)
            .put("state", state) to ByteArray(0)
    }

    private fun handleMediaControl(req: JSONObject): Pair<JSONObject, ByteArray> {
        val action = req.optString("action", "play_pause")
        val ctx = audioContextProvider()
        val ok = ctx != null && LanAudioCaptureController.dispatchMediaControl(ctx, action)
        return JSONObject()
            .put("ok", ok) to ByteArray(0)
    }

    private fun handleSessionHeartbeat(): Pair<JSONObject, ByteArray> {
        val remainingSecs = streamPortProvider()?.onPcHeartbeat() ?: 0L
        return JSONObject()
            .put("ok", true)
            .put("unlocked_session", remainingSecs > 0L)
            .put("remaining_lock_secs", remainingSecs) to ByteArray(0)
    }

    private fun handleLockPhone(): Pair<JSONObject, ByteArray> {
        val locked = streamPortProvider()?.lockPhoneNow() == true
        return JSONObject()
            .put("ok", true)
            .put("locked", locked) to ByteArray(0)
    }

    private fun streamSnapshotJson(snap: LanStreamPollSnapshot): JSONObject =
        JSONObject()
            .put("ok", true)
            .put("state", snap.state)
            .put("latest_seq", snap.latestSeq)
            .put("width", snap.width)
            .put("height", snap.height)
            .put("target_package", snap.targetPackage)
            .put("input_ready", inputPortProvider()?.isReady() == true)

    private fun handleStreamInput(
        req: JSONObject,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        val input =
            inputPortProvider()
                ?: return JSONObject()
                    .put("ok", false)
                    .put("error", "input_service_disabled")
                    .put("input_ready", false) to ByteArray(0)
        val kind = req.optString("kind", "")
        val applied =
            when (kind) {
                "tap" ->
                    input.performTap(
                        normX = req.optDouble("nx", 0.5).toFloat(),
                        normY = req.optDouble("ny", 0.5).toFloat(),
                        durationMs = req.optLong("duration_ms", 45L),
                    )
                "swipe" ->
                    input.performSwipe(
                        startNormX = req.optDouble("sx", 0.5).toFloat(),
                        startNormY = req.optDouble("sy", 0.5).toFloat(),
                        endNormX = req.optDouble("ex", 0.5).toFloat(),
                        endNormY = req.optDouble("ey", 0.5).toFloat(),
                        durationMs = req.optLong("duration_ms", 160L),
                    )
                "text" -> {
                    val txt =
                        if (binaryIn.isNotEmpty()) {
                            String(binaryIn, StandardCharsets.UTF_8)
                        } else {
                            req.optString("text", "")
                        }
                    input.performText(txt, req.optBoolean("append", true))
                }
                "backspace" -> input.performBackspace()
                "enter" -> input.performImeEnter()
                "paste" -> {
                    if (binaryIn.isNotEmpty()) {
                        handleClipboardSet(
                            JSONObject().put("kind", "text").put("mime_type", "text/plain;charset=utf-8"),
                            binaryIn,
                        )
                    }
                    val pasted = input.performPaste()
                    if (!pasted && binaryIn.isNotEmpty()) {
                        input.performText(String(binaryIn, StandardCharsets.UTF_8), append = true)
                    } else {
                        pasted
                    }
                }
                "nav" -> input.performNavigation(req.optString("action", "back"))
                "copy_at" -> {
                    val nx = req.optDouble("nx", 0.5).toFloat()
                    val ny = req.optDouble("ny", 0.5).toFloat()
                    val cut = req.optBoolean("cut", false)
                    val extracted = input.copyTextAt(nx, ny, cut).orEmpty()
                    val outBytes = extracted.toByteArray(StandardCharsets.UTF_8)
                    if (outBytes.isNotEmpty()) {
                        streamPortProvider()?.notifyInputDispatched()
                    }
                    return JSONObject()
                        .put("ok", outBytes.isNotEmpty())
                        .put("input_ready", input.isReady()) to outBytes
                }
                "text_map" -> {
                    val blocks = input.extractScreenTextLayout()
                    val blocksJson = org.json.JSONArray()
                    for (blk in blocks) {
                        val wordsJson = org.json.JSONArray()
                        for (w in blk.words) {
                            val rArr =
                                org.json.JSONArray()
                                    .put(roundCoord4(w.nx0))
                                    .put(roundCoord4(w.ny0))
                                    .put(roundCoord4(w.nx1))
                                    .put(roundCoord4(w.ny1))
                            wordsJson.put(
                                JSONObject()
                                    .put("w", w.text)
                                    .put("r", rArr),
                            )
                        }
                        val bRect =
                            org.json.JSONArray()
                                .put(roundCoord4(blk.nx0))
                                .put(roundCoord4(blk.ny0))
                                .put(roundCoord4(blk.nx1))
                                .put(roundCoord4(blk.ny1))
                        blocksJson.put(
                            JSONObject()
                                .put("id", blk.blockId)
                                .put("text", blk.fullText)
                                .put("rect", bRect)
                                .put("words", wordsJson),
                        )
                    }
                    val rootJson =
                        JSONObject()
                            .put("blocks", blocksJson)
                    val outBytes = rootJson.toString().toByteArray(StandardCharsets.UTF_8)
                    return JSONObject()
                        .put("ok", true)
                        .put("block_count", blocks.size)
                        .put("input_ready", input.isReady()) to outBytes
                }
                else -> false
            }
        if (applied) {
            streamPortProvider()?.notifyInputDispatched()
        }
        return JSONObject()
            .put("ok", applied)
            .put("input_ready", input.isReady()) to ByteArray(0)
    }

    private fun roundCoord4(v: Float): Double = kotlin.math.round(v.coerceIn(0f, 1f).toDouble() * 10000.0) / 10000.0

    private fun handleAppApkManifest(req: JSONObject): Pair<JSONObject, ByteArray> {
        val pkg = req.optString("package_name", "").trim()
        if (!AppCatalogEngine.isValidPackageName(pkg)) {
            return JSONObject().put("ok", false).put("error", "invalid_package_name") to ByteArray(0)
        }
        val source =
            apkPackageSourceProvider()
                ?: return JSONObject().put("ok", false).put("error", "apk_export_unavailable") to ByteArray(0)
        val manifest =
            source.inspectPackage(pkg)
                ?: return JSONObject().put("ok", false).put("error", "package_not_found") to ByteArray(0)
        val splitsArr = JSONArray()
        manifest.splits.forEachIndexed { idx, split ->
            splitsArr.put(
                JSONObject()
                    .put("index", idx)
                    .put("split_name", split.splitName)
                    .put("file_name", split.fileName)
                    .put("byte_size", split.byteSize),
            )
        }
        return JSONObject()
            .put("ok", true)
            .put("package_name", manifest.packageName)
            .put("version_code", manifest.versionCode)
            .put("exportable", manifest.exportable)
            .put("is_system_app", manifest.isSystemApp)
            .put("splits", splitsArr) to ByteArray(0)
    }

    private fun handleAppApkReadChunk(req: JSONObject): Pair<JSONObject, ByteArray> {
        val pkg = req.optString("package_name", "").trim()
        val splitIndex = req.optInt("split_index", -1)
        val offset = req.optLong("offset", -1L)
        val length = req.optInt("length", ApkPackageSource.MAX_APK_CHUNK_BYTES)
        if (!AppCatalogEngine.isValidPackageName(pkg) || splitIndex < 0 || offset < 0L) {
            return JSONObject().put("ok", false).put("error", "invalid_chunk_args") to ByteArray(0)
        }
        val source =
            apkPackageSourceProvider()
                ?: return JSONObject().put("ok", false).put("error", "apk_export_unavailable") to ByteArray(0)
        val chunk =
            source.readSplitRange(pkg, splitIndex, offset, length)
                ?: return JSONObject().put("ok", false).put("error", "split_read_failed") to ByteArray(0)
        return JSONObject().put("ok", true).put("eof", chunk.eof) to chunk.bytes
    }

    private fun handleClipboardGet(): Pair<JSONObject, ByteArray> {
        val decision = clipboardEngine.pushManualBaseMode(System.currentTimeMillis())
        return if (decision is LocalClipboardDecision.EmitOffer) {
            val offer = decision.offer
            val payload = offer.inlinePayload ?: ByteArray(0)
            JSONObject()
                .put("ok", true)
                .put("has_item", payload.isNotEmpty())
                .put("kind", offer.kind.name.lowercase(Locale.US))
                .put("mime_type", offer.mimeType)
                .put("sha256_hex", LanBridgeCrypto.toHex(offer.sha256)) to payload
        } else {
            JSONObject().put("ok", true).put("has_item", false) to ByteArray(0)
        }
    }

    private fun handleClipboardSet(
        req: JSONObject,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        if (binaryIn.isEmpty() || binaryIn.size > 4 * 1024 * 1024) {
            return JSONObject().put("ok", false).put("error", "invalid_clipboard_size") to ByteArray(0)
        }
        val kindStr = req.optString("kind", "text")
        val kind =
            if (kindStr.equals("image", ignoreCase = true)) {
                ClipboardContentKind.IMAGE
            } else {
                ClipboardContentKind.TEXT
            }
        val mime = req.optString("mime_type", "text/plain;charset=utf-8")
        val sha = MessageDigest.getInstance("SHA-256").digest(binaryIn)
        val nowMs = System.currentTimeMillis()
        val seq = remoteClipSeq.getAndIncrement()
        val offer =
            ClipboardOfferRecord(
                offerId = "pc-$seq",
                originDeviceId = "pc-v2",
                originSeq = seq,
                sha256 = sha,
                kind = kind,
                mimeType = mime,
                byteSize = binaryIn.size.toLong(),
                inlinePayload = binaryIn,
            )
        val res = clipboardEngine.onRemoteOffer(offer, nowMs)
        val applied = res is RemoteClipboardDecision.Applied || res is RemoteClipboardDecision.IgnoredLoop
        return JSONObject().put("ok", applied) to ByteArray(0)
    }

    private fun handleScreenshotWaitNext(req: JSONObject): Pair<JSONObject, ByteArray> {
        val afterSeq = req.optLong("after_seq", 0L)
        val waitMs = req.optLong("wait_ms", 8_000L)
        val (latestSeq, item) = screenshotEngine.waitNextLocalScreenshot(afterSeq = afterSeq, waitMs = waitMs)
        if (item == null) {
            return JSONObject()
                .put("ok", true)
                .put("has_screenshot", false)
                .put("latest_seq", latestSeq) to ByteArray(0)
        }
        return JSONObject()
            .put("ok", true)
            .put("has_screenshot", true)
            .put("latest_seq", latestSeq)
            .put("seq", item.seq)
            .put("file_name", item.fileName)
            .put("mime_type", item.mimeType)
            .put("sha256_hex", item.sha256Hex) to item.bytes
    }

    private fun handleScreenshotPush(
        req: JSONObject,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        if (binaryIn.size < ScreenshotSyncEngine.MIN_SCREENSHOT_BYTES ||
            binaryIn.size > ScreenshotSyncEngine.MAX_SCREENSHOT_BYTES
        ) {
            return JSONObject().put("ok", false).put("error", "invalid_screenshot_size") to ByteArray(0)
        }
        val fileName = req.optString("file_name", "Screenshot_${System.currentTimeMillis()}.png")
        val mimeType = req.optString("mime_type", "image/png")
        val saved = onIncomingPcScreenshot(fileName, mimeType, binaryIn)
        return JSONObject().put("ok", saved) to ByteArray(0)
    }

    private fun handlePcInboxList(): Pair<JSONObject, ByteArray> =
        JSONObject()
            .put("ok", true)
            .put("items", pcTransferEngine.listPendingJson()) to ByteArray(0)

    private fun handlePcInboxReadChunk(req: JSONObject): Pair<JSONObject, ByteArray> {
        val id = req.optLong("id", -1L)
        val offset = req.optLong("offset", 0L)
        val length = req.optInt("length", 256 * 1024)
        val chunk =
            pcTransferEngine.readFileChunk(id = id, offset = offset, length = length)
                ?: return JSONObject().put("ok", false).put("error", "item_not_found") to ByteArray(0)
        return JSONObject()
            .put("ok", true)
            .put("id", id)
            .put("offset", offset)
            .put("read_len", chunk.size) to chunk
    }

    private fun handlePcInboxAck(req: JSONObject): Pair<JSONObject, ByteArray> {
        val id = req.optLong("id", -1L)
        val acked = pcTransferEngine.ackItem(id)
        return JSONObject().put("ok", acked) to ByteArray(0)
    }

    private fun handlePhoneDownloadsWriteChunk(
        req: JSONObject,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        val transferId = req.optString("transfer_id", "")
        val fileName = req.optString("file_name", "shared_file")
        val mimeType = req.optString("mime_type", "application/octet-stream")
        val offset = req.optLong("offset", 0L)
        val isFinal = req.optBoolean("is_final", false)
        val (ok, detail) =
            onIncomingPcDownloadChunk(transferId, fileName, mimeType, offset, binaryIn, isFinal)
        return if (ok) {
            JSONObject().put("ok", true).put("saved_name", detail) to ByteArray(0)
        } else {
            JSONObject().put("ok", false).put("error", detail) to ByteArray(0)
        }
    }

    private fun dispatchVfsOp(
        req: JSONObject,
        binaryIn: ByteArray,
    ): Pair<JSONObject, ByteArray> {
        val fs =
            fileServerProvider()
                ?: return vfsErr(VfsErrorCode.PERMISSION_DENIED, "Storage permission not granted on phone")
        return when (req.optString("op", "")) {
            "vfs_stat" ->
                when (val res = fs.stat(req.optString("path", ""))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true).put("entry", entryJson(res.value)) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_readdir" ->
                when (val res = fs.readDir(req.optString("path", ""), req.optInt("max_entries", 0))) {
                    is VfsOpResult.Ok -> {
                        val arr = JSONArray()
                        res.value.forEach { arr.put(entryJson(it)) }
                        JSONObject().put("ok", true).put("entries", arr) to ByteArray(0)
                    }
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_read" ->
                when (
                    val res =
                        fs.readRange(
                            req.optString("path", ""),
                            req.optLong("offset", 0L),
                            req.optInt("length", 262_144),
                        )
                ) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true).put("eof", res.value.eof) to res.value.data
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_write" ->
                when (
                    val res =
                        fs.writeRange(
                            req.optString("path", ""),
                            req.optLong("offset", 0L),
                            binaryIn,
                            req.optBoolean("truncate_after", false),
                        )
                ) {
                    is VfsOpResult.Ok ->
                        JSONObject()
                            .put("ok", true)
                            .put("bytes_written", res.value.bytesWritten)
                            .put("new_size", res.value.newSize) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_create" ->
                when (val res = fs.createFile(req.optString("path", ""), req.optBoolean("exclusive", false))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true).put("entry", entryJson(res.value)) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_truncate" ->
                when (val res = fs.truncate(req.optString("path", ""), req.optLong("size", 0L))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_rename" ->
                when (
                    val res =
                        fs.rename(
                            req.optString("from_path", ""),
                            req.optString("to_path", ""),
                            req.optBoolean("replace_existing", true),
                        )
                ) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_unlink" ->
                when (val res = fs.unlink(req.optString("path", ""))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_mkdir" ->
                when (val res = fs.mkdir(req.optString("path", ""))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_rmdir" ->
                when (val res = fs.rmdir(req.optString("path", ""))) {
                    is VfsOpResult.Ok -> JSONObject().put("ok", true) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_recent_media" ->
                when (val res = fs.listRecentMedia(req.optInt("limit", 12))) {
                    is VfsOpResult.Ok -> {
                        val arr = JSONArray()
                        res.value.forEach { arr.put(entryJson(it)) }
                        JSONObject().put("ok", true).put("entries", arr) to ByteArray(0)
                    }
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            "vfs_statfs" ->
                when (val res = fs.statFs()) {
                    is VfsOpResult.Ok ->
                        JSONObject()
                            .put("ok", true)
                            .put("total_bytes", res.value.totalBytes)
                            .put("free_bytes", res.value.freeBytes)
                            .put("available_bytes", res.value.availableBytes)
                            .put("volume_label", res.value.volumeLabel) to ByteArray(0)
                    is VfsOpResult.Err -> vfsErr(res.code, res.message)
                }
            else -> vfsErr(VfsErrorCode.INVALID_PATH, "unknown_op")
        }
    }

    private fun entryJson(e: VfsFileEntry): JSONObject =
        JSONObject()
            .put("name", e.name)
            .put("path", e.path)
            .put("is_dir", e.kind == VfsFileKind.DIRECTORY)
            .put("size", e.size)
            .put("modified_unix_ns", e.modifiedUnixNs)
            .put("created_unix_ns", e.createdUnixNs)
            .put("mode", e.mode)
            .put("read_only", e.readOnly)
            .put("mime_type", e.mimeType)

    private fun vfsErr(
        code: VfsErrorCode,
        message: String,
    ): Pair<JSONObject, ByteArray> =
        JSONObject()
            .put("ok", false)
            .put("vfs_code", code.name)
            .put("error", message) to ByteArray(0)

    private fun enrollError(reason: String): ByteArray {
        val json = JSONObject().put("ok", false).put("error", reason).toString()
        return wrapFrame(LanBridgeCrypto.FRAME_V2_ENROLL_RESP, json.toByteArray(StandardCharsets.UTF_8))
    }

    private fun wrapFrame(
        kind: Byte,
        body: ByteArray,
    ): ByteArray {
        val out = ByteArray(1 + body.size)
        out[0] = kind
        System.arraycopy(body, 0, out, 1, body.size)
        return out
    }

    private fun loadPinnedClients() {
        val raw = vault.getBytes(CLIENTS_V2_VAULT_KEY) ?: return
        val text = String(raw, StandardCharsets.UTF_8)
        for (line in text.lineSequence()) {
            val parts = line.split('\t')
            if (parts.size == 2 && parts[0].length == 64) {
                pinnedClients[parts[0].lowercase()] = parts[1]
            }
        }
    }

    private fun persistPinnedClients() {
        if (pinnedClients.isEmpty()) {
            vault.delete(CLIENTS_V2_VAULT_KEY)
            return
        }
        val lines = pinnedClients.entries.joinToString("\n") { "${it.key}\t${it.value}" }
        vault.putBytes(CLIENTS_V2_VAULT_KEY, lines.toByteArray(StandardCharsets.UTF_8))
    }

    private fun loadGoogleIdentity() {
        val raw = vault.getBytes(GOOGLE_ACCOUNT_VAULT_KEY) ?: return
        val lines = String(raw, StandardCharsets.UTF_8).lines()
        if (lines.size >= 2) {
            signedInGoogleSub = lines[0].trim().takeIf { it.isNotEmpty() }
            signedInGoogleEmail = lines[1].trim().takeIf { it.isNotEmpty() }
        }
    }

    companion object {
        private const val CLIENTS_V2_VAULT_KEY = "lan_bridge_v2_pinned_clients"
        private const val GOOGLE_ACCOUNT_VAULT_KEY = "lan_bridge_v2_google_account"
    }
}

/**
 * Singleton runtime managing the UDP discovery responder (`42420`) and encrypted `LanBridgeV2`
 * TCP server (`42421`) inside the Android Companion process.
 */
object LanBridgeRuntime {
    const val UDP_DISCOVERY_PORT: Int = 42420
    const val TCP_RPC_PORT: Int = 42421
    const val DISCOVERY_MAGIC_V1: String = "GBRIDGE_DISCOVER_V1"
    const val DISCOVERY_MAGIC_V2: String = "GBRIDGE_DISCOVER_V2"
    private const val APPROVAL_CHANNEL_ID: String = "gbridge_approval_channel"
    private const val APPROVAL_NOTIFICATION_ID: Int = 1002

    private const val PRE_AUTH_SO_TIMEOUT_MS: Int = 3_500
    private const val AUTH_SO_TIMEOUT_MS: Int = 60_000
    private const val MAX_TOTAL_CONCURRENT_SOCKETS: Int = 16
    private const val MAX_SOCKETS_PER_IP: Int = 8

    private val started = AtomicBoolean(false)
    private val pool = Executors.newFixedThreadPool(4)
    private val clientPool =
        ThreadPoolExecutor(
            2,
            20,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
        )
    private val activeClientPermits = Semaphore(MAX_TOTAL_CONCURRENT_SOCKETS)
    private val perIpSocketCounts = ConcurrentHashMap<String, AtomicInteger>()
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()

    @Volatile
    private var dispatcher: LanBridgeDispatcher? = null

    @Volatile
    private var activeClipboardPort: AndroidClipboardPort? = null

    @Volatile
    private var activeScreenshotBridge: AndroidScreenshotSyncBridge? = null

    private val activePcTransferEngine = PcTransferEngine()

    @Volatile
    private var activeStreamer: LanStreamPort? = null

    @Volatile
    private var cachedApps: List<LaunchableAppInfo>? = null

    @Volatile
    private var tcpSocket: ServerSocket? = null

    @Volatile
    private var udpSocket: DatagramSocket? = null

    @Volatile
    private var remoteRelayClient: RemoteRelayClient? = null

    fun friendlyDeviceModelName(): String {
        val mfr = (Build.MANUFACTURER ?: "Google").trim()
        val model = (Build.MODEL ?: "Pixel").trim()
        return if (model.startsWith(mfr, ignoreCase = true)) {
            model
        } else {
            "$mfr $model"
        }.trim()
    }

    fun localLanIpv4(): String {
        val ifaces = runCatching { NetworkInterface.getNetworkInterfaces() }.getOrNull() ?: return "127.0.0.1"
        var fallback: String? = null
        while (ifaces.hasMoreElements()) {
            val nif = ifaces.nextElement()
            if (!runCatching { nif.isUp && !nif.isLoopback }.getOrDefault(false)) continue
            val name = nif.name.lowercase()
            val addrs = nif.inetAddresses
            while (addrs.hasMoreElements()) {
                val addr = addrs.nextElement()
                if (addr is Inet4Address && !addr.isLoopbackAddress) {
                    val ip = addr.hostAddress ?: continue
                    if (name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("ap")) {
                        return ip
                    }
                    if (fallback == null) fallback = ip
                }
            }
        }
        return fallback ?: "127.0.0.1"
    }

    @Synchronized
    fun ensureStarted(context: Context): LanBridgeDispatcher {
        dispatcher?.let { existing ->
            if (started.get()) return existing
        }
        val appCtx = context.applicationContext
        val vault = AndroidKeystoreVault(appCtx)
        val hubBridge = PhoneHubHardwareBridge(appCtx)
        val catalogProvider = AndroidAppCatalogProvider(appCtx)
        val tempId = LanBridgeCrypto.loadOrCreateIdentity(vault).deviceId
        val clipPort = AndroidClipboardPort(appCtx)
        activeClipboardPort = clipPort
        val clipEngine = ClipboardSyncEngine(tempId, clipPort)
        val screenshotBridge =
            activeScreenshotBridge
                ?: AndroidScreenshotSyncBridge(
                    appContext = appCtx,
                    vault = vault,
                    onClipboardSelfWriteGuard = { clipPort.suppressLocalClipboardFor(1_400L) },
                ).also {
                    activeScreenshotBridge = it
                    it.start()
                }
        val capturePort =
            DisclosureGatedWindowCapturePort(vault) {
                CompanionControlAccessibilityService.current()
            }
        val streamer =
            activeStreamer
                ?: SingleWindowZeroClickStreamer(appCtx) { capturePort }.also { activeStreamer = it }
        CompanionControlAccessibilityService.setPhysicalTakeoverListener {
            streamer.onPhysicalPhoneTakeover()
        }
        CompanionControlAccessibilityService.setClipboardCopiedListener {
            clipPort.syncViaAccessibilityOverlay()
        }
        CompanionControlAccessibilityService.setPcGestureCompletedListener {
            streamer.notifyInputDispatched()
        }
        CompanionControlAccessibilityService.setScreenshotDetectedListener {
            screenshotBridge.triggerImmediateBurstScan()
        }
        val inputPort =
            DisclosureGatedInputPort(vault) {
                CompanionControlAccessibilityService.current()
            }

        val disp =
            LanBridgeDispatcher(
                modelNameProvider = { friendlyDeviceModelName() },
                vault = vault,
                fileServerProvider = {
                    SafStorageRegistry.resolveBestVfsServer(
                        context = appCtx,
                        vault = vault,
                        volumeLabel = friendlyDeviceModelName(),
                    )
                },
                appsProvider = {
                    val current = cachedApps
                    if (current != null && current.isNotEmpty()) {
                        current
                    } else {
                        val loaded = catalogProvider.loadLaunchableApps()
                        cachedApps = loaded
                        loaded
                    }
                },
                infoProvider = {
                    val batt = hubBridge.readBattery()
                    val net = hubBridge.readNetwork()
                    mapOf(
                        "battery_percent" to batt.percent,
                        "charging" to batt.charging,
                        "network_label" to net.transportLabel,
                        "dnd_enabled" to hubBridge.isDndActive(),
                        "storage_granted" to SafStorageRegistry.isAnyStorageConfigured(appCtx, vault),
                        "stream_active" to streamer.isStreaming(),
                        "stream_ready" to streamer.isSessionReady(),
                        "input_ready" to inputPort.isReady(),
                    )
                },
                onRing = { active ->
                    if (active) {
                        hubBridge.startLocateAlarm()
                    } else {
                        hubBridge.stopLocateAlarm()
                        true
                    }
                },
                onDnd = { enabled -> hubBridge.setDndEnabled(enabled) },
                clipboardEngine = clipEngine,
                onEnrollmentPrompt = { req -> notifyApprovalPrompt(appCtx, req) },
                streamPortProvider = { streamer },
                inputPortProvider = { inputPort },
                screenshotEngine = screenshotBridge.engine,
                pcTransferEngine = activePcTransferEngine,
                onIncomingPcDownloadChunk = { transferId, fileName, mimeType, offset, chunk, isFinal ->
                    PhoneIncomingDownloadsReceiver.writeChunk(
                        context = appCtx,
                        transferId = transferId,
                        fileName = fileName,
                        mimeType = mimeType,
                        offset = offset,
                        chunk = chunk,
                        isFinal = isFinal,
                    )
                },
                onIncomingPcScreenshot = { fileName, mimeType, bytes ->
                    screenshotBridge.saveIncomingPcScreenshot(fileName, mimeType, bytes)
                },
                allowedOidcAudiencesProvider = {
                    GoogleOidcVerifier.defaultAllowedAudiences(
                        AndroidGoogleCredentialSignIn.configuredWebClientId(vault),
                    )
                },
                audioContextProvider = { appCtx },
                onClientsRevoked = {
                    runCatching { streamer.stopStream() }
                    severAllActiveClientSockets()
                    remoteRelayClient?.disconnectCurrentSession()
                },
            )

        dispatcher = disp
        started.set(true)
        startTcpServer(disp)
        startUdpDiscovery(disp)
        val relay =
            RemoteRelayClient(
                dispatcher = disp,
                vault = vault,
                controlPlaneUrlProvider = { PrivacyAndTelemetryManager.configuredControlPlaneUrl() },
                modelNameProvider = { friendlyDeviceModelName() },
                localLanIpProvider = { localLanIpv4() },
                tcpPort = TCP_RPC_PORT,
            )
        remoteRelayClient = relay
        relay.start()
        pool.execute { cachedApps = runCatching { catalogProvider.loadLaunchableApps() }.getOrNull() }
        return disp
    }

    private fun notifyApprovalPrompt(
        context: Context,
        req: PendingEnrollmentRequest,
    ) {
        runCatching {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            val channel =
                NotificationChannel(
                    APPROVAL_CHANNEL_ID,
                    "PC Connection Requests",
                    NotificationManager.IMPORTANCE_HIGH,
                )
            nm.createNotificationChannel(channel)
            val openIntent =
                Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
            val pi =
                PendingIntent.getActivity(
                    context,
                    2002,
                    openIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            val notif =
                NotificationCompat
                    .Builder(context, APPROVAL_CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_gbridge)
                    .setContentTitle("${req.clientName} wants to connect")
                    .setContentText("Security code ${req.shieldCode} — Tap to allow")
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .build()
            nm.notify(APPROVAL_NOTIFICATION_ID, notif)
        }
    }

    fun refreshAppsAsync(context: Context) {
        val appCtx = context.applicationContext
        pool.execute {
            cachedApps = runCatching { AndroidAppCatalogProvider(appCtx).loadLaunchableApps() }.getOrNull()
        }
    }

    fun refreshClipboardFromForeground() {
        activeClipboardPort?.refreshFromForeground()
    }

    fun refreshClipboardFromForegroundAndReadText(): String? = activeClipboardPort?.refreshFromForegroundAndReadText()

    fun isStreamActive(): Boolean = activeStreamer?.isStreaming() == true

    fun recordLocalCopiedText(text: String) {
        activeClipboardPort?.recordLocalCopiedText(text)
    }

    fun isIgnoringClipboardSelfWrite(): Boolean = activeClipboardPort?.isIgnoringSelfWrite() == true

    fun pushSharedTextToClipboard(text: String) {
        activeClipboardPort?.acceptSharedPlainText(text)
    }

    fun pushSharedTextAndUrlToPc(text: String) {
        activeClipboardPort?.acceptSharedPlainText(text)
        activePcTransferEngine.enqueueUrlOrTextShare(text)
    }

    fun enqueueStagedFileForPc(
        fileName: String,
        mimeType: String,
        stagedFile: java.io.File,
    ) {
        activePcTransferEngine.enqueueStagedFile(fileName, mimeType, stagedFile)
    }

    fun pushSharedImageUri(uri: android.net.Uri) {
        activeScreenshotBridge?.acceptSharedImageUri(uri)
    }

    fun severAllActiveClientSockets() {
        val snapshot = activeSockets.toList()
        activeSockets.clear()
        for (sock in snapshot) {
            runCatching { sock.close() }
        }
    }

    fun isRemoteRelayConnected(): Boolean = remoteRelayClient?.isConnected() == true

    fun notifyRemoteRelayCredentialsUpdated() {
        remoteRelayClient?.notifyCredentialsUpdated()
    }

    @Synchronized
    fun stop() {
        started.set(false)
        runCatching { activeStreamer?.stopStream() }
        runCatching { remoteRelayClient?.stop() }
        remoteRelayClient = null
        severAllActiveClientSockets()
        runCatching { tcpSocket?.close() }
        runCatching { udpSocket?.close() }
        tcpSocket = null
        udpSocket = null
    }

    private fun startTcpServer(disp: LanBridgeDispatcher) {
        pool.execute {
            val server =
                runCatching {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress("0.0.0.0", TCP_RPC_PORT), 32)
                    }
                }.getOrNull() ?: return@execute
            tcpSocket = server
            while (started.get() && !server.isClosed) {
                val client = runCatching { server.accept() }.getOrNull() ?: break
                // SEC-01: Enforce global and per-IP connection limits before spawning a thread!
                if (!activeClientPermits.tryAcquire()) {
                    runCatching { client.close() }
                    continue
                }
                val ipKey = client.inetAddress?.hostAddress ?: "unknown"
                val ipCounter = perIpSocketCounts.computeIfAbsent(ipKey) { AtomicInteger(0) }
                if (ipCounter.incrementAndGet() > MAX_SOCKETS_PER_IP) {
                    ipCounter.decrementAndGet()
                    activeClientPermits.release()
                    runCatching { client.close() }
                    continue
                }
                val submitted =
                    runCatching {
                        clientPool.execute {
                            try {
                                serveClient(client, disp)
                            } finally {
                                if (ipCounter.decrementAndGet() <= 0) {
                                    perIpSocketCounts.remove(ipKey, ipCounter)
                                }
                                activeClientPermits.release()
                            }
                        }
                    }.isSuccess
                if (!submitted) {
                    if (ipCounter.decrementAndGet() <= 0) {
                        perIpSocketCounts.remove(ipKey, ipCounter)
                    }
                    activeClientPermits.release()
                    runCatching { client.close() }
                }
            }
        }
    }

    private fun serveClient(
        socket: Socket,
        disp: LanBridgeDispatcher,
    ) {
        val connSession = disp.newConnectionSession()
        activeSockets.add(socket)
        try {
            socket.use { sock ->
                sock.soTimeout = PRE_AUTH_SO_TIMEOUT_MS
                sock.tcpNoDelay = true
                val input = DataInputStream(sock.getInputStream())
                val output = DataOutputStream(sock.getOutputStream())
                while (started.get()) {
                    val len =
                        try {
                            input.readInt()
                        } catch (_: EOFException) {
                            break
                        } catch (_: Exception) {
                            break
                        }
                    // SEC-01: Unauthenticated sockets are strictly capped to 16 KB (never 20 MB!)
                    val maxAllowed =
                        if (connSession.isAuthenticated()) {
                            LanBridgeCrypto.MAX_FRAME_BYTES
                        } else {
                            LanBridgeCrypto.MAX_PRE_AUTH_FRAME_BYTES
                        }
                    if (len <= 0 || len > maxAllowed) break
                    val reqBytes = ByteArray(len)
                    try {
                        input.readFully(reqBytes)
                    } catch (_: Exception) {
                        break
                    }
                    val wasAuth = connSession.isAuthenticated()
                    val respBytes =
                        runCatching { connSession.handleFrame(reqBytes) }
                            .getOrElse { byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR) }
                    if (!wasAuth && connSession.isAuthenticated()) {
                        sock.soTimeout = AUTH_SO_TIMEOUT_MS
                    }
                    try {
                        output.writeInt(respBytes.size)
                        output.write(respBytes)
                        output.flush()
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        } finally {
            activeSockets.remove(socket)
            connSession.close()
        }
    }

    private fun startUdpDiscovery(disp: LanBridgeDispatcher) {
        pool.execute {
            val sock =
                runCatching {
                    DatagramSocket(null).apply {
                        reuseAddress = true
                        bind(InetSocketAddress("0.0.0.0", UDP_DISCOVERY_PORT))
                    }
                }.getOrNull() ?: return@execute
            udpSocket = sock
            val buf = ByteArray(512)
            var lastReplyNs = 0L
            while (started.get() && !sock.isClosed) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(pkt)
                    val nowNs = System.nanoTime()
                    // SEC-04: Rate-limit UDP discovery responses against amplification/flooding
                    if (nowNs - lastReplyNs < 35_000_000L) {
                        continue
                    }
                    val msg = String(pkt.data, pkt.offset, pkt.length, StandardCharsets.UTF_8).trim()
                    if (msg.startsWith(DISCOVERY_MAGIC_V2) || msg.startsWith(DISCOVERY_MAGIC_V1)) {
                        lastReplyNs = nowNs
                        val replyObj =
                            JSONObject()
                                .put("v", 2)
                                .put("device_id", disp.phoneDeviceId)
                                .put("ed25519_pub_hex", disp.phonePublicKeyHex)
                                .put("enroll_x25519_pub_hex", disp.enrollX25519PublicKeyHex)
                                .put("model", friendlyDeviceModelName())
                                .put("tcp_port", TCP_RPC_PORT)
                        disp.discoveryOidcTagHex()?.let { tagHex ->
                            replyObj.put("oidc_tag_hex", tagHex)
                        }
                        val reply = replyObj.toString().toByteArray(StandardCharsets.UTF_8)
                        sock.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                    }
                } catch (_: Exception) {
                    if (!started.get()) break
                }
            }
        }
    }
}
