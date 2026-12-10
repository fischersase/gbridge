package dev.gbridge.companion

import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 32-byte SHA-256 fingerprint of a device's raw 32-byte Ed25519 public key.
 * Matches `gbridge_crypto::identity::DeviceFingerprint` byte-for-byte.
 */
class DeviceFingerprint private constructor(
    private val bytes: ByteArray,
) {
    fun asBytes(): ByteArray = bytes.copyOf()

    /** Full 64-character lowercase hex representation. */
    fun toHex(): String = bytesToHex(bytes)

    /** Opaque 16-hex-character (64-bit) identifier safe for zero-PII mDNS TXT records. */
    fun shortDeviceId(): String = bytesToHex(bytes.copyOfRange(0, 8))

    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other !is DeviceFingerprint) {
            return false
        }
        return bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "DeviceFingerprint(${shortDeviceId()})"

    companion object {
        fun fromEd25519PublicKey(publicKey: ByteArray): DeviceFingerprint {
            require(publicKey.size == 32) { "Ed25519 public key must be 32 bytes" }
            val digest = MessageDigest.getInstance("SHA-256").digest(publicKey)
            return DeviceFingerprint(digest)
        }

        fun fromHex(hex: String): Result<DeviceFingerprint> {
            if (hex.length != 64) {
                return Result.failure(
                    IllegalArgumentException("fingerprint must be 64 ASCII hex characters"),
                )
            }
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val hi = Character.digit(hex[i * 2], 16)
                val lo = Character.digit(hex[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) {
                    return Result.failure(
                        IllegalArgumentException("invalid hex digit in fingerprint"),
                    )
                }
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return Result.success(DeviceFingerprint(out))
        }
    }
}

/**
 * Parameters encoded in the onboarding QR URI displayed by desktop (`FR-PAIR-002`).
 * Matches `gbridge_crypto::pairing::PairingQrPayload`.
 */
data class PairingQrPayload(
    val version: Int,
    val deviceId: String,
    val ed25519PublicKey: ByteArray,
    val x25519EphemeralPublicKey: ByteArray,
    val nonce: ByteArray,
    val endpointHint: String? = null,
) {
    fun fingerprint(): DeviceFingerprint = DeviceFingerprint.fromEd25519PublicKey(ed25519PublicKey)

    fun toPeerContribution(): PeerPairingContribution =
        PeerPairingContribution(
            ed25519PublicKey = ed25519PublicKey.copyOf(),
            x25519EphemeralPublicKey = x25519EphemeralPublicKey.copyOf(),
            nonce = nonce.copyOf(),
        )

    fun toUri(): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val ed = encoder.encodeToString(ed25519PublicKey)
        val x = encoder.encodeToString(x25519EphemeralPublicKey)
        val n = encoder.encodeToString(nonce)
        val base = "${PairingCrypto.PAIRING_URI_PREFIX}id=$deviceId&ed=$ed&x=$x&n=$n"
        return if (endpointHint != null) {
            val encodedEp = encoder.encodeToString(endpointHint.toByteArray(StandardCharsets.UTF_8))
            "$base&ep=$encodedEp"
        } else {
            base
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other !is PairingQrPayload) {
            return false
        }
        return version == other.version &&
            deviceId == other.deviceId &&
            ed25519PublicKey.contentEquals(other.ed25519PublicKey) &&
            x25519EphemeralPublicKey.contentEquals(other.x25519EphemeralPublicKey) &&
            nonce.contentEquals(other.nonce) &&
            endpointHint == other.endpointHint
    }

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + deviceId.hashCode()
        result = 31 * result + ed25519PublicKey.contentHashCode()
        result = 31 * result + x25519EphemeralPublicKey.contentHashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + (endpointHint?.hashCode() ?: 0)
        return result
    }

    companion object {
        fun parseUri(uri: String): Result<PairingQrPayload> {
            val trimmed = uri.trim()
            if (!trimmed.startsWith(PairingCrypto.PAIRING_URI_PREFIX)) {
                return Result.failure(
                    IllegalArgumentException("URI must start with ${PairingCrypto.PAIRING_URI_PREFIX}"),
                )
            }
            val query = trimmed.removePrefix(PairingCrypto.PAIRING_URI_PREFIX)
            var deviceId: String? = null
            var edRaw: ByteArray? = null
            var xRaw: ByteArray? = null
            var nonceRaw: ByteArray? = null
            var endpointHint: String? = null

            for (pair in query.split('&')) {
                val eqIdx = pair.indexOf('=')
                if (eqIdx <= 0) {
                    return Result.failure(IllegalArgumentException("malformed query parameter"))
                }
                val key = pair.substring(0, eqIdx)
                val value = pair.substring(eqIdx + 1)
                when (key) {
                    "id" -> deviceId = value
                    "ed" -> {
                        edRaw =
                            decodeFixedBase64Url(value, 32, "ed").getOrElse {
                                return Result.failure(it)
                            }
                    }
                    "x" -> {
                        xRaw =
                            decodeFixedBase64Url(value, 32, "x").getOrElse {
                                return Result.failure(it)
                            }
                    }
                    "n" -> {
                        nonceRaw =
                            decodeFixedBase64Url(value, 16, "n").getOrElse {
                                return Result.failure(it)
                            }
                    }
                    "ep" -> {
                        val epBytes =
                            decodeBase64UrlNoPad(value, "ep").getOrElse {
                                return Result.failure(it)
                            }
                        endpointHint = String(epBytes, StandardCharsets.UTF_8)
                    }
                }
            }

            val ed = edRaw ?: return Result.failure(IllegalArgumentException("missing ed parameter"))
            val x = xRaw ?: return Result.failure(IllegalArgumentException("missing x parameter"))
            val nonce = nonceRaw ?: return Result.failure(IllegalArgumentException("missing n parameter"))
            val id = deviceId ?: return Result.failure(IllegalArgumentException("missing id parameter"))

            val expectedId = DeviceFingerprint.fromEd25519PublicKey(ed).shortDeviceId()
            if (id != expectedId) {
                return Result.failure(
                    IllegalArgumentException("device_id does not match Ed25519 public key fingerprint"),
                )
            }

            return Result.success(
                PairingQrPayload(
                    version = 1,
                    deviceId = id,
                    ed25519PublicKey = ed,
                    x25519EphemeralPublicKey = x,
                    nonce = nonce,
                    endpointHint = endpointHint,
                ),
            )
        }
    }
}

/**
 * Public pairing parameters contributed by one peer.
 * Sorted lexicographically using unsigned bytes to match Rust's `#[derive(Ord)]`.
 */
class PeerPairingContribution(
    ed25519PublicKey: ByteArray,
    x25519EphemeralPublicKey: ByteArray,
    nonce: ByteArray,
) : Comparable<PeerPairingContribution> {
    val ed25519PublicKey: ByteArray = ed25519PublicKey.copyOf()
    val x25519EphemeralPublicKey: ByteArray = x25519EphemeralPublicKey.copyOf()
    val nonce: ByteArray = nonce.copyOf()

    init {
        require(this.ed25519PublicKey.size == 32) { "Ed25519 public key must be 32 bytes" }
        require(this.x25519EphemeralPublicKey.size == 32) { "X25519 public key must be 32 bytes" }
        require(this.nonce.size == 16) { "nonce must be 16 bytes" }
    }

    override fun compareTo(other: PeerPairingContribution): Int {
        val edCmp = compareUnsignedBytes(ed25519PublicKey, other.ed25519PublicKey)
        if (edCmp != 0) {
            return edCmp
        }
        val xCmp = compareUnsignedBytes(x25519EphemeralPublicKey, other.x25519EphemeralPublicKey)
        if (xCmp != 0) {
            return xCmp
        }
        return compareUnsignedBytes(nonce, other.nonce)
    }
}

/**
 * Derived pairing outcome containing the human-verifiable 6-digit SAS and redacted confirmation key.
 */
class PairingTranscript internal constructor(
    val sasCode: String,
    private val transcriptHash: ByteArray,
    private val confirmKey: ByteArray,
) {
    fun transcriptHashBytes(): ByteArray = transcriptHash.copyOf()

    /** Compute the 32-byte HMAC-SHA256 confirmation tag for [senderEd25519PublicKey]. */
    fun computeConfirmMac(senderEd25519PublicKey: ByteArray): ByteArray {
        require(senderEd25519PublicKey.size == 32) { "Ed25519 public key must be 32 bytes" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(confirmKey, "HmacSHA256"))
        mac.update(CONFIRM_MAC_DOMAIN)
        mac.update(senderEd25519PublicKey)
        mac.update(transcriptHash)
        return mac.doFinal()
    }

    /** Constant-time verification of a peer's 32-byte confirmation tag. */
    fun verifyPeerMac(
        peerEd25519PublicKey: ByteArray,
        receivedMac: ByteArray,
    ): Boolean {
        if (peerEd25519PublicKey.size != 32 || receivedMac.size != 32) {
            return false
        }
        val expected = computeConfirmMac(peerEd25519PublicKey)
        return MessageDigest.isEqual(expected, receivedMac)
    }

    /** Wipe confirmation key bytes from memory when the pairing step finishes. */
    fun clearSecrets() {
        confirmKey.fill(0)
    }

    override fun toString(): String = "PairingTranscript(sasCode=$sasCode)"

    companion object {
        private val CONFIRM_MAC_DOMAIN = "gbridge-v1-confirm".toByteArray(StandardCharsets.US_ASCII)
    }
}

/**
 * Single-use ephemeral X25519 pairing session on Android/JVM.
 */
class EphemeralPairingSession private constructor(
    private val localEd25519PublicKey: ByteArray,
    private val x25519PrivateKey: PrivateKey,
    private val x25519PublicKeyRaw: ByteArray,
    private val nonce: ByteArray,
) {
    private var completed = false

    fun localContribution(): PeerPairingContribution =
        PeerPairingContribution(
            ed25519PublicKey = localEd25519PublicKey,
            x25519EphemeralPublicKey = x25519PublicKeyRaw,
            nonce = nonce,
        )

    fun complete(peer: PeerPairingContribution): PairingTranscript {
        check(!completed) { "ephemeral pairing session has already been consumed" }
        completed = true
        val peerX25519Spki = X25519_SPKI_PREFIX + peer.x25519EphemeralPublicKey
        val peerPublicKey =
            KeyFactory
                .getInstance("X25519", LanBridgeCrypto.jcaProvider)
                .generatePublic(X509EncodedKeySpec(peerX25519Spki))
        val agreement = KeyAgreement.getInstance("X25519", LanBridgeCrypto.jcaProvider)
        agreement.init(x25519PrivateKey)
        agreement.doPhase(peerPublicKey, true)
        val sharedSecret = agreement.generateSecret()
        return try {
            PairingCrypto.deriveSasAndConfirmKey(
                sharedSecret = sharedSecret,
                peerA = localContribution(),
                peerB = peer,
            )
        } finally {
            sharedSecret.fill(0)
        }
    }

    companion object {
        // Fixed ASN.1 SubjectPublicKeyInfo prefix for raw 32-byte X25519 public keys (RFC 8410).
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

        fun start(
            localEd25519PublicKey: ByteArray,
            rng: SecureRandom = SecureRandom(),
        ): EphemeralPairingSession {
            require(localEd25519PublicKey.size == 32) { "Ed25519 public key must be 32 bytes" }
            val keyPair =
                KeyPairGenerator
                    .getInstance("X25519", LanBridgeCrypto.jcaProvider)
                    .generateKeyPair()
            val encodedPub = keyPair.public.encoded
            require(encodedPub.size == X25519_SPKI_PREFIX.size + 32) {
                "unexpected X25519 SPKI length: ${encodedPub.size}"
            }
            val rawPub = encodedPub.copyOfRange(X25519_SPKI_PREFIX.size, encodedPub.size)
            val nonce = ByteArray(16)
            rng.nextBytes(nonce)
            return EphemeralPairingSession(
                localEd25519PublicKey = localEd25519PublicKey.copyOf(),
                x25519PrivateKey = keyPair.private,
                x25519PublicKeyRaw = rawPub,
                nonce = nonce,
            )
        }
    }
}

/**
 * Pure, deterministic Base-Mode pairing cryptography matching `core/crates/gbridge-crypto/src/pairing.rs`.
 */
object PairingCrypto {
    const val PAIRING_URI_PREFIX: String = "gbridge://pair/v1?"

    private val TRANSCRIPT_DOMAIN = "gbridge-pair-v1".toByteArray(StandardCharsets.US_ASCII)
    private val SAS_HKDF_INFO = "gbridge-v1-sas".toByteArray(StandardCharsets.US_ASCII)
    private val CONFIRM_HKDF_INFO = "gbridge-v1-confirm-key".toByteArray(StandardCharsets.US_ASCII)

    fun deriveSasAndConfirmKey(
        sharedSecret: ByteArray,
        peerA: PeerPairingContribution,
        peerB: PeerPairingContribution,
    ): PairingTranscript {
        val (first, second) =
            if (peerA <= peerB) {
                peerA to peerB
            } else {
                peerB to peerA
            }

        val sha256 = MessageDigest.getInstance("SHA-256")
        sha256.update(TRANSCRIPT_DOMAIN)
        sha256.update(first.ed25519PublicKey)
        sha256.update(first.x25519EphemeralPublicKey)
        sha256.update(first.nonce)
        sha256.update(second.ed25519PublicKey)
        sha256.update(second.x25519EphemeralPublicKey)
        sha256.update(second.nonce)
        val transcriptHash = sha256.digest()

        val prk = hmacSha256(key = transcriptHash, data = sharedSecret)
        return try {
            val sasBytes = hkdfExpandSha256(prk = prk, info = SAS_HKDF_INFO, length = 4)
            val unsigned32 =
                ((sasBytes[0].toLong() and 0xFFL) shl 24) or
                    ((sasBytes[1].toLong() and 0xFFL) shl 16) or
                    ((sasBytes[2].toLong() and 0xFFL) shl 8) or
                    (sasBytes[3].toLong() and 0xFFL)
            val sasNum = (unsigned32 % 1_000_000L).toInt()
            val sasCode = String.format(Locale.US, "%03d %03d", sasNum / 1000, sasNum % 1000)

            val confirmKey = hkdfExpandSha256(prk = prk, info = CONFIRM_HKDF_INFO, length = 32)
            PairingTranscript(
                sasCode = sasCode,
                transcriptHash = transcriptHash,
                confirmKey = confirmKey,
            )
        } finally {
            prk.fill(0)
        }
    }

    private fun hmacSha256(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun hkdfExpandSha256(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length in 1..255 * 32) { "invalid HKDF output length" }
        val result = ByteArray(length)
        var previousBlock = ByteArray(0)
        var offset = 0
        var counter = 1
        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(prk, "HmacSHA256")

        while (offset < length) {
            mac.init(keySpec)
            mac.update(previousBlock)
            mac.update(info)
            mac.update(counter.toByte())
            previousBlock = mac.doFinal()
            val toCopy = minOf(previousBlock.size, length - offset)
            System.arraycopy(previousBlock, 0, result, offset, toCopy)
            offset += toCopy
            counter++
        }
        return result
    }
}

internal fun bytesToHex(bytes: ByteArray): String {
    val hexChars = "0123456789abcdef"
    val out = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        out[i * 2] = hexChars[v ushr 4]
        out[i * 2 + 1] = hexChars[v and 0x0F]
    }
    return String(out)
}

private fun compareUnsignedBytes(
    a: ByteArray,
    b: ByteArray,
): Int {
    val len = minOf(a.size, b.size)
    for (i in 0 until len) {
        val ai = a[i].toInt() and 0xFF
        val bi = b[i].toInt() and 0xFF
        if (ai != bi) {
            return ai.compareTo(bi)
        }
    }
    return a.size.compareTo(b.size)
}

private fun decodeBase64UrlNoPad(
    value: String,
    field: String,
): Result<ByteArray> {
    if (value.isEmpty() || value.contains('=')) {
        return Result.failure(IllegalArgumentException("invalid base64url in $field parameter"))
    }
    return try {
        Result.success(Base64.getUrlDecoder().decode(value))
    } catch (_: IllegalArgumentException) {
        Result.failure(IllegalArgumentException("invalid base64url in $field parameter"))
    }
}

private fun decodeFixedBase64Url(
    value: String,
    expectedLen: Int,
    field: String,
): Result<ByteArray> {
    val decoded = decodeBase64UrlNoPad(value, field).getOrElse { return Result.failure(it) }
    if (decoded.size != expectedLen) {
        return Result.failure(
            IllegalArgumentException("$field parameter must decode to $expectedLen bytes"),
        )
    }
    return Result.success(decoded)
}
