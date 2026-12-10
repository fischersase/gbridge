package dev.gbridge.companion

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Paired desktop identity pinned in the local trust store (`FR-PAIR-006`).
 */
data class PairedDesktop(
    val deviceId: String,
    val fingerprintHex: String,
    val displayName: String,
    val pinnedAtEpochMs: Long,
)

/**
 * Encrypted secret persistence boundary.
 * Production uses [AndroidKeystoreVault]; JVM tests use [InMemorySecretVault].
 */
interface SecretVault {
    fun getBytes(key: String): ByteArray?

    fun putBytes(
        key: String,
        value: ByteArray,
    )

    fun delete(key: String)
}

/**
 * In-memory [SecretVault] for deterministic JVM unit tests.
 */
class InMemorySecretVault : SecretVault {
    private val entries = mutableMapOf<String, ByteArray>()

    @Synchronized
    override fun getBytes(key: String): ByteArray? = entries[key]?.copyOf()

    @Synchronized
    override fun putBytes(
        key: String,
        value: ByteArray,
    ) {
        entries[key]?.fill(0)
        entries[key] = value.copyOf()
    }

    @Synchronized
    override fun delete(key: String) {
        entries.remove(key)?.fill(0)
    }
}

/**
 * Hardware-backed Android Keystore AES-256-GCM vault (StrongBox when available, TEE fallback).
 * Ciphertext is persisted in `MODE_PRIVATE` SharedPreferences; plaintext secrets never touch disk.
 */
class AndroidKeystoreVault(
    context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    prefsName: String = DEFAULT_PREFS_NAME,
) : SecretVault {
    private val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    @Synchronized
    override fun getBytes(key: String): ByteArray? {
        val encoded = prefs.getString(key, null) ?: return null
        val blob = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull() ?: return null
        if (blob.isEmpty()) return null

        return try {
            val masterKey = loadOrCreateMasterKey()
            val hasV3Magic =
                blob.size > MAGIC_V3.size + GCM_IV_LENGTH + 16 &&
                    blob[0] == MAGIC_V3[0] &&
                    blob[1] == MAGIC_V3[1] &&
                    blob[2] == MAGIC_V3[2] &&
                    blob[3] == MAGIC_V3[3]
            if (hasV3Magic) {
                val iv = blob.copyOfRange(MAGIC_V3.size, MAGIC_V3.size + GCM_IV_LENGTH)
                val ciphertext = blob.copyOfRange(MAGIC_V3.size + GCM_IV_LENGTH, blob.size)
                return decryptWithKey(masterKey, iv, ciphertext, buildKeyAad(key))
            }
            if (blob[0] == BLOB_VERSION_V2 && blob.size > 1 + GCM_IV_LENGTH + 16) {
                try {
                    val iv = blob.copyOfRange(1, 1 + GCM_IV_LENGTH)
                    val ciphertext = blob.copyOfRange(1 + GCM_IV_LENGTH, blob.size)
                    val plain = decryptWithKey(masterKey, iv, ciphertext, buildKeyAad(key))
                    putBytes(key, plain)
                    return plain
                } catch (_: AEADBadTagException) {
                    // Fall through to legacy v1 check in case a v5.x random IV happened to start with 0x02
                }
            }
            if (blob.size <= GCM_IV_LENGTH) return null
            val iv = blob.copyOfRange(0, GCM_IV_LENGTH)
            val ciphertext = blob.copyOfRange(GCM_IV_LENGTH, blob.size)
            val plain = decryptWithKey(masterKey, iv, ciphertext, aad = null)
            putBytes(key, plain)
            plain
        } catch (_: AEADBadTagException) {
            // Cryptographic tamper or cross-key swap detected (SEC-07): reject and purge corrupted entry
            prefs.edit().remove(key).apply()
            null
        } catch (_: Exception) {
            // Never delete stored secrets on transient hardware StrongBox/Keystore busy errors (SEC-07)
            null
        }
    }

    private fun decryptWithKey(
        masterKey: SecretKey,
        iv: ByteArray,
        ciphertext: ByteArray,
        aad: ByteArray?,
    ): ByteArray {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, masterKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        if (aad != null) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertext)
    }

    @Synchronized
    override fun putBytes(
        key: String,
        value: ByteArray,
    ) {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        val initialized =
            runCatching {
                cipher.init(Cipher.ENCRYPT_MODE, loadOrCreateMasterKey())
            }.isSuccess
        if (!initialized) {
            resetMasterKey()
            cipher.init(Cipher.ENCRYPT_MODE, loadOrCreateMasterKey())
        }
        cipher.updateAAD(buildKeyAad(key))
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(value)
        val blob = ByteArray(MAGIC_V3.size + iv.size + ciphertext.size)
        System.arraycopy(MAGIC_V3, 0, blob, 0, MAGIC_V3.size)
        System.arraycopy(iv, 0, blob, MAGIC_V3.size, iv.size)
        System.arraycopy(ciphertext, 0, blob, MAGIC_V3.size + iv.size, ciphertext.size)
        prefs.edit().putString(key, Base64.getEncoder().encodeToString(blob)).apply()
    }

    private fun buildKeyAad(key: String): ByteArray = "gbridge-vault-v2:$key".toByteArray(StandardCharsets.UTF_8)

    @Synchronized
    override fun delete(key: String) {
        prefs.edit().remove(key).apply()
    }

    private fun resetMasterKey() {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
        }
    }

    private fun loadOrCreateMasterKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = runCatching { keyStore.getKey(keyAlias, null) as? SecretKey }.getOrNull()
        if (existing != null) {
            return existing
        }
        return try {
            generateMasterKey(strongBoxBacked = true)
        } catch (_: Exception) {
            resetMasterKey()
            generateMasterKey(strongBoxBacked = false)
        }
    }

    private fun generateMasterKey(strongBoxBacked: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec =
            KeyGenParameterSpec
                .Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setIsStrongBoxBacked(strongBoxBacked)
                .build()
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "gbridge_companion_vault_aes256_v1"
        private const val DEFAULT_PREFS_NAME = "gbridge_companion_vault"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_BITS = 128
        private const val BLOB_VERSION_V2: Byte = 0x02
        private val MAGIC_V3: ByteArray = byteArrayOf(0x47, 0x42, 0x56, 0x33)
    }
}

/**
 * Local Ed25519 identity and pinned desktop trust store backed by [SecretVault].
 */
class PeerTrustStore(
    private val vault: SecretVault,
    private val rng: SecureRandom = SecureRandom(),
) {
    private val peers = LinkedHashMap<String, PairedDesktop>()
    private val localEd25519PublicKey: ByteArray

    init {
        localEd25519PublicKey = loadOrCreateLocalPublicKey()
        loadPeersFromVault()
    }

    fun localPublicKey(): ByteArray = localEd25519PublicKey.copyOf()

    fun localFingerprint(): DeviceFingerprint = DeviceFingerprint.fromEd25519PublicKey(localEd25519PublicKey)

    fun localDeviceId(): String = localFingerprint().shortDeviceId()

    @Synchronized
    fun pinPeer(peer: PairedDesktop) {
        val normalized = peer.copy(fingerprintHex = peer.fingerprintHex.lowercase())
        peers[normalized.fingerprintHex] = normalized
        persistPeers()
    }

    @Synchronized
    fun isTrusted(fingerprintHex: String): Boolean = peers.containsKey(fingerprintHex.lowercase())

    @Synchronized
    fun listPeers(): List<PairedDesktop> = peers.values.toList()

    /**
     * Immediately remove a paired desktop from the pinned trust store (`FR-PAIR-006`).
     */
    @Synchronized
    fun revokePeer(fingerprintHex: String): Boolean {
        val removed = peers.remove(fingerprintHex.lowercase()) != null
        if (removed) {
            persistPeers()
        }
        return removed
    }

    @Synchronized
    fun clearAll() {
        peers.clear()
        vault.delete(PEERS_VAULT_KEY)
    }

    override fun toString(): String = "PeerTrustStore(deviceId=${localDeviceId()}, peers=${peers.size})"

    private fun loadOrCreateLocalPublicKey(): ByteArray {
        val existingPub = vault.getBytes(IDENTITY_PUBLIC_KEY)
        if (existingPub != null && existingPub.size == 32) {
            return existingPub
        }

        val generatedPub =
            try {
                val kp =
                    KeyPairGenerator
                        .getInstance("Ed25519", LanBridgeCrypto.jcaProvider)
                        .generateKeyPair()
                val encodedPub = kp.public.encoded
                require(encodedPub.size == ED25519_SPKI_PREFIX_LEN + 32)
                vault.putBytes(IDENTITY_PRIVATE_PKCS8_KEY, kp.private.encoded)
                encodedPub.copyOfRange(ED25519_SPKI_PREFIX_LEN, encodedPub.size)
            } catch (_: Exception) {
                val fallback = ByteArray(32)
                rng.nextBytes(fallback)
                fallback
            }
        vault.putBytes(IDENTITY_PUBLIC_KEY, generatedPub)
        return generatedPub
    }

    private fun loadPeersFromVault() {
        val raw = vault.getBytes(PEERS_VAULT_KEY) ?: return
        val content = String(raw, StandardCharsets.UTF_8)
        for (line in content.lineSequence()) {
            if (line.isBlank()) {
                continue
            }
            val parts = line.split('\t')
            if (parts.size == 4) {
                val decodedName =
                    String(Base64.getUrlDecoder().decode(parts[2]), StandardCharsets.UTF_8)
                val pinnedAt = parts[3].toLongOrNull() ?: 0L
                val peer =
                    PairedDesktop(
                        deviceId = parts[0],
                        fingerprintHex = parts[1].lowercase(),
                        displayName = decodedName,
                        pinnedAtEpochMs = pinnedAt,
                    )
                peers[peer.fingerprintHex] = peer
            }
        }
    }

    private fun persistPeers() {
        if (peers.isEmpty()) {
            vault.delete(PEERS_VAULT_KEY)
            return
        }
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val serialized =
            peers.values.joinToString("\n") { peer ->
                val encodedName =
                    encoder.encodeToString(peer.displayName.toByteArray(StandardCharsets.UTF_8))
                "${peer.deviceId}\t${peer.fingerprintHex}\t$encodedName\t${peer.pinnedAtEpochMs}"
            }
        vault.putBytes(PEERS_VAULT_KEY, serialized.toByteArray(StandardCharsets.UTF_8))
    }

    companion object {
        private const val IDENTITY_PUBLIC_KEY = "local_ed25519_pub_v1"
        private const val IDENTITY_PRIVATE_PKCS8_KEY = "local_ed25519_pkcs8_v1"
        private const val PEERS_VAULT_KEY = "pinned_desktop_peers_v1"
        private const val ED25519_SPKI_PREFIX_LEN = 12
    }
}

/**
 * UI-independent state machine for Base-Mode QR -> 6-digit SAS pairing and peer revocation.
 */
sealed interface PairingUiState {
    data object Idle : PairingUiState

    data class VerifySas(
        val qrPayload: PairingQrPayload,
        val sasCode: String,
        val desktopDisplayName: String,
    ) : PairingUiState

    data class Paired(
        val peer: PairedDesktop,
    ) : PairingUiState

    data object Aborted : PairingUiState

    data class Error(
        val message: String,
    ) : PairingUiState
}

class PairingController(
    private val trustStore: PeerTrustStore,
    private val clockEpochMs: () -> Long = { System.currentTimeMillis() },
) {
    var state: PairingUiState = PairingUiState.Idle
        private set

    private var activeTranscript: PairingTranscript? = null

    fun startFromQrUri(
        rawUri: String,
        desktopDisplayName: String,
    ): PairingUiState {
        clearActiveTranscript()
        val parsed =
            PairingQrPayload.parseUri(rawUri).getOrElse { err ->
                state = PairingUiState.Error(err.message ?: "invalid pairing URI")
                return state
            }
        val session = EphemeralPairingSession.start(trustStore.localPublicKey())
        val transcript = session.complete(parsed.toPeerContribution())
        activeTranscript = transcript
        val cleanLabel = desktopDisplayName.trim().ifEmpty { "Desktop ${parsed.deviceId.take(6)}" }
        state =
            PairingUiState.VerifySas(
                qrPayload = parsed,
                sasCode = transcript.sasCode,
                desktopDisplayName = cleanLabel,
            )
        return state
    }

    fun confirmSasMatch(): PairingUiState {
        val current = state as? PairingUiState.VerifySas ?: return state
        val peer =
            PairedDesktop(
                deviceId = current.qrPayload.deviceId,
                fingerprintHex = current.qrPayload.fingerprint().toHex(),
                displayName = current.desktopDisplayName,
                pinnedAtEpochMs = clockEpochMs(),
            )
        trustStore.pinPeer(peer)
        clearActiveTranscript()
        state = PairingUiState.Paired(peer)
        return state
    }

    fun rejectSasMismatch(): PairingUiState {
        clearActiveTranscript()
        state = PairingUiState.Aborted
        return state
    }

    fun revokeDesktop(fingerprintHex: String): Boolean = trustStore.revokePeer(fingerprintHex)

    fun pairedDesktops(): List<PairedDesktop> = trustStore.listPeers()

    private fun clearActiveTranscript() {
        activeTranscript?.clearSecrets()
        activeTranscript = null
    }
}
