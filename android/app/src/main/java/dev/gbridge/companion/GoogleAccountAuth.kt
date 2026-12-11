package dev.gbridge.companion

import android.content.Context
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.RSAPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection

/**
 * Cryptographically verified Google Account identity bound to a device's `Ed25519` public key.
 */
data class VerifiedGoogleAccount(
    val sub: String,
    val email: String,
    val displayName: String?,
    val clientId: String,
    val rawIdToken: String,
    val expUnixSecs: Long,
)

/**
 * Public RSA JWK entry from `https://www.googleapis.com/oauth2/v3/certs`.
 */
data class GoogleRsaJwk(
    val kid: String,
    val nB64Url: String,
    val eB64Url: String,
)

/**
 * X25519 + HKDF-SHA256 + AES-256-GCM sealed OIDC proof envelope inside `FRAME_V2_ENROLL_REQ`.
 */
data class SealedOidcEnrollmentProof(
    val ephX25519PubHex: String,
    val ivHex: String,
    val sealedHex: String,
)

/**
 * Pure-JVM cryptographic verifier and zero-PII LAN envelope sealer for Google OIDC `id_token`s.
 *
 * Mirrors `core/crates/gbridge-daemon/src/oidc.rs` byte-for-byte:
 * - `nonce = Base64UrlNoPad(SHA-256("gbridge-oidc-v2" || ed25519_pubkey_32))`
 * - `oidc_tag_hex = Hex(HMAC-SHA256(key = sub_utf8, "gbridge-discover-v1" || phone_ed25519_pub_32))`
 * - `X25519` + `HKDF-SHA256(salt = client_ed || phone_ed, info = "gbridge-oidc-enroll-v1")` + `AES-256-GCM`
 */
object GoogleOidcVerifier {
    const val GOOGLE_JWKS_URL: String = "https://www.googleapis.com/oauth2/v3/certs"
    const val OFFICIAL_DESKTOP_CLIENT_ID: String =
        "401740377570-ufkcqopjs7o5dckqbhc4diofnsbei6sn.apps.googleusercontent.com"
    const val OFFICIAL_WEB_CLIENT_ID: String =
        "401740377570-bjb1erim14lj0dv5g08dqas3i9v741da.apps.googleusercontent.com"
    private const val CLOCK_SKEW_LEEWAY_SECS: Long = 120L
    private const val JWKS_CACHE_TTL_MS: Long = 30L * 60L * 1000L

    fun defaultAllowedAudiences(extraClientId: String? = null): Set<String> {
        val out = LinkedHashSet<String>(4)
        out.add(OFFICIAL_DESKTOP_CLIENT_ID)
        out.add(OFFICIAL_WEB_CLIENT_ID)
        BuildConfig.DEFAULT_GOOGLE_WEB_CLIENT_ID
            .trim()
            .takeIf { it.isNotEmpty() }
            ?.let { out.add(it) }
        extraClientId
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.let { out.add(it) }
        return out
    }

    private val OIDC_NONCE_DOMAIN = "gbridge-oidc-v2".toByteArray(StandardCharsets.US_ASCII)
    private val DISCOVERY_TAG_DOMAIN = "gbridge-discover-v1".toByteArray(StandardCharsets.US_ASCII)
    private val ENROLL_HKDF_INFO = "gbridge-oidc-enroll-v1".toByteArray(StandardCharsets.US_ASCII)
    private val ALLOWED_ISSUERS = setOf("https://accounts.google.com", "accounts.google.com")

    private val cacheLock = Any()
    private var cachedJwks: List<GoogleRsaJwk> = emptyList()
    private var cachedAtMs: Long = 0L

    fun computeKeyBoundNonce(ed25519Pub32: ByteArray): String {
        require(ed25519Pub32.size == 32) { "Ed25519 public key must be 32 bytes" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(OIDC_NONCE_DOMAIN)
        md.update(ed25519Pub32)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(md.digest())
    }

    fun computeDiscoveryTagHex(
        googleSub: String,
        phoneEd25519Pub32: ByteArray,
    ): String {
        require(phoneEd25519Pub32.size == 32) { "Phone Ed25519 public key must be 32 bytes" }
        val tag =
            LanBridgeCrypto.hmacSha256(
                googleSub.trim().toByteArray(StandardCharsets.UTF_8),
                DISCOVERY_TAG_DOMAIN,
                phoneEd25519Pub32,
            )
        return LanBridgeCrypto.toHex(tag)
    }

    fun sealOidcEnrollmentProof(
        rawIdToken: String,
        email: String,
        clientEdPub32: ByteArray,
        enrollNonce16: ByteArray,
        phoneEdPub32: ByteArray,
        phoneEnrollX25519Pub32: ByteArray,
        rng: SecureRandom = SecureRandom(),
    ): SealedOidcEnrollmentProof? {
        if (
            clientEdPub32.size != 32 ||
            enrollNonce16.size != 16 ||
            phoneEdPub32.size != 32 ||
            phoneEnrollX25519Pub32.size != 32
        ) {
            return null
        }
        val eph = LanBridgeCrypto.generateX25519()
        val shared = LanBridgeCrypto.computeX25519SharedSecret(eph.privateKey, phoneEnrollX25519Pub32) ?: return null
        val key32 = deriveEnrollSealKey(shared, clientEdPub32, phoneEdPub32)
        shared.fill(0)
        return try {
            val iv = ByteArray(LanBridgeCrypto.GCM_IV_BYTES).also { rng.nextBytes(it) }
            val aad = buildEnrollAad(clientEdPub32, enrollNonce16, phoneEdPub32, eph.publicKeyRaw)
            val plain =
                JSONObject()
                    .put("id_token", rawIdToken.trim())
                    .put("email", email.trim())
                    .toString()
                    .toByteArray(StandardCharsets.UTF_8)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key32, "AES"),
                GCMParameterSpec(LanBridgeCrypto.GCM_TAG_BITS, iv),
            )
            cipher.updateAAD(aad)
            val ct = cipher.doFinal(plain)
            SealedOidcEnrollmentProof(
                ephX25519PubHex = LanBridgeCrypto.toHex(eph.publicKeyRaw),
                ivHex = LanBridgeCrypto.toHex(iv),
                sealedHex = LanBridgeCrypto.toHex(ct),
            )
        } catch (_: Exception) {
            null
        } finally {
            key32.fill(0)
        }
    }

    fun unsealOidcEnrollmentProof(
        proof: SealedOidcEnrollmentProof,
        clientEdPub32: ByteArray,
        enrollNonce16: ByteArray,
        phoneEdPub32: ByteArray,
        phoneEnrollX25519Private: PrivateKey,
    ): Pair<String, String>? {
        val ephPub = LanBridgeCrypto.fromHex(proof.ephX25519PubHex) ?: return null
        val iv = LanBridgeCrypto.fromHex(proof.ivHex) ?: return null
        val ct = LanBridgeCrypto.fromHex(proof.sealedHex) ?: return null
        if (
            ephPub.size != 32 ||
            iv.size != LanBridgeCrypto.GCM_IV_BYTES ||
            ct.size < 16 ||
            clientEdPub32.size != 32 ||
            enrollNonce16.size != 16 ||
            phoneEdPub32.size != 32
        ) {
            return null
        }
        val shared = LanBridgeCrypto.computeX25519SharedSecret(phoneEnrollX25519Private, ephPub) ?: return null
        val key32 = deriveEnrollSealKey(shared, clientEdPub32, phoneEdPub32)
        shared.fill(0)
        return try {
            val aad = buildEnrollAad(clientEdPub32, enrollNonce16, phoneEdPub32, ephPub)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key32, "AES"),
                GCMParameterSpec(LanBridgeCrypto.GCM_TAG_BITS, iv),
            )
            cipher.updateAAD(aad)
            val plain = cipher.doFinal(ct)
            val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
            val token = obj.optString("id_token", "").trim()
            val email = obj.optString("email", "").trim()
            if (token.isEmpty()) null else token to email
        } catch (_: Exception) {
            null
        } finally {
            key32.fill(0)
        }
    }

    fun parseJwksJson(rawJson: String): List<GoogleRsaJwk> {
        val root = runCatching { JSONObject(rawJson) }.getOrNull() ?: return emptyList()
        val arr = root.optJSONArray("keys") ?: return emptyList()
        val out = ArrayList<GoogleRsaJwk>(arr.length())
        for (i in 0 until arr.length()) {
            val k = arr.optJSONObject(i) ?: continue
            if (k.optString("kty") != "RSA") continue
            val n = k.optString("n", "").trim()
            val e = k.optString("e", "").trim()
            if (n.isNotEmpty() && e.isNotEmpty()) {
                out.add(GoogleRsaJwk(kid = k.optString("kid", "").trim(), nB64Url = n, eB64Url = e))
            }
        }
        return out
    }

    fun fetchOrGetCachedGoogleJwks(
        forceRefresh: Boolean = false,
        timeoutMs: Int = 6_000,
    ): List<GoogleRsaJwk> {
        val now = System.currentTimeMillis()
        synchronized(cacheLock) {
            if (!forceRefresh && cachedJwks.isNotEmpty() && now - cachedAtMs < JWKS_CACHE_TTL_MS) {
                return cachedJwks
            }
        }
        val fetched =
            runCatching {
                val conn = (URL(GOOGLE_JWKS_URL).openConnection() as HttpsURLConnection)
                conn.requestMethod = "GET"
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.useCaches = false
                try {
                    if (conn.responseCode in 200..299) {
                        val text = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                        parseJwksJson(text)
                    } else {
                        emptyList()
                    }
                } finally {
                    conn.disconnect()
                }
            }.getOrDefault(emptyList())

        synchronized(cacheLock) {
            if (fetched.isNotEmpty()) {
                cachedJwks = fetched
                cachedAtMs = now
                return fetched
            }
            return cachedJwks
        }
    }

    fun verifyKeyBoundIdToken(
        rawIdToken: String,
        jwks: List<GoogleRsaJwk>,
        expectedAudience: String?,
        boundEd25519Pub32: ByteArray,
        nowUnixSecs: Long = System.currentTimeMillis() / 1000L,
        allowedAudiences: Set<String> = defaultAllowedAudiences(),
        allowRefreshedDesktopTokenWithoutNonce: Boolean = false,
    ): Result<VerifiedGoogleAccount> {
        if (boundEd25519Pub32.size != 32) {
            return Result.failure(IllegalArgumentException("Ungültiger Ed25519-Geräteschlüssel."))
        }
        val cleanToken = rawIdToken.trim()
        val parts = cleanToken.split('.')
        if (parts.size != 3) {
            return Result.failure(IllegalArgumentException("Ungültiges Google-OIDC-Tokenformat."))
        }
        val headerBytes = decodeB64Url(parts[0]) ?: return Result.failure(IllegalArgumentException("Ungültiger JWT-Header."))
        val payloadBytes = decodeB64Url(parts[1]) ?: return Result.failure(IllegalArgumentException("Ungültiger JWT-Payload."))
        val sigBytes = decodeB64Url(parts[2]) ?: return Result.failure(IllegalArgumentException("Ungültige JWT-Signatur."))

        val header =
            runCatching { JSONObject(String(headerBytes, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return Result.failure(IllegalArgumentException("Ungültiges JWT-Header-JSON."))
        if (header.optString("alg") != "RS256") {
            return Result.failure(IllegalArgumentException("Unerwarteter JWT-Algorithmus (RS256 erwartet)."))
        }
        val kid = header.optString("kid", "").trim()
        val candidates = jwks.filter { kid.isEmpty() || it.kid.isEmpty() || it.kid == kid }
        if (candidates.isEmpty()) {
            return Result.failure(IllegalArgumentException("Kein passender Google-JWKS-Schlüssel gefunden."))
        }

        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
        val sigVerified =
            candidates.any { jwk ->
                verifyRsaSha256(jwk, signingInput, sigBytes)
            }
        if (!sigVerified) {
            return Result.failure(SecurityException("Google-RS256-Signaturprüfung fehlgeschlagen."))
        }

        val claims =
            runCatching { JSONObject(String(payloadBytes, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return Result.failure(IllegalArgumentException("Ungültige OIDC-Claims."))

        val iss = claims.optString("iss", "")
        if (iss !in ALLOWED_ISSUERS) {
            return Result.failure(SecurityException("Nicht vertrauenswürdiger OIDC-Issuer: $iss"))
        }
        val sub = claims.optString("sub", "").trim()
        if (sub.isEmpty()) {
            return Result.failure(SecurityException("Google-Subjekt-ID (sub) fehlt."))
        }
        val email = claims.optString("email", "").trim()
        val emailVerified = claims.optBoolean("email_verified", false)
        if (!emailVerified || email.isEmpty()) {
            return Result.failure(SecurityException("Google-E-Mail-Adresse ist nicht verifiziert."))
        }

        val aud = extractAudience(claims.opt("aud"))
        if (aud.isEmpty()) {
            return Result.failure(SecurityException("OIDC-Audience (aud) fehlt."))
        }
        val reqAud = expectedAudience?.trim()?.takeIf { it.isNotEmpty() }
        if (reqAud != null) {
            if (aud != reqAud) {
                return Result.failure(SecurityException("OIDC-Client-ID (aud) stimmt nicht überein."))
            }
        } else if (allowedAudiences.isEmpty() || aud !in allowedAudiences) {
            // SEC-02: strictly reject foreign *.apps.googleusercontent.com client IDs!
            return Result.failure(SecurityException("Nicht autorisierte OIDC-Client-ID (aud): Cross-App-Token abgelehnt."))
        }

        val exp = claims.optLong("exp", 0L)
        val iat = claims.optLong("iat", 0L)
        if (nowUnixSecs > exp + CLOCK_SKEW_LEEWAY_SECS) {
            return Result.failure(SecurityException("Google-OIDC-Token ist abgelaufen."))
        }
        if (iat > nowUnixSecs + CLOCK_SKEW_LEEWAY_SECS) {
            return Result.failure(SecurityException("Google-OIDC-Token liegt in der Zukunft."))
        }

        val expectedNonce = computeKeyBoundNonce(boundEd25519Pub32)
        val gotNonce = claims.optString("nonce", "")
        val isRefreshedDesktopJwt =
            allowRefreshedDesktopTokenWithoutNonce &&
                gotNonce.isEmpty() &&
                aud == OFFICIAL_DESKTOP_CLIENT_ID
        if (!isRefreshedDesktopJwt) {
            val nonceOk =
                LanBridgeCrypto.constantTimeEquals(
                    expectedNonce.toByteArray(StandardCharsets.UTF_8),
                    gotNonce.toByteArray(StandardCharsets.UTF_8),
                )
            if (!nonceOk) {
                return Result.failure(SecurityException("OIDC-Key-Binding (nonce) stimmt nicht mit dem Gerät überein."))
            }
        }

        val name = claims.optString("name", "").trim().takeIf { it.isNotEmpty() }
        return Result.success(
            VerifiedGoogleAccount(
                sub = sub,
                email = email,
                displayName = name,
                clientId = aud,
                rawIdToken = cleanToken,
                expUnixSecs = exp,
            ),
        )
    }

    private fun verifyRsaSha256(
        jwk: GoogleRsaJwk,
        signingInput: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        val nBytes = decodeB64Url(jwk.nB64Url) ?: return false
        val eBytes = decodeB64Url(jwk.eB64Url) ?: return false
        return try {
            val pubSpec = RSAPublicKeySpec(BigInteger(1, nBytes), BigInteger(1, eBytes))
            val pubKey = KeyFactory.getInstance("RSA").generatePublic(pubSpec)
            val verifier = Signature.getInstance("SHA256withRSA")
            verifier.initVerify(pubKey)
            verifier.update(signingInput)
            verifier.verify(signatureBytes)
        } catch (_: Exception) {
            false
        }
    }

    private fun extractAudience(rawAud: Any?): String =
        when (rawAud) {
            is String -> rawAud.trim()
            is JSONArray ->
                (0 until rawAud.length())
                    .firstNotNullOfOrNull { idx ->
                        rawAud.optString(idx, "").trim().takeIf { it.isNotEmpty() }
                    }.orEmpty()
            else -> ""
        }

    private fun decodeB64Url(segment: String): ByteArray? = runCatching { Base64.getUrlDecoder().decode(segment) }.getOrNull()

    private fun deriveEnrollSealKey(
        x25519Shared32: ByteArray,
        clientEdPub32: ByteArray,
        phoneEdPub32: ByteArray,
    ): ByteArray {
        val salt = ByteArray(64)
        System.arraycopy(clientEdPub32, 0, salt, 0, 32)
        System.arraycopy(phoneEdPub32, 0, salt, 32, 32)
        val prk = LanBridgeCrypto.hmacSha256(salt, x25519Shared32)
        return try {
            // Single 32-byte block RFC 5869 HKDF-Expand: HMAC-SHA256(PRK, info || 0x01)
            LanBridgeCrypto.hmacSha256(prk, ENROLL_HKDF_INFO, byteArrayOf(0x01))
        } finally {
            prk.fill(0)
        }
    }

    private fun buildEnrollAad(
        clientEdPub32: ByteArray,
        enrollNonce16: ByteArray,
        phoneEdPub32: ByteArray,
        ephX25519Pub32: ByteArray,
    ): ByteArray {
        val aad = ByteArray(32 + 16 + 32 + 32)
        System.arraycopy(clientEdPub32, 0, aad, 0, 32)
        System.arraycopy(enrollNonce16, 0, aad, 32, 16)
        System.arraycopy(phoneEdPub32, 0, aad, 48, 32)
        System.arraycopy(ephX25519Pub32, 0, aad, 80, 32)
        return aad
    }
}

/**
 * Native Android 16 Credential Manager Google Sign-In helper presenting the 1-tap system
 * bottom sheet (`GetSignInWithGoogleOption`) and storing the verified Google Account in
 * [LanBridgeDispatcher] for zero-click PC auto-pairing.
 */
object AndroidGoogleCredentialSignIn {
    private const val WEB_CLIENT_ID_VAULT_KEY = "google_oauth_web_client_id"

    fun configuredWebClientId(vault: SecretVault): String? {
        val overrideBytes = vault.getBytes(WEB_CLIENT_ID_VAULT_KEY)
        if (overrideBytes != null) {
            val text = String(overrideBytes, StandardCharsets.UTF_8).trim()
            if (text.isNotEmpty()) return text
        }
        return BuildConfig.DEFAULT_GOOGLE_WEB_CLIENT_ID.trim().takeIf { it.isNotEmpty() }
    }

    fun isConfigured(vault: SecretVault): Boolean = configuredWebClientId(vault) != null

    fun saveWebClientId(
        vault: SecretVault,
        webClientId: String,
    ) {
        val clean = webClientId.trim()
        if (clean.isEmpty()) {
            vault.delete(WEB_CLIENT_ID_VAULT_KEY)
        } else {
            vault.putBytes(WEB_CLIENT_ID_VAULT_KEY, clean.toByteArray(StandardCharsets.UTF_8))
        }
    }

    suspend fun signInWithBottomSheet(
        activityContext: Context,
        vault: SecretVault,
        bridgeDispatcher: LanBridgeDispatcher,
    ): Result<VerifiedGoogleAccount> {
        val serverClientId =
            configuredWebClientId(vault)
                ?: return Result.failure(
                    IllegalStateException("GOOGLE_WEB_CLIENT_ID_NOT_CONFIGURED"),
                )
        val phonePub = bridgeDispatcher.serverIdentity.publicKeyRaw
        val nonce = GoogleOidcVerifier.computeKeyBoundNonce(phonePub)

        return try {
            val signInOption =
                GetSignInWithGoogleOption
                    .Builder(serverClientId = serverClientId)
                    .setNonce(nonce)
                    .build()
            val request =
                GetCredentialRequest
                    .Builder()
                    .addCredentialOption(signInOption)
                    .build()

            val credentialManager = CredentialManager.create(activityContext)
            val response = credentialManager.getCredential(context = activityContext, request = request)
            val cred = response.credential
            val rawIdToken =
                when {
                    cred is CustomCredential &&
                        cred.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL ->
                        GoogleIdTokenCredential.createFrom(cred.data).idToken
                    else ->
                        return Result.failure(
                            IllegalStateException("Unerwarteter Anmeldetyp von Google Play Services."),
                        )
                }

            val verified =
                withContext(Dispatchers.IO) {
                    var jwks = GoogleOidcVerifier.fetchOrGetCachedGoogleJwks(forceRefresh = false)
                    var res =
                        GoogleOidcVerifier.verifyKeyBoundIdToken(
                            rawIdToken = rawIdToken,
                            jwks = jwks,
                            expectedAudience = serverClientId,
                            boundEd25519Pub32 = phonePub,
                        )
                    if (res.isFailure) {
                        jwks = GoogleOidcVerifier.fetchOrGetCachedGoogleJwks(forceRefresh = true)
                        res =
                            GoogleOidcVerifier.verifyKeyBoundIdToken(
                                rawIdToken = rawIdToken,
                                jwks = jwks,
                                expectedAudience = serverClientId,
                                boundEd25519Pub32 = phonePub,
                            )
                    }
                    res
                }.getOrElse { err ->
                    return Result.failure(err)
                }

            bridgeDispatcher.setGoogleAccount(verified.sub, verified.email)
            withContext(Dispatchers.IO) {
                PrivacyAndTelemetryManager.configuredControlPlaneUrl()?.let { baseUrl ->
                    RemoteRelayTokenStore.exchangeAndStore(
                        controlPlaneUrl = baseUrl,
                        bearerToken = verified.rawIdToken,
                        deviceId = bridgeDispatcher.phoneDeviceId,
                        ed25519PubHex = bridgeDispatcher.phonePublicKeyHex,
                        vault = vault,
                    )
                }
            }
            LanBridgeRuntime.notifyRemoteRelayCredentialsUpdated()
            Result.success(verified)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
}
