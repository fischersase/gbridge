package dev.gbridge.companion

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

data class AndroidPrivacyConsent(
    val legalAccepted: Boolean = false,
    val policyVersion: String = PrivacyAndTelemetryManager.CURRENT_POLICY_VERSION,
    val analyticsOptIn: Boolean = false,
    val cohortId: String? = null,
)

data class FeedbackSubmissionOutcome(
    val status: String,
    val queuedOffline: Boolean = false,
    val reason: String? = null,
    val referenceCode: String? = null,
)

/**
 * GDPR / TDDDG § 25 strict Opt-In Telemetry & Headhunter-compatible Feedback client (`v6.0.0`).
 *
 * - `analyticsOptIn` defaults to `false` (unchecked by default).
 * - When `analyticsOptIn == false`, `cohortId` is `null` and ZERO network bytes are sent.
 * - All persisted consent and offline-queued feedback items live encrypted inside [SecretVault].
 */
object PrivacyAndTelemetryManager {
    const val CURRENT_POLICY_VERSION = "2026-12-09"
    private const val CONSENT_VAULT_KEY = "privacy_consent_v1"
    private const val OFFLINE_FEEDBACK_VAULT_KEY = "offline_feedback_queue_v1"
    private const val MAX_FEEDBACK_CHARS = 4000
    private const val DEFAULT_LEGAL_BASE_URL = "https://gbridge.tailc7b22c.ts.net"

    val ALLOWED_EVENTS: Set<String> =
        setOf(
            "android_app_opened",
            "consent_updated",
            "google_signin_completed",
            "pc_paired",
            "turbo_60hz_toggled",
            "feedback_opened",
            "feedback_submitted",
        )

    fun configuredControlPlaneUrl(overrideUrl: String? = null): String? {
        val raw =
            overrideUrl
                ?: System.getenv("GBRIDGE_CONTROL_PLANE_URL")?.takeIf { it.isNotBlank() }
                ?: DEFAULT_LEGAL_BASE_URL
        val candidate = raw.trim().trimEnd('/')
        if (candidate.startsWith("https://") ||
            candidate.startsWith("http://127.0.0.1:") ||
            candidate.startsWith("http://localhost:")
        ) {
            return candidate
        }
        return null
    }

    fun legalBaseUrl(): String = configuredControlPlaneUrl() ?: DEFAULT_LEGAL_BASE_URL

    fun loadConsent(vault: SecretVault): AndroidPrivacyConsent {
        val raw = vault.getBytes(CONSENT_VAULT_KEY) ?: return AndroidPrivacyConsent()
        return runCatching {
            val obj = JSONObject(String(raw, StandardCharsets.UTF_8))
            val policyVer = obj.optString("policyVersion", "")
            val legalOk = obj.optBoolean("legalAccepted", false) && policyVer == CURRENT_POLICY_VERSION
            val optIn = legalOk && obj.optBoolean("analyticsOptIn", false)
            val cohort = obj.optString("cohortId", "").takeIf { optIn && it.length == 32 }
            AndroidPrivacyConsent(
                legalAccepted = legalOk,
                policyVersion = CURRENT_POLICY_VERSION,
                analyticsOptIn = optIn,
                cohortId = cohort,
            )
        }.getOrDefault(AndroidPrivacyConsent())
    }

    fun updateConsent(
        vault: SecretVault,
        legalAccepted: Boolean,
        analyticsOptIn: Boolean,
    ): AndroidPrivacyConsent {
        val prev = loadConsent(vault)
        val effectiveOptIn = legalAccepted && analyticsOptIn
        val nextCohort =
            if (effectiveOptIn) {
                prev.cohortId ?: generateRandomCohortHex()
            } else {
                null
            }
        val next =
            AndroidPrivacyConsent(
                legalAccepted = legalAccepted,
                policyVersion = CURRENT_POLICY_VERSION,
                analyticsOptIn = effectiveOptIn,
                cohortId = nextCohort,
            )
        saveConsent(vault, next)
        return next
    }

    private fun saveConsent(
        vault: SecretVault,
        consent: AndroidPrivacyConsent,
    ) {
        val obj =
            JSONObject()
                .put("legalAccepted", consent.legalAccepted)
                .put("policyVersion", consent.policyVersion)
                .put("analyticsOptIn", consent.analyticsOptIn)
                .put("cohortId", consent.cohortId ?: JSONObject.NULL)
        vault.putBytes(CONSENT_VAULT_KEY, obj.toString().toByteArray(StandardCharsets.UTF_8))
    }

    /**
     * Builds a sanitized Zero-PII telemetry batch JSON ONLY when the user explicitly opted in
     * and [eventName] is on [ALLOWED_EVENTS]. Returns `null` when opted out so 0 bytes are built or sent.
     */
    fun buildOptInTelemetryBatchJson(
        vault: SecretVault,
        eventName: String,
        durationMs: Int? = null,
        modeTag: String? = null,
        appVersion: String = "6.0.0",
    ): String? {
        if (eventName !in ALLOWED_EVENTS) {
            return null
        }
        val consent = loadConsent(vault)
        if (!consent.legalAccepted || !consent.analyticsOptIn) {
            return null
        }
        val cohortId = consent.cohortId ?: return null
        val safeMode =
            modeTag
                ?.filter { it.isLetterOrDigit() || it == '_' || it == '-' }
                ?.take(24)
                ?.takeIf { it.isNotEmpty() }

        val ev =
            JSONObject()
                .put("eventName", eventName)
                .put("occurredUnixMs", System.currentTimeMillis())
        if (durationMs != null && durationMs >= 0) {
            ev.put("durationMs", durationMs)
        }
        if (safeMode != null) {
            ev.put("modeTag", safeMode)
        }

        return JSONObject()
            .put("optInConfirmed", true)
            .put("cohortId", cohortId)
            .put("platform", "android")
            .put("appVersion", appVersion)
            .put("events", JSONArray().put(ev))
            .toString()
    }

    suspend fun trackEventAsync(
        vault: SecretVault,
        eventName: String,
        durationMs: Int? = null,
        modeTag: String? = null,
        baseUrlOverride: String? = null,
    ): Boolean {
        val body = buildOptInTelemetryBatchJson(vault, eventName, durationMs, modeTag) ?: return false
        val base = configuredControlPlaneUrl(baseUrlOverride) ?: return false
        return withContext(Dispatchers.IO) {
            runCatching {
                val conn = (URL("$base/api/v1/telemetry/batch").openConnection() as HttpURLConnection)
                conn.requestMethod = "POST"
                conn.connectTimeout = 4000
                conn.readTimeout = 4000
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                conn.outputStream.use { it.write(body.toByteArray(StandardCharsets.UTF_8)) }
                val code = conn.responseCode
                conn.disconnect()
                code in 200..299
            }.getOrDefault(false)
        }
    }

    suspend fun eraseDiagnosticDataAsync(
        vault: SecretVault,
        baseUrlOverride: String? = null,
    ): AndroidPrivacyConsent {
        val prev = loadConsent(vault)
        val cleared =
            AndroidPrivacyConsent(
                legalAccepted = prev.legalAccepted,
                policyVersion = CURRENT_POLICY_VERSION,
                analyticsOptIn = false,
                cohortId = null,
            )
        saveConsent(vault, cleared)
        val oldCohort = prev.cohortId
        val base = configuredControlPlaneUrl(baseUrlOverride)
        if (oldCohort != null && base != null) {
            withContext(Dispatchers.IO) {
                runCatching {
                    val conn = (URL("$base/api/v1/telemetry/cohort/$oldCohort").openConnection() as HttpURLConnection)
                    conn.requestMethod = "DELETE"
                    conn.connectTimeout = 4000
                    conn.readTimeout = 4000
                    conn.responseCode
                    conn.disconnect()
                }
            }
        }
        return cleared
    }

    fun looksLikeGibberish(rawMessage: String): String? {
        val trimmed = rawMessage.trim()
        if (trimmed.length < 8) {
            return "Your message is very short — would you like to send it anyway?"
        }
        val letters = trimmed.filter { it.isLetter() }
        if (letters.length < 5) {
            return "Your feedback contains very little text — send it anyway?"
        }
        val vowels =
            letters.count { ch ->
                ch.lowercaseChar() in setOf('a', 'e', 'i', 'o', 'u', 'y', 'ä', 'ö', 'ü')
            }
        val ratio = vowels.toDouble() / letters.length.toDouble()
        if (ratio < 0.13 || ratio > 0.82) {
            return "This text looks unusual — send it to the engineering team anyway?"
        }
        var run = 1
        for (idx in 1 until trimmed.length) {
            if (trimmed[idx].equals(trimmed[idx - 1], ignoreCase = true)) {
                run += 1
                if (run >= 6) {
                    return "This text contains many repeated characters — send it anyway?"
                }
            } else {
                run = 1
            }
        }
        return null
    }

    suspend fun submitFeedbackAsync(
        vault: SecretVault,
        deviceId: String,
        kind: String,
        message: String,
        forceSubmit: Boolean = false,
        reporterEmail: String? = null,
        pairedCount: Int = 0,
        turbo60HzActive: Boolean = false,
        baseUrlOverride: String? = null,
    ): Result<FeedbackSubmissionOutcome> {
        val normalizedKind =
            when (kind.trim().lowercase()) {
                "bug", "fehler" -> "bug"
                "idea", "idee" -> "idea"
                "other", "sonstiges" -> "other"
                else -> return Result.failure(IllegalArgumentException("Ungültige Kategorie."))
            }
        val trimmed = message.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Bitte gib eine Beschreibung ein."))
        }
        if (trimmed.length > MAX_FEEDBACK_CHARS) {
            return Result.failure(
                IllegalArgumentException("Nachricht ist zu lang (${trimmed.length} / $MAX_FEEDBACK_CHARS Zeichen)."),
            )
        }
        if (!forceSubmit) {
            val warning = looksLikeGibberish(trimmed)
            if (warning != null) {
                return Result.success(
                    FeedbackSubmissionOutcome(
                        status = "needs_confirmation",
                        queuedOffline = false,
                        reason = warning,
                    ),
                )
            }
        }

        val payloadJson =
            JSONObject()
                .put("kind", normalizedKind)
                .put("message", trimmed)
                .put("route", "/android/home")
                .put("platform", "android")
                .put("appVersion", "6.0.0")
                .put("locale", "de")
                .put("forceSubmit", forceSubmit)
                .put("reporterEmail", reporterEmail ?: JSONObject.NULL)
                .put("attachments", JSONArray())
                .put(
                    "clientContext",
                    JSONObject()
                        .put("pairedPeers", pairedCount)
                        .put("turbo60HzActive", turbo60HzActive),
                ).toString()

        val base = configuredControlPlaneUrl(baseUrlOverride)
        if (base != null) {
            val deviceKey = sha256Hex("gbridge-feedback-device-v1:$deviceId")
            val networkRes =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val conn = (URL("$base/api/v1/feedback").openConnection() as HttpURLConnection)
                        conn.requestMethod = "POST"
                        conn.connectTimeout = 8000
                        conn.readTimeout = 8000
                        conn.doOutput = true
                        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                        conn.setRequestProperty("X-Gbridge-Device-Key", deviceKey)
                        conn.outputStream.use { it.write(payloadJson.toByteArray(StandardCharsets.UTF_8)) }
                        val code = conn.responseCode
                        val respText =
                            (if (code in 200..299) conn.inputStream else conn.errorStream)
                                ?.bufferedReader(StandardCharsets.UTF_8)
                                ?.readText()
                                .orEmpty()
                        conn.disconnect()
                        Pair(code, respText)
                    }
                }
            if (networkRes.isSuccess) {
                val (code, respText) = networkRes.getOrThrow()
                if (code in 200..299) {
                    val obj = runCatching { JSONObject(respText) }.getOrNull()
                    if (obj?.optString("status") == "needs_confirmation") {
                        return Result.success(
                            FeedbackSubmissionOutcome(
                                status = "needs_confirmation",
                                reason = obj.optString("reason", "Trotzdem übertragen?"),
                            ),
                        )
                    }
                    val fbId = obj?.optLong("feedbackId", 0L)?.takeIf { it > 0L }
                    return Result.success(
                        FeedbackSubmissionOutcome(
                            status = "accepted",
                            queuedOffline = false,
                            referenceCode = fbId?.let { "FB-$it" },
                        ),
                    )
                }
                if (code == 429) {
                    return Result.failure(IllegalStateException("Zu viele Rückmeldungen — bitte kurz warten."))
                }
                if (code in 400..499) {
                    return Result.failure(IllegalStateException("Rückmeldung abgelehnt (HTTP $code)."))
                }
            }
        }

        enqueueOfflineFeedback(vault, payloadJson)
        return Result.success(
            FeedbackSubmissionOutcome(
                status = "accepted",
                queuedOffline = true,
                referenceCode = "VAULT-AES256",
            ),
        )
    }

    private fun enqueueOfflineFeedback(
        vault: SecretVault,
        payloadJson: String,
    ) {
        val arr =
            vault
                .getBytes(OFFLINE_FEEDBACK_VAULT_KEY)
                ?.let { raw -> runCatching { JSONArray(String(raw, StandardCharsets.UTF_8)) }.getOrNull() }
                ?: JSONArray()
        val next = JSONArray()
        val startIdx = (arr.length() - 9).coerceAtLeast(0)
        for (i in startIdx until arr.length()) {
            next.put(arr.get(i))
        }
        next.put(JSONObject(payloadJson))
        vault.putBytes(OFFLINE_FEEDBACK_VAULT_KEY, next.toString().toByteArray(StandardCharsets.UTF_8))
    }

    private fun generateRandomCohortHex(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
