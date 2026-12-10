package dev.gbridge.companion

import android.app.Notification
import android.app.RemoteInput
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.ConcurrentHashMap

data class NotificationActionRecord(
    val actionId: String,
    val label: String,
    val supportsInlineReply: Boolean,
    val replyPlaceholder: String,
)

data class MirroredNotificationRecord(
    val key: String,
    val packageName: String,
    val appLabel: String,
    val title: String,
    val body: String,
    val postedUnixMs: Long,
    val ongoing: Boolean,
    val actions: List<NotificationActionRecord>,
    val detectedOtp: String?,
) {
    override fun toString(): String =
        "MirroredNotificationRecord(key=$key, pkg=$packageName, bodyLen=${body.length}, hasOtp=${detectedOtp != null})"
}

/**
 * Local zero-cloud 2FA/OTP extractor matching Rust `gbridge-hub::otp::extract_otp` (`FR-NOTIF-004`).
 */
object OtpCodeExtractor {
    private val otpKeywords =
        listOf(
            "code",
            "otp",
            "passcode",
            "verification",
            "verify",
            "pin",
            "tan",
            "2fa",
            "mfa",
            "one-time",
            "one time",
            "security",
            "login",
            "sign-in",
            "sign in",
            "authenticate",
            "bestätigung",
            "bestaetigung",
            "verifizierung",
            "einmalcode",
            "sicherheitscode",
            "zugangscode",
            "anmeldecode",
            "freigabe",
            "einmal-passwort",
            "einmalpasswort",
        )

    private val googlePrefixRegex = Regex("""(?<![A-Za-z0-9])[Gg]-(\d{6})(?![A-Za-z0-9])""")
    private val currencyWords = setOf("eur", "usd", "gbp", "chf", "euro", "$", "€", "£")
    private val yearPrefixes = setOf("in", "year", "jahr", "since", "seit", "©", "copyright")

    fun extract(
        title: String,
        body: String,
    ): String? {
        val combined = "$title $body"
        googlePrefixRegex.find(combined)?.let { return it.groupValues[1] }

        val lowered = combined.lowercase()
        if (otpKeywords.none { lowered.contains(it) }) {
            return null
        }

        val tokens = combined.trim().split(Regex("""\s+""")).filter { it.isNotEmpty() }
        for (i in tokens.indices) {
            val raw = tokens[i]
            val prev = if (i > 0) tokens[i - 1] else null
            val next = if (i + 1 < tokens.size) tokens[i + 1] else null
            if (isUrl(raw) || isDate(raw) || isPhonePrefix(raw) || isCurrency(raw, next)) {
                continue
            }
            val code = parseCandidateToken(raw) ?: continue
            if (isAdjacentCurrency(prev, next) || isProbableYear(code, prev)) {
                continue
            }
            if (code.length == 3 && next != null) {
                val nextDigits = parsePureDigits(next)
                if (nextDigits != null && nextDigits.length == 3) {
                    return "$code$nextDigits"
                }
            }
            if (code.length in 4..8) {
                return code
            }
        }
        return null
    }

    private fun isUrl(token: String): Boolean {
        val lower = token.lowercase()
        return lower.startsWith("http://") || lower.startsWith("https://") || lower.contains("://")
    }

    private fun isDate(token: String): Boolean {
        val trimmed = token.trim { !it.isLetterOrDigit() && it != '-' && it != '.' && it != '/' }
        return trimmed.count { it == '.' } >= 2 ||
            trimmed.count { it == '/' } >= 2 ||
            trimmed.count { it == '-' } >= 2
    }

    private fun isPhonePrefix(token: String): Boolean {
        val trimmed = token.trimStart('(', '[')
        return trimmed.startsWith("+") ||
            (trimmed.startsWith("00") && trimmed.length > 8) ||
            (trimmed.startsWith("01") && trimmed.count { it.isDigit() } >= 9)
    }

    private fun isCurrency(
        token: String,
        next: String?,
    ): Boolean {
        if (token.contains('$') || token.contains('€') || token.contains('£')) return true
        val trimmed = token.trim('(', ')', '[', ']', ':', ';', '!')
        val parts = trimmed.split('.', ',')
        if (parts.size == 2 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } }) {
            return true
        }
        if (next != null) {
            val cleaned = next.trim { !it.isLetter() }.lowercase()
            if (cleaned in currencyWords) return true
        }
        return false
    }

    private fun isAdjacentCurrency(
        prev: String?,
        next: String?,
    ): Boolean {
        fun check(tok: String): Boolean {
            val cleaned = tok.trim { !it.isLetter() && it != '$' && it != '€' && it != '£' }.lowercase()
            return cleaned in currencyWords
        }
        return (prev != null && check(prev)) || (next != null && check(next))
    }

    private fun isProbableYear(
        digits: String,
        prev: String?,
    ): Boolean {
        if (digits.length != 4) return false
        val value = digits.toIntOrNull() ?: return false
        if (value !in 1990..2099) return false
        return prev?.lowercase() in yearPrefixes
    }

    private fun parsePureDigits(raw: String): String? {
        val trimmed = raw.trim { !it.isLetterOrDigit() }
        return if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() }) trimmed else null
    }

    private fun parseCandidateToken(raw: String): String? {
        val candidate = raw.substringAfterLast(':')
        val trimmed = candidate.trim { !it.isLetterOrDigit() }
        if (trimmed.isEmpty()) return null
        if (trimmed.all { it.isDigit() }) {
            return if (trimmed.length in 3..8) trimmed else null
        }
        val parts = trimmed.split('-')
        if (parts.size == 2 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } }) {
            val joined = parts[0] + parts[1]
            if (joined.length in 4..8) return joined
        }
        return null
    }
}

/**
 * Pure-JVM testable notification filter, active mirror store, inline-reply router, and dismissal
 * tracker (`FR-NOTIF-001`, `FR-NOTIF-002`, `FR-NOTIF-004`).
 */
class NotificationMirrorEngine(
    private val ownPackageName: String = "dev.gbridge.companion",
    private var includeOngoing: Boolean = false,
) {
    private val lock = Any()
    private val mutedPackages = mutableSetOf<String>()
    private val active = linkedMapOf<String, MirroredNotificationRecord>()

    fun setPackageMuted(
        packageName: String,
        muted: Boolean,
    ) {
        synchronized(lock) {
            if (muted) {
                mutedPackages.add(packageName)
                active.entries.removeAll { it.value.packageName == packageName }
            } else {
                mutedPackages.remove(packageName)
            }
        }
    }

    fun setIncludeOngoing(value: Boolean) {
        synchronized(lock) { includeOngoing = value }
    }

    fun onPosted(record: MirroredNotificationRecord): MirroredNotificationRecord? =
        synchronized(lock) {
            if (record.key.isBlank() || record.packageName == ownPackageName) return@synchronized null
            if (record.ongoing && !includeOngoing) return@synchronized null
            if (record.packageName in mutedPackages) return@synchronized null

            val enriched =
                if (record.detectedOtp.isNullOrBlank()) {
                    record.copy(detectedOtp = OtpCodeExtractor.extract(record.title, record.body))
                } else {
                    record
                }
            active[enriched.key] = enriched
            enriched
        }

    fun onRemoved(key: String): Boolean = synchronized(lock) { active.remove(key) != null }

    fun activeNotifications(): List<MirroredNotificationRecord> =
        synchronized(lock) {
            active.values.sortedByDescending { it.postedUnixMs }
        }

    fun handleInlineReply(
        key: String,
        actionId: String,
        replyText: String,
        dispatcher: (String, String) -> Boolean,
    ): Boolean {
        val trimmed = replyText.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_INLINE_REPLY_CHARS) return false
        val hasAction =
            synchronized(lock) {
                val item = active[key] ?: return false
                item.actions.any { it.actionId == actionId && it.supportsInlineReply }
            }
        if (!hasAction) return false
        return dispatcher(actionId, trimmed)
    }

    fun clearOnRevoke() {
        synchronized(lock) { active.clear() }
    }

    companion object {
        const val MAX_INLINE_REPLY_CHARS: Int = 4096
    }
}

object NotificationAccessHelper {
    fun isListenerEnabled(context: Context): Boolean {
        val flat =
            Settings.Secure.getString(
                context.contentResolver,
                "enabled_notification_listeners",
            ) ?: return false
        val expected = ComponentName(context, CompanionNotificationListener::class.java).flattenToString()
        return flat.split(':').any { it.equals(expected, ignoreCase = true) }
    }

    fun createListenerSettingsIntent(): Intent =
        Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
}

/**
 * Android `NotificationListenerService` streaming non-ongoing, non-muted notifications to the
 * desktop and executing `RemoteInput` inline replies & bidirectional dismissal (`FR-NOTIF-001/002`).
 */
class CompanionNotificationListener : NotificationListenerService() {
    private val replyTargets = ConcurrentHashMap<String, Pair<Notification.Action, RemoteInput>>()

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val extras = sbn.notification.extras
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val body = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val actions = mutableListOf<NotificationActionRecord>()

        sbn.notification.actions?.forEachIndexed { idx, action ->
            val remoteInput = action.remoteInputs?.firstOrNull()
            val actionId = "action-$idx"
            if (remoteInput != null) {
                replyTargets["${sbn.key}::$actionId"] = action to remoteInput
            }
            actions.add(
                NotificationActionRecord(
                    actionId = actionId,
                    label = action.title?.toString().orEmpty(),
                    supportsInlineReply = remoteInput != null,
                    replyPlaceholder = remoteInput?.label?.toString().orEmpty(),
                ),
            )
        }

        val record =
            MirroredNotificationRecord(
                key = sbn.key,
                packageName = sbn.packageName,
                appLabel = sbn.packageName,
                title = title,
                body = body,
                postedUnixMs = sbn.postTime,
                ongoing = sbn.isOngoing,
                actions = actions,
                detectedOtp = null,
            )
        sharedEngine.onPosted(record)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification) {
        sharedEngine.onRemoved(sbn.key)
        replyTargets.keys.removeIf { it.startsWith("${sbn.key}::") }
    }

    fun dismissFromDesktop(key: String): Boolean {
        val removed = sharedEngine.onRemoved(key)
        cancelNotification(key)
        return removed
    }

    fun sendInlineReply(
        key: String,
        actionId: String,
        replyText: String,
    ): Boolean =
        sharedEngine.handleInlineReply(key, actionId, replyText) { matchedActionId, text ->
            val target = replyTargets["$key::$matchedActionId"] ?: return@handleInlineReply false
            val (action, remoteInput) = target
            val fillIntent = Intent()
            val results = Bundle().apply { putCharSequence(remoteInput.resultKey, text) }
            RemoteInput.addResultsToIntent(arrayOf(remoteInput), fillIntent, results)
            runCatching {
                action.actionIntent.send(this, 0, fillIntent)
                true
            }.getOrDefault(false)
        }

    companion object {
        val sharedEngine: NotificationMirrorEngine = NotificationMirrorEngine()
    }
}
