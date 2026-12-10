package dev.gbridge.companion

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

enum class ClipboardContentKind {
    TEXT,
    IMAGE,
}

data class ClipboardItem(
    val kind: ClipboardContentKind,
    val mimeType: String,
    val bytes: ByteArray,
    val isSensitive: Boolean,
) {
    override fun toString(): String = "ClipboardItem(kind=$kind, mimeType=$mimeType, byteLen=${bytes.size}, sensitive=$isSensitive)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ClipboardItem) return false
        return kind == other.kind &&
            mimeType == other.mimeType &&
            bytes.contentEquals(other.bytes) &&
            isSensitive == other.isSensitive
    }

    override fun hashCode(): Int {
        var result = kind.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + bytes.contentHashCode()
        result = 31 * result + isSensitive.hashCode()
        return result
    }
}

data class ClipboardOfferRecord(
    val offerId: String,
    val originDeviceId: String,
    val originSeq: Long,
    val sha256: ByteArray,
    val kind: ClipboardContentKind,
    val mimeType: String,
    val byteSize: Long,
    val inlinePayload: ByteArray?,
) {
    override fun toString(): String = "ClipboardOfferRecord(offerId=$offerId, origin=$originDeviceId, seq=$originSeq, size=$byteSize)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ClipboardOfferRecord) return false
        return offerId == other.offerId &&
            originDeviceId == other.originDeviceId &&
            originSeq == other.originSeq &&
            sha256.contentEquals(other.sha256) &&
            kind == other.kind &&
            mimeType == other.mimeType &&
            byteSize == other.byteSize &&
            inlinePayload.contentEqualsNullable(other.inlinePayload)
    }

    override fun hashCode(): Int {
        var result = offerId.hashCode()
        result = 31 * result + originDeviceId.hashCode()
        result = 31 * result + originSeq.hashCode()
        result = 31 * result + sha256.contentHashCode()
        result = 31 * result + kind.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + byteSize.hashCode()
        result = 31 * result + (inlinePayload?.contentHashCode() ?: 0)
        return result
    }
}

private fun ByteArray?.contentEqualsNullable(other: ByteArray?): Boolean =
    when {
        this === other -> true
        this == null || other == null -> false
        else -> this.contentEquals(other)
    }

sealed interface LocalClipboardDecision {
    data object DroppedSensitive : LocalClipboardDecision

    data object DroppedPaused : LocalClipboardDecision

    data object SuppressedEcho : LocalClipboardDecision

    data object IgnoredEmpty : LocalClipboardDecision

    data class RejectedTooLarge(
        val size: Int,
        val maxBytes: Int,
    ) : LocalClipboardDecision

    data class EmitOffer(
        val offer: ClipboardOfferRecord,
    ) : LocalClipboardDecision
}

sealed interface RemoteClipboardDecision {
    data class Applied(
        val offerId: String,
        val byteSize: Int,
    ) : RemoteClipboardDecision

    data class NeedsLazyFetch(
        val offerId: String,
        val byteSize: Long,
    ) : RemoteClipboardDecision

    data object IgnoredPaused : RemoteClipboardDecision

    data object IgnoredLoop : RemoteClipboardDecision

    data class Rejected(
        val reason: String,
    ) : RemoteClipboardDecision
}

interface ClipboardPort {
    fun readCurrent(): ClipboardItem?

    fun writeCurrent(item: ClipboardItem): Boolean
}

class InMemoryClipboardPort : ClipboardPort {
    private var current: ClipboardItem? = null

    override fun readCurrent(): ClipboardItem? = current

    override fun writeCurrent(item: ClipboardItem): Boolean {
        current = item
        return true
    }
}

/**
 * Android clipboard engine matching Rust `gbridge-clip` (`ADR-0005`, `FR-CLIP-003`, `FR-CLIP-004`).
 *
 * Enforces mandatory `EXTRA_IS_SENSITIVE` suppression BEFORE hashing or creating any offer,
 * and suppresses echo loops deterministically via SHA-256 + origin + monotonic sequence counter.
 */
class ClipboardSyncEngine(
    private val localDeviceId: String,
    private val port: ClipboardPort,
    private val echoWindowMs: Long = DEFAULT_ECHO_WINDOW_MS,
    private val eagerTextMaxBytes: Int = EAGER_TEXT_MAX_BYTES,
    private val maxImageBytes: Int = MAX_IMAGE_BYTES,
) {
    private val lock = Any()
    private var paused: Boolean = false
    private var nextSeq: Long = 0L
    private val lastOriginSeq = mutableMapOf<String, Long>()
    private val recentRemoteHashes = ArrayDeque<Pair<Long, ByteArray>>()
    private var lastRemoteAppliedHash: ByteArray? = null
    private var suppressedSensitiveCount: Long = 0L
    private var suppressedLoopCount: Long = 0L
    private var sentCount: Long = 0L
    private var receivedCount: Long = 0L

    fun isPaused(): Boolean = synchronized(lock) { paused }

    fun setPaused(value: Boolean) {
        synchronized(lock) {
            paused = value
        }
    }

    fun suppressedSensitiveCount(): Long = synchronized(lock) { suppressedSensitiveCount }

    fun suppressedLoopCount(): Long = synchronized(lock) { suppressedLoopCount }

    fun sentCount(): Long = synchronized(lock) { sentCount }

    fun receivedCount(): Long = synchronized(lock) { receivedCount }

    fun onLocalCopy(
        item: ClipboardItem,
        nowMs: Long,
    ): LocalClipboardDecision {
        // Non-negotiable privacy guard (`FR-CLIP-004`, `NFR-PRIV-002`): drop BEFORE hashing!
        if (item.isSensitive) {
            synchronized(lock) { suppressedSensitiveCount += 1L }
            return LocalClipboardDecision.DroppedSensitive
        }
        if (item.bytes.isEmpty()) {
            return LocalClipboardDecision.IgnoredEmpty
        }
        if (item.bytes.size > maxImageBytes) {
            return LocalClipboardDecision.RejectedTooLarge(item.bytes.size, maxImageBytes)
        }

        val hash = sha256(item.bytes)
        return synchronized(lock) {
            if (paused) {
                return@synchronized LocalClipboardDecision.DroppedPaused
            }
            pruneEchoesLocked(nowMs)
            val matchesRecentRemote =
                (lastRemoteAppliedHash != null && MessageDigest.isEqual(lastRemoteAppliedHash, hash)) ||
                    recentRemoteHashes.any { MessageDigest.isEqual(it.second, hash) }
            if (matchesRecentRemote) {
                suppressedLoopCount += 1L
                return@synchronized LocalClipboardDecision.SuppressedEcho
            }
            lastRemoteAppliedHash = null

            nextSeq += 1L
            val seq = nextSeq
            val isEager = item.kind == ClipboardContentKind.TEXT && item.bytes.size <= eagerTextMaxBytes
            sentCount += 1L
            LocalClipboardDecision.EmitOffer(
                ClipboardOfferRecord(
                    offerId = "$localDeviceId-$seq",
                    originDeviceId = localDeviceId,
                    originSeq = seq,
                    sha256 = hash,
                    kind = item.kind,
                    mimeType = item.mimeType,
                    byteSize = item.bytes.size.toLong(),
                    inlinePayload = if (isEager) item.bytes.copyOf() else null,
                ),
            )
        }
    }

    fun pushManualBaseMode(nowMs: Long): LocalClipboardDecision {
        val item = port.readCurrent() ?: return LocalClipboardDecision.IgnoredEmpty
        return onLocalCopy(item, nowMs)
    }

    fun onRemoteOffer(
        offer: ClipboardOfferRecord,
        nowMs: Long,
    ): RemoteClipboardDecision {
        if (offer.sha256.size != SHA256_BYTES) {
            return RemoteClipboardDecision.Rejected("invalid SHA-256 length")
        }
        if (offer.byteSize <= 0L || offer.byteSize > maxImageBytes.toLong()) {
            return RemoteClipboardDecision.Rejected("payload size out of bounds")
        }

        val precheck: RemoteClipboardDecision? =
            synchronized(lock) {
                if (paused) {
                    return@synchronized RemoteClipboardDecision.IgnoredPaused
                }
                if (offer.originDeviceId.isBlank() || offer.originDeviceId == localDeviceId) {
                    suppressedLoopCount += 1L
                    return@synchronized RemoteClipboardDecision.IgnoredLoop
                }
                val prev = lastOriginSeq[offer.originDeviceId]
                if (prev != null && offer.originSeq <= prev) {
                    suppressedLoopCount += 1L
                    return@synchronized RemoteClipboardDecision.IgnoredLoop
                }
                null
            }
        if (precheck != null) return precheck

        val payload =
            offer.inlinePayload
                ?: return RemoteClipboardDecision.NeedsLazyFetch(offer.offerId, offer.byteSize)

        if (payload.size.toLong() != offer.byteSize) {
            return RemoteClipboardDecision.Rejected("payload length mismatch")
        }
        if (!MessageDigest.isEqual(sha256(payload), offer.sha256)) {
            return RemoteClipboardDecision.Rejected("SHA-256 digest mismatch")
        }

        synchronized(lock) {
            if (paused) {
                return RemoteClipboardDecision.IgnoredPaused
            }
            pruneEchoesLocked(nowMs)
            recentRemoteHashes.addLast(nowMs to offer.sha256.copyOf())
            lastRemoteAppliedHash = offer.sha256.copyOf()
            lastOriginSeq[offer.originDeviceId] = offer.originSeq
        }

        val written =
            port.writeCurrent(
                ClipboardItem(
                    kind = offer.kind,
                    mimeType = offer.mimeType,
                    bytes = payload.copyOf(),
                    isSensitive = false,
                ),
            )
        if (!written) {
            return RemoteClipboardDecision.Rejected("clipboard write failed")
        }

        synchronized(lock) { receivedCount += 1L }
        return RemoteClipboardDecision.Applied(offer.offerId, payload.size)
    }

    fun clearOnRevoke() {
        synchronized(lock) {
            lastOriginSeq.clear()
            recentRemoteHashes.clear()
            lastRemoteAppliedHash = null
            sentCount = 0L
            receivedCount = 0L
        }
    }

    private fun pruneEchoesLocked(nowMs: Long) {
        while (recentRemoteHashes.isNotEmpty() && nowMs - recentRemoteHashes.first().first > echoWindowMs) {
            recentRemoteHashes.removeFirst()
        }
    }

    companion object {
        const val DEFAULT_ECHO_WINDOW_MS: Long = 2_000L
        const val EAGER_TEXT_MAX_BYTES: Int = 64 * 1024
        const val MAX_IMAGE_BYTES: Int = 16 * 1024 * 1024
        const val MIME_TEXT_UTF8: String = "text/plain;charset=utf-8"
        private const val SHA256_BYTES: Int = 32

        fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
    }
}

/**
 * Android framework bridge inspecting `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+) before
 * touching clipboard text (`ADR-0005`, `FR-CLIP-004`).
 *
 * All [ClipboardManager] interactions execute strictly on [Looper.getMainLooper] because Android's
 * clipboard service throws `RuntimeException` when invoked from non-Looper worker pool threads.
 */
class AndroidClipboardPort(
    context: Context,
) : ClipboardPort {
    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val cachedLatest = AtomicReference<ClipboardItem?>(null)

    @Volatile
    private var ignoreLocalClipUntilElapsedMs: Long = 0L

    @Volatile
    private var clipboardManager: ClipboardManager? = null

    init {
        runOnMainLooper {
            val mgr = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            clipboardManager = mgr
            mgr?.addPrimaryClipChangedListener {
                if (SystemClock.elapsedRealtime() < ignoreLocalClipUntilElapsedMs) {
                    return@addPrimaryClipChangedListener
                }
                val direct = readDirectlyOnMainLooper(mgr)
                if (direct != null) {
                    cachedLatest.set(direct)
                } else {
                    syncViaAccessibilityOverlay()
                }
            }
            if (mgr != null) {
                readDirectlyOnMainLooper(mgr)?.let { cachedLatest.set(it) }
            }
        }
    }

    fun syncViaAccessibilityOverlay() {
        val svc = CompanionControlAccessibilityService.current() ?: return
        svc.readClipboardWithBriefOverlayFocus { item ->
            if (item != null && !item.isSensitive) {
                cachedLatest.set(item)
            }
        }
    }

    fun isIgnoringSelfWrite(): Boolean = SystemClock.elapsedRealtime() < ignoreLocalClipUntilElapsedMs

    fun refreshFromForeground() {
        refreshFromForegroundAndReadText()
    }

    fun refreshFromForegroundAndReadText(): String? =
        runOnMainLooper {
            val mgr = ensureManagerOnMainLooper() ?: return@runOnMainLooper null
            val item = readDirectlyOnMainLooper(mgr) ?: return@runOnMainLooper null
            if (item.isSensitive || item.bytes.isEmpty()) {
                return@runOnMainLooper null
            }
            cachedLatest.set(item)
            String(item.bytes, StandardCharsets.UTF_8)
        }

    fun recordLocalCopiedText(text: String) {
        if (text.isEmpty()) return
        cachedLatest.set(
            ClipboardItem(
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                bytes = text.toByteArray(StandardCharsets.UTF_8),
                isSensitive = false,
            ),
        )
    }

    fun acceptSharedPlainText(text: String) {
        if (text.isEmpty()) return
        val item =
            ClipboardItem(
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                bytes = text.toByteArray(StandardCharsets.UTF_8),
                isSensitive = false,
            )
        writeCurrent(item)
        cachedLatest.set(item)
    }

    override fun readCurrent(): ClipboardItem? {
        val live =
            runOnMainLooper {
                val mgr = ensureManagerOnMainLooper() ?: return@runOnMainLooper null
                readDirectlyOnMainLooper(mgr)
            }
        if (live != null) {
            cachedLatest.set(live)
            return live
        }
        return cachedLatest.get()
    }

    override fun writeCurrent(item: ClipboardItem): Boolean {
        if (item.kind != ClipboardContentKind.TEXT) return false
        val text = String(item.bytes, StandardCharsets.UTF_8)
        suppressLocalClipboardFor(950L)
        val ok =
            runOnMainLooper {
                val mgr = ensureManagerOnMainLooper() ?: return@runOnMainLooper false
                mgr.setPrimaryClip(ClipData.newPlainText("gbridge", text))
                true
            } ?: false
        if (ok) {
            cachedLatest.set(null)
        }
        return ok
    }

    fun suppressLocalClipboardFor(durationMs: Long = 1_200L) {
        ignoreLocalClipUntilElapsedMs = SystemClock.elapsedRealtime() + durationMs.coerceAtLeast(100L)
        cachedLatest.set(null)
    }

    private fun ensureManagerOnMainLooper(): ClipboardManager? {
        val existing = clipboardManager
        if (existing != null) return existing
        val created = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboardManager = created
        return created
    }

    private fun readDirectlyOnMainLooper(mgr: ClipboardManager): ClipboardItem? {
        val clip = runCatching { mgr.primaryClip }.getOrNull() ?: return null
        if (clip.itemCount <= 0) return null
        val isSensitive =
            clip.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        if (isSensitive) {
            return ClipboardItem(
                kind = ClipboardContentKind.TEXT,
                mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
                bytes = ByteArray(0),
                isSensitive = true,
            )
        }
        val item0 = clip.getItemAt(0) ?: return null
        val text =
            (item0.text ?: if (item0.uri == null) item0.coerceToText(appContext) else null)
                ?.toString()
                ?: return null
        if (text.isEmpty()) return null
        return ClipboardItem(
            kind = ClipboardContentKind.TEXT,
            mimeType = ClipboardSyncEngine.MIME_TEXT_UTF8,
            bytes = text.toByteArray(StandardCharsets.UTF_8),
            isSensitive = false,
        )
    }

    private fun <T> runOnMainLooper(block: () -> T): T? {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return runCatching { block() }.getOrNull()
        }
        val holder = AtomicReference<T?>(null)
        val latch = CountDownLatch(1)
        val posted =
            mainHandler.post {
                try {
                    holder.set(runCatching { block() }.getOrNull())
                } finally {
                    latch.countDown()
                }
            }
        if (!posted) return null
        runCatching { latch.await(1_500L, TimeUnit.MILLISECONDS) }
        return holder.get()
    }
}
