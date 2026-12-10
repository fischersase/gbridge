package dev.gbridge.companion

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.view.WindowManager
import android.webkit.MimeTypeMap
import android.widget.Toast
import androidx.activity.ComponentActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.URI
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.Executors

data class PcInboxTransferItem(
    val id: Long,
    val kind: String,
    val fileName: String,
    val mimeType: String,
    val byteSize: Long,
    val url: String,
    val text: String,
    val stagedFile: File?,
    val createdUnixMs: Long,
)

/**
 * Pure-JVM bounded encrypted transfer queue (`Android App -> Windows PC`, `v6.1.0`):
 * - Supports arbitrary files (all MIME types: PDF, ZIP, DOCX, XLSX, MP4, APK, images) shared from the
 *   Android **Files** app or any app via [SendToPcShareActivity] (`"Send to Windows PC"`).
 * - Supports direct URL shares (`kind = "url"`, e.g. Amazon -> Share -> `"Send to Windows PC"`),
 *   signaling Windows to copy AND open the validated `https://` / `http://` URL in the browser.
 */
class PcTransferEngine {
    private val lock = Any()
    private var nextId: Long = 1L
    private val queue = ArrayDeque<PcInboxTransferItem>(MAX_QUEUED_ITEMS)

    fun enqueueUrlOrTextShare(
        rawText: String,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): PcInboxTransferItem? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_SHARED_TEXT_CHARS) return null
        val extractedUrl = extractSafeHttpUrl(trimmed).orEmpty()
        synchronized(lock) {
            evictOverflowLocked()
            val item =
                PcInboxTransferItem(
                    id = nextId++,
                    kind = if (extractedUrl.isNotEmpty()) KIND_URL else KIND_TEXT,
                    fileName = "",
                    mimeType = "text/plain;charset=utf-8",
                    byteSize = trimmed.toByteArray(Charsets.UTF_8).size.toLong(),
                    url = extractedUrl,
                    text = trimmed,
                    stagedFile = null,
                    createdUnixMs = nowUnixMs,
                )
            queue.addLast(item)
            return item
        }
    }

    fun enqueueStagedFile(
        fileName: String,
        mimeType: String,
        stagedFile: File,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): PcInboxTransferItem? {
        val len = stagedFile.length()
        if (!stagedFile.isFile || len <= 0L || len > MAX_SINGLE_FILE_BYTES) {
            runCatching { stagedFile.delete() }
            return null
        }
        val cleanName = sanitizeTransferFileName(fileName)
        val cleanMime = mimeType.trim().ifEmpty { guessMimeFromFileName(cleanName) }
        synchronized(lock) {
            evictOverflowLocked()
            val item =
                PcInboxTransferItem(
                    id = nextId++,
                    kind = KIND_FILE,
                    fileName = cleanName,
                    mimeType = cleanMime,
                    byteSize = len,
                    url = "",
                    text = "",
                    stagedFile = stagedFile,
                    createdUnixMs = nowUnixMs,
                )
            queue.addLast(item)
            return item
        }
    }

    fun listPendingJson(): JSONArray {
        val arr = JSONArray()
        synchronized(lock) {
            for (item in queue) {
                arr.put(
                    JSONObject()
                        .put("id", item.id)
                        .put("kind", item.kind)
                        .put("file_name", item.fileName)
                        .put("mime_type", item.mimeType)
                        .put("byte_size", item.byteSize)
                        .put("url", item.url)
                        .put("text", item.text)
                        .put("created_unix_ms", item.createdUnixMs),
                )
            }
        }
        return arr
    }

    fun readFileChunk(
        id: Long,
        offset: Long,
        length: Int,
    ): ByteArray? {
        if (offset < 0L || length <= 0) return null
        val targetFile =
            synchronized(lock) {
                queue.firstOrNull { it.id == id && it.kind == KIND_FILE }?.stagedFile
            } ?: return null
        if (!targetFile.isFile) return null
        val total = targetFile.length()
        if (offset >= total) return ByteArray(0)
        val toRead = minOf(length.coerceIn(1, MAX_CHUNK_BYTES).toLong(), total - offset).toInt()
        return runCatching {
            RandomAccessFile(targetFile, "r").use { raf ->
                raf.seek(offset)
                val buf = ByteArray(toRead)
                var readTotal = 0
                while (readTotal < toRead) {
                    val n = raf.read(buf, readTotal, toRead - readTotal)
                    if (n <= 0) break
                    readTotal += n
                }
                if (readTotal == toRead) buf else buf.copyOf(readTotal)
            }
        }.getOrNull()
    }

    fun ackItem(id: Long): Boolean {
        var removed: PcInboxTransferItem? = null
        synchronized(lock) {
            val iter = queue.iterator()
            while (iter.hasNext()) {
                val cur = iter.next()
                if (cur.id == id) {
                    removed = cur
                    iter.remove()
                    break
                }
            }
        }
        removed?.stagedFile?.let { f -> runCatching { f.delete() } }
        return removed != null
    }

    private fun evictOverflowLocked() {
        while (queue.size >= MAX_QUEUED_ITEMS) {
            val old = queue.pollFirst()
            old?.stagedFile?.let { f -> runCatching { f.delete() } }
        }
    }

    companion object {
        const val KIND_FILE: String = "file"
        const val KIND_URL: String = "url"
        const val KIND_TEXT: String = "text"

        const val MAX_QUEUED_ITEMS: Int = 24
        const val MAX_CHUNK_BYTES: Int = 512 * 1024
        const val MAX_SINGLE_FILE_BYTES: Long = 128L * 1024L * 1024L
        const val MAX_SHARED_TEXT_CHARS: Int = 32_768
        const val MAX_BATCH_FILES: Int = 16

        private val URL_CANDIDATE_REGEX = Regex("""https?://[^\s"'<>]+""", RegexOption.IGNORE_CASE)
        private val TRAILING_PUNCT_CHARS = charArrayOf('.', ',', ';', ')', ']', '!')
        private val WINDOWS_RESERVED_STEMS =
            setOf(
                "CON",
                "PRN",
                "AUX",
                "NUL",
                "COM1",
                "COM2",
                "COM3",
                "COM4",
                "COM5",
                "COM6",
                "COM7",
                "COM8",
                "COM9",
                "LPT1",
                "LPT2",
                "LPT3",
                "LPT4",
                "LPT5",
                "LPT6",
                "LPT7",
                "LPT8",
                "LPT9",
            )

        /**
         * Extracts and strictly validates the first `https://` or `http://` URL inside [raw],
         * rejecting non-HTTP schemes (`javascript:`, `file:`, `data:`), missing hosts, or control chars.
         */
        fun extractSafeHttpUrl(raw: String): String? {
            val match = URL_CANDIDATE_REGEX.find(raw)?.value ?: return null
            val trimmed = match.trimEnd(*TRAILING_PUNCT_CHARS)
            if (trimmed.length > 4096 || trimmed.any { it.code < 0x21 || it.isWhitespace() }) {
                return null
            }
            val parsed = runCatching { URI(trimmed) }.getOrNull() ?: return null
            val scheme = parsed.scheme?.lowercase(Locale.ROOT).orEmpty()
            if (scheme != "https" && scheme != "http") return null
            val host = parsed.host?.trim().orEmpty()
            if (host.isEmpty()) return null
            return trimmed
        }

        /**
         * Sanitizes an untrusted filename for cross-platform (`Android <-> Windows/Linux`) storage,
         * preventing directory traversal, NTFS ADS (`:`), and Windows reserved device names.
         */
        fun sanitizeTransferFileName(raw: String): String {
            val base =
                raw
                    .trim()
                    .substringAfterLast('/')
                    .substringAfterLast('\\')
            val filtered =
                buildString(base.length.coerceAtMost(180)) {
                    for (ch in base) {
                        if (length >= 180) break
                        val bad =
                            ch.code < 0x20 ||
                                ch == '/' ||
                                ch == '\\' ||
                                ch == ':' ||
                                ch == '*' ||
                                ch == '?' ||
                                ch == '"' ||
                                ch == '<' ||
                                ch == '>' ||
                                ch == '|'
                        append(if (bad) '_' else ch)
                    }
                }.trim().trimStart('.').trimEnd('.', ' ')
            if (filtered.isEmpty()) {
                return "shared_file_${System.currentTimeMillis()}.bin"
            }
            val stem = filtered.substringBefore('.').uppercase(Locale.ROOT)
            return if (stem in WINDOWS_RESERVED_STEMS) "_$filtered" else filtered
        }

        fun guessMimeFromFileName(fileName: String): String {
            val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
            if (ext.isEmpty()) return "application/octet-stream"
            return runCatching { MimeTypeMap.getSingleton()?.getMimeTypeFromExtension(ext) }.getOrNull()
                ?: when (ext) {
                    "pdf" -> "application/pdf"
                    "zip" -> "application/zip"
                    "txt", "md", "log" -> "text/plain"
                    "json" -> "application/json"
                    "csv" -> "text/csv"
                    "png" -> "image/png"
                    "jpg", "jpeg" -> "image/jpeg"
                    "webp" -> "image/webp"
                    "mp4" -> "video/mp4"
                    else -> "application/octet-stream"
                }
        }
    }
}

/**
 * Zero-permission `Windows PC -> Android Downloads` receiver (`v6.1.0`):
 * Writes chunked uploads into Android's public `Downloads` collection via [MediaStore.Downloads]
 * so files dropped onto the gbridge Windows window appear immediately at the top of the Android
 * **Files** app (even in strict Google Play Store mode without `MANAGE_EXTERNAL_STORAGE`).
 */
object PhoneIncomingDownloadsReceiver {
    private val lock = Any()

    fun writeChunk(
        context: Context,
        transferId: String,
        fileName: String,
        mimeType: String,
        offset: Long,
        chunk: ByteArray,
        isFinal: Boolean,
    ): Pair<Boolean, String> {
        val safeId = transferId.filter { it.isLetterOrDigit() || it == '-' || it == '_' }.take(64)
        if (safeId.isEmpty()) return false to "invalid_transfer_id"
        if (offset < 0L || chunk.size > PcTransferEngine.MAX_CHUNK_BYTES) {
            return false to "invalid_chunk_bounds"
        }
        if (offset + chunk.size > PcTransferEngine.MAX_SINGLE_FILE_BYTES) {
            return false to "file_too_large"
        }

        val incomingDir = File(context.cacheDir, "pc_incoming").apply { mkdirs() }
        val partFile = File(incomingDir, "$safeId.part")

        synchronized(lock) {
            if (offset == 0L && partFile.exists()) {
                runCatching { partFile.delete() }
            }
            val currentLen = if (partFile.exists()) partFile.length() else 0L
            if (offset != currentLen) {
                runCatching { partFile.delete() }
                return false to "non_contiguous_offset"
            }
            val appended =
                runCatching {
                    FileOutputStream(partFile, offset > 0L).use { out ->
                        if (chunk.isNotEmpty()) {
                            out.write(chunk)
                        }
                    }
                }.isSuccess
            if (!appended) {
                runCatching { partFile.delete() }
                return false to "disk_write_failed"
            }
            if (!isFinal) {
                return true to ""
            }
            return try {
                val safeName = PcTransferEngine.sanitizeTransferFileName(fileName)
                val safeMime = mimeType.trim().ifEmpty { PcTransferEngine.guessMimeFromFileName(safeName) }
                val savedOk = commitPartFileToDownloads(context, partFile, safeName, safeMime)
                if (savedOk) true to safeName else false to "mediastore_commit_failed"
            } finally {
                runCatching { partFile.delete() }
            }
        }
    }

    private fun commitPartFileToDownloads(
        context: Context,
        partFile: File,
        displayName: String,
        mimeType: String,
    ): Boolean {
        val resolver = context.contentResolver
        val values =
            ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, displayName)
                put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
                put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
        val uri =
            runCatching {
                resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            }.getOrNull() ?: return false

        val copied =
            runCatching {
                resolver.openOutputStream(uri)?.use { out ->
                    partFile.inputStream().use { input ->
                        input.copyTo(out, bufferSize = 64 * 1024)
                    }
                } ?: error("null_output_stream")
                val publish =
                    ContentValues().apply {
                        put(MediaStore.MediaColumns.IS_PENDING, 0)
                    }
                resolver.update(uri, publish, null, null)
                true
            }.getOrDefault(false)

        if (!copied) {
            runCatching { resolver.delete(uri, null, null) }
        }
        return copied
    }
}

/**
 * Invisible `1x1` Android Share-Sheet target (`"Send to Windows PC"`, `v6.1.0`):
 * - Accepts ANY file or multi-file selection (all MIME types) from the Android **Files** app, WhatsApp,
 *   Gmail, Photos, Acrobat, etc., stages the URI streams while temporary URI read permission is
 *   held, and finishes immediately without ever opening the gbridge settings UI!
 * - Accepts shared URLs/text (e.g. Amazon -> Share -> `"Send to Windows PC"`), immediately sending
 *   the link to the paired Windows PC to copy & open directly in the Windows browser!
 */
class SendToPcShareActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
        super.onCreate(savedInstanceState)
        window?.apply {
            addFlags(
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE,
            )
            clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            setLayout(1, 1)
        }
        runCatching { LanBridgeRuntime.ensureStarted(applicationContext) }
        dispatchIncomingShare(intent)
    }

    private fun dispatchIncomingShare(incoming: Intent?) {
        val action = incoming?.action.orEmpty()
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) {
            finishQuietly()
            return
        }

        val streamUris = extractSharedStreamUris(incoming)
        if (streamUris.isNotEmpty()) {
            val capped = streamUris.take(PcTransferEngine.MAX_BATCH_FILES)
            Toast
                .makeText(
                    this,
                    getString(R.string.share_to_pc_sending_files, capped.size),
                    Toast.LENGTH_SHORT,
                ).show()
            val appCtx = applicationContext
            val mimeFallback = incoming?.type.orEmpty()
            shareIoExecutor.execute {
                try {
                    stageUrisForPc(appCtx, capped, mimeFallback)
                } finally {
                    runOnUiThread { finishQuietly() }
                }
            }
            return
        }

        val sharedText = incoming?.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()?.trim().orEmpty()
        if (sharedText.isNotEmpty()) {
            LanBridgeRuntime.pushSharedTextAndUrlToPc(sharedText)
            Toast.makeText(this, getString(R.string.share_to_pc_sent_link), Toast.LENGTH_SHORT).show()
        }
        finishQuietly()
    }

    private fun extractSharedStreamUris(incoming: Intent?): List<Uri> {
        if (incoming == null) return emptyList()
        val out = ArrayList<Uri>(4)
        if (incoming.action == Intent.ACTION_SEND_MULTIPLE) {
            val list: List<Uri>? =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
            list?.forEach { u -> if (!out.contains(u)) out.add(u) }
        } else {
            val single: Uri? =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    incoming.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    incoming.getParcelableExtra(Intent.EXTRA_STREAM)
                }
            if (single != null) out.add(single)
        }
        val clip = incoming.clipData
        if (out.isEmpty() && clip != null) {
            for (i in 0 until clip.itemCount) {
                val u = clip.getItemAt(i)?.uri
                if (u != null && !out.contains(u)) {
                    out.add(u)
                }
            }
        }
        return out
    }

    private fun stageUrisForPc(
        appCtx: Context,
        uris: List<Uri>,
        fallbackMime: String,
    ) {
        val resolver = appCtx.contentResolver
        val outboxDir = File(appCtx.cacheDir, "pc_outbox").apply { mkdirs() }
        for (uri in uris) {
            runCatching {
                val resolvedName = queryDisplayName(appCtx, uri) ?: uri.lastPathSegment ?: "shared_file"
                val resolvedMime =
                    resolver.getType(uri)?.takeIf { it.isNotBlank() && it != "*/*" }
                        ?: fallbackMime.takeIf { it.isNotBlank() && it != "*/*" }
                        ?: PcTransferEngine.guessMimeFromFileName(resolvedName)
                val tempFile = File.createTempFile("gb_out_", ".tmp", outboxDir)
                var totalWritten = 0L
                var overflow = false
                resolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(tempFile).use { out ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            totalWritten += n
                            if (totalWritten > PcTransferEngine.MAX_SINGLE_FILE_BYTES) {
                                overflow = true
                                break
                            }
                            out.write(buf, 0, n)
                        }
                    }
                }
                if (overflow || totalWritten <= 0L) {
                    runCatching { tempFile.delete() }
                } else {
                    LanBridgeRuntime.enqueueStagedFileForPc(resolvedName, resolvedMime, tempFile)
                }
            }
        }
    }

    private fun queryDisplayName(
        context: Context,
        uri: Uri,
    ): String? =
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) c.getString(idx)?.takeIf { it.isNotBlank() } else null
                } else {
                    null
                }
            }
        }.getOrNull()

    private fun finishQuietly() {
        if (!isFinishing) {
            finish()
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }

    companion object {
        private val shareIoExecutor = Executors.newSingleThreadExecutor()
    }
}
