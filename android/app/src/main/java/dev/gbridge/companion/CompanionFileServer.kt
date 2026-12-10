package dev.gbridge.companion

import android.content.Context
import android.content.Intent
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Environment
import android.os.FileObserver
import android.provider.Settings
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class VfsErrorCode {
    OK,
    NOT_FOUND,
    PERMISSION_DENIED,
    ALREADY_EXISTS,
    NOT_A_DIRECTORY,
    IS_A_DIRECTORY,
    DIRECTORY_NOT_EMPTY,
    INVALID_PATH,
    READ_ONLY,
    OUT_OF_RANGE,
    IO_ERROR,
    DISABLED,
}

enum class VfsFileKind {
    REGULAR,
    DIRECTORY,
}

data class VfsFileEntry(
    val name: String,
    val path: String,
    val kind: VfsFileKind,
    val size: Long,
    val modifiedUnixNs: Long,
    val createdUnixNs: Long,
    val mode: Int,
    val readOnly: Boolean,
    val mimeType: String,
)

data class VfsReadChunk(
    val data: ByteArray,
    val eof: Boolean,
)

data class VfsWriteResult(
    val bytesWritten: Int,
    val newSize: Long,
)

data class VfsStatFs(
    val totalBytes: Long,
    val freeBytes: Long,
    val availableBytes: Long,
    val volumeLabel: String,
)

data class VfsThumbnail(
    val data: ByteArray,
    val mimeType: String,
)

enum class VfsWatchKind {
    CREATED,
    MODIFIED,
    DELETED,
    MOVED,
}

data class VfsWatchEvent(
    val seq: Long,
    val kind: VfsWatchKind,
    val path: String,
    val oldPath: String = "",
    val observedUnixNs: Long = System.currentTimeMillis() * 1_000_000L,
)

sealed interface VfsOpResult<out T> {
    data class Ok<T>(
        val value: T,
    ) : VfsOpResult<T>

    data class Err(
        val code: VfsErrorCode,
        val message: String,
    ) : VfsOpResult<Nothing>
}

/**
 * Callback hook notifying Android MediaStore (`MediaScannerConnection`) after desktop mutations.
 */
fun interface MediaChangeNotifier {
    fun notifyPathChanged(file: File)
}

class AndroidMediaStoreNotifier(
    private val context: Context,
) : MediaChangeNotifier {
    override fun notifyPathChanged(file: File) {
        MediaScannerConnection.scanFile(
            context.applicationContext,
            arrayOf(file.absolutePath),
            null,
            null,
        )
    }
}

/**
 * Storage backend port abstracting direct filesystem access ([CompanionFileServer]) and
 * Play-Store-compliant Storage Access Framework trees ([SafDocumentTreeVfsServer]).
 */
interface VfsStoragePort {
    fun stat(path: String): VfsOpResult<VfsFileEntry>

    fun readDir(
        path: String,
        maxEntries: Int = 0,
    ): VfsOpResult<List<VfsFileEntry>>

    fun readRange(
        path: String,
        offset: Long,
        length: Int,
    ): VfsOpResult<VfsReadChunk>

    fun writeRange(
        path: String,
        offset: Long,
        data: ByteArray,
        truncateAfter: Boolean = false,
    ): VfsOpResult<VfsWriteResult>

    fun createFile(
        path: String,
        exclusive: Boolean = false,
    ): VfsOpResult<VfsFileEntry>

    fun truncate(
        path: String,
        size: Long,
    ): VfsOpResult<Unit>

    fun rename(
        fromPath: String,
        toPath: String,
        replaceExisting: Boolean = true,
    ): VfsOpResult<Unit>

    fun unlink(path: String): VfsOpResult<Unit>

    fun mkdir(path: String): VfsOpResult<Unit>

    fun rmdir(path: String): VfsOpResult<Unit>

    fun listRecentMedia(limit: Int = 24): VfsOpResult<List<VfsFileEntry>>

    fun getThumbnail(path: String): VfsOpResult<VfsThumbnail>

    fun statFs(): VfsOpResult<VfsStatFs>
}

/**
 * Sandboxed Android Companion File Server backing M2 Virtual Drive (`FR-VFS-002`–`FR-VFS-006`).
 */
class CompanionFileServer(
    rootDir: File,
    private val volumeLabel: String = "Google Pixel",
    private val mediaNotifier: MediaChangeNotifier = MediaChangeNotifier { },
) : VfsStoragePort {
    private val sandbox = PathSandbox(rootDir)
    private val enabled = AtomicBoolean(true)
    private val readOnly = AtomicBoolean(false)

    fun isEnabled(): Boolean = enabled.get()

    fun setEnabled(value: Boolean) {
        enabled.set(value)
    }

    fun isReadOnly(): Boolean = readOnly.get()

    fun setReadOnly(value: Boolean) {
        readOnly.set(value)
    }

    override fun stat(path: String): VfsOpResult<VfsFileEntry> {
        checkEnabled()?.let { return it }
        val file = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        return VfsOpResult.Ok(toEntry(file))
    }

    override fun readDir(
        path: String,
        maxEntries: Int,
    ): VfsOpResult<List<VfsFileEntry>> {
        checkEnabled()?.let { return it }
        val dir = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (!dir.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.NOT_A_DIRECTORY, "path is not a directory")
        }
        val children = dir.listFiles() ?: emptyArray()
        val limit = if (maxEntries <= 0) Int.MAX_VALUE else maxEntries
        val out = mutableListOf<VfsFileEntry>()
        for (child in children) {
            if (!sandbox.isContainedAndAllowed(child)) {
                continue
            }
            out.add(toEntry(child.canonicalFile))
            if (out.size >= limit) {
                break
            }
        }
        out.sortBy { it.name }
        return VfsOpResult.Ok(out)
    }

    override fun readRange(
        path: String,
        offset: Long,
        length: Int,
    ): VfsOpResult<VfsReadChunk> {
        checkEnabled()?.let { return it }
        if (offset < 0 || length < 0) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "negative offset or length")
        }
        val file = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (file.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot read directory")
        }
        val fileSize = file.length()
        if (offset >= fileSize || length == 0) {
            return VfsOpResult.Ok(VfsReadChunk(ByteArray(0), offset >= fileSize))
        }
        val capped = minOf(length, MAX_CHUNK_BYTES)
        val remaining = minOf(capped.toLong(), fileSize - offset).toInt()
        return try {
            val buf = ByteArray(remaining)
            var total = 0
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(offset)
                while (total < remaining) {
                    val read = raf.read(buf, total, remaining - total)
                    if (read <= 0) {
                        break
                    }
                    total += read
                }
            }
            val resultBytes = if (total == buf.size) buf else buf.copyOf(total)
            VfsOpResult.Ok(VfsReadChunk(resultBytes, offset + total >= fileSize))
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "read failed")
        }
    }

    override fun writeRange(
        path: String,
        offset: Long,
        data: ByteArray,
        truncateAfter: Boolean,
    ): VfsOpResult<VfsWriteResult> {
        checkWritable()?.let { return it }
        if (offset < 0 || data.size > MAX_CHUNK_BYTES) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "invalid offset or chunk size")
        }
        val file = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (file.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot write to directory")
        }
        return try {
            val newSize =
                RandomAccessFile(file, "rw").use { raf ->
                    raf.seek(offset)
                    raf.write(data)
                    if (truncateAfter) {
                        raf.setLength(offset + data.size)
                    }
                    raf.length()
                }
            mediaNotifier.notifyPathChanged(file)
            VfsOpResult.Ok(VfsWriteResult(data.size, newSize))
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "write failed")
        }
    }

    override fun createFile(
        path: String,
        exclusive: Boolean,
    ): VfsOpResult<VfsFileEntry> {
        checkWritable()?.let { return it }
        val target = sandbox.resolveTarget(path).getOrElse { return mapError(it) }
        if (target.exists()) {
            if (exclusive) {
                return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "file already exists")
            }
            if (target.isDirectory) {
                return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "target is a directory")
            }
        }
        return try {
            if (!target.exists()) {
                target.createNewFile()
            } else {
                RandomAccessFile(target, "rw").use { it.setLength(0) }
            }
            mediaNotifier.notifyPathChanged(target)
            VfsOpResult.Ok(toEntry(target.canonicalFile))
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "create failed")
        }
    }

    override fun truncate(
        path: String,
        size: Long,
    ): VfsOpResult<Unit> {
        checkWritable()?.let { return it }
        if (size < 0) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "negative truncate size")
        }
        val file = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (file.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot truncate directory")
        }
        return try {
            RandomAccessFile(file, "rw").use { it.setLength(size) }
            mediaNotifier.notifyPathChanged(file)
            VfsOpResult.Ok(Unit)
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "truncate failed")
        }
    }

    override fun rename(
        fromPath: String,
        toPath: String,
        replaceExisting: Boolean,
    ): VfsOpResult<Unit> {
        checkWritable()?.let { return it }
        val src = sandbox.resolveExisting(fromPath).getOrElse { return mapError(it) }
        if (src == sandbox.canonicalRoot) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot rename root")
        }
        val dst = sandbox.resolveTarget(toPath).getOrElse { return mapError(it) }
        if (dst.exists()) {
            if (!replaceExisting) {
                return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "destination exists")
            }
            if (!dst.delete()) {
                return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "failed to replace destination")
            }
        }
        if (!src.renameTo(dst)) {
            return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "rename failed")
        }
        mediaNotifier.notifyPathChanged(src)
        mediaNotifier.notifyPathChanged(dst)
        return VfsOpResult.Ok(Unit)
    }

    override fun unlink(path: String): VfsOpResult<Unit> {
        checkWritable()?.let { return it }
        val target = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (target == sandbox.canonicalRoot) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot delete root")
        }
        if (target.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "path is a directory")
        }
        if (!target.delete()) {
            return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "unlink failed")
        }
        mediaNotifier.notifyPathChanged(target)
        return VfsOpResult.Ok(Unit)
    }

    override fun mkdir(path: String): VfsOpResult<Unit> {
        checkWritable()?.let { return it }
        val target = sandbox.resolveTarget(path).getOrElse { return mapError(it) }
        if (target.exists()) {
            return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "directory already exists")
        }
        if (!target.mkdir()) {
            return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "mkdir failed")
        }
        return VfsOpResult.Ok(Unit)
    }

    override fun rmdir(path: String): VfsOpResult<Unit> {
        checkWritable()?.let { return it }
        val target = sandbox.resolveExisting(path).getOrElse { return mapError(it) }
        if (target == sandbox.canonicalRoot) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot remove root")
        }
        if (!target.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.NOT_A_DIRECTORY, "not a directory")
        }
        if (!target.list().isNullOrEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.DIRECTORY_NOT_EMPTY, "directory not empty")
        }
        if (!target.delete()) {
            return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "rmdir failed")
        }
        return VfsOpResult.Ok(Unit)
    }

    override fun listRecentMedia(limit: Int): VfsOpResult<List<VfsFileEntry>> {
        checkEnabled()?.let { return it }
        val cap = if (limit <= 0) 24 else limit
        val media = mutableListOf<VfsFileEntry>()
        for (dir in listOf("DCIM/Camera", "Pictures/Screenshots")) {
            val listing = readDir(dir, 512)
            if (listing is VfsOpResult.Ok) {
                for (entry in listing.value) {
                    if (entry.kind == VfsFileKind.REGULAR &&
                        (entry.mimeType.startsWith("image/") || entry.mimeType.startsWith("video/"))
                    ) {
                        media.add(entry)
                    }
                }
            }
        }
        media.sortWith(compareByDescending<VfsFileEntry> { it.modifiedUnixNs }.thenBy { it.path })
        return VfsOpResult.Ok(media.take(cap))
    }

    override fun getThumbnail(path: String): VfsOpResult<VfsThumbnail> {
        checkEnabled()?.let { return it }
        val entry =
            when (val st = stat(path)) {
                is VfsOpResult.Ok -> st.value
                is VfsOpResult.Err -> return st
            }
        if (entry.kind != VfsFileKind.REGULAR) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot thumbnail directory")
        }
        return when (val chunk = readRange(path, 0, MAX_THUMBNAIL_BYTES)) {
            is VfsOpResult.Ok -> VfsOpResult.Ok(VfsThumbnail(chunk.value.data, entry.mimeType))
            is VfsOpResult.Err -> chunk
        }
    }

    override fun statFs(): VfsOpResult<VfsStatFs> {
        checkEnabled()?.let { return it }
        val root = sandbox.canonicalRoot
        return VfsOpResult.Ok(
            VfsStatFs(
                totalBytes = root.totalSpace,
                freeBytes = root.freeSpace,
                availableBytes = root.usableSpace,
                volumeLabel = volumeLabel,
            ),
        )
    }

    private fun checkEnabled(): VfsOpResult.Err? =
        if (!enabled.get()) {
            VfsOpResult.Err(VfsErrorCode.DISABLED, "virtual drive disabled by user")
        } else {
            null
        }

    private fun checkWritable(): VfsOpResult.Err? {
        checkEnabled()?.let { return it }
        return if (readOnly.get()) {
            VfsOpResult.Err(VfsErrorCode.READ_ONLY, "virtual drive is in read-only mode")
        } else {
            null
        }
    }

    private fun toEntry(canonicalFile: File): VfsFileEntry {
        val isDir = canonicalFile.isDirectory
        val rel = sandbox.relativeVirtualPath(canonicalFile)
        val name = if (rel.isEmpty()) "" else canonicalFile.name
        val modNs = canonicalFile.lastModified() * 1_000_000L
        return VfsFileEntry(
            name = name,
            path = rel,
            kind = if (isDir) VfsFileKind.DIRECTORY else VfsFileKind.REGULAR,
            size = if (isDir) 0L else canonicalFile.length(),
            modifiedUnixNs = modNs,
            createdUnixNs = modNs,
            mode = if (isDir) 0b111_101_101 else 0b110_100_100,
            readOnly = readOnly.get() || !canonicalFile.canWrite(),
            mimeType = if (isDir) "" else guessMimeType(name),
        )
    }

    private fun mapError(err: Throwable): VfsOpResult.Err =
        if (err is SandboxException) {
            VfsOpResult.Err(err.code, err.message)
        } else {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "filesystem error")
        }

    companion object {
        const val MAX_CHUNK_BYTES: Int = 1024 * 1024
        const val MAX_THUMBNAIL_BYTES: Int = 64 * 1024

        private fun guessMimeType(name: String): String {
            val ext = name.substringAfterLast('.', "").lowercase()
            return when (ext) {
                "jpg", "jpeg" -> "image/jpeg"
                "png" -> "image/png"
                "webp" -> "image/webp"
                "gif" -> "image/gif"
                "heic", "heif" -> "image/heic"
                "mp4", "m4v" -> "video/mp4"
                "mov" -> "video/quicktime"
                "pdf" -> "application/pdf"
                "txt", "md" -> "text/plain"
                else -> "application/octet-stream"
            }
        }
    }
}

/**
 * Watches curated phone directories with Android `FileObserver` (API 33+) and emits push
 * [VfsWatchEvent] invalidations so desktop Explorer/Nautilus updates within <= 2 s (`FR-VFS-004`).
 */
class DirectoryWatchBridge(
    private val rootDir: File,
    private val onEvent: (VfsWatchEvent) -> Unit,
) {
    private val seq = AtomicLong(1)
    private val observers = mutableListOf<FileObserver>()

    fun start() {
        stop()
        for (relDir in WATCHED_SUBDIRS) {
            val dir = File(rootDir, relDir)
            if (!dir.exists() || !dir.isDirectory) {
                continue
            }
            val observer =
                object : FileObserver(dir, WATCH_MASK) {
                    override fun onEvent(
                        event: Int,
                        path: String?,
                    ) {
                        val child = path ?: return
                        val kind = mapEventKind(event) ?: return
                        onEvent(
                            VfsWatchEvent(
                                seq = seq.getAndIncrement(),
                                kind = kind,
                                path = "$relDir/$child",
                            ),
                        )
                    }
                }
            observer.startWatching()
            observers.add(observer)
        }
    }

    fun stop() {
        for (observer in observers) {
            observer.stopWatching()
        }
        observers.clear()
    }

    companion object {
        private val WATCHED_SUBDIRS =
            listOf("DCIM/Camera", "Pictures/Screenshots", "Download", "Documents")
        private const val WATCH_MASK =
            FileObserver.CREATE or
                FileObserver.CLOSE_WRITE or
                FileObserver.DELETE or
                FileObserver.MOVED_FROM or
                FileObserver.MOVED_TO

        internal fun mapEventKind(event: Int): VfsWatchKind? =
            when {
                (event and FileObserver.CREATE) != 0 -> VfsWatchKind.CREATED
                (event and FileObserver.CLOSE_WRITE) != 0 -> VfsWatchKind.MODIFIED
                (event and FileObserver.DELETE) != 0 -> VfsWatchKind.DELETED
                (event and (FileObserver.MOVED_FROM or FileObserver.MOVED_TO)) != 0 -> VfsWatchKind.MOVED
                else -> null
            }
    }
}

/**
 * Helper for checking and requesting Android `MANAGE_EXTERNAL_STORAGE` for Virtual Drive access.
 */
object StoragePermissionHelper {
    fun hasAllFilesAccess(): Boolean = Environment.isExternalStorageManager()

    fun createAllFilesAccessIntent(context: Context): Intent =
        Intent(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            Uri.parse("package:${context.packageName}"),
        )
}
