package dev.gbridge.companion

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.os.StatFs
import android.provider.DocumentsContract
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

data class SafDocNode(
    val docId: String,
    val name: String,
    val isDirectory: Boolean,
    val size: Long,
    val lastModifiedMs: Long,
    val mimeType: String,
    val writable: Boolean = true,
)

/**
 * Pure-JVM abstraction over Android's `DocumentsContract` tree queries so [SafDocumentTreeVfsServer]
 * is 100% unit-testable without Robolectric.
 */
interface SafTreeBackend {
    val rootDocId: String

    fun listChildren(parentDocId: String): List<SafDocNode>

    fun createDocument(
        parentDocId: String,
        mimeType: String,
        displayName: String,
    ): SafDocNode?

    fun deleteDocument(docId: String): Boolean

    fun renameDocument(
        docId: String,
        newDisplayName: String,
    ): String?

    fun readRange(
        docId: String,
        offset: Long,
        length: Int,
    ): VfsOpResult<VfsReadChunk>

    fun writeRange(
        docId: String,
        offset: Long,
        data: ByteArray,
        truncateAfter: Boolean,
    ): VfsOpResult<VfsWriteResult>

    fun truncate(
        docId: String,
        size: Long,
    ): VfsOpResult<Unit>

    fun statFs(volumeLabel: String): VfsStatFs
}

/**
 * Google Play Store compliant VFS server backed by Android Storage Access Framework
 * (`ACTION_OPEN_DOCUMENT_TREE` + `DocumentsContract`), requiring zero `MANAGE_EXTERNAL_STORAGE`.
 */
class SafDocumentTreeVfsServer(
    private val backend: SafTreeBackend,
    private val volumeLabel: String = "Google Pixel",
) : VfsStoragePort {
    override fun stat(path: String): VfsOpResult<VfsFileEntry> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            val nowNs = System.currentTimeMillis() * 1_000_000L
            return VfsOpResult.Ok(
                VfsFileEntry(
                    name = "",
                    path = "",
                    kind = VfsFileKind.DIRECTORY,
                    size = 0L,
                    modifiedUnixNs = nowNs,
                    createdUnixNs = nowNs,
                    mode = DIR_MODE,
                    readOnly = false,
                    mimeType = "",
                ),
            )
        }
        val resolved = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "entry not found")
        return VfsOpResult.Ok(toVfsEntry(resolved, segments.joinToString("/")))
    }

    override fun readDir(
        path: String,
        maxEntries: Int,
    ): VfsOpResult<List<VfsFileEntry>> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        val dirDocId =
            if (segments.isEmpty()) {
                backend.rootDocId
            } else {
                val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "directory missing")
                if (!node.isDirectory) {
                    return VfsOpResult.Err(VfsErrorCode.NOT_A_DIRECTORY, "not a directory")
                }
                node.docId
            }

        val prefix = if (segments.isEmpty()) "" else segments.joinToString("/") + "/"
        val limit = if (maxEntries <= 0) Int.MAX_VALUE else maxEntries
        val out = ArrayList<VfsFileEntry>()
        for (child in backend.listChildren(dirDocId)) {
            if (child.name.isBlank()) continue
            val childRel = prefix + child.name
            val childSegs = segments + child.name
            if (isBlockedPrivateSegments(childSegs)) continue
            out.add(toVfsEntry(child, childRel))
            if (out.size >= limit) break
        }
        out.sortBy { it.name }
        return VfsOpResult.Ok(out)
    }

    override fun readRange(
        path: String,
        offset: Long,
        length: Int,
    ): VfsOpResult<VfsReadChunk> {
        if (offset < 0L || length < 0) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "negative offset or length")
        }
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot read root directory")
        }
        val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "file not found")
        if (node.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot read directory")
        }
        val capped = minOf(length, CompanionFileServer.MAX_CHUNK_BYTES)
        return backend.readRange(node.docId, offset, capped)
    }

    override fun writeRange(
        path: String,
        offset: Long,
        data: ByteArray,
        truncateAfter: Boolean,
    ): VfsOpResult<VfsWriteResult> {
        if (offset < 0L || data.size > CompanionFileServer.MAX_CHUNK_BYTES) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "invalid offset or chunk size")
        }
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot write root directory")
        }
        val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "file not found")
        if (node.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot write directory")
        }
        return backend.writeRange(node.docId, offset, data, truncateAfter)
    }

    override fun createFile(
        path: String,
        exclusive: Boolean,
    ): VfsOpResult<VfsFileEntry> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot create root")
        }
        val parentSegs = segments.dropLast(1)
        val fileName = segments.last()
        val parentDocId = resolveDirectoryDocId(parentSegs).unwrapOrReturn { return it }

        val existing = backend.listChildren(parentDocId).firstOrNull { it.name == fileName }
        if (existing != null) {
            if (exclusive) {
                return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "file already exists")
            }
            if (existing.isDirectory) {
                return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "target is a directory")
            }
            when (val tr = backend.truncate(existing.docId, 0L)) {
                is VfsOpResult.Err -> return tr
                is VfsOpResult.Ok ->
                    return VfsOpResult.Ok(
                        toVfsEntry(existing.copy(size = 0L), segments.joinToString("/")),
                    )
            }
        }

        val mime = guessMime(fileName)
        val created =
            backend.createDocument(parentDocId, mime, fileName)
                ?: return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF createDocument failed")
        return VfsOpResult.Ok(toVfsEntry(created, segments.joinToString("/")))
    }

    override fun truncate(
        path: String,
        size: Long,
    ): VfsOpResult<Unit> {
        if (size < 0L) {
            return VfsOpResult.Err(VfsErrorCode.OUT_OF_RANGE, "negative truncate size")
        }
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "file not found")
        if (node.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot truncate directory")
        }
        return backend.truncate(node.docId, size)
    }

    override fun rename(
        fromPath: String,
        toPath: String,
        replaceExisting: Boolean,
    ): VfsOpResult<Unit> {
        val srcSegs = validateVirtualPath(fromPath).unwrapOrReturn { return it }
        val dstSegs = validateVirtualPath(toPath).unwrapOrReturn { return it }
        if (srcSegs.isEmpty() || dstSegs.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot rename root")
        }
        val srcNode = resolveNode(srcSegs) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "source missing")
        val dstParentSegs = dstSegs.dropLast(1)
        val dstName = dstSegs.last()
        val dstParentDocId = resolveDirectoryDocId(dstParentSegs).unwrapOrReturn { return it }

        val existingDst = backend.listChildren(dstParentDocId).firstOrNull { it.name == dstName }
        if (existingDst != null && existingDst.docId != srcNode.docId) {
            if (!replaceExisting) {
                return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "destination exists")
            }
            if (!backend.deleteDocument(existingDst.docId)) {
                return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "failed to replace destination")
            }
        }

        if (srcSegs.dropLast(1) == dstParentSegs) {
            return if (backend.renameDocument(srcNode.docId, dstName) != null) {
                VfsOpResult.Ok(Unit)
            } else {
                VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF rename failed")
            }
        }

        if (srcNode.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cross-folder directory move unsupported in SAF")
        }

        // Cross-directory file move inside SAF tree: copy chunks then delete source.
        val created =
            backend.createDocument(dstParentDocId, srcNode.mimeType.ifBlank { guessMime(dstName) }, dstName)
                ?: return VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF target create failed")
        var offset = 0L
        while (true) {
            val chunk =
                when (val r = backend.readRange(srcNode.docId, offset, 262_144)) {
                    is VfsOpResult.Ok -> r.value
                    is VfsOpResult.Err -> return r
                }
            if (chunk.data.isNotEmpty()) {
                when (val w = backend.writeRange(created.docId, offset, chunk.data, chunk.eof)) {
                    is VfsOpResult.Ok -> offset += w.value.bytesWritten
                    is VfsOpResult.Err -> return w
                }
            }
            if (chunk.eof || chunk.data.isEmpty()) break
        }
        backend.deleteDocument(srcNode.docId)
        return VfsOpResult.Ok(Unit)
    }

    override fun unlink(path: String): VfsOpResult<Unit> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot delete root")
        }
        val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "entry not found")
        if (node.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "path is a directory")
        }
        return if (backend.deleteDocument(node.docId)) {
            VfsOpResult.Ok(Unit)
        } else {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF delete failed")
        }
    }

    override fun mkdir(path: String): VfsOpResult<Unit> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "root exists")
        }
        val parentDocId = resolveDirectoryDocId(segments.dropLast(1)).unwrapOrReturn { return it }
        val dirName = segments.last()
        if (backend.listChildren(parentDocId).any { it.name == dirName }) {
            return VfsOpResult.Err(VfsErrorCode.ALREADY_EXISTS, "directory already exists")
        }
        val created = backend.createDocument(parentDocId, DocumentsContract.Document.MIME_TYPE_DIR, dirName)
        return if (created != null) {
            VfsOpResult.Ok(Unit)
        } else {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF mkdir failed")
        }
    }

    override fun rmdir(path: String): VfsOpResult<Unit> {
        val segments = validateVirtualPath(path).unwrapOrReturn { return it }
        if (segments.isEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.PERMISSION_DENIED, "cannot remove root")
        }
        val node = resolveNode(segments) ?: return VfsOpResult.Err(VfsErrorCode.NOT_FOUND, "directory not found")
        if (!node.isDirectory) {
            return VfsOpResult.Err(VfsErrorCode.NOT_A_DIRECTORY, "not a directory")
        }
        if (backend.listChildren(node.docId).isNotEmpty()) {
            return VfsOpResult.Err(VfsErrorCode.DIRECTORY_NOT_EMPTY, "directory not empty")
        }
        return if (backend.deleteDocument(node.docId)) {
            VfsOpResult.Ok(Unit)
        } else {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, "SAF rmdir failed")
        }
    }

    override fun listRecentMedia(limit: Int): VfsOpResult<List<VfsFileEntry>> {
        val cap = if (limit <= 0) 24 else limit
        val media = ArrayList<VfsFileEntry>()
        val candidateDirs = listOf("", "DCIM/Camera", "Pictures/Screenshots", "Pictures", "DCIM")
        for (dir in candidateDirs) {
            val listing = readDir(dir, 256)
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
        val dedup = media.distinctBy { it.path }
        val sorted = dedup.sortedWith(compareByDescending<VfsFileEntry> { it.modifiedUnixNs }.thenBy { it.path })
        return VfsOpResult.Ok(sorted.take(cap))
    }

    override fun getThumbnail(path: String): VfsOpResult<VfsThumbnail> {
        val entry =
            when (val st = stat(path)) {
                is VfsOpResult.Ok -> st.value
                is VfsOpResult.Err -> return st
            }
        if (entry.kind != VfsFileKind.REGULAR) {
            return VfsOpResult.Err(VfsErrorCode.IS_A_DIRECTORY, "cannot thumbnail directory")
        }
        return when (val chunk = readRange(path, 0L, CompanionFileServer.MAX_THUMBNAIL_BYTES)) {
            is VfsOpResult.Ok -> VfsOpResult.Ok(VfsThumbnail(chunk.value.data, entry.mimeType))
            is VfsOpResult.Err -> chunk
        }
    }

    override fun statFs(): VfsOpResult<VfsStatFs> = VfsOpResult.Ok(backend.statFs(volumeLabel))

    private fun resolveDirectoryDocId(segments: List<String>): Result<String> {
        if (segments.isEmpty()) return Result.success(backend.rootDocId)
        val node =
            resolveNode(segments)
                ?: return Result.failure(SandboxResultErr(VfsErrorCode.NOT_FOUND, "parent directory missing"))
        if (!node.isDirectory) {
            return Result.failure(SandboxResultErr(VfsErrorCode.NOT_A_DIRECTORY, "parent is not a directory"))
        }
        return Result.success(node.docId)
    }

    private fun resolveNode(segments: List<String>): SafDocNode? {
        var currentDocId = backend.rootDocId
        var currentNode: SafDocNode? = null
        for ((idx, seg) in segments.withIndex()) {
            val found = backend.listChildren(currentDocId).firstOrNull { it.name == seg } ?: return null
            if (idx < segments.lastIndex && !found.isDirectory) {
                return null
            }
            currentNode = found
            currentDocId = found.docId
        }
        return currentNode
    }

    private fun validateVirtualPath(rawPath: String): Result<List<String>> {
        val segs =
            PathSandbox.validateSegments(rawPath).getOrElse { err ->
                val code = (err as? SandboxException)?.code ?: VfsErrorCode.INVALID_PATH
                return Result.failure(SandboxResultErr(code, err.message ?: "invalid path"))
            }
        if (isBlockedPrivateSegments(segs)) {
            return Result.failure(
                SandboxResultErr(VfsErrorCode.PERMISSION_DENIED, "private Android directory blocked"),
            )
        }
        return Result.success(segs)
    }

    private fun isBlockedPrivateSegments(segments: List<String>): Boolean {
        if (segments.size < 2) return false
        val a = segments[0].lowercase()
        val b = segments[1].lowercase()
        return (a == "android" && (b == "data" || b == "obb")) || (a == "data" && b == "data")
    }

    private fun toVfsEntry(
        node: SafDocNode,
        relPath: String,
    ): VfsFileEntry {
        val modNs = node.lastModifiedMs.coerceAtLeast(0L) * 1_000_000L
        val effectiveMime =
            if (node.isDirectory) {
                ""
            } else {
                node.mimeType.takeIf { it.isNotBlank() && it != DocumentsContract.Document.MIME_TYPE_DIR }
                    ?: guessMime(node.name)
            }
        return VfsFileEntry(
            name = node.name,
            path = relPath,
            kind = if (node.isDirectory) VfsFileKind.DIRECTORY else VfsFileKind.REGULAR,
            size = if (node.isDirectory) 0L else node.size.coerceAtLeast(0L),
            modifiedUnixNs = modNs,
            createdUnixNs = modNs,
            mode = if (node.isDirectory) DIR_MODE else FILE_MODE,
            readOnly = !node.writable,
            mimeType = effectiveMime,
        )
    }

    private class SandboxResultErr(
        val vfsErr: VfsOpResult.Err,
    ) : Exception(vfsErr.message) {
        constructor(code: VfsErrorCode, msg: String) : this(VfsOpResult.Err(code, msg))
    }

    private inline fun <T> Result<T>.unwrapOrReturn(onErr: (VfsOpResult.Err) -> T): T =
        fold(
            onSuccess = { it },
            onFailure = { err ->
                val mapped =
                    (err as? SandboxResultErr)?.vfsErr
                        ?: VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "SAF error")
                onErr(mapped)
            },
        )

    companion object {
        private const val DIR_MODE: Int = 0b111_101_101
        private const val FILE_MODE: Int = 0b110_100_100

        internal fun guessMime(name: String): String {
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
 * Android `ContentResolver` implementation of [SafTreeBackend] using persisted tree URIs.
 */
class AndroidContentResolverSafBackend(
    private val context: Context,
    private val treeUri: Uri,
) : SafTreeBackend {
    override val rootDocId: String = DocumentsContract.getTreeDocumentId(treeUri)

    override fun listChildren(parentDocId: String): List<SafDocNode> {
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        val projection =
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED,
                DocumentsContract.Document.COLUMN_FLAGS,
            )
        val out = ArrayList<SafDocNode>()
        runCatching {
            context.contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                while (cursor.moveToNext()) {
                    val id = cursor.getString(0) ?: continue
                    val name = cursor.getString(1) ?: continue
                    val mime = cursor.getString(2).orEmpty()
                    val size = if (cursor.isNull(3)) 0L else cursor.getLong(3)
                    val lastMod = if (cursor.isNull(4)) 0L else cursor.getLong(4)
                    val flags = if (cursor.isNull(5)) 0 else cursor.getInt(5)
                    val isDir = mime == DocumentsContract.Document.MIME_TYPE_DIR
                    val writable =
                        if (isDir) {
                            (flags and DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE) != 0
                        } else {
                            (flags and DocumentsContract.Document.FLAG_SUPPORTS_WRITE) != 0
                        }
                    out.add(
                        SafDocNode(
                            docId = id,
                            name = name,
                            isDirectory = isDir,
                            size = size,
                            lastModifiedMs = lastMod,
                            mimeType = mime,
                            writable = writable,
                        ),
                    )
                }
            }
        }
        return out
    }

    override fun createDocument(
        parentDocId: String,
        mimeType: String,
        displayName: String,
    ): SafDocNode? {
        val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId)
        val newUri =
            runCatching {
                DocumentsContract.createDocument(context.contentResolver, parentUri, mimeType, displayName)
            }.getOrNull() ?: return null
        val newId = DocumentsContract.getDocumentId(newUri)
        val isDir = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
        return SafDocNode(
            docId = newId,
            name = displayName,
            isDirectory = isDir,
            size = 0L,
            lastModifiedMs = System.currentTimeMillis(),
            mimeType = mimeType,
            writable = true,
        )
    }

    override fun deleteDocument(docId: String): Boolean {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        return runCatching {
            DocumentsContract.deleteDocument(context.contentResolver, docUri)
        }.getOrDefault(false)
    }

    override fun renameDocument(
        docId: String,
        newDisplayName: String,
    ): String? {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        val renamedUri =
            runCatching {
                DocumentsContract.renameDocument(context.contentResolver, docUri, newDisplayName)
            }.getOrNull() ?: return null
        return DocumentsContract.getDocumentId(renamedUri)
    }

    override fun readRange(
        docId: String,
        offset: Long,
        length: Int,
    ): VfsOpResult<VfsReadChunk> {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        return try {
            context.contentResolver.openFileDescriptor(docUri, "r")?.use { pfd ->
                FileInputStream(pfd.fileDescriptor).channel.use { ch ->
                    val fileSize = ch.size().coerceAtLeast(0L)
                    if (offset >= fileSize || length == 0) {
                        return VfsOpResult.Ok(VfsReadChunk(ByteArray(0), offset >= fileSize))
                    }
                    val toRead = minOf(length.toLong(), fileSize - offset).toInt()
                    val buf = ByteBuffer.allocate(toRead)
                    var total = 0
                    while (total < toRead) {
                        val n = ch.read(buf, offset + total)
                        if (n <= 0) break
                        total += n
                    }
                    val arr = buf.array()
                    val slice = if (total == arr.size) arr else arr.copyOf(total)
                    VfsOpResult.Ok(VfsReadChunk(slice, offset + total >= fileSize))
                }
            } ?: VfsOpResult.Err(VfsErrorCode.IO_ERROR, "openFileDescriptor(r) returned null")
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "SAF read failed")
        }
    }

    override fun writeRange(
        docId: String,
        offset: Long,
        data: ByteArray,
        truncateAfter: Boolean,
    ): VfsOpResult<VfsWriteResult> {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        return try {
            val mode = if (offset == 0L && truncateAfter) "wt" else "rw"
            context.contentResolver.openFileDescriptor(docUri, mode)?.use { pfd ->
                FileOutputStream(pfd.fileDescriptor).channel.use { ch ->
                    val buf = ByteBuffer.wrap(data)
                    var written = 0
                    while (buf.hasRemaining()) {
                        val n = ch.write(buf, offset + written)
                        if (n <= 0) break
                        written += n
                    }
                    if (truncateAfter && mode == "rw") {
                        ch.truncate(offset + written)
                    }
                    val newSize = ch.size()
                    VfsOpResult.Ok(VfsWriteResult(written, newSize))
                }
            } ?: VfsOpResult.Err(VfsErrorCode.IO_ERROR, "openFileDescriptor($mode) returned null")
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "SAF write failed")
        }
    }

    override fun truncate(
        docId: String,
        size: Long,
    ): VfsOpResult<Unit> {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
        return try {
            val mode = if (size == 0L) "wt" else "rw"
            context.contentResolver.openFileDescriptor(docUri, mode)?.use { pfd ->
                if (size > 0L) {
                    FileOutputStream(pfd.fileDescriptor).channel.use { ch ->
                        ch.truncate(size)
                    }
                }
                VfsOpResult.Ok(Unit)
            } ?: VfsOpResult.Err(VfsErrorCode.IO_ERROR, "openFileDescriptor($mode) returned null")
        } catch (err: Exception) {
            VfsOpResult.Err(VfsErrorCode.IO_ERROR, err.message ?: "SAF truncate failed")
        }
    }

    override fun statFs(volumeLabel: String): VfsStatFs {
        val stat = runCatching { StatFs(Environment.getDataDirectory().path) }.getOrNull()
        val total = stat?.totalBytes ?: 128_000_000_000L
        val avail = stat?.availableBytes ?: 64_000_000_000L
        val free = stat?.freeBytes ?: avail
        return VfsStatFs(
            totalBytes = total,
            freeBytes = free,
            availableBytes = avail,
            volumeLabel = volumeLabel,
        )
    }
}

/**
 * Resolves the active storage backend: prefers Play-Store-safe SAF DocumentTree whenever selected,
 * with automatic fallback to `CompanionFileServer` on `full`-flavor installs with All-Files Access.
 */
object SafStorageRegistry {
    private const val VAULT_SAF_URI_KEY = "saf_tree_uri_v1"

    fun persistSelectedTreeUri(
        context: Context,
        vault: SecretVault,
        treeUri: Uri,
    ): Boolean {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        val persisted =
            runCatching {
                context.contentResolver.takePersistableUriPermission(treeUri, flags)
            }.isSuccess
        if (!persisted) return false
        vault.putBytes(VAULT_SAF_URI_KEY, treeUri.toString().toByteArray(StandardCharsets.UTF_8))
        return true
    }

    fun persistedTreeUri(
        context: Context,
        vault: SecretVault,
    ): Uri? {
        val raw = vault.getBytes(VAULT_SAF_URI_KEY) ?: return null
        val uriStr = String(raw, StandardCharsets.UTF_8).trim()
        if (uriStr.isEmpty()) return null
        val uri = runCatching { Uri.parse(uriStr) }.getOrNull() ?: return null
        val hasPerm =
            context.contentResolver.persistedUriPermissions.any { perm ->
                perm.uri == uri && perm.isReadPermission
            }
        return if (hasPerm) uri else null
    }

    fun clearPersistedTreeUri(
        context: Context,
        vault: SecretVault,
    ) {
        val existing = persistedTreeUri(context, vault)
        if (existing != null) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            runCatching {
                context.contentResolver.releasePersistableUriPermission(existing, flags)
            }
        }
        vault.delete(VAULT_SAF_URI_KEY)
    }

    fun buildSuggestedFolderUri(folderName: String = "DCIM"): Uri =
        DocumentsContract.buildDocumentUri(
            "com.android.externalstorage.documents",
            "primary:$folderName",
        )

    fun isAnyStorageConfigured(
        context: Context,
        vault: SecretVault,
    ): Boolean {
        if (BuildConfig.ALLOW_ALL_FILES_PERMISSION && StoragePermissionHelper.hasAllFilesAccess()) {
            return true
        }
        return persistedTreeUri(context, vault) != null
    }

    fun resolveBestVfsServer(
        context: Context,
        vault: SecretVault,
        volumeLabel: String,
    ): VfsStoragePort? {
        if (BuildConfig.ALLOW_ALL_FILES_PERMISSION && StoragePermissionHelper.hasAllFilesAccess()) {
            val root: File = Environment.getExternalStorageDirectory()
            return CompanionFileServer(
                rootDir = root,
                volumeLabel = volumeLabel,
                mediaNotifier = AndroidMediaStoreNotifier(context.applicationContext),
            )
        }
        val safUri = persistedTreeUri(context, vault)
        if (safUri != null) {
            return SafDocumentTreeVfsServer(
                backend = AndroidContentResolverSafBackend(context.applicationContext, safUri),
                volumeLabel = volumeLabel,
            )
        }
        return null
    }
}
