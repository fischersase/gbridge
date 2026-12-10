package dev.gbridge.companion

import java.io.File
import java.nio.file.Files

/**
 * Strict path canonicalization and root-containment sandbox (`FR-VFS-006`, `NFR-SEC-004`).
 *
 * Mirrors `core/crates/gbridge-vfs/src/sandbox.rs`: rejects `..` traversal, NUL/control characters,
 * UNC/drive prefixes, symlink escapes outside [canonicalRoot], and Android private app storage
 * subtrees (`Android/data`, `Android/obb`, `data/data`).
 */
class PathSandbox(
    rootDir: File,
) {
    val canonicalRoot: File = rootDir.canonicalFile
    private val rootPrefix: String = canonicalRoot.path.trimEnd(File.separatorChar) + File.separator

    init {
        require(canonicalRoot.exists() && canonicalRoot.isDirectory) {
            "sandbox root must be an existing directory"
        }
    }

    fun resolveExisting(rawPath: String): Result<File> {
        val segments = validateSegments(rawPath).getOrElse { return Result.failure(it) }
        val candidate = joinSegments(segments)
        if (!candidate.exists()) {
            return Result.failure(SandboxException(VfsErrorCode.NOT_FOUND, "entry not found"))
        }
        val canonical =
            try {
                candidate.canonicalFile
            } catch (err: Exception) {
                return Result.failure(
                    SandboxException(VfsErrorCode.PERMISSION_DENIED, err.message ?: "canonicalize failed"),
                )
            }
        assertContainedAndAllowed(canonical).onFailure { return Result.failure(it) }
        return Result.success(canonical)
    }

    fun resolveTarget(rawPath: String): Result<File> {
        val segments = validateSegments(rawPath).getOrElse { return Result.failure(it) }
        if (segments.isEmpty()) {
            return Result.failure(SandboxException(VfsErrorCode.PERMISSION_DENIED, "cannot target root"))
        }
        val parentSegments = segments.dropLast(1)
        val fileName = segments.last()

        val parentCandidate = joinSegments(parentSegments)
        if (!parentCandidate.exists()) {
            return Result.failure(SandboxException(VfsErrorCode.NOT_FOUND, "parent directory missing"))
        }
        val canonicalParent =
            try {
                parentCandidate.canonicalFile
            } catch (err: Exception) {
                return Result.failure(
                    SandboxException(VfsErrorCode.PERMISSION_DENIED, err.message ?: "canonicalize failed"),
                )
            }
        assertContainedAndAllowed(canonicalParent).onFailure { return Result.failure(it) }
        if (!canonicalParent.isDirectory) {
            return Result.failure(SandboxException(VfsErrorCode.NOT_A_DIRECTORY, "parent not a directory"))
        }

        val target = File(canonicalParent, fileName)
        if (Files.isSymbolicLink(target.toPath())) {
            val resolved =
                try {
                    target.canonicalFile
                } catch (_: Exception) {
                    return Result.failure(
                        SandboxException(VfsErrorCode.PERMISSION_DENIED, "broken symlink escape blocked"),
                    )
                }
            assertContainedAndAllowed(resolved).onFailure { return Result.failure(it) }
        }
        return Result.success(target)
    }

    fun isContainedAndAllowed(file: File): Boolean =
        try {
            assertContainedAndAllowed(file.canonicalFile).isSuccess
        } catch (_: Exception) {
            false
        }

    fun relativeVirtualPath(canonicalFile: File): String {
        val full = canonicalFile.path
        if (full == canonicalRoot.path) {
            return ""
        }
        val rel = full.removePrefix(rootPrefix)
        return rel.replace(File.separatorChar, '/')
    }

    private fun joinSegments(segments: List<String>): File {
        var current = canonicalRoot
        for (segment in segments) {
            current = File(current, segment)
        }
        return current
    }

    private fun assertContainedAndAllowed(canonical: File): Result<Unit> {
        val path = canonical.path
        if (path != canonicalRoot.path && !path.startsWith(rootPrefix)) {
            return Result.failure(
                SandboxException(VfsErrorCode.PERMISSION_DENIED, "path escapes sandbox root"),
            )
        }
        val rel = relativeVirtualPath(canonical)
        val relSegments = rel.split('/').filter { it.isNotEmpty() }
        if (isBlockedPrivatePath(relSegments)) {
            return Result.failure(
                SandboxException(VfsErrorCode.PERMISSION_DENIED, "private Android directory blocked"),
            )
        }
        return Result.success(Unit)
    }

    companion object {
        private val BLOCKED_PRIVATE_PREFIXES: List<List<String>> =
            listOf(
                listOf("android", "data"),
                listOf("android", "obb"),
                listOf("data", "data"),
            )

        fun validateSegments(rawPath: String): Result<List<String>> {
            for (ch in rawPath) {
                val code = ch.code
                if (code < 0x20 || code == 0x7F) {
                    return Result.failure(
                        SandboxException(
                            VfsErrorCode.INVALID_PATH,
                            "control characters or NUL bytes are forbidden",
                        ),
                    )
                }
            }
            if (rawPath.startsWith("\\\\") || rawPath.startsWith("//")) {
                return Result.failure(
                    SandboxException(VfsErrorCode.INVALID_PATH, "UNC paths are forbidden"),
                )
            }

            val unified = rawPath.replace('\\', '/')
            val segments = mutableListOf<String>()
            for (segment in unified.split('/')) {
                if (segment.isEmpty() || segment == ".") {
                    continue
                }
                if (segment == ".." || segment.contains(':')) {
                    return Result.failure(
                        SandboxException(
                            VfsErrorCode.PERMISSION_DENIED,
                            "path traversal or drive prefix forbidden",
                        ),
                    )
                }
                segments.add(segment)
            }

            if (isBlockedPrivatePath(segments)) {
                return Result.failure(
                    SandboxException(
                        VfsErrorCode.PERMISSION_DENIED,
                        "access to Android private storage is blocked",
                    ),
                )
            }
            return Result.success(segments)
        }

        private fun isBlockedPrivatePath(segments: List<String>): Boolean {
            val lower = segments.map { it.lowercase() }
            return BLOCKED_PRIVATE_PREFIXES.any { prefix ->
                lower.size >= prefix.size && prefix.indices.all { idx -> lower[idx] == prefix[idx] }
            }
        }
    }
}

class SandboxException(
    val code: VfsErrorCode,
    override val message: String,
) : Exception(message)
