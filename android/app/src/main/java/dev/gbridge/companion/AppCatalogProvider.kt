package dev.gbridge.companion

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile

data class LaunchableAppInfo(
    val packageName: String,
    val label: String,
    val iconPng: ByteArray,
    val pinned: Boolean = false,
    val lastLaunchedUnixMs: Long = 0L,
    val supportsResizableDisplay: Boolean = true,
    val versionCode: Long = 1L,
    val apkExportable: Boolean = true,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LaunchableAppInfo) return false
        return packageName == other.packageName &&
            label == other.label &&
            iconPng.contentEquals(other.iconPng) &&
            pinned == other.pinned &&
            lastLaunchedUnixMs == other.lastLaunchedUnixMs &&
            supportsResizableDisplay == other.supportsResizableDisplay &&
            versionCode == other.versionCode &&
            apkExportable == other.apkExportable
    }

    override fun hashCode(): Int {
        var result = packageName.hashCode()
        result = 31 * result + label.hashCode()
        result = 31 * result + iconPng.contentHashCode()
        result = 31 * result + pinned.hashCode()
        result = 31 * result + lastLaunchedUnixMs.hashCode()
        result = 31 * result + supportsResizableDisplay.hashCode()
        result = 31 * result + versionCode.hashCode()
        result = 31 * result + apkExportable.hashCode()
        return result
    }
}

data class AppCatalogDiff(
    val upserted: List<LaunchableAppInfo>,
    val removedPackages: List<String>,
)

data class ApkSplitFileEntry(
    val splitName: String,
    val fileName: String,
    val byteSize: Long,
)

data class AppApkManifest(
    val packageName: String,
    val versionCode: Long,
    val exportable: Boolean,
    val isSystemApp: Boolean,
    val splits: List<ApkSplitFileEntry>,
)

data class ApkChunkReadResult(
    val bytes: ByteArray,
    val eof: Boolean,
)

/**
 * Pure-JVM testable source of public `.apk` splits (`ApplicationInfo.publicSourceDir` and
 * `splitPublicSourceDirs`) for zero-ADB wireless synchronization to the Windows 11 local Android
 * runtime (`Option 2`).
 */
interface ApkPackageSource {
    fun inspectPackage(packageName: String): AppApkManifest?

    fun readSplitRange(
        packageName: String,
        splitIndex: Int,
        offset: Long,
        length: Int,
    ): ApkChunkReadResult?

    companion object {
        const val MAX_APK_CHUNK_BYTES: Int = 262_144

        fun sanitizeSplitName(
            raw: String?,
            fallbackIndex: Int,
        ): String {
            val cleaned =
                raw
                    ?.trim()
                    ?.filter { it.isLetterOrDigit() || it == '_' || it == '.' || it == '-' }
                    ?.take(64)
                    .orEmpty()
            return cleaned.ifEmpty { "split_$fallbackIndex" }
        }

        fun readFileRangeBounded(
            file: File,
            offset: Long,
            length: Int,
        ): ApkChunkReadResult? {
            if (!file.isFile || !file.canRead() || offset < 0L) return null
            val clampedLen = length.coerceIn(1, MAX_APK_CHUNK_BYTES)
            val total = file.length()
            if (offset >= total) {
                return ApkChunkReadResult(ByteArray(0), true)
            }
            val toRead = minOf(clampedLen.toLong(), total - offset).toInt()
            val buf = ByteArray(toRead)
            return runCatching {
                RandomAccessFile(file, "r").use { raf ->
                    raf.seek(offset)
                    var readTotal = 0
                    while (readTotal < toRead) {
                        val n = raf.read(buf, readTotal, toRead - readTotal)
                        if (n <= 0) break
                        readTotal += n
                    }
                    val slice = if (readTotal == toRead) buf else buf.copyOf(readTotal)
                    ApkChunkReadResult(
                        bytes = slice,
                        eof = (offset + slice.size) >= total,
                    )
                }
            }.getOrNull()
        }
    }
}

/**
 * Queries Android `PackageManager` for public `.apk` files of installed user and updated Play
 * applications without requiring ADB or root.
 */
class AndroidApkPackageSource(
    private val context: Context,
) : ApkPackageSource {
    private data class ResolvedApkPackage(
        val manifest: AppApkManifest,
        val files: List<File>,
    )

    private fun resolve(packageName: String): ResolvedApkPackage? {
        val clean = packageName.trim()
        if (!AppCatalogEngine.isValidPackageName(clean) || clean == context.packageName) {
            return null
        }
        val pm = context.packageManager
        val pkgInfo =
            runCatching {
                pm.getPackageInfo(clean, PackageManager.PackageInfoFlags.of(0L))
            }.getOrNull() ?: return null
        val appInfo = pkgInfo.applicationInfo ?: return null
        val isPureSystem = isPureUnupdatedSystemApp(appInfo)
        val files = mutableListOf<File>()
        val entries = mutableListOf<ApkSplitFileEntry>()

        val baseFile =
            appInfo.publicSourceDir
                ?.let(::File)
                ?.takeIf { it.isFile && it.canRead() && it.length() > 0L }
        if (baseFile != null) {
            files.add(baseFile)
            entries.add(
                ApkSplitFileEntry(
                    splitName = "base",
                    fileName = "base.apk",
                    byteSize = baseFile.length(),
                ),
            )
        }

        val splitDirs = appInfo.splitPublicSourceDirs.orEmpty()
        val splitNames = appInfo.splitNames.orEmpty()
        splitDirs.forEachIndexed { idx, dir ->
            val f = File(dir)
            if (f.isFile && f.canRead() && f.length() > 0L) {
                val sName = ApkPackageSource.sanitizeSplitName(splitNames.getOrNull(idx), idx + 1)
                files.add(f)
                entries.add(
                    ApkSplitFileEntry(
                        splitName = sName,
                        fileName = "split_$sName.apk",
                        byteSize = f.length(),
                    ),
                )
            }
        }

        val exportable = !isPureSystem && baseFile != null
        return ResolvedApkPackage(
            manifest =
                AppApkManifest(
                    packageName = clean,
                    versionCode = pkgInfo.longVersionCode,
                    exportable = exportable,
                    isSystemApp = isPureSystem,
                    splits = if (exportable) entries else emptyList(),
                ),
            files = if (exportable) files else emptyList(),
        )
    }

    override fun inspectPackage(packageName: String): AppApkManifest? = resolve(packageName)?.manifest

    override fun readSplitRange(
        packageName: String,
        splitIndex: Int,
        offset: Long,
        length: Int,
    ): ApkChunkReadResult? {
        val resolved = resolve(packageName) ?: return null
        if (!resolved.manifest.exportable || splitIndex !in resolved.files.indices) {
            return null
        }
        return ApkPackageSource.readFileRangeBounded(resolved.files[splitIndex], offset, length)
    }

    companion object {
        fun isPureUnupdatedSystemApp(appInfo: ApplicationInfo): Boolean {
            val sys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val updated = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            return sys && !updated
        }
    }
}

/**
 * Pure-JVM testable launchable Android app catalog supporting instant search, favorites, and
 * incremental install/uninstall diffs (`FR-STREAM-001`).
 */
class AppCatalogEngine(
    private val excludedPackages: Set<String> = setOf("dev.gbridge.companion"),
) {
    private val lock = Any()
    private val apps = linkedMapOf<String, LaunchableAppInfo>()

    fun replaceAll(items: List<LaunchableAppInfo>): AppCatalogDiff =
        synchronized(lock) {
            val nextMap = linkedMapOf<String, LaunchableAppInfo>()
            for (item in items) {
                if (item.packageName in excludedPackages || !isValidPackageName(item.packageName)) {
                    continue
                }
                val prev = apps[item.packageName]
                nextMap[item.packageName] =
                    item.copy(
                        pinned = item.pinned || (prev?.pinned == true),
                        lastLaunchedUnixMs = maxOf(item.lastLaunchedUnixMs, prev?.lastLaunchedUnixMs ?: 0L),
                    )
            }
            val removed = apps.keys.filter { it !in nextMap }
            val upserted = nextMap.values.filter { apps[it.packageName] != it }
            apps.clear()
            apps.putAll(nextMap)
            AppCatalogDiff(upserted = upserted, removedPackages = removed)
        }

    fun setPinned(
        packageName: String,
        pinned: Boolean,
    ): Boolean =
        synchronized(lock) {
            val existing = apps[packageName] ?: return@synchronized false
            apps[packageName] = existing.copy(pinned = pinned)
            true
        }

    fun markLaunched(
        packageName: String,
        nowUnixMs: Long,
    ) {
        synchronized(lock) {
            val existing = apps[packageName] ?: return@synchronized
            apps[packageName] = existing.copy(lastLaunchedUnixMs = nowUnixMs)
        }
    }

    fun search(query: String): List<LaunchableAppInfo> {
        val needle = query.trim().lowercase()
        return synchronized(lock) {
            apps.values
                .filter {
                    needle.isEmpty() ||
                        it.label.lowercase().contains(needle) ||
                        it.packageName.lowercase().contains(needle)
                }.sortedWith(
                    compareByDescending<LaunchableAppInfo> { it.pinned }
                        .thenByDescending { it.lastLaunchedUnixMs }
                        .thenBy { it.label.lowercase() },
                )
        }
    }

    fun count(): Int = synchronized(lock) { apps.size }

    fun clearOnRevoke() {
        synchronized(lock) { apps.clear() }
    }

    companion object {
        fun isValidPackageName(pkg: String): Boolean {
            val trimmed = pkg.trim()
            return trimmed.isNotEmpty() &&
                trimmed.length <= 255 &&
                trimmed.contains('.') &&
                !trimmed.startsWith('.') &&
                !trimmed.endsWith('.') &&
                !trimmed.contains("..") &&
                trimmed.all { it.isLetterOrDigit() || it == '.' || it == '_' }
        }
    }
}

/**
 * Queries Android `PackageManager` for launchable apps and renders bounded PNG icons (`FR-STREAM-001`).
 */
class AndroidAppCatalogProvider(
    private val context: Context,
) {
    fun loadLaunchableApps(iconSizePx: Int = DEFAULT_ICON_SIZE_PX): List<LaunchableAppInfo> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved =
            pm.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
            )

        return resolved
            .mapNotNull { info ->
                val actInfo = info.activityInfo ?: return@mapNotNull null
                val pkg = actInfo.packageName ?: return@mapNotNull null
                if (!AppCatalogEngine.isValidPackageName(pkg) || pkg == context.packageName) {
                    return@mapNotNull null
                }
                val label = info.loadLabel(pm)?.toString()?.ifBlank { pkg } ?: pkg
                val iconBytes =
                    runCatching { encodeDrawablePng(info.loadIcon(pm), iconSizePx) }
                        .getOrDefault(ByteArray(0))
                val pkgInfo =
                    runCatching {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                    }.getOrNull()
                val appInfo = pkgInfo?.applicationInfo ?: actInfo.applicationInfo
                val exportable =
                    appInfo != null &&
                        !AndroidApkPackageSource.isPureUnupdatedSystemApp(appInfo) &&
                        appInfo.publicSourceDir?.let { File(it).canRead() } == true
                LaunchableAppInfo(
                    packageName = pkg,
                    label = label,
                    iconPng = iconBytes,
                    supportsResizableDisplay = true,
                    versionCode = pkgInfo?.longVersionCode ?: 1L,
                    apkExportable = exportable,
                )
            }.distinctBy { it.packageName }
    }

    private fun encodeDrawablePng(
        drawable: Drawable,
        sizePx: Int,
    ): ByteArray {
        val clamped = sizePx.coerceIn(32, 128)
        val bitmap = Bitmap.createBitmap(clamped, clamped, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, clamped, clamped)
        drawable.draw(canvas)
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 90, out)
        bitmap.recycle()
        return out.toByteArray()
    }

    companion object {
        const val DEFAULT_ICON_SIZE_PX: Int = 64
    }
}
