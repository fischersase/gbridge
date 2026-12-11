package dev.gbridge.companion

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

data class AndroidUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val notes: String,
    val releaseUrl: String,
    val downloadUrl: String,
    val sumsUrl: String,
    val sizeBytes: Long,
)

/**
 * GitHub Releases auto-update checker & SHA-256 verified APK installer for direct (`full`)
 * installs, matching Aura's update security & UX model (`fischersase/gbridge`).
 */
object AppUpdateManager {
    private const val API_LATEST = "https://api.github.com/repos/fischersase/gbridge/releases/latest"
    private const val VAULT_SKIPPED_KEY = "skipped_update_version_v1"
    private const val APK_ASSET_NAME = "gbridge-companion.apk"
    private val ALLOWED_HOSTS =
        setOf(
            "github.com",
            "api.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        )

    fun isDirectUpdateSupported(): Boolean = BuildConfig.DISTRIBUTION_CHANNEL == "github_direct"

    fun compareVersions(
        a: String,
        b: String,
    ): Int {
        fun parse(v: String): List<Int> =
            v
                .trim()
                .removePrefix("v")
                .removePrefix("V")
                .substringBefore('-')
                .split('.')
                .map { it.toIntOrNull() ?: 0 }

        val pa = parse(a)
        val pb = parse(b)
        val len = maxOf(pa.size, pb.size, 3)
        for (i in 0 until len) {
            val x = pa.getOrElse(i) { 0 }
            val y = pb.getOrElse(i) { 0 }
            if (x > y) return 1
            if (x < y) return -1
        }
        return 0
    }

    fun isAllowedUrl(rawUrl: String): Boolean {
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase() ?: return false
        return scheme == "https" && ALLOWED_HOSTS.contains(host)
    }

    fun parseExpectedSha256(
        sumsText: String,
        filename: String,
    ): String? {
        for (line in sumsText.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val parts = trimmed.split(Regex("\\s+"), limit = 2)
            if (parts.size < 2) continue
            val hash = parts[0].lowercase()
            if (hash.length != 64 || !hash.all { it in '0'..'9' || it in 'a'..'f' }) continue
            val name = parts[1].trim().removePrefix("*").substringAfterLast('/').substringAfterLast('\\')
            if (name == filename) return hash
        }
        return null
    }

    fun saveSkippedVersion(
        vault: SecretVault,
        version: String,
    ) {
        val clean = version.trim().removePrefix("v").removePrefix("V")
        vault.putBytes(VAULT_SKIPPED_KEY, clean.toByteArray(StandardCharsets.UTF_8))
    }

    private fun loadSkippedVersion(vault: SecretVault): String {
        val raw = vault.getBytes(VAULT_SKIPPED_KEY) ?: return ""
        return String(raw, StandardCharsets.UTF_8).trim()
    }

    suspend fun checkForUpdate(
        vault: SecretVault,
        ignoreSkipped: Boolean = false,
    ): AndroidUpdateInfo? =
        withContext(Dispatchers.IO) {
            if (!isDirectUpdateSupported()) return@withContext null
            val current = BuildConfig.VERSION_NAME
            val conn = (URL(API_LATEST).openConnection() as HttpURLConnection)
            conn.requestMethod = "GET"
            conn.connectTimeout = 10_000
            conn.readTimeout = 12_000
            conn.setRequestProperty("Accept", "application/vnd.github+json")
            conn.setRequestProperty("User-Agent", "gbridge-android/$current")
            val code = conn.responseCode
            if (code !in 200..299) return@withContext null
            val body = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
            val json = JSONObject(body)
            val tag = json.optString("tag_name", "").trim()
            val latest = tag.removePrefix("v").removePrefix("V")
            if (latest.isEmpty() || compareVersions(latest, current) <= 0) return@withContext null
            val skipped = loadSkippedVersion(vault)
            if (!ignoreSkipped && skipped.isNotEmpty() && compareVersions(latest, skipped) == 0) {
                return@withContext null
            }

            val assets = json.optJSONArray("assets")
            var downloadUrl = ""
            var sumsUrl = ""
            var sizeBytes = 0L
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val name = a.optString("name", "")
                    val url = a.optString("browser_download_url", "")
                    if (name == APK_ASSET_NAME && isAllowedUrl(url)) {
                        downloadUrl = url
                        sizeBytes = a.optLong("size", 0L)
                    } else if (name == "SHA256SUMS" && isAllowedUrl(url)) {
                        sumsUrl = url
                    }
                }
            }
            if (downloadUrl.isEmpty()) return@withContext null
            val htmlUrl =
                json
                    .optString("html_url", "https://github.com/fischersase/gbridge/releases/latest")
                    .takeIf { isAllowedUrl(it) }
                    ?: "https://github.com/fischersase/gbridge/releases/latest"

            AndroidUpdateInfo(
                currentVersion = current,
                latestVersion = latest,
                notes = json.optString("body", "").trim(),
                releaseUrl = htmlUrl,
                downloadUrl = downloadUrl,
                sumsUrl = sumsUrl,
                sizeBytes = sizeBytes,
            )
        }

    suspend fun downloadVerifyAndLaunchInstaller(
        context: Context,
        info: AndroidUpdateInfo,
        onProgress: (percent: Int, stage: String) -> Unit,
    ): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                require(isAllowedUrl(info.downloadUrl)) { "Untrusted download URL." }
                val updateDir = File(context.cacheDir, "updates").apply { mkdirs() }
                val outFile = File(updateDir, APK_ASSET_NAME)

                onProgress(0, "Downloading…")
                val conn = (URL(info.downloadUrl).openConnection() as HttpURLConnection)
                conn.instanceFollowRedirects = true
                conn.connectTimeout = 15_000
                conn.readTimeout = 60_000
                conn.setRequestProperty("User-Agent", "gbridge-android/${info.currentVersion}")
                val code = conn.responseCode
                require(code in 200..299) { "Download failed (HTTP $code)." }
                require(isAllowedUrl(conn.url.toString())) { "Blocked untrusted redirect host." }

                val total = conn.contentLengthLong.takeIf { it > 0L } ?: info.sizeBytes
                val digest = MessageDigest.getInstance("SHA-256")
                var received = 0L
                conn.inputStream.use { input ->
                    FileOutputStream(outFile).use { output ->
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            output.write(buf, 0, n)
                            digest.update(buf, 0, n)
                            received += n
                            val pct = if (total > 0L) ((received * 100L) / total).toInt().coerceIn(0, 100) else 0
                            onProgress(pct, "Downloading… $pct%")
                        }
                    }
                }

                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (info.sumsUrl.isNotEmpty() && isAllowedUrl(info.sumsUrl)) {
                    onProgress(100, "Verifying SHA-256…")
                    val sConn = (URL(info.sumsUrl).openConnection() as HttpURLConnection)
                    sConn.instanceFollowRedirects = true
                    sConn.connectTimeout = 10_000
                    sConn.readTimeout = 12_000
                    if (sConn.responseCode in 200..299 && isAllowedUrl(sConn.url.toString())) {
                        val sumsText =
                            sConn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                        val expected = parseExpectedSha256(sumsText, APK_ASSET_NAME)
                        if (expected != null && expected != actualSha) {
                            outFile.delete()
                            error("SHA-256 checksum mismatch — APK discarded.")
                        }
                    }
                }

                val apkUri =
                    FileProvider.getUriForFile(
                        context,
                        "${context.packageName}.updateprovider",
                        outFile,
                    )
                val installIntent =
                    Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(apkUri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                context.startActivity(installIntent)
            }
        }
}
