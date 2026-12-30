package com.tkofficial.videodownloder.utilities

import android.content.Context
import android.net.Uri
import com.tkofficial.videodownloder.models.MediaCategory
import java.io.File
import java.io.FileInputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import kotlin.math.log10
import kotlin.math.pow

object FormatUtils {

    fun formatBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        val digitGroups = (log10(bytes.toDouble()) / log10(1024.0)).toInt().coerceIn(0, units.lastIndex)
        return String.format(
            Locale.US,
            "%.2f %s",
            bytes / 1024.0.pow(digitGroups.toDouble()),
            units[digitGroups]
        )
    }

    fun formatSpeed(bytesPerSec: Long): String {
        if (bytesPerSec <= 0L) return "0 B/s"
        return "${formatBytes(bytesPerSec)}/s"
    }

    fun formatDuration(durationMs: Long): String {
        if (durationMs <= 0L) return "00:00"
        val totalSeconds = durationMs / 1000
        val hours = totalSeconds / 3600
        val minutes = (totalSeconds % 3600) / 60
        val seconds = totalSeconds % 60
        return if (hours > 0) {
            String.format(Locale.US, "%d:%02d:%02d", hours, minutes, seconds)
        } else {
            String.format(Locale.US, "%02d:%02d", minutes, seconds)
        }
    }

    fun formatEta(seconds: Long): String {
        if (seconds <= 0L) return "--:--"
        val h = seconds / 3600
        val m = (seconds % 3600) / 60
        val s = seconds % 60
        return if (h > 0) "${h}h ${m}m" else if (m > 0) "${m}m ${s}s" else "${s}s"
    }

    fun isValidDownloadUrl(url: String, allowHttp: Boolean = false): Boolean {
        val trimmed = url.trim()
        if (trimmed.isBlank()) return false
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase(Locale.US) ?: return false
            val validScheme = if (allowHttp) (scheme == "https" || scheme == "http") else (scheme == "https")
            validScheme && !uri.host.isNullOrBlank() && !trimmed.any { it.isWhitespace() }
        } catch (_: Exception) {
            false
        }
    }

    fun extractHost(url: String): String {
        return try {
            URI(url.trim()).host?.removePrefix("www.") ?: "Web"
        } catch (_: Exception) {
            "Web"
        }
    }

    /** Normalizes a URL for duplicate detection (strips fragments, trailing slashes, and common tracking params). */
    fun normalizeComparableUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isBlank()) return ""
        return try {
            val withoutFragment = trimmed.substringBefore('#')
            val uri = URI(withoutFragment)
            val scheme = uri.scheme?.lowercase(Locale.US) ?: return withoutFragment.trimEnd('/')
            val host = uri.host?.lowercase(Locale.US)?.removePrefix("www.") ?: return withoutFragment.trimEnd('/')
            val port = if (uri.port != -1 && uri.port != 80 && uri.port != 443) ":${uri.port}" else ""
            val path = (uri.rawPath ?: "").trimEnd('/')
            val trackingKeys = setOf("fbclid", "gclid", "igsh", "igshid", "_r", "_t", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "ref", "si")
            val filteredQuery = uri.rawQuery
                ?.split('&')
                ?.filter { pair ->
                    val k = pair.substringBefore('=').lowercase(Locale.US)
                    k.isNotBlank() && k !in trackingKeys
                }
                ?.sorted()
                ?.joinToString("&")
                .orEmpty()
            val queryPart = if (filteredQuery.isNotBlank()) "?$filteredQuery" else ""
            "$scheme://$host$port$path$queryPart"
        } catch (_: Exception) {
            trimmed.substringBefore('#').trimEnd('/').lowercase(Locale.US)
        }
    }

    fun sanitizeFileName(rawName: String, fallbackExt: String = "bin"): String {
        val raw = rawName.trim()
        val lastDotRaw = raw.lastIndexOf('.')
        val rawExt = if (lastDotRaw > 0 && lastDotRaw < raw.length - 1 && (raw.length - lastDotRaw - 1) <= 6) {
            raw.substring(lastDotRaw + 1).lowercase(Locale.US).replace(Regex("[^a-z0-9]"), "")
        } else ""
        val ext = rawExt.ifBlank { fallbackExt.lowercase(Locale.US).replace(Regex("[^a-z0-9]"), "").ifBlank { "bin" } }
        val baseRaw = if (rawExt.isNotBlank()) raw.substring(0, lastDotRaw) else raw

        val cleanedBase = baseRaw
            .replace("..", "_")
            .replace(Regex("""[\\/:*?"<>|\u0000-\u001F\u007F]"""), " ")
            .replace(Regex("""[^\p{L}\p{M}\p{N}._\-() ]"""), " ")
            .replace(Regex("""\s+"""), " ")
            .replace(Regex("""_{2,}"""), "_")
            .trim(' ', '.', '_', '-')

        val limitedBase = if (cleanedBase.length > 80) {
            cleanedBase.take(80).trimEnd(' ', '.', '_', '-')
        } else cleanedBase

        val finalBase = if (limitedBase.isBlank()) "download_${System.currentTimeMillis()}" else limitedBase
        return "$finalBase.$ext"
    }

    /** Produces a clean human-readable display title without path separators or control chars. */
    fun cleanDisplayTitle(rawTitle: String, fallback: String = "Media"): String {
        val cleaned = rawTitle
            .replace(Regex("""[\u0000-\u001F\u007F]+"""), " ")
            .replace(Regex("""\s+"""), " ")
            .trim()
        return if (cleaned.isBlank()) fallback else cleaned.take(120)
    }

    fun classifyMimeType(mimeType: String?, fileName: String? = null): MediaCategory {
        val mime = mimeType?.lowercase(Locale.US).orEmpty()
        val ext = fileName?.substringAfterLast('.', "")?.lowercase(Locale.US).orEmpty()
        return when {
            mime.startsWith("video/") || ext in setOf("mp4", "mkv", "webm", "avi", "mov", "m4v", "3gp") -> MediaCategory.VIDEO
            mime.startsWith("audio/") || ext in setOf("mp3", "m4a", "aac", "ogg", "flac", "wav", "opus") -> MediaCategory.AUDIO
            mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp", "gif", "bmp", "heic") -> MediaCategory.IMAGE
            mime.contains("zip") || mime.contains("rar") || ext in setOf("zip", "tar", "gz", "7z") -> MediaCategory.ARCHIVE
            mime.startsWith("application/pdf") || mime.startsWith("text/") || ext in setOf("pdf", "txt", "doc", "docx", "json", "srt", "vtt", "lrc") -> MediaCategory.DOCUMENT
            else -> MediaCategory.OTHER
        }
    }

    fun extensionFromMime(mimeType: String?): String {
        val mime = mimeType?.lowercase(Locale.US)?.substringBefore(';')?.trim().orEmpty()
        return when (mime) {
            "video/mp4" -> "mp4"
            "video/webm" -> "webm"
            "video/x-matroska" -> "mkv"
            "audio/mpeg" -> "mp3"
            "audio/mp4", "audio/aac" -> "m4a"
            "audio/ogg" -> "ogg"
            "audio/flac" -> "flac"
            "audio/wav", "audio/x-wav" -> "wav"
            "image/jpeg" -> "jpg"
            "image/png" -> "png"
            "image/webp" -> "webp"
            "image/gif" -> "gif"
            "application/pdf" -> "pdf"
            "application/zip" -> "zip"
            else -> "bin"
        }
    }

    fun computeFileHash(file: File, algorithm: String = "SHA-256"): String {
        if (!file.exists() || !file.isFile) return ""
        val digest = MessageDigest.getInstance(algorithm)
        FileInputStream(file).use { fis ->
            val buffer = ByteArray(16 * 1024)
            var read: Int
            while (fis.read(buffer).also { read = it } != -1) {
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun computeBytesSha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun resolveUniqueFile(directory: File, desiredName: String): File {
        if (!directory.exists()) directory.mkdirs()
        var candidate = File(directory, desiredName)
        if (!candidate.exists()) return candidate
        val dotIdx = desiredName.lastIndexOf('.')
        val base = if (dotIdx > 0) desiredName.substring(0, dotIdx) else desiredName
        val ext = if (dotIdx > 0) desiredName.substring(dotIdx) else ""
        var counter = 1
        while (candidate.exists()) {
            candidate = File(directory, "$base ($counter)$ext")
            counter++
        }
        return candidate
    }

    fun getAppMediaRoot(context: Context): File {
        val base = context.getExternalFilesDir(null) ?: context.filesDir
        val root = File(base, "VDPlayer")
        if (!root.exists()) root.mkdirs()
        return root
    }

    fun getAppSubDir(context: Context, category: MediaCategory): File {
        val sub = when (category) {
            MediaCategory.VIDEO -> "Videos"
            MediaCategory.AUDIO -> "Audio"
            MediaCategory.IMAGE -> "Images"
            MediaCategory.DOCUMENT -> "Documents"
            MediaCategory.ARCHIVE -> "Archives"
            MediaCategory.OTHER -> "Files"
        }
        val dir = File(getAppMediaRoot(context), sub)
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    fun getVaultDir(context: Context): File {
        val dir = File(context.filesDir, "vault")
        if (!dir.exists()) dir.mkdirs()
        val nomedia = File(dir, ".nomedia")
        if (!nomedia.exists()) nomedia.createNewFile()
        return dir
    }

    fun getFileNameFromUri(context: Context, uri: Uri): String {
        if (uri.scheme == "file") return File(uri.path ?: "").name
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val nameIndex = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (nameIndex >= 0 && cursor.moveToFirst()) {
                return cursor.getString(nameIndex) ?: "media_${System.currentTimeMillis()}"
            }
        }
        return uri.lastPathSegment ?: "media_${System.currentTimeMillis()}"
    }
}
