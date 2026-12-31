package com.tkofficial.videodownloder.engine

import android.content.Context
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import com.tkofficial.videodownloder.models.AnalyzedMedia
import com.tkofficial.videodownloder.models.MediaCategory
import com.tkofficial.videodownloder.models.MediaFormatOption
import com.tkofficial.videodownloder.utilities.FormatUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.util.concurrent.TimeUnit

data class LocalDownloadProgress(
    val stage: String,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val speedBytesPerSec: Long,
    val etaSeconds: Long
)

data class LocalDownloadOutcome(
    val ok: Boolean,
    val filePath: String? = null,
    val bytesWritten: Long = 0L,
    val errorCode: String? = null,
    val errorMessage: String? = null
)

/**
 * Bridge between Kotlin and the embedded Chaquopy Python 3.11 + yt-dlp + certifi engine.
 * Also exposes shared CDN Referer/User-Agent helpers and redirect-safe Cookie injection.
 */
class HybridExtractionEngine(
    private val context: Context,
    private val okHttpClient: OkHttpClient,
    val cookieVault: CookieVault
) {
    private val startLock = Any()

    @Volatile
    private var maxDownloadedSeen: Long = 0L

    @Volatile
    private var maxTotalSeen: Long = 0L

    fun isPythonRuntimeAvailable(): Boolean = runCatching {
        ensurePythonStarted()
        true
    }.getOrDefault(false)

    private fun ensurePythonStarted(): Python {
        if (!Python.isStarted()) {
            synchronized(startLock) {
                if (!Python.isStarted()) {
                    Python.start(AndroidPlatform(context))
                }
            }
        }
        return Python.getInstance()
    }

    private fun unescapeUrl(raw: String): String =
        raw.replace("&amp;", "&").replace("\\/", "/").trim()

    suspend fun analyze(url: String): Result<AnalyzedMedia> = withContext(Dispatchers.IO) {
        if (!FormatUtils.isValidDownloadUrl(url, allowHttp = false)) {
            return@withContext Result.failure(IllegalArgumentException("INVALID_URL: Enter a valid https:// URL."))
        }
        runCatching {
            val py = ensurePythonStarted()
            val module = py.getModule("downloader")
            val jsonStr = cookieVault.withTempCookieFile { cookieFile ->
                module.callAttr("fetch_info", url, cookieFile?.absolutePath)?.toString().orEmpty()
            }
            if (jsonStr.isBlank()) {
                error("ENGINE_OUTDATED: Empty response from built-in engine.")
            }
            parseFetchInfoJson(url, jsonStr).getOrThrow()
        }
    }

    fun parseFetchInfoJson(sourceUrl: String, rawJson: String): Result<AnalyzedMedia> = runCatching {
        val obj = JSONObject(rawJson)
        if (!obj.optBoolean("ok", false)) {
            val code = obj.optString("errorCode", "FORMAT_UNAVAILABLE")
            val err = LogSanitizer.sanitize(obj.optString("error", "Unable to extract media"))
            error("$code: $err")
        }

        val title = FormatUtils.cleanDisplayTitle(obj.optString("title", "VD Player Media"))
        val platform = obj.optString("platform", FormatUtils.extractHost(sourceUrl))
        val thumb = obj.optString("thumbnailUrl").takeIf { it.isNotBlank() }?.let(::unescapeUrl)
        val durationMs = obj.optLong("durationMs", 0L).takeIf { it > 0L }
        val notes = obj.optString("analysisNotes").takeIf { it.isNotBlank() }

        val fmtArray = obj.optJSONArray("formats")
        val options = mutableListOf<MediaFormatOption>()
        if (fmtArray != null) {
            for (i in 0 until fmtArray.length()) {
                val f = fmtArray.optJSONObject(i) ?: continue
                val fid = f.optString("id").trim()
                if (fid.isBlank()) continue
                val label = f.optString("label", "Media")
                val quality = f.optString("quality", "HD")
                val mime = f.optString("mimeType", "video/mp4")
                val size = f.optLong("estimatedBytes", -1L)
                val requiresMerge = f.optBoolean("requiresMerge", false)
                val directUrl = f.optString("directUrl").takeIf { it.isNotBlank() }?.let(::unescapeUrl)

                val encodedUrl = encodeLocalFormatSpec(
                    sourceUrl = sourceUrl,
                    formatId = fid,
                    requiresMerge = requiresMerge,
                    directUrl = directUrl
                )
                options.add(
                    MediaFormatOption(
                        id = fid,
                        label = label,
                        downloadUrl = encodedUrl,
                        mimeType = mime,
                        quality = quality,
                        estimatedBytes = size,
                        supportsRange = false
                    )
                )
            }
        }
        if (options.isEmpty()) {
            error("FORMAT_UNAVAILABLE: No downloadable formats were found.")
        }

        val first = options.first()
        AnalyzedMedia(
            sourceUrl = sourceUrl,
            title = title,
            platform = platform,
            thumbnailUrl = thumb,
            durationMs = durationMs,
            totalBytes = first.estimatedBytes,
            mimeType = first.mimeType,
            mediaCategory = FormatUtils.classifyMimeType(first.mimeType, title),
            supportsRange = false,
            options = options,
            analysisNotes = notes
        )
    }

    /**
     * Downloads media via the built-in Chaquopy yt-dlp engine, remuxes split H.264/HEVC+AAC
     * tracks natively via Android [MediaMuxerProcessor], and cleans up temporary staging files.
     */
    suspend fun downloadLocalEngine(
        spec: LocalEngineFormatSpec,
        finalTargetFile: File,
        maxRateBytesPerSec: Long,
        cancelFlagFile: File,
        onProgress: (LocalDownloadProgress) -> Unit
    ): LocalDownloadOutcome = withContext(Dispatchers.IO) {
        maxDownloadedSeen = 0L
        maxTotalSeen = 0L
        val stagingDir = StoragePreflight.getStagingDir(context)
        if (!StoragePreflight.hasEnoughSpace(stagingDir, 0L)) {
            return@withContext LocalDownloadOutcome(
                ok = false,
                errorCode = "STORAGE_FULL",
                errorMessage = "Insufficient free storage space."
            )
        }

        // Direct image/binary URLs try multi-profile OkHttp first, then Python fallback
        if (spec.formatId.startsWith("img::") || spec.formatId.startsWith("direct_url::")) {
            val targetUrl = spec.directUrl ?: spec.formatId.substringAfter("::")
            val okHttpRes = downloadWithCdnProfiles(targetUrl, finalTargetFile)
            if (okHttpRes.ok) return@withContext okHttpRes
        }

        val bridge = object {
            @Suppress("unused")
            fun emit(jsonStr: String) {
                runCatching {
                    val o = JSONObject(jsonStr)
                    val dl = o.optLong("downloadedBytes", 0L)
                    val tot = o.optLong("totalBytes", 0L)
                    if (dl > maxDownloadedSeen) maxDownloadedSeen = dl
                    if (tot > maxTotalSeen) maxTotalSeen = tot
                    onProgress(
                        LocalDownloadProgress(
                            stage = o.optString("stage", "DOWNLOADING"),
                            downloadedBytes = maxDownloadedSeen,
                            totalBytes = maxTotalSeen,
                            speedBytesPerSec = o.optLong("speedBytesPerSec", 0L),
                            etaSeconds = o.optLong("etaSeconds", -1L)
                        )
                    )
                }
            }
        }

        runCatching {
            val py = ensurePythonStarted()
            val module = py.getModule("downloader")
            val pyBridge: PyObject = PyObject.fromJava(bridge)
            val resultJson = cookieVault.withTempCookieFile { cookieFile ->
                module.callAttr(
                    "download_media",
                    spec.sourceUrl,
                    stagingDir.absolutePath,
                    spec.formatId,
                    pyBridge,
                    cookieFile?.absolutePath,
                    maxRateBytesPerSec,
                    cancelFlagFile.absolutePath,
                    spec.requiresMerge,
                    null
                )?.toString().orEmpty()
            }
            val obj = JSONObject(resultJson)
            if (!obj.optBoolean("ok", false)) {
                return@withContext LocalDownloadOutcome(
                    ok = false,
                    errorCode = obj.optString("errorCode", "FORMAT_UNAVAILABLE"),
                    errorMessage = LogSanitizer.sanitize(obj.optString("error", "Download failed"))
                )
            }

            finalTargetFile.parentFile?.mkdirs()
            if (obj.optBoolean("needsMux", false)) {
                val vFile = File(obj.optString("videoPath"))
                val aFile = File(obj.optString("audioPath"))
                onProgress(
                    LocalDownloadProgress("MERGING", maxDownloadedSeen, maxTotalSeen, 0L, 0L)
                )
                val muxResult = MediaMuxerProcessor.muxVideoAndAudio(vFile, aFile, finalTargetFile)
                runCatching { vFile.delete() }
                runCatching { aFile.delete() }
                muxResult.fold(
                    onSuccess = {
                        LocalDownloadOutcome(
                            ok = true,
                            filePath = it.absolutePath,
                            bytesWritten = it.length()
                        )
                    },
                    onFailure = { err ->
                        LocalDownloadOutcome(
                            ok = false,
                            errorCode = "FORMAT_UNAVAILABLE",
                            errorMessage = LogSanitizer.sanitize(err.localizedMessage ?: "Mux failed")
                        )
                    }
                )
            } else {
                val outFile = File(obj.optString("filePath"))
                if (finalTargetFile.exists()) finalTargetFile.delete()
                if (!outFile.renameTo(finalTargetFile)) {
                    outFile.copyTo(finalTargetFile, overwrite = true)
                    outFile.delete()
                }
                LocalDownloadOutcome(
                    ok = true,
                    filePath = finalTargetFile.absolutePath,
                    bytesWritten = finalTargetFile.length()
                )
            }
        }.getOrElse { err ->
            LocalDownloadOutcome(
                ok = false,
                errorCode = "FORMAT_UNAVAILABLE",
                errorMessage = LogSanitizer.sanitize(err.localizedMessage ?: "Local engine error")
            )
        }
    }

    /** Multi-profile OkHttp CDN retry (BROWSER_WITH_REFERER -> DESKTOP_NO_REFERER -> CRAWLER_SOCIAL). */
    fun downloadWithCdnProfiles(rawUrl: String, destFile: File): LocalDownloadOutcome {
        val url = unescapeUrl(rawUrl)
        val referer = inferCdnReferer(url)
        val profiles = listOf(
            Triple(resolveCdnUserAgent(url), "image/*,*/*;q=0.8", referer),
            Triple(DESKTOP_UA, "*/*", null),
            Triple(CRAWLER_UA, "*/*", null)
        )
        val client = okHttpClient.newBuilder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(25, TimeUnit.SECONDS)
            .addNetworkInterceptor { chain ->
                val req = chain.request()
                val cookieHeader = cookieVault.buildCookieHeaderForUrl(req.url.toString())
                val updated = req.newBuilder().apply {
                    removeHeader("Cookie")
                    if (!cookieHeader.isNullOrBlank()) header("Cookie", cookieHeader)
                }.build()
                chain.proceed(updated)
            }
            .build()

        var lastError = "CDN request failed"
        for ((ua, accept, ref) in profiles) {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", ua)
                .header("Accept", accept)
                .header("Accept-Language", "en-US,en;q=0.9")
                .apply {
                    if (!ref.isNullOrBlank()) header("Referer", ref)
                }
                .build()
            runCatching {
                client.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val ctype = resp.header("Content-Type").orEmpty()
                        if (!ctype.contains("text/html", ignoreCase = true)) {
                            destFile.parentFile?.mkdirs()
                            resp.body?.byteStream()?.use { input ->
                                destFile.outputStream().use { output -> input.copyTo(output) }
                            }
                            if (destFile.exists() && destFile.length() > 0L) {
                                return LocalDownloadOutcome(
                                    ok = true,
                                    filePath = destFile.absolutePath,
                                    bytesWritten = destFile.length()
                                )
                            }
                        }
                    } else {
                        lastError = "HTTP ${resp.code}"
                        if (resp.code !in setOf(400, 403, 416)) return@runCatching
                    }
                }
            }.onFailure { lastError = it.localizedMessage ?: lastError }
        }
        return LocalDownloadOutcome(ok = false, errorCode = "FORMAT_UNAVAILABLE", errorMessage = lastError)
    }

    companion object {
        const val LOCAL_URI_PREFIX = "localengine://"
        const val DESKTOP_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        const val CRAWLER_UA = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"

        fun encodeLocalFormatSpec(
            sourceUrl: String,
            formatId: String,
            requiresMerge: Boolean,
            directUrl: String?
        ): String {
            val payload = JSONObject().apply {
                put("s", sourceUrl)
                put("f", formatId)
                put("m", requiresMerge)
                if (!directUrl.isNullOrBlank()) put("d", directUrl)
            }.toString()
            return LOCAL_URI_PREFIX + payload
        }

        fun decodeLocalFormatSpec(resolvedUrl: String): LocalEngineFormatSpec? {
            if (!resolvedUrl.startsWith(LOCAL_URI_PREFIX)) return null
            return runCatching {
                val obj = JSONObject(resolvedUrl.removePrefix(LOCAL_URI_PREFIX))
                LocalEngineFormatSpec(
                    sourceUrl = obj.getString("s"),
                    formatId = obj.getString("f"),
                    requiresMerge = obj.optBoolean("m", false),
                    directUrl = obj.optString("d").takeIf { it.isNotBlank() }
                )
            }.getOrNull()
        }

        fun inferCdnReferer(url: String): String? {
            val host = runCatching { URI(url).host?.lowercase().orEmpty() }.getOrDefault("")
            return when {
                host.contains("fbcdn.net") || host.contains("fbsbx.com") || host.contains("facebook.com") ->
                    "https://www.facebook.com/"
                host.contains("cdninstagram.com") || host.contains("instagram.com") ->
                    "https://www.instagram.com/"
                host.contains("tiktokcdn") || host.contains("tiktok.com") || host.contains("byteoversea") ->
                    "https://www.tiktok.com/"
                host.contains("ytimg.com") || host.contains("youtube.com") || host.contains("googlevideo.com") ->
                    "https://www.youtube.com/"
                else -> null
            }
        }

        fun resolveCdnUserAgent(url: String): String {
            val host = runCatching { URI(url).host?.lowercase().orEmpty() }.getOrDefault("")
            return if (host.contains("fbsbx.com")) CRAWLER_UA else DESKTOP_UA
        }
    }
}

data class LocalEngineFormatSpec(
    val sourceUrl: String,
    val formatId: String,
    val requiresMerge: Boolean,
    val directUrl: String?
)
