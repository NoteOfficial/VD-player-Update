package com.tkofficial.videodownloder

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.tkofficial.videodownloder.data.PreferencesRepository
import com.tkofficial.videodownloder.engine.HybridExtractionEngine
import com.tkofficial.videodownloder.engine.LogSanitizer
import com.tkofficial.videodownloder.engine.StoragePreflight
import com.tkofficial.videodownloder.engine.isTrustedHttpsLoginUrl
import com.tkofficial.videodownloder.models.DownloaderEngineMode
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class LocalEngineCoreTest {

    @Test
    fun `LogSanitizer redacts bearer tokens, cookies, JSON secrets, Netscape rows, and query params`() {
        val raw = """
            Authorization: Bearer secret_jwt_token_123
            Cookie: sessionid=ig_secret; c_user=999
            {"name":"xs","value":"super_secret_xs"}
            https://cdn.example.com/v.mp4?token=tok123&sig=sig456&oh=hash1
            .facebook.com	TRUE	/	TRUE	2000000000	xs	raw_netscape_secret
        """.trimIndent()

        val safe = LogSanitizer.sanitize(raw)
        assertFalse(safe.contains("secret_jwt_token_123"))
        assertFalse(safe.contains("ig_secret"))
        assertFalse(safe.contains("super_secret_xs"))
        assertFalse(safe.contains("tok123"))
        assertFalse(safe.contains("sig456"))
        assertFalse(safe.contains("hash1"))
        assertFalse(safe.contains("raw_netscape_secret"))
        assertTrue(safe.contains("***"))
    }

    @Test
    fun `local format spec round-trips cleanly without Room schema changes`() {
        val encoded = HybridExtractionEngine.encodeLocalFormatSpec(
            sourceUrl = "https://www.youtube.com/watch?v=abc123",
            formatId = "137+140",
            requiresMerge = true,
            directUrl = "https://cdn.example.com/direct.mp4"
        )
        assertTrue(encoded.startsWith(HybridExtractionEngine.LOCAL_URI_PREFIX))
        val decoded = HybridExtractionEngine.decodeLocalFormatSpec(encoded)
        assertNotNull(decoded)
        assertEquals("https://www.youtube.com/watch?v=abc123", decoded!!.sourceUrl)
        assertEquals("137+140", decoded.formatId)
        assertTrue(decoded.requiresMerge)
        assertEquals("https://cdn.example.com/direct.mp4", decoded.directUrl)
        assertNull(HybridExtractionEngine.decodeLocalFormatSpec("https://example.com/file.mp4"))
    }

    @Test
    fun `CDN helpers pick appropriate Referer and User-Agent per host`() {
        assertEquals("https://www.facebook.com/", HybridExtractionEngine.inferCdnReferer("https://video.fbcdn.net/v/test.mp4"))
        assertEquals("https://www.instagram.com/", HybridExtractionEngine.inferCdnReferer("https://scontent.cdninstagram.com/a.jpg"))
        assertEquals("https://www.tiktok.com/", HybridExtractionEngine.inferCdnReferer("https://v16.tiktokcdn.com/clip.mp4"))
        assertEquals("https://www.youtube.com/", HybridExtractionEngine.inferCdnReferer("https://i.ytimg.com/vi/x/hqdefault.jpg"))
        assertNull(HybridExtractionEngine.inferCdnReferer("https://example.org/file.mp4"))

        assertEquals(HybridExtractionEngine.CRAWLER_UA, HybridExtractionEngine.resolveCdnUserAgent("https://lookaside.fbsbx.com/x.jpg"))
        assertEquals(HybridExtractionEngine.DESKTOP_UA, HybridExtractionEngine.resolveCdnUserAgent("https://i.ytimg.com/vi/x/hqdefault.jpg"))
    }

    @Test
    fun `trusted HTTPS login URL validator rejects http and untrusted hosts`() {
        assertTrue(isTrustedHttpsLoginUrl("https://m.facebook.com/login/"))
        assertTrue(isTrustedHttpsLoginUrl("https://www.instagram.com/accounts/login/"))
        assertTrue(isTrustedHttpsLoginUrl("https://accounts.google.com/ServiceLogin?service=youtube"))
        assertFalse(isTrustedHttpsLoginUrl("http://m.facebook.com/login/"))
        assertFalse(isTrustedHttpsLoginUrl("https://facebook.com.evil.example/login"))
        assertFalse(isTrustedHttpsLoginUrl("file:///etc/passwd"))
    }

    @Test
    fun `StoragePreflight enforces 1_5x headroom with 20MB minimum floor`() {
        val mb = 1024L * 1024L
        assertEquals(20L * mb, StoragePreflight.requiredBytesWithHeadroom(0L))
        assertEquals(20L * mb, StoragePreflight.requiredBytesWithHeadroom(10L * mb))
        assertEquals(150L * mb, StoragePreflight.requiredBytesWithHeadroom(100L * mb))
    }

    @Test
    fun `downloaderEngineMode defaults to API_LINK and persists LOCAL_ENGINE cleanly`() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repo = PreferencesRepository(context)
        assertEquals(DownloaderEngineMode.API_LINK, repo.settingsFlow.first().downloaderEngineMode)

        repo.updateSettings { it.copy(downloaderEngineMode = DownloaderEngineMode.LOCAL_ENGINE) }
        val reloaded = PreferencesRepository(context).settingsFlow.first()
        assertEquals(DownloaderEngineMode.LOCAL_ENGINE, reloaded.downloaderEngineMode)
    }
}
