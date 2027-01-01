package com.tkofficial.videodownloder

import com.tkofficial.videodownloder.core.DeviceModeHelper
import com.tkofficial.videodownloder.media.CompressionPreset
import com.tkofficial.videodownloder.media.VideoCompressorEngine
import com.tkofficial.videodownloder.models.DeviceUiMode
import com.tkofficial.videodownloder.ui.browser.BrowserAdBlocker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserAndCompressorTest {

    // ---------- Browser Ad Blocker ----------

    @Test
    fun adBlocker_blocksKnownAdsAnalyticsTrackersAndErrorSdks() {
        val shouldBeBlocked = listOf(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://googleads.g.doubleclick.net/pagead/id",
            "https://www.google-analytics.com/analytics.js",
            "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX",
            "https://static.hotjar.com/c/hotjar-1234.js",
            "https://browser.sentry-cdn.com/7.0.0/bundle.min.js",
            "https://api.mixpanel.com/track/",
            "https://analytics.tiktok.com/i18n/pixel/events.js",
            "https://log.byteoversea.com/service/2/app_log/",
            "https://data.mistat.xiaomi.com/mistats/v2",
            "https://metrics.icloud.com/b/ss/report",
            "https://connect.facebook.net/en_US/fbevents.js",
            "https://d3.example-site.com/ads/banner-300x250.js"
        )
        shouldBeBlocked.forEach { url ->
            assertTrue("Expected blocked: $url", BrowserAdBlocker.shouldBlock(url, isMainFrame = false))
        }
    }

    @Test
    fun adBlocker_allowsMainFramesAndSafeMediaCdns() {
        val shouldAllow = listOf(
            "https://adblock.turtlecute.org/" to true,
            "https://duckduckgo.com/?q=vd+player" to true,
            "https://www.wikipedia.org/wiki/MP4" to true,
            "https://rr1---sn-abcd.googlevideo.com/videoplayback?id=123" to false,
            "https://v16-webapp-prime.tiktokcdn.com/video/tos/test.mp4" to false
        )
        shouldAllow.forEach { (url, isMain) ->
            assertFalse("Expected allowed: $url", BrowserAdBlocker.shouldBlock(url, isMainFrame = isMain))
        }
    }

    // ---------- Video Compressor Math ----------

    @Test
    fun compressor_preservesPortraitDimensionsAndEvenSizes() {
        // 720x1612 portrait at 720p target stays exact 720x1612!
        assertEquals(720 to 1612, VideoCompressorEngine.computeScaledDimensions(720, 1612, 720))
        // 1080x2400 portrait scaled to 720p short-side becomes 720x1600
        assertEquals(720 to 1600, VideoCompressorEngine.computeScaledDimensions(1080, 2400, 720))
        // 1920x1080 landscape scaled to 720p becomes 1280x720
        assertEquals(1280 to 720, VideoCompressorEngine.computeScaledDimensions(1920, 1080, 720))
        // Original (0) keeps even original dims
        assertEquals(720 to 1612, VideoCompressorEngine.computeScaledDimensions(721, 1613, 0))
    }

    @Test
    fun compressor_ultraSaveSmallerThanHighQualityAndRespectsSizeCap() {
        val ultraBps = VideoCompressorEngine.calculateTargetVideoBitrateBps(
            preset = CompressionPreset.ULTRA_SAVE,
            width = 720,
            height = 1612,
            durationMs = 120_000L,
            sourceBitrateBps = 12_000_000L,
            customQualityFactor = 0.24f,
            targetMaxMb = null,
            muteAudio = false
        )
        val highBps = VideoCompressorEngine.calculateTargetVideoBitrateBps(
            preset = CompressionPreset.HIGH_QUALITY,
            width = 720,
            height = 1612,
            durationMs = 120_000L,
            sourceBitrateBps = 12_000_000L,
            customQualityFactor = 0.72f,
            targetMaxMb = null,
            muteAudio = false
        )
        assertTrue("Ultra Save bitrate ($ultraBps) should be lower than High Quality ($highBps)", ultraBps < highBps)

        val social25Bps = VideoCompressorEngine.calculateTargetVideoBitrateBps(
            preset = CompressionPreset.SOCIAL_25MB,
            width = 720,
            height = 1280,
            durationMs = 180_000L,
            sourceBitrateBps = 8_000_000L,
            customQualityFactor = 0.4f,
            targetMaxMb = 25f,
            muteAudio = false
        )
        val estSocialBytes = VideoCompressorEngine.estimateCompressedBytes(
            social25Bps,
            VideoCompressorEngine.DEFAULT_AUDIO_BITRATE_BPS,
            180_000L
        )
        assertTrue("Share 25MB preset should stay <= 26 MB (got $estSocialBytes)", estSocialBytes <= 26L * 1024L * 1024L)
    }

    @Test
    fun compressor_savedPercentCalculationIsAccurate() {
        assertEquals(86, VideoCompressorEngine.computeSavedPercent(469L * 1024 * 1024, 61L * 1024 * 1024))
        assertEquals(0, VideoCompressorEngine.computeSavedPercent(100L, 120L))
        assertEquals(0, VideoCompressorEngine.computeSavedPercent(0L, 50L))
    }

    // ---------- Automatic PC / Mobile Mode ----------

    @Test
    fun deviceMode_autoDetectsPcAndRespectsManualOverrides() {
        assertFalse(DeviceModeHelper.resolveIsPcMode(DeviceUiMode.AUTO, screenWidthDp = 412, smallestScreenWidthDp = 412, hasDesktopHardware = false))
        assertTrue(DeviceModeHelper.resolveIsPcMode(DeviceUiMode.AUTO, screenWidthDp = 1280, smallestScreenWidthDp = 720, hasDesktopHardware = false))
        assertTrue(DeviceModeHelper.resolveIsPcMode(DeviceUiMode.AUTO, screenWidthDp = 500, smallestScreenWidthDp = 500, hasDesktopHardware = true))
        assertTrue(DeviceModeHelper.resolveIsPcMode(DeviceUiMode.PC, screenWidthDp = 390, smallestScreenWidthDp = 390, hasDesktopHardware = false))
        assertFalse(DeviceModeHelper.resolveIsPcMode(DeviceUiMode.MOBILE, screenWidthDp = 1440, smallestScreenWidthDp = 900, hasDesktopHardware = true))
    }
}
