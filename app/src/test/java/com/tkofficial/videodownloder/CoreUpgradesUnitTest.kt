package com.tkofficial.videodownloder

import com.tkofficial.videodownloder.core.DeviceModeHelper
import com.tkofficial.videodownloder.engine.MediaMuxerProcessor
import com.tkofficial.videodownloder.media.VideoCompressorEngine
import com.tkofficial.videodownloder.ui.browser.BrowserAdBlocker
import com.tkofficial.videodownloder.ui.browser.BrowserCyberShield
import com.tkofficial.videodownloder.ui.browser.ThreatLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreUpgradesUnitTest {

    @Test
    fun cyberShieldDetectsPunycodeRawIpAndPhishingLookalikes() {
        val puny = BrowserCyberShield.assessUrl("https://xn--pple-43d.com/login")
        assertEquals(ThreatLevel.SUSPICIOUS, puny.level)

        val rawIp = BrowserCyberShield.assessUrl("https://185.220.101.4/verify")
        assertEquals(ThreatLevel.SUSPICIOUS, rawIp.level)

        val fake = BrowserCyberShield.assessUrl("https://paypa1-secure.xyz/login")
        assertEquals(ThreatLevel.HIGH_RISK, fake.level)

        val riskyTld = BrowserCyberShield.assessUrl("https://my-bank-update.tk/signin")
        assertEquals(ThreatLevel.SUSPICIOUS, riskyTld.level)

        val http = BrowserCyberShield.assessUrl("http://example.com/page")
        assertEquals(ThreatLevel.INSECURE_HTTP, http.level)

        val safe = BrowserCyberShield.assessUrl("https://duckduckgo.com/?q=kotlin")
        assertEquals(ThreatLevel.SAFE, safe.level)
    }

    @Test
    fun cyberShieldFlagsRiskyDownloadsAndSchemes() {
        val apk = BrowserCyberShield.assessDownload("https://site.example/app.apk", null, "application/vnd.android.package-archive")
        assertTrue(apk.requiresConfirmation)
        assertTrue(apk.isHighRisk)

        val exe = BrowserCyberShield.assessDownload("https://site.example/setup.exe", null, null)
        assertTrue(exe.requiresConfirmation)
        assertTrue(exe.isHighRisk)

        val httpZip = BrowserCyberShield.assessDownload("http://site.example/archive.zip", null, "application/zip")
        assertTrue(httpZip.requiresConfirmation)
        assertFalse(httpZip.isHighRisk)

        val safeMp4 = BrowserCyberShield.assessDownload("https://cdn.example.com/video.mp4", null, "video/mp4")
        assertFalse(safeMp4.requiresConfirmation)

        assertTrue(BrowserCyberShield.isRiskyExternalScheme("intent", hasUserGesture = false))
        assertFalse(BrowserCyberShield.isRiskyExternalScheme("intent", hasUserGesture = true))
        assertTrue(BrowserCyberShield.isRiskyExternalScheme("javascript", hasUserGesture = true))
    }

    @Test
    fun adBlockerBlocksVideoAdsAndIntentHijacks() {
        assertTrue(BrowserAdBlocker.shouldBlock("https://www.youtube.com/api/stats/ads?v=1", false))
        assertTrue(BrowserAdBlocker.shouldBlock("https://cdn.example.com/player/vast.xml", false))
        assertTrue(BrowserAdBlocker.shouldBlock("https://cdn.example.com/ima3.js", false))
        assertTrue(BrowserAdBlocker.shouldBlockNavigation("intent://popad.example.com/click"))
        assertFalse(BrowserAdBlocker.shouldBlock("https://en.m.wikipedia.org/wiki/Kotlin", false))
    }

    @Test
    fun videoCompressorRejectsSoftwareEncoders() {
        assertFalse(VideoCompressorEngine.isHardwareEncoderName("c2.android.hevc.encoder"))
        assertFalse(VideoCompressorEngine.isHardwareEncoderName("OMX.google.h264.encoder"))
        assertFalse(VideoCompressorEngine.isHardwareEncoderName("c2.qti.sw.hevc.encoder"))
        assertTrue(VideoCompressorEngine.isHardwareEncoderName("c2.qti.hevc.encoder"))
        assertTrue(VideoCompressorEngine.isHardwareEncoderName("OMX.Exynos.hevc.enc"))
        assertTrue(VideoCompressorEngine.isHardwareEncoderName("c2.mtk.avc.encoder"))
    }

    @Test
    fun muxerMonotonicAndInterleaveHelpersWork() {
        assertEquals(0L, MediaMuxerProcessor.clampMonotonicPts(-10L, -1L))
        assertEquals(1001L, MediaMuxerProcessor.clampMonotonicPts(990L, 1000L))
        assertEquals(1001L, MediaMuxerProcessor.clampMonotonicPts(1000L, 1000L))
        assertEquals(2000L, MediaMuxerProcessor.clampMonotonicPts(2000L, 1000L))

        assertTrue(MediaMuxerProcessor.shouldWriteVideoNext(true, true, 100L, 200L))
        assertFalse(MediaMuxerProcessor.shouldWriteVideoNext(true, true, 300L, 200L))
        assertTrue(MediaMuxerProcessor.shouldWriteVideoNext(true, false, 500L, 0L))
        assertFalse(MediaMuxerProcessor.shouldWriteVideoNext(false, true, 0L, 500L))
    }

    @Test
    fun pcModeMaxWidthScalesProperly() {
        assertEquals(1360, DeviceModeHelper.recommendedContentMaxWidthDp(1920))
        assertEquals(1180, DeviceModeHelper.recommendedContentMaxWidthDp(1280))
        assertEquals(960, DeviceModeHelper.recommendedContentMaxWidthDp(840))
    }
}
