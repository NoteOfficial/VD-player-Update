package com.tkofficial.videodownloder.ui.browser

import java.net.URI
import java.util.Locale

enum class ThreatLevel {
    SAFE,
    INSECURE_HTTP,
    SUSPICIOUS,
    HIGH_RISK
}

data class UrlThreatAssessment(
    val url: String,
    val host: String,
    val level: ThreatLevel,
    val title: String,
    val reasons: List<String>
)

data class DownloadRiskAssessment(
    val requiresConfirmation: Boolean,
    val isHighRisk: Boolean,
    val fileLabel: String,
    val warningMessage: String?
)

/**
 * Pure local defensive cybersecurity analyzer for the built-in Browser.
 * Detects verifiable client-side risks (punycode/IDN spoofing, raw IP phishing links,
 * lookalike login domains, insecure HTTP, risky executable downloads, and scheme hijacks)
 * without making fake antivirus or "100%" claims.
 */
object BrowserCyberShield {

    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val HIGH_RISK_EXTS = setOf(
        "apk", "xapk", "apks", "exe", "msi", "bat", "cmd", "scr",
        "sh", "ps1", "vbs", "jar", "hta", "com", "pif", "reg"
    )
    private val SUSPICIOUS_TLDS = setOf(
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click",
        "icu", "cam", "buzz", "rest", "cyou", "cfd", "sbs", "vip", "loan"
    )
    private val LOOKALIKE_PATTERNS = listOf(
        Regex("""paypa[1l]|p[a4]yp[a4]l[-.]"""),
        Regex("""faceb[0o]{2}k|fb[-.]?(login|verify|secure|support)"""),
        Regex("""g[0o]{2}gle[-.]?(login|verify|secure|bonus|reward)"""),
        Regex("""inst[a4]qr[a4]m|inst[a4]gr[a4]m[-.]?(verify|badge|blue|login)"""),
        Regex("""tik[-.]?t[0o]k[-.]?(bonus|coin|reward|verify|free)"""),
        Regex("""(whatsapp|telegram|binance|bkash|nagad|rocket)[-.]?(verify|login|bonus|gift|claim|kyc)"""),
        Regex("""(account[-.]?(suspended|verify|locked)|claim[-.]?prize|free[-.]?robux|verify[-.]?wallet)""")
    )
    private val SENSITIVE_PATH_REGEX = Regex(
        """/(login|signin|sign-in|verify|verification|password|reset|otp|wallet|kyc|claim|gift|bonus|suspended|billing)""",
        RegexOption.IGNORE_CASE
    )
    private val BLOCKED_AUTO_SCHEMES = setOf("intent", "market", "tg", "whatsapp", "tel", "sms", "mailto")

    fun assessUrl(rawUrl: String): UrlThreatAssessment {
        val trimmed = rawUrl.trim()
        if (trimmed.isBlank()) {
            return UrlThreatAssessment(rawUrl, "", ThreatLevel.SAFE, "Ready", emptyList())
        }
        val uri = runCatching { URI(trimmed) }.getOrNull()
        val scheme = uri?.scheme?.lowercase(Locale.US).orEmpty()
        val host = uri?.host?.lowercase(Locale.US).orEmpty()
        val path = (uri?.rawPath.orEmpty() + "?" + uri?.rawQuery.orEmpty()).lowercase(Locale.US)

        if (scheme == "javascript") {
            return UrlThreatAssessment(
                url = trimmed,
                host = host,
                level = ThreatLevel.HIGH_RISK,
                title = "Blocked script link",
                reasons = listOf("JavaScript links can hijack your session.")
            )
        }

        val reasons = mutableListOf<String>()
        var level = ThreatLevel.SAFE

        if (host.contains("xn--")) {
            reasons.add("Uses punycode (international lookalike characters) that may impersonate another site.")
            level = maxLevel(level, ThreatLevel.SUSPICIOUS)
        }
        val cleanHost = host.removeSurrounding("[", "]")
        if (IPV4_REGEX.matches(cleanHost) || (cleanHost.contains(":") && !cleanHost.equals("localhost", true))) {
            reasons.add("Uses a raw IP address instead of a verified domain name.")
            level = maxLevel(level, ThreatLevel.SUSPICIOUS)
        }
        if (LOOKALIKE_PATTERNS.any { it.containsMatchIn(host) || it.containsMatchIn(host + path) }) {
            reasons.add("Domain or link closely resembles a phishing or impersonation pattern.")
            level = ThreatLevel.HIGH_RISK
        }
        val tld = host.substringAfterLast('.', "")
        if (tld in SUSPICIOUS_TLDS && SENSITIVE_PATH_REGEX.containsMatchIn(path)) {
            reasons.add("Combines a high-abuse domain ending (.$tld) with a sensitive login/verification page.")
            level = maxLevel(level, ThreatLevel.SUSPICIOUS)
        }
        if (scheme == "http" && host.isNotBlank()) {
            reasons.add("Unencrypted HTTP connection — passwords or data are not protected in transit.")
            level = maxLevel(level, ThreatLevel.INSECURE_HTTP)
        }

        val title = when (level) {
            ThreatLevel.HIGH_RISK -> "Phishing Warning"
            ThreatLevel.SUSPICIOUS -> "Suspicious Site"
            ThreatLevel.INSECURE_HTTP -> "Not Encrypted (HTTP)"
            ThreatLevel.SAFE -> "Secure HTTPS"
        }
        return UrlThreatAssessment(trimmed, host, level, title, reasons)
    }

    fun isRiskyExternalScheme(scheme: String, hasUserGesture: Boolean): Boolean {
        val s = scheme.lowercase(Locale.US)
        if (s == "javascript" || s == "file" || s == "content" || s == "data") return true
        return s in BLOCKED_AUTO_SCHEMES && !hasUserGesture
    }

    fun assessDownload(
        url: String,
        contentDisposition: String? = null,
        mimeType: String? = null
    ): DownloadRiskAssessment {
        val fileName = extractCandidateFileName(url, contentDisposition)
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.US)
        val isHttp = url.trim().lowercase(Locale.US).startsWith("http://")
        val mimeLow = mimeType.orEmpty().lowercase(Locale.US)
        val isApkMime = mimeLow.contains("android.package-archive")
        val isExeMime = mimeLow.contains("x-msdownload") || mimeLow.contains("x-sh") || mimeLow.contains("x-bat")

        val isRiskyExt = ext in HIGH_RISK_EXTS || isApkMime || isExeMime
        return when {
            isRiskyExt -> DownloadRiskAssessment(
                requiresConfirmation = true,
                isHighRisk = true,
                fileLabel = fileName,
                warningMessage = "This file (.$ext) can install apps or run code on a device. Only download it if you trust the source."
            )
            isHttp -> DownloadRiskAssessment(
                requiresConfirmation = true,
                isHighRisk = false,
                fileLabel = fileName,
                warningMessage = "This download uses unencrypted HTTP and could be altered on public Wi-Fi."
            )
            else -> DownloadRiskAssessment(
                requiresConfirmation = false,
                isHighRisk = false,
                fileLabel = fileName,
                warningMessage = null
            )
        }
    }

    private fun extractCandidateFileName(url: String, contentDisposition: String?): String {
        if (!contentDisposition.isNullOrBlank()) {
            val match = Regex("""filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?""", RegexOption.IGNORE_CASE)
                .find(contentDisposition)
            if (match != null) {
                return match.groupValues[1].trim()
            }
        }
        val clean = url.substringBefore('?').substringBefore('#')
        return clean.substringAfterLast('/').ifBlank { "download" }
    }

    private fun maxLevel(a: ThreatLevel, b: ThreatLevel): ThreatLevel =
        if (b.ordinal > a.ordinal) b else a
}
