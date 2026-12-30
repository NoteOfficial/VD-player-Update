package com.tkofficial.videodownloder.core

import androidx.annotation.DrawableRes
import com.example.R
import java.security.MessageDigest

/**
 * Fixed application and developer identity metadata.
 * Encoded at rest to deter casual plain-text scraping and verified via SHA-256 integrity digest.
 * Note: Client-side encoding raises the bar against trivial string edits and is not unbreakable.
 */
object DeveloperIdentity {

    private val mask = byteArrayOf(
        0x5A.toByte(), 0x3C.toByte(), 0x91.toByte(), 0x4E.toByte(),
        0xA7.toByte(), 0x12.toByte(), 0x73.toByte(), 0xD5.toByte()
    )

    private const val EXPECTED_DIGEST = "cb30ba17560c80fcd827aacaa389d678b078580bd31fc47eee04483b6b8f45e4"

    private const val ENC_APP_NAME = "DHixHstzCrAo"
    private const val ENC_PACKAGE_NAME = "OVP8YNN5HLM8VfInxn5dozNY9CHDfQS7NlP1K9U="
    private const val ENC_VERSION_NAME = "axKhYJc="
    private const val ENC_VERSION_CODE = "aw=="
    private const val ENC_DEV_NAME = "F06xGuw="
    private const val ENC_DEV_TAG = "tYAPrDOTkUD25TljSLzaOvSVxaw+s5Jh0eU5lyf93Xy1kjiXJ/DmebioEKEbjg=="
    private const val ENC_TG_HANDLE = "GnHDEfNZLONi"
    private const val ENC_TG_URL = "MkjlPtQoXPouEvwriF8hig53znif"
    private const val ENC_DEV_EMAIL = "Llf+KMF7ELw7UKd253UetDNQvy3Ifw=="

    val APP_NAME: String by lazy { decode(ENC_APP_NAME) }
    val PACKAGE_NAME: String by lazy { decode(ENC_PACKAGE_NAME) }
    val VERSION_NAME: String by lazy { decode(ENC_VERSION_NAME) }
    val VERSION_CODE: Int by lazy { decode(ENC_VERSION_CODE).toIntOrNull() ?: 1 }

    val DEVELOPER_NAME: String by lazy { decode(ENC_DEV_NAME) }
    val DEVELOPER_PROFILE_TAG: String by lazy { decode(ENC_DEV_TAG) }
    val TELEGRAM_HANDLE: String by lazy { decode(ENC_TG_HANDLE) }
    val TELEGRAM_URL: String by lazy { decode(ENC_TG_URL) }
    val DEVELOPER_EMAIL: String by lazy { decode(ENC_DEV_EMAIL) }

    @DrawableRes
    val DEVELOPER_PHOTO_RES: Int = R.drawable.developer_profile

    fun verifyIdentityIntegrity(): Boolean {
        return runCatching {
            val canonical = listOf(
                APP_NAME,
                PACKAGE_NAME,
                VERSION_NAME,
                VERSION_CODE.toString(),
                DEVELOPER_NAME,
                DEVELOPER_PROFILE_TAG,
                TELEGRAM_HANDLE,
                TELEGRAM_URL,
                DEVELOPER_EMAIL
            ).joinToString("|")
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            MessageDigest.isEqual(
                digest.toByteArray(Charsets.UTF_8),
                EXPECTED_DIGEST.toByteArray(Charsets.UTF_8)
            )
        }.getOrDefault(false)
    }

    private fun decode(encoded: String): String {
        val raw = base64Decode(encoded)
        val out = ByteArray(raw.size)
        for (i in raw.indices) {
            out[i] = (raw[i].toInt() xor mask[i % mask.size].toInt()).toByte()
        }
        return String(out, Charsets.UTF_8)
    }

    // Pure-Kotlin RFC 4648 Base64 decoder (works across API 24+ and plain JVM unit tests)
    private fun base64Decode(input: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val clean = input.filter { it != '=' && !it.isWhitespace() }
        val out = ArrayList<Byte>((clean.length * 3) / 4)
        var buffer = 0
        var bitsLeft = 0
        for (ch in clean) {
            val valIdx = alphabet.indexOf(ch)
            if (valIdx < 0) continue
            buffer = (buffer shl 6) or valIdx
            bitsLeft += 6
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out.add(((buffer shr bitsLeft) and 0xFF).toByte())
            }
        }
        return out.toByteArray()
    }
}
