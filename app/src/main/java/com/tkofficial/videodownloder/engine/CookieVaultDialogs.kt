package com.tkofficial.videodownloder.engine

import android.content.Context
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.tkofficial.videodownloder.ui.components.VaButton
import com.tkofficial.videodownloder.ui.components.VaTextButton
import java.net.URI

private val TRUSTED_LOGIN_HOSTS = setOf(
    "facebook.com",
    "m.facebook.com",
    "www.facebook.com",
    "instagram.com",
    "www.instagram.com",
    "tiktok.com",
    "www.tiktok.com",
    "youtube.com",
    "www.youtube.com",
    "accounts.google.com"
)

fun isTrustedHttpsLoginUrl(url: String): Boolean {
    val uri = runCatching { URI(url) }.getOrNull() ?: return false
    if (!uri.scheme.equals("https", ignoreCase = true)) return false
    val host = uri.host?.lowercase() ?: return false
    return host in TRUSTED_LOGIN_HOSTS ||
        TRUSTED_LOGIN_HOSTS.any { trusted -> host.endsWith(".$trusted") }
}

@Composable
fun PasteCookiesDialog(
    onDismiss: () -> Unit,
    onSave: (rawCookies: String, defaultDomain: String) -> Unit
) {
    var rawText by remember { mutableStateOf("") }
    var domainHint by remember { mutableStateOf(".facebook.com") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Paste Authorized Cookies") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Supports Netscape cookies.txt, Cookie-Editor JSON, or Cookie: header strings. Encrypted in Android Keystore.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = domainHint,
                    onValueChange = { domainHint = it },
                    label = { Text("Domain (for header-only format)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawText,
                    onValueChange = { rawText = it },
                    label = { Text("Cookies") },
                    modifier = Modifier.fillMaxWidth().height(140.dp),
                    maxLines = 8
                )
            }
        },
        confirmButton = {
            VaButton(
                enabled = rawText.isNotBlank(),
                onClick = { onSave(rawText, domainHint) }
            ) { Text("Encrypt & Save") }
        },
        dismissButton = {
            VaTextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
fun CookieCaptureWebViewDialog(
    initialUrl: String,
    targetDomain: String,
    onDismiss: () -> Unit,
    onCaptured: (String) -> Unit
) {
    var currentUrl by remember { mutableStateOf(initialUrl) }
    val safeStartUrl = if (isTrustedHttpsLoginUrl(initialUrl)) initialUrl else "https://m.facebook.com/login/"

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Sign In & Capture Session") },
        text = {
            Column {
                Text(
                    "Only HTTPS trusted login pages are allowed. Plaintext browser cookies are cleared right after saving to Keystore.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                AndroidView(
                    modifier = Modifier.fillMaxWidth().height(340.dp),
                    factory = { ctx: Context ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                            CookieManager.getInstance().setAcceptCookie(true)
                            webViewClient = object : WebViewClient() {
                                override fun shouldOverrideUrlLoading(
                                    view: WebView?,
                                    request: WebResourceRequest?
                                ): Boolean {
                                    val url = request?.url?.toString().orEmpty()
                                    if (!isTrustedHttpsLoginUrl(url)) return true
                                    currentUrl = url
                                    return false
                                }
                            }
                            loadUrl(safeStartUrl)
                        }
                    }
                )
            }
        },
        confirmButton = {
            Row {
                VaButton(
                    onClick = {
                        val cm = CookieManager.getInstance()
                        val raw = cm.getCookie(currentUrl).orEmpty()
                            .ifBlank { cm.getCookie("https://${targetDomain.trimStart('.')}/").orEmpty() }
                        val formatted = if (raw.isNotBlank()) {
                            val parsed = CookieFormatter.parseAndNormalize(raw, targetDomain)
                            CookieFormatter.toNetscapeString(parsed)
                        } else {
                            ""
                        }
                        // Immediately wipe plaintext WebView cookies
                        cm.removeAllCookies(null)
                        cm.flush()
                        onCaptured(formatted)
                    },
                    modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                ) { Text("Capture & Lock") }
            }
        },
        dismissButton = {
            VaTextButton(onClick = {
                CookieManager.getInstance().removeAllCookies(null)
                CookieManager.getInstance().flush()
                onDismiss()
            }) { Text("Cancel") }
        }
    )
}
