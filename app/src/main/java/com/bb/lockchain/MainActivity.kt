
package com.bb.lockchain

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.TextView
import android.graphics.Color
import android.view.Gravity
import android.view.ViewGroup
import androidx.webkit.WebViewAssetLoader
import java.io.ByteArrayInputStream

class MainActivity : Activity() {

    private var secureWebView: WebView? = null

    private val appHost = "appassets.androidplatform.net"
    private val startUrl =
        "https://appassets.androidplatform.net/assets/www/index.html"

    private lateinit var assetLoader: WebViewAssetLoader

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots and screen recording.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        // Verify that the local web interface exists.
        if (!hasWebInterface()) {
            showMissingAssetsMessage()
            return
        }

        assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler(
                "/assets/",
                WebViewAssetLoader.AssetsPathHandler(this)
            )
            .build()

        createSecureWebView()
    }

    private fun hasWebInterface(): Boolean {
        return try {
            assets.open("www/index.html").use { true }
        } catch (_: Exception) {
            false
        }
    }

    private fun createSecureWebView() {
        val webView = WebView(this)
        secureWebView = webView

        webView.setBackgroundColor(Color.BLACK)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true

            allowFileAccess = false
            allowContentAccess = false
            allowFileAccessFromFileURLs = false
            allowUniversalAccessFromFileURLs = false

            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)

            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

            cacheMode = WebSettings.LOAD_DEFAULT
            databaseEnabled = false
        }

        webView.webViewClient = object : WebViewClient() {

            override fun shouldInterceptRequest(
                view: WebView?,
                request: WebResourceRequest?
            ): WebResourceResponse? {

                val uri = request?.url
                    ?: return blockedResponse()

                if (uri.scheme == "https" && uri.host == appHost) {
                    return assetLoader.shouldInterceptRequest(uri)
                        ?: blockedResponse()
                }

                return blockedResponse()
            }

            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {

                val uri = request?.url ?: return true

                // Only allow this application's local asset origin.
                return !(uri.scheme == "https" && uri.host == appHost)
            }

            override fun onReceivedSslError(
                view: WebView?,
                handler: android.webkit.SslErrorHandler?,
                error: android.net.http.SslError?
            ) {
                handler?.cancel()
            }
        }

        // Never expose an unrestricted JavaScript-to-native bridge.
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)

        setContentView(
            webView,
            ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        webView.loadUrl(startUrl)
    }

    private fun blockedResponse(): WebResourceResponse {
        return WebResourceResponse(
            "text/plain",
            "UTF-8",
            403,
            "Blocked",
            emptyMap(),
            ByteArrayInputStream(
                "Request blocked by BB LOCK CHAIN".toByteArray()
            )
        )
    }

    private fun showMissingAssetsMessage() {
        val message = TextView(this).apply {
            text = """
                BB LOCK CHAIN

                Web interface files are missing.

                Required file:
                app/src/main/assets/www/index.html

                Add the web interface files before launching the app.
            """.trimIndent()

            setTextColor(Color.WHITE)
            setBackgroundColor(Color.BLACK)
            textSize = 16f
            gravity = Gravity.CENTER
            setPadding(32, 32, 32, 32)
        }

        setContentView(
            message,
            ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        val webView = secureWebView

        if (webView != null && webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }

    override fun onDestroy() {
        secureWebView?.apply {
            stopLoading()
            loadUrl("about:blank")
            removeAllViews()
            destroy()
        }

        secureWebView = null
        super.onDestroy()
    }
}
