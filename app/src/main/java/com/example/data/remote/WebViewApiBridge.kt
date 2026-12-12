package com.example.data.remote

import android.annotation.SuppressLint
import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import com.example.data.local.SessionStorage
import com.example.data.model.IgSession
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class BridgeHttpResponse(
    val statusCode: Int,
    val body: String,
    val error: String? = null,
)

class WebViewApiBridge(private val appContext: Context) {

    companion object {
        const val CHROME_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
        private const val ORIGIN_URL = "https://www.instagram.com/"
    }

    private val initMutex = Mutex()
    private val pending = ConcurrentHashMap<String, CompletableDeferred<BridgeHttpResponse>>()

    @Volatile
    private var webView: WebView? = null

    @Volatile
    private var pageLoaded = false

    @Volatile
    private var readyDeferred: CompletableDeferred<Unit>? = null

    private inner class JsBridge {
        @JavascriptInterface
        fun onFetchResult(requestId: String, jsonPayload: String) {
            val deferred = pending.remove(requestId) ?: return
            val parsed = runCatching {
                val obj = JSONObject(jsonPayload)
                BridgeHttpResponse(
                    statusCode = obj.optInt("status", 0),
                    body = obj.optString("body", ""),
                    error = obj.optString("error", "").takeIf { it.isNotBlank() },
                )
            }.getOrElse {
                BridgeHttpResponse(statusCode = 0, body = "", error = it.localizedMessage)
            }
            deferred.complete(parsed)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    fun getOrCreateAttachedWebView(context: Context): WebView {
        webView?.let { return it }
        CookieManager.getInstance().setAcceptCookie(true)
        val wv = WebView(context).apply {
            layoutParams = ViewGroup.LayoutParams(1, 1)
            isFocusable = false
            isFocusableInTouchMode = false
            isClickable = false
            visibility = View.VISIBLE
            setLayerType(View.LAYER_TYPE_NONE, null)

            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = true
                mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
                userAgentString = CHROME_UA
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
            addJavascriptInterface(JsBridge(), "AndroidIgBridge")
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?,
                ): Boolean {
                    val u = request?.url?.toString().orEmpty()
                    return !u.startsWith("http://") && !u.startsWith("https://") ||
                        u.contains("applink.instagram.com", ignoreCase = true)
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    if (!url.isNullOrBlank() && url.contains("instagram.com")) {
                        pageLoaded = true
                        readyDeferred?.complete(Unit)
                    }
                }
            }
        }
        webView = wv
        return wv
    }

    private fun ensureSessionCookiesInManager(session: IgSession?) {
        if (session == null) return
        runCatching {
            val manager = CookieManager.getInstance()
            manager.setAcceptCookie(true)
            val existing = manager.getCookie("https://www.instagram.com").orEmpty()
            val existingMap = SessionStorage.parseCookieString(existing)
            if (existingMap["sessionid"].isNullOrBlank() && session.sessionId.isNotBlank()) {
                val parsed = SessionStorage.parseCookieString(session.cookiesRaw).toMutableMap()
                parsed["sessionid"] = session.sessionId
                parsed["ds_user_id"] = session.userId
                if (session.csrfToken.isNotBlank()) {
                    parsed["csrftoken"] = session.csrfToken
                }
                parsed.forEach { (k, v) ->
                    manager.setCookie("https://www.instagram.com", "$k=$v; Path=/; Domain=.instagram.com")
                }
                manager.flush()
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private suspend fun ensureInitialized(session: IgSession?) {
        ensureSessionCookiesInManager(session)
        if (webView != null && pageLoaded) return

        initMutex.withLock {
            if (webView != null && pageLoaded) return@withLock

            val deferred = CompletableDeferred<Unit>()
            readyDeferred = deferred

            withContext(Dispatchers.Main) {
                val wv = getOrCreateAttachedWebView(appContext)
                val currentUrl = wv.url.orEmpty()
                if (!currentUrl.contains("instagram.com")) {
                    wv.loadUrl(ORIGIN_URL)
                } else {
                    pageLoaded = true
                    deferred.complete(Unit)
                }
            }

            runCatching {
                withTimeout(15_000) {
                    deferred.await()
                }
            }
            pageLoaded = true
        }
    }

    suspend fun reset() {
        initMutex.withLock {
            pageLoaded = false
            withContext(Dispatchers.Main) {
                webView?.loadUrl("about:blank")
            }
        }
    }

    suspend fun request(
        url: String,
        method: String = "GET",
        formParams: Map<String, String> = emptyMap(),
        csrfFallback: String = "",
        session: IgSession? = null,
        isXhr: Boolean = true,
    ): BridgeHttpResponse {
        ensureInitialized(session)
        val wv = webView ?: return BridgeHttpResponse(0, "", "WebView tayyor emas")

        val requestId = UUID.randomUUID().toString()
        val deferred = CompletableDeferred<BridgeHttpResponse>()
        pending[requestId] = deferred

        val encodedBody = if (method.equals("POST", ignoreCase = true) && formParams.isNotEmpty()) {
            formParams.entries.joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
            }
        } else {
            ""
        }

        val headersJson = if (isXhr) {
            """
            {
              'accept': '*/*',
              'x-ig-app-id': '936619743392459',
              'x-asbd-id': '129477',
              'x-requested-with': 'XMLHttpRequest',
              'x-ig-www-claim': '0',
              'x-csrftoken': csrf
            }
            """.trimIndent()
        } else {
            """
            {
              'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
            }
            """.trimIndent()
        }

        val js = """
            (async function() {
              try {
                var m = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
                var csrf = m ? decodeURIComponent(m[1]) : ${JSONObject.quote(csrfFallback)};
                var opts = {
                  method: ${JSONObject.quote(method.uppercase())},
                  credentials: 'include',
                  headers: $headersJson
                };
                if (${JSONObject.quote(method.uppercase())} === 'POST') {
                  opts.headers['content-type'] = 'application/x-www-form-urlencoded';
                  opts.body = ${JSONObject.quote(encodedBody)};
                }
                var res = await fetch(${JSONObject.quote(url)}, opts);
                var txt = await res.text();
                AndroidIgBridge.onFetchResult(${JSONObject.quote(requestId)}, JSON.stringify({
                  status: res.status,
                  body: txt
                }));
              } catch (e) {
                AndroidIgBridge.onFetchResult(${JSONObject.quote(requestId)}, JSON.stringify({
                  status: 0,
                  body: '',
                  error: String(e)
                }));
              }
            })();
        """.trimIndent()

        withContext(Dispatchers.Main) {
            wv.evaluateJavascript(js, null)
        }

        return try {
            withTimeout(25_000) {
                deferred.await()
            }
        } catch (e: Exception) {
            pending.remove(requestId)
            BridgeHttpResponse(0, "", "So'rov vaqti tugadi")
        }
    }
}
