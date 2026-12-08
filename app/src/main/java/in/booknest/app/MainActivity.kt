package com.booknest.app

import android.annotation.SuppressLint
import android.net.Uri
import android.os.Bundle
import android.webkit.CookieManager
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

private val Navy = Color(0xFF123A8C)
private const val BOOKNEST_URL = "https://suman01priyanshu.github.io/BookNest/"

class MainActivity : ComponentActivity() {
    private var webView: WebView? = null
    private var fileCallback: ValueCallback<Array<Uri>>? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = android.graphics.Color.rgb(18, 58, 140)
        window.navigationBarColor = android.graphics.Color.rgb(18, 58, 140)
        setContent {
            MaterialTheme(colorScheme = lightColorScheme(primary = Navy, background = Color(0xFFF7F9FF))) {
                var loading by remember { mutableStateOf(true) }
                var pageError by remember { mutableStateOf(false) }
                val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
                    fileCallback?.onReceiveValue(if (uri == null) null else arrayOf(uri))
                    fileCallback = null
                }
                BackHandler(enabled = webView?.canGoBack() == true) { webView?.goBack() }
                Column(Modifier.fillMaxSize().background(Color.White)) {
                    Row(
                        Modifier.fillMaxWidth().background(Navy).padding(horizontal = 18.dp, vertical = 13.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("BookNest", color = Color.White, style = MaterialTheme.typography.titleLarge)
                            Text("Your private space", color = Color(0xFFDCE7FF), style = MaterialTheme.typography.labelSmall)
                        }
                        IconButton(onClick = { pageError = false; webView?.reload() }) {
                            Icon(Icons.Default.Refresh, contentDescription = "Refresh", tint = Color.White)
                        }
                    }
                    if (loading) LinearProgressIndicator(Modifier.fillMaxWidth(), color = Navy)
                    if (pageError) {
                        Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text("Couldn't connect to BookNest")
                                Spacer(Modifier.height(12.dp))
                                Button(onClick = { pageError = false; webView?.reload() }) { Text("Try again") }
                            }
                        }
                    }
                    AndroidView(
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        factory = { context ->
                            WebView(context).apply {
                                webView = this
                                settings.javaScriptEnabled = true
                                settings.domStorageEnabled = true
                                settings.mediaPlaybackRequiresUserGesture = true
                                settings.allowFileAccess = false
                                CookieManager.getInstance().setAcceptCookie(true)
                                webViewClient = object : WebViewClient() {
                                    override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                                        loading = true
                                        pageError = false
                                    }
                                    override fun onPageFinished(view: WebView?, url: String?) { loading = false }
                                    override fun onReceivedError(view: WebView?, request: WebResourceRequest?, error: android.webkit.WebResourceError?) {
                                        if (request?.isForMainFrame == true) { loading = false; pageError = true }
                                    }
                                }
                                webChromeClient = object : WebChromeClient() {
                                    override fun onShowFileChooser(
                                        webView: WebView?,
                                        callback: ValueCallback<Array<Uri>>?,
                                        params: FileChooserParams?
                                    ): Boolean {
                                        fileCallback?.onReceiveValue(null)
                                        fileCallback = callback
                                        picker.launch("image/*")
                                        return true
                                    }
                                }
                                loadUrl(BOOKNEST_URL)
                            }
                        },
                        update = { webView = it }
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        fileCallback?.onReceiveValue(null)
        webView?.destroy()
        webView = null
        super.onDestroy()
    }
}
