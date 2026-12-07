/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Экран входа в VK (TZ93.1) — обычный WebView на VK ID: пользователь входит
 * в СВОЙ аккаунт (креды оператора не используются и не хранятся приложением).
 *
 * Отличия от капчи у MRTT (аудит TZ91): никакого перехвата трафика, никакого
 * SSL-обхода и никакой инъекции JS — страница VK живёт своей жизнью, вход
 * подтверждается только фактом появления сессионной cookie remixsid.
 *
 * По успеху собираем Cookie-заголовок всех VK-доменов (как MRTT v1.4) и
 * возвращаем его в Go (requestVkLogin); Go сохраняет сессию на диск и
 * использует в авторизованной цепочке выдачи TURN-кредов.
 */
/**
 * Немедленный провод сессии в Go-стор (TZ93.1 follow-up). Выделен в шов,
 * чтобы логику можно было покрыть JVM-юнит-тестом без Android-рантайма:
 * по умолчанию синк зовёт TurnBackend.wgTurnSetVkLogin, тест подменяет его.
 */
internal object VkLoginSessionSink {
    private const val TAG = "WireGuard/VkLoginActivity"

    /** Синк по умолчанию — платформенный JNI-вызов; в тестах подменяется. */
    @Volatile
    internal var pushToGo: (cookie: String, account: String) -> Unit = { cookie, account ->
        try {
            com.wireguard.android.backend.TurnBackend.wgTurnSetVkLogin(cookie, account)
        } catch (t: Throwable) {
            Log.w(TAG, "wgTurnSetVkLogin failed: ${t.message}")
        }
    }

    /**
     * Проводит подтверждённую сессию в Go-стор. Пустой cookie игнорируется;
     * сбой синка не всплывает — вход уже подтверждён,cookie дойдёт и через
     * возврат из requestVkLogin. Независим от будущего (future) слушателя:
     * работает и когда слушатель уже отвалился по дедлайну.
     */
    fun deliver(cookie: String, account: String = ""): Boolean {
        if (cookie.isEmpty()) return false
        try {
            pushToGo(cookie, account)
        } catch (_: Throwable) {
            // Платформенный синк сам логирует; здесь вход подтверждён.
        }
        return true
    }
}

class VkLoginActivity : AppCompatActivity() {

    private var previousNetwork: Network? = null
    private var didBindNetwork = false
    private var webView: WebView? = null
    private var pollHandler: Handler? = null
    private var completed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Сетевая привязка: WebView должен ходить в VK через физическую сеть,
        // а не через поднимающийся VPN (идиома CaptchaActivity).
        bindToPhysicalNetwork()

        CookieManager.getInstance().apply {
            setAcceptCookie(true)
        }

        webView = WebView(this).apply {
            @SuppressLint("SetJavaScriptEnabled")
            settings.javaScriptEnabled = true // VK ID — SPA, без JS не работает
            settings.domStorageEnabled = true
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    // Навигация внутри логина (редиректы VK ID) — доверяем странице.
                    return false
                }

                override fun onPageFinished(view: WebView, url: String) {
                    checkSession()
                }
            }
        }
        setContentView(webView)
        webView?.loadUrl(START_URL)

        // VK ID — SPA: после входа onPageFinished может не прийти, поэтому
        // дублируем проверку опросом cookie.
        pollHandler = Handler(Looper.getMainLooper())
        pollSession()
    }

    private fun pollSession() {
        pollHandler?.postDelayed({
            if (!isFinishing) {
                checkSession()
                pollSession()
            }
        }, POLL_INTERVAL_MS)
    }

    /** Вход подтверждён, когда появилась сессионная cookie remixsid. */
    private fun checkSession() {
        if (completed) return
        val cookie = buildVkCookieHeader()
        if (cookie.contains("remixsid=")) {
            Log.i(TAG, "VK login completed (remixsid present)")
            complete(cookie)
        }
    }

    /** Cookie-заголовок всех VK-доменов WebView (идиома MRTT v1.4). */
    private fun buildVkCookieHeader(): String {
        val cm = CookieManager.getInstance()
        val parts = mutableListOf<String>()
        for (url in COOKIE_URLS) {
            cm.getCookie(url)
                ?.split(";")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?.let { parts.addAll(it) }
        }
        return parts.distinct().joinToString("; ")
    }

    private fun complete(cookie: String) {
        completed = true
        // TZ93.1 follow-up: сессия уходит в Go-стор ПРЯМО СЕЙЧАС, а не только
        // через возврат из requestVkLogin — если пользователь входил дольше
        // дедлайна слушателя (280 с), ждущий Go-тред уже отвалился, но cookie
        // всё равно сохранится в vk_login.json (мёртвый future его не теряет).
        VkLoginSessionSink.deliver(cookie)
        pendingResult?.complete(cookie)
        finish()
    }

    /** Привязка процесса к физической сети (вне VPN) — как CaptchaActivity. */
    private fun bindToPhysicalNetwork() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            previousNetwork = cm.activeNetwork
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                cm.bindProcessToNetwork(network)
                didBindNetwork = true
                Log.d(TAG, "Bound process to physical network: $network")
                return
            }
            Log.w(TAG, "No physical network found to bind to!")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to bind to physical network", e)
        }
    }

    private fun restoreNetworkBinding() {
        if (!didBindNetwork) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.bindProcessToNetwork(previousNetwork)
            Log.d(TAG, "Restored previous network binding")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to restore previous network binding", e)
        }
    }

    override fun onDestroy() {
        pollHandler?.removeCallbacksAndMessages(null)
        pollHandler = null
        // Пользователь закрыл экран без входа — разблокируем ждущий Go-тред.
        if (!completed) {
            pendingResult?.complete("")
        }
        webView?.apply {
            stopLoading()
            loadUrl("about:blank")
            destroy()
        }
        webView = null
        restoreNetworkBinding()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "WireGuard/VkLoginActivity"
        private const val START_URL = "https://id.vk.ru/"

        // Ниже 5-минутного логин-дедлайна Go-стороны (задача 98c,
        // startErrLoginTimeout): активити сама завершает ожидание раньше.
        private const val LOGIN_TIMEOUT_SECONDS = 280L
        private const val POLL_INTERVAL_MS = 1500L

        private val COOKIE_URLS = listOf(
            "https://vk.ru", "https://vk.com",
            "https://m.vk.ru", "https://m.vk.com",
            "https://id.vk.ru", "https://id.vk.com",
            "https://login.vk.ru", "https://login.vk.com"
        )

        @Volatile
        private var pendingResult: CompletableFuture<String>? = null

        /**
         * Открывает экран входа и ждёт cookie-заголовок свежей сессии (remixsid).
         * Блокирует вызывающий поток (Go-фетчер или главный поток UI).
         * "" — вход не состоялся (таймаут/закрытие экрана).
         * Повторный вызов при открытом экране ждёт тот же результат.
         */
        fun login(context: Context): String {
            val existing = pendingResult
            if (existing != null && !existing.isDone) {
                return awaitResult(existing)
            }
            val future = CompletableFuture<String>()
            pendingResult = future
            val intent = Intent(context, VkLoginActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            return awaitResult(future)
        }

        private fun awaitResult(future: CompletableFuture<String>): String {
            return try {
                future.get(LOGIN_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (_: Throwable) {
                ""
            } ?: ""
        }
    }
}
