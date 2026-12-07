/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.util.Log
import com.wireguard.android.backend.TurnBackend
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address

/**
 * Lightweight manager for per-tunnel TURN client processes and logs.
 *
 * Uses PhysicalNetworkMonitor to track stable internet connections and 
 * triggers restarts when the underlying network or IP changes.
 */
class TurnProxyManager(private val context: Context) {
    private val scope = CoroutineScope(Dispatchers.IO)

    sealed interface TurnStartResult {
        data object Success : TurnStartResult

        /** superseded: запуск вытеснен новым (тумблер OFF→ON) — сбой протух, карточку не роняет (98d). */
        data class Failure(val code: Int, val message: String, val superseded: Boolean = false) : TurnStartResult
    }

    // Mirror of start error codes in turn-client.go wgTurnProxyStart (keep in sync!)
    private val startErrResolvePeer = -11
    private val startErrBindLocal = -12
    private val startErrDtlsCert = -13
    private val startErrCancelled = -14
    private val startErrStreamFail = -15
    // Задача 98c: логин VK (auth + капча) не завершился за 5 минут. Не ретраится:
    // повтор снова начал бы логин с нуля и серия из 4 попыток растянулась бы на 20 мин.
    private val startErrLoginTimeout = -16
    // Задача 98d: VK API 9005 «Call requires auth: anonymous calls are disabled» —
    // VK закрыл анонимный вход в этот звонок. Терминальная ошибка: не ретраим ни в
    // Go, ни здесь — нужна свежая ссылка звонка или вход в VK (действие пользователя).
    private val startErrVkAuthDisabled = -17
     
    // State
    private var activeTunnelName: String? = null
    private var activeSettings: TurnSettings? = null
    @Volatile private var userInitiatedStop: Boolean = false

    // Задача 98d: эпоха запусков TURN. Каждое начало (onTunnelEstablished) и каждый
    // ручной стоп (stopForTunnel) инкрементируют её. Сбой запуска, чья эпоха уже не
    // последняя, протух: показывать его нельзя — он перебьёт статус свежего запуска
    // (сценарий оператора: OFF→ON мгновенно показывал «Ошибка: …context canceled»
    // от предыдущего запуска).
    private val startEpoch = java.util.concurrent.atomic.AtomicLong(0)
    
    // Network tracking
    private val networkMonitor = PhysicalNetworkMonitor(context)
    @Volatile private var lastKnownNetwork: Network? = null
    
    init {
        networkMonitor.start()

        // TZ93.1: авторизованный VK-флоу. Регистрируем обработчик входа — Go
        // зовёт onVkLoginRequired из фетчера кредов, когда сессии нет или она
        // истекла; экран входа (свой аккаунт пользователя) открывается прямо
        // при подключении. Путь файла сессии — Go сам восстановит сохранённый
        // вход и будет персистить обновления (0600, приватный каталог).
        TurnBackend.setVkLoginHandler { com.wireguard.android.activity.VkLoginActivity.login(context) }
        try {
            TurnBackend.wgTurnSetVkLoginPath(
                java.io.File(context.filesDir, "vk_login.json").absolutePath
            )
        } catch (e: Throwable) {
            Log.w(TAG, "wgTurnSetVkLoginPath failed: ${e.message}")
        }

        // TZ93.3b: экран вкл/выкл — low-power для keepalive стримов (реже
        // при простое с выключенным экраном, мгновенный burst при включении).
        val screenReceiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(c: Context?, i: android.content.Intent?) {
                try {
                    when (i?.action) {
                        android.content.Intent.ACTION_SCREEN_OFF -> TurnBackend.wgTurnSetLowPower(true)
                        android.content.Intent.ACTION_SCREEN_ON -> TurnBackend.wgTurnSetLowPower(false)
                    }
                } catch (e: Throwable) {
                    Log.w(TAG, "wgTurnSetLowPower failed: ${e.message}")
                }
            }
        }
        try {
            val screenFilter = android.content.IntentFilter().apply {
                addAction(android.content.Intent.ACTION_SCREEN_OFF)
                addAction(android.content.Intent.ACTION_SCREEN_ON)
            }
            if (Build.VERSION.SDK_INT >= 33) {
                context.registerReceiver(screenReceiver, screenFilter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(screenReceiver, screenFilter)
            }
        } catch (e: Throwable) {
            Log.w(TAG, "screen receiver registration failed: ${e.message}")
        }

        scope.launch {
            networkMonitor.bestNetwork.collectLatest { network ->
                if (network != null) {
                    handleNetworkChange(network)
                }
            }
        }
    }

    /**
     * Central handler for network changes from PhysicalNetworkMonitor.
     * The monitor already provides debounced stable networks.
     */
    private suspend fun handleNetworkChange(network: Network) {
        if (userInitiatedStop || activeTunnelName == null) return

        // 1. Initial baseline setting
        if (lastKnownNetwork == null) {
            Log.d(TAG, "Setting initial network baseline: $network")
            lastKnownNetwork = network
            return
        }

        // 2. Stability check
        if (lastKnownNetwork == network) {
            Log.d(TAG, "Network state stable for $network")
            return
        }

        // 3. Real change confirmed
        Log.d(TAG, "Network change confirmed: $network. Restarting TURN.")
        // Задача 98c: индикатор «Смена сети» привязан к активному туннелю — даже если
        // отслеживание уже сброшено (после успешного подключения), оно начинается заново.
        TurnProgressTracker.onNetworkChange(activeTunnelName)
        lastKnownNetwork = network
        performRestartSequence()
    }

    private suspend fun performRestartSequence() {
        if (userInitiatedStop || activeTunnelName == null) return

        Log.d(TAG, "Stopping TURN proxy for restart...")
        TurnBackend.wgTurnProxyStop()
        
        // Critical: Notify Go backend to clear internal socket states/DNS cache
        Log.d(TAG, "Notifying Go layer of network change...")
        TurnBackend.wgNotifyNetworkChange()
        
        delay(500) // Give Go minimal time to react

        val name = activeTunnelName ?: return
        val settings = activeSettings ?: return

        var attempts = 0
        while (currentCoroutineContext().isActive && !userInitiatedStop) {
            attempts++
            Log.d(TAG, "Starting TURN for $name (Attempt $attempts)")
            
            when (val result = startForTunnelInternal(name, settings)) {
                TurnStartResult.Success -> {
                    Log.d(TAG, "TURN restarted successfully on attempt $attempts")
                    // Переподключение при смене сети не проходит через TunnelManager:
                    // туннель WG остаётся поднятым, успех прокси и есть завершение.
                    TurnProgressTracker.onConnected(name)
                    return // Exit loop on success
                }
                is TurnStartResult.Failure -> {
                    Log.w(TAG, "TURN restart attempt $attempts failed: ${result.message}")
                }
            }

            // Exponential backoff logic
            val delayMs = when {
                attempts <= 2 -> 2000L
                attempts <= 5 -> 5000L
                else -> 15000L
            }
            Log.w(TAG, "Restart failed, retrying in ${delayMs}ms...")
            delay(delayMs)
        }
    }

    private data class Instance(
        val log: StringBuilder = StringBuilder(),
        @Volatile var running: Boolean = false,
    )

    private val instances = ConcurrentHashMap<String, Instance>()
    // Mutex to serialize start/stop operations and prevent race conditions between
    // onTunnelEstablished and handleNetworkChange
    private val operationMutex = kotlinx.coroutines.sync.Mutex()

    /**
     * Called once VpnService is ready and TURN should gate WireGuard startup.
     */
    suspend fun onTunnelEstablished(tunnelName: String, turnSettings: TurnSettings?): TurnStartResult {
        Log.d(TAG, "onTunnelEstablished called for tunnel: $tunnelName")

        // Задача 98c: прогресс должен появляться при ЛЮБОМ способе подключения —
        // тумблер, восстановление после рестарта приложения, Always-on. Раньше
        // beginTracking вызывался только из тумблера, и после рестарта интерфейс
        // прогресса не появлялся.
        TurnProgressTracker.ensureTracking(tunnelName)

        // Reset state for new session
        activeTunnelName = tunnelName
        activeSettings = turnSettings
        userInitiatedStop = false
        
        // Initialize network baseline for the new session
        lastKnownNetwork = networkMonitor.currentNetwork
        Log.d(TAG, "Initial network for tunnel session: $lastKnownNetwork")

        if (turnSettings == null || !turnSettings.enabled) {
            Log.d(TAG, "TURN not enabled, skipping")
            return TurnStartResult.Success
        }

        // FIX-3 (v1.8.0): single-flight. If the proxy is already running for this
        // tunnel (tunnel restore racing a manual toggle, or WG re-establishing
        // while the TURN session is healthy), skip the stop/restart bounce.
        if (instances[tunnelName]?.running == true) {
            Log.i(TAG, "TURN proxy already running for \"$tunnelName\", skipping restart")
            appendLogLine(tunnelName, "TURN proxy already running, skipping restart")
            return TurnStartResult.Success
        }

        val epoch = startEpoch.incrementAndGet()
        val result = startWithRetry(tunnelName, turnSettings, epoch)

        if (result is TurnStartResult.Failure && epoch != startEpoch.get()) {
            // Задача 98d: запуск вытеснен (тумблер OFF/ON или стоп) — его сбой относится
            // к прошлому запуску и не должен показываться как ошибка подключения.
            Log.w(TAG, "Stale TURN start failure for \"$tunnelName\" (epoch $epoch != ${startEpoch.get()}), superseded: ${result.message}")
            return result.copy(superseded = true)
        }

        if (result == TurnStartResult.Success) {
            // After initial start, allow network changes to trigger restarts.
            // We delay slightly to ensure we don't catch the immediate network fluctuation caused by VPN itself.
            scope.launch {
                delay(2000)
                Log.d(TAG, "Initialization phase complete, network monitoring active")
            }
        }

        return result
    }

    /**
     * FIX-2 (v1.8.0): retry the INITIAL TURN start on transient failures
     * (DNS resolve / local bind). performRestartSequence already retries on
     * network changes, but the initial start was single-shot: with the network
     * down it failed instantly with a bare error (2026-10-09 16:47 class).
     * Network gate: while offline, wait for connectivity (up to 45s) instead
     * of burning attempts.
     */
    private suspend fun startWithRetry(tunnelName: String, settings: TurnSettings, epoch: Long): TurnStartResult {
        var attempts = 0
        // startEpoch.get() == epoch: запуск вытеснен — ретраи не имеют смысла (98d)
        while (currentCoroutineContext().isActive && !userInitiatedStop && startEpoch.get() == epoch) {
            attempts++
            val result = startForTunnelInternal(tunnelName, settings)
            if (result is TurnStartResult.Success) return result
            val failure = result as TurnStartResult.Failure
            val retryable = failure.code == startErrResolvePeer ||
                    failure.code == startErrBindLocal ||
                    failure.code == startErrStreamFail
            Log.w(TAG, "TURN start attempt $attempts failed: ${failure.message} (retryable=$retryable)")
            if (!retryable || attempts >= 4) return result
            val networkUp = withTimeoutOrNull(45_000L) {
                networkMonitor.bestNetwork.first { it != null }
            } != null
            if (!networkUp) {
                Log.w(TAG, "No network for 45s, giving up TURN start: ${failure.message}")
                return result
            }
            val delayMs = if (attempts <= 2) 2000L else 6000L
            Log.w(TAG, "TURN start retry in ${delayMs}ms (attempt ${attempts + 1}/4)")
            delay(delayMs)
        }
        return TurnStartResult.Failure(startErrCancelled, "TURN startup cancelled")
    }

    suspend fun startForTunnel(tunnelName: String, settings: TurnSettings): TurnStartResult {
        return startForTunnelInternal(tunnelName, settings)
    }
    
    private suspend fun startForTunnelInternal(tunnelName: String, settings: TurnSettings): TurnStartResult =
        withContext(Dispatchers.IO) {
            operationMutex.lock()
            try {
                if (!currentCoroutineContext().isActive) {
                    Log.d(TAG, "startForTunnelInternal cancelled before execution")
                    return@withContext TurnStartResult.Failure(ERROR_START_CANCELLED, "TURN startup cancelled")
                }

                val instance = instances.getOrPut(tunnelName) { Instance() }
                instance.running = false

                Log.d(TAG, "Stopping any existing TURN proxy...")
                TurnBackend.wgTurnProxyStop()
                // Give Go runtime a moment to fully clean up goroutines
                delay(200)

                // Wait for JNI to be registered
                val jniReady = TurnBackend.waitForVpnServiceRegistered(2000)
                if (!jniReady) {
                    Log.e(TAG, "TIMEOUT waiting for JNI registration!")
                    return@withContext TurnStartResult.Failure(
                        ERROR_VPN_SERVICE_NOT_READY,
                        "TURN startup failed: VpnService was not registered in time"
                    )
                }

                // If network is still null, try one quick re-poll from monitor
                if (lastKnownNetwork == null) {
                    lastKnownNetwork = networkMonitor.currentNetwork
                    if (lastKnownNetwork == null) {
                        Log.w(TAG, "Network still null, waiting 500ms for PhysicalNetworkMonitor...")
                        delay(500)
                        lastKnownNetwork = networkMonitor.currentNetwork
                    }
                }

                TurnProgressTracker.ensureTracking(tunnelName)
                TurnProgressTracker.setActivePath(settings.mode)
                val networkHandle = lastKnownNetwork?.getNetworkHandle() ?: 0L
                val networkType = getNetworkTypeString(lastKnownNetwork)
                Log.d(TAG, "Starting TURN proxy for $tunnelName with network: $lastKnownNetwork (type=$networkType, handle=$networkHandle)")

                // Wrap key must be set in tunnel config (Advanced section)
                // If empty — proxy_v1 mode will not use SRTP-mimicry wrap (slower but functional)
                val wrapKey = settings.wrapKey.ifBlank {
                    Log.w(TAG, "Wrap key is empty — using default wrap key (server requires wrap mode)")
                    "e979270b5240918e9f3764b0daf9bd825f6d95185481926407435665b37e53ca"
                }
                val ret = TurnBackend.wgTurnProxyStart(
                    settings.peer, settings.vkLink, settings.mode, settings.streams,
                    if (settings.useUdp) 1 else 0,
                    "127.0.0.1:${settings.localPort}",
                    settings.turnIp,
                    settings.turnPort,
                    settings.peerType,
                    settings.streamsPerCred,
                    settings.watchdogTimeout,
                    networkHandle,
                    wrapKey,
                    settings.endpointIp
                )

                val listenAddr = "127.0.0.1:${settings.localPort}"
                if (ret == TurnBackend.WG_TURN_PROXY_SUCCESS) {
                    instance.running = true
                    val msg = "TURN started for tunnel \"$tunnelName\" listening on $listenAddr"
                    Log.d(TAG, msg)
                    appendLogLine(tunnelName, msg)
                    TurnStartResult.Success
                } else {
                    val msg = when (ret) {
                        TurnBackend.WG_TURN_PROXY_ERROR_VK_LINK_EXPIRED ->
                            "TURN startup failed: VK call link expired"
                        startErrResolvePeer -> "Failed to start TURN proxy: cannot resolve TURN server address (DNS/network). Check network connection. (error $ret)"
                        startErrBindLocal -> "Failed to start TURN proxy: local UDP port is busy or unavailable. (error $ret)"
                        startErrDtlsCert -> "Failed to start TURN proxy: DTLS certificate generation failed. (error $ret)"
                        startErrCancelled -> "Failed to start TURN proxy: startup was cancelled by restart or tunnel stop. (error $ret)"
                        startErrStreamFail -> "Failed to start TURN proxy: no TURN stream became ready in time (network or credentials). (error $ret)"
                        startErrLoginTimeout -> "Failed to start TURN proxy: VK login (auth/captcha) did not finish in 5 minutes — network too slow or VK unavailable. (error $ret)"
                        startErrVkAuthDisabled -> "Failed to start TURN proxy: VK disabled anonymous access to this call (VK API 9005, anonymous calls are disabled). Log in to your VK account — the login screen opens automatically during connection; a fresh join link (create a new VK call and update it in the tunnel config) only helps anonymous mode. (error $ret)"
                        else -> "Failed to start TURN proxy (error $ret)"
                    }
                    Log.e(TAG, msg)
                    appendLogLine(tunnelName, msg)
                    TurnStartResult.Failure(ret, msg)
                }
            } finally {
                operationMutex.unlock()
            }
        }

    suspend fun stopForTunnel(tunnelName: String) =
        withContext(Dispatchers.IO) {
            userInitiatedStop = true
            // Задача 98d: стоп вытесняет любой идущий запуск — его поздний сбой протухнет.
            startEpoch.incrementAndGet()
            activeTunnelName = null
            activeSettings = null
            lastKnownNetwork = null

            // Stop TURN proxy BEFORE acquiring mutex to avoid deadlock with startup wait
            TurnBackend.wgTurnProxyStop()
            // Save accumulated DNS cache + metrics to disk for next launch
            try {
                TurnBackend.wgSaveDnsCacheNow()
            } catch (e: Throwable) {
                Log.w(TAG, "DNS cache save failed: ${e.message}")
            }

            operationMutex.lock()
            try {
                val instance = instances[tunnelName] ?: return@withContext
                instance.running = false
                val msg = "TURN stopped for tunnel \"$tunnelName\""
                Log.d(TAG, msg)
                appendLogLine(tunnelName, msg)
            } finally {
                operationMutex.unlock()
            }
        }

    fun isRunning(tunnelName: String): Boolean {
        return instances[tunnelName]?.running == true
    }

    fun getLog(tunnelName: String): String {
        return instances[tunnelName]?.log?.toString() ?: ""
    }

    fun clearLog(tunnelName: String) {
        instances[tunnelName]?.log?.setLength(0)
    }

    fun appendLogLine(tunnelName: String, line: String) {
        val instance = instances.getOrPut(tunnelName) { Instance() }
        val builder = instance.log
        synchronized(builder) {
            if (builder.isNotEmpty()) {
                builder.append('\n')
            }
            builder.append(line)
            if (builder.length > MAX_LOG_CHARS) builder.delete(0, builder.length - MAX_LOG_CHARS)
        }
    }

    /**
     * Returns a string representation of the network type (wifi, cellular, lan, unknown).
     */
    private fun getNetworkTypeString(network: Network?): String {
        if (network == null) return "unknown"

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(network)

        return when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "lan"
            else -> "unknown"
        }
    }

    companion object {
        private const val TAG = "WireGuard/TurnProxyManager"
        private const val MAX_LOG_CHARS = 128 * 1024
        private const val ERROR_VPN_SERVICE_NOT_READY = -1001
        private const val ERROR_START_CANCELLED = -1002
    }
}


/** Задача 98d: запуск TURN вытеснен новым (тумблер OFF→ON) — не ошибка пользователя. */
class TurnSupersededException(message: String) : Exception(message)
