/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.util.Log
import com.wireguard.android.BuildConfig
import com.wireguard.android.backend.TurnBackend
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Задача 98b (итерация 2 UI): единый источник состояния прогресса подключения.
 * Compact-бар в списке, expanded-карточка и виджет на детальном экране
 * подписаны на ОДИН этот StateFlow.
 *
 * Стадийный прогресс (не фейковый %): DNS 5% → вход в VK 15% → капча 35% →
 * TURN/DTLS 55% → рукопожатие WireGuard 75% → маршруты 90% → 100%.
 * Детекторы застревания по стадиям с порогами + подсказки человеческим языком.
 */

enum class TurnPhase { Idle, Connecting, NetworkChange, Connected, Failed }

enum class TurnStage(val label: String, val pct: Int, val stuckAfterMs: Long) {
    DNS("Поиск сервера", 5, 10_000),
    AUTH("Вход в VK", 15, 20_000),
    CAPTCHA("Проверка капчи", 35, 60_000),
    TURN("Соединение с релеем", 55, 20_000),
    DTLS("Защищённый канал", 55, 20_000),
    WG("Рукопожатие WireGuard", 75, 15_000),
    ROUTES("Маршруты", 90, 10_000),
}

data class TurnProgressEvent(val stage: Int, val detail: String, val ts: Long)

data class TurnProgressUi(
    val phase: TurnPhase = TurnPhase.Idle,
    val tunnelName: String? = null,
    val stage: TurnStage? = null,
    val detail: String = "",
    val stuckMs: Long? = null,      // застревание: сколько уже на этой стадии
    val hint: String? = null,       // подсказка человеческим языком
    val error: String? = null,
    val activePath: String? = null,  // «VK-релей (vk_link)» / «Прямое подключение»
    val events: List<TurnProgressEvent> = emptyList(),
)

object TurnProgressTracker {
    private const val TAG = "WireGuard/TurnProgress"
    private const val POLL_MS = 350L
    private const val CONNECTED_FLASH_MS = 2000L
    private const val ROUTES_STEP_MS = 700L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow(TurnProgressUi())
    val state: StateFlow<TurnProgressUi> = _state.asStateFlow()

    private var pollJob: Job? = null
    private var seenEvents = 0
    private var stageEnteredAt = 0L
    private var lastStage: TurnStage? = null

    /** Начать отслеживание подключения туннеля (тумблер ON). */
    fun beginTracking(tunnelName: String) {
        seenEvents = fetch()?.optJSONArray("events")?.length() ?: 0
        _state.value = TurnProgressUi(tunnelName = tunnelName, phase = TurnPhase.Connecting, activePath = _state.value.activePath)
        lastStage = null
        startPolling()
    }

    /** Туннель поднялся: короткая стадия «Маршруты» → зелёная вспышка → Idle. */
    fun onConnected(tunnelName: String) {
        val prev = _state.value
        _state.value = prev.copy(tunnelName = tunnelName, phase = TurnPhase.Connecting, stage = TurnStage.ROUTES, stuckMs = null, hint = null, error = null)
        scope.launch {
            delay(ROUTES_STEP_MS)
            _state.value = prev.copy(tunnelName = tunnelName, phase = TurnPhase.Connected, stage = null, stuckMs = null, hint = null, error = null)
            delay(CONNECTED_FLASH_MS)
            if (_state.value.phase == TurnPhase.Connected) {
                _state.value = TurnProgressUi(activePath = _state.value.activePath)
                stopPolling()
            }
        }
    }

    /** setStateAsync бросил исключение — красный статус с этапом, на котором застряло. */
    fun onFailed(tunnelName: String, error: String) {
        val prev = _state.value
        val stuck = stuckFor(prev)
        _state.value = prev.copy(
            tunnelName = tunnelName, phase = TurnPhase.Failed,
            stuckMs = stuck ?: prev.stuckMs,
            hint = hintFor(error) ?: hintFor(prev.detail),
            error = error,
        )
        stopPolling()
    }

    /** Смена сети (сценарий 21:42:26): бар показывает «смена сети, переподключение». */
    fun onNetworkChange() {
        val prev = _state.value
        if (prev.phase == TurnPhase.Idle) return
        _state.value = prev.copy(phase = TurnPhase.NetworkChange, stuckMs = null, hint = null)
        startPolling()
    }

    /** Активный путь: vk_link → через релей VK, иначе прямое. */
    fun setActivePath(mode: String?) {
        val path = when (mode) {
            "vk_link" -> "VK-релей (vk_link)"
            null, "" -> null
            else -> "Прямое подключение ($mode)"
        }
        _state.value = _state.value.copy(activePath = path)
    }

    fun isRelevant(tunnelName: String): Boolean =
        _state.value.tunnelName == tunnelName && _state.value.phase != TurnPhase.Idle

    private fun startPolling() {
        if (pollJob?.isActive == true) return
        pollJob = scope.launch {
            while (isActive) {
                if (_state.value.phase == TurnPhase.Connected || _state.value.phase == TurnPhase.Idle) {
                    delay(POLL_MS); continue
                }
                val json = fetch() ?: run { delay(POLL_MS); continue }
                val arr = json.optJSONArray("events")
                val total = arr?.length() ?: 0
                val newEvents = ArrayList<TurnProgressEvent>()
                for (i in seenEvents until total) {
                    val o = arr?.optJSONObject(i) ?: continue
                    newEvents.add(TurnProgressEvent(o.optInt("stage", 0), o.optString("detail", ""), o.optLong("ts", 0)))
                }
                seenEvents = maxOf(seenEvents, total)
                val cur = _state.value
                if (cur.phase == TurnPhase.Connected || cur.phase == TurnPhase.Idle) { delay(POLL_MS); continue }

                val goStage = json.optInt("stage", 0)
                val detail = json.optString("detail", "")
                if (goStage == 7) {
                    // Ошибка старта, опубликованная Go-слоем
                    _state.value = cur.copy(
                        phase = TurnPhase.Failed, error = detail.ifEmpty { "ошибка подключения" },
                        stuckMs = stuckFor(cur), hint = hintFor(detail),
                    )
                    stopPolling()
                    delay(POLL_MS); continue
                }
                val stage = goStageMap[goStage]
                var updated = cur
                if (stage != null) {
                    if (stage != lastStage) {
                        lastStage = stage
                        stageEnteredAt = System.currentTimeMillis()
                    }
                    updated = cur.copy(
                        phase = TurnPhase.Connecting, stage = stage, detail = detail,
                        events = (cur.events + newEvents).takeLast(50),
                    )
                    // детектор застревания по стадии
                    val inStage = System.currentTimeMillis() - stageEnteredAt
                    if (inStage > stage.stuckAfterMs) {
                        updated = updated.copy(
                            stuckMs = inStage,
                            hint = hintFor(detail) ?: defaultStuckHint(stage),
                        )
                    } else {
                        updated = updated.copy(stuckMs = null, hint = hintFor(detail))
                    }
                } else if (newEvents.isNotEmpty()) {
                    updated = cur.copy(events = (cur.events + newEvents).takeLast(50))
                }
                _state.value = updated
                delay(POLL_MS)
            }
        }
    }

    private fun stopPolling() {
        pollJob?.cancel()
        pollJob = null
    }

    private fun stuckFor(cur: TurnProgressUi): Long? =
        cur.stage?.let { if (stageEnteredAt > 0) System.currentTimeMillis() - stageEnteredAt else null }?.takeIf { it > 0 }

    private val goStageMap = mapOf(
        1 to TurnStage.DNS, 2 to TurnStage.AUTH, 3 to TurnStage.CAPTCHA,
        4 to TurnStage.TURN, 5 to TurnStage.DTLS, 6 to TurnStage.WG,
    )

    /** Подсказки человеческим языком по характерным признакам ошибки. */
    fun hintFor(text: String): String? {
        val t = text.lowercase()
        return when {
            "i/o timeout" in t || "read timed out" in t ->
                "сеть блокирует соединение; смена сети может помочь"
            "check status: bot" in t || "captcha_wait" in t || "error_limit" in t ->
                "капча: попробуйте позже"
            "network is unreachable" in t || "no route to host" in t ->
                "сеть недоступна; проверьте интернет"
            "operation not permitted" in t || "eperm" in t ->
                "нет разрешения на VPN-соединение"
            "resolve" in t && ("dns" in t || "адрес" in t) ->
                "не удаётся найти сервер (DNS); смена сети может помочь"
            "all known ips" in t || "все известные ip" in t ->
                "сеть оператора блокирует адреса VK; смена сети может помочь"
            else -> null
        }
    }

    private fun defaultStuckHint(stage: TurnStage): String = when (stage) {
        TurnStage.DNS -> "DNS не отвечает; смена сети может помочь"
        TurnStage.AUTH -> "серверы VK не отвечают; смена сети может помочь"
        TurnStage.CAPTCHA -> "капча идёт долго; при повторах — попробуйте позже"
        TurnStage.TURN, TurnStage.DTLS -> "релей не отвечает; смена сети может помочь"
        TurnStage.WG -> "рукопожатие WireGuard не проходит; проверьте интернет"
        TurnStage.ROUTES -> "маршруты применяются медленно"
    }

    /* ==================== debug-инструменты (только debug-сборки) ==================== */

    /** Демо-прогон стадий для снятия скриншотов без реальной сети. */
    fun debugDemo(tunnelName: String) {
        if (!BuildConfig.DEBUG) return
        beginTracking(tunnelName)
        scope.launch {
            val stages = listOf(
                TurnStage.DNS to "определяем адрес сервера",
                TurnStage.AUTH to "вход в VK",
                TurnStage.CAPTCHA to "проверка капчи",
                TurnStage.TURN to "соединение с TURN-сервером",
                TurnStage.DTLS to "защищённый канал (DTLS)",
                TurnStage.WG to "рукопожатие WireGuard",
            )
            var acc = emptyList<TurnProgressEvent>()
            stages.forEach { (s, d) ->
                acc = acc + TurnProgressEvent(goStageOf(s), d, System.currentTimeMillis())
                _state.value = _state.value.copy(
                    phase = TurnPhase.Connecting, stage = s, detail = d, events = acc,
                    stuckMs = null, hint = null, error = null,
                )
                delay(800)
            }
            onConnected(tunnelName)
        }
    }

    /** Инжект фейкового сбоя (демо красного статуса). */
    fun debugInjectFailure() {
        if (!BuildConfig.DEBUG) return
        val cur = _state.value
        val stage = cur.stage ?: TurnStage.CAPTCHA
        _state.value = cur.copy(
            phase = TurnPhase.Failed, stage = stage, detail = cur.detail.ifEmpty { "проверка капчи" },
            stuckMs = cur.stuckMs ?: 42_000, error = "dial tcp 95.213.56.1:443: i/o timeout (демо)",
            hint = "сеть блокирует соединение; смена сети может помочь",
        )
    }

    private fun goStageOf(s: TurnStage): Int = when (s) {
        TurnStage.DNS -> 1; TurnStage.AUTH -> 2; TurnStage.CAPTCHA -> 3
        TurnStage.TURN -> 4; TurnStage.DTLS -> 5; TurnStage.WG -> 6; TurnStage.ROUTES -> 6
    }

    private fun fetch(): JSONObject? = try {
        val raw = TurnBackend.wgTurnProgressState()
        if (raw.isNullOrBlank()) null else JSONObject(raw)
    } catch (e: Throwable) {
        Log.d(TAG, "progress fetch failed: ${e.message}")
        null
    }
}
