/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.util.Log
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
 * Задача 98: живой прогресс подключения. Go-слой публикует стадию и события
 * (wgTurnProgressState, JSON), UI опрашивает и рендерит. Стадии:
 * DNS → вход в VK → капча → TURN-сервер → DTLS → туннель готов.
 */

data class TurnProgressEvent(val stage: Int, val detail: String, val ts: Long) {
    val stageName: String get() = stageNames[stage] ?: ""
    companion object {
        val stageNames = mapOf(
            1 to "Поиск сервера", 2 to "Вход в VK", 3 to "Проверка капчи",
            4 to "Соединение с релеем", 5 to "Защищённый канал", 6 to "Запуск туннеля",
        )
    }
}

sealed interface TurnProgressUi {
    data object Idle : TurnProgressUi
    data class Connecting(
        val current: TurnProgressEvent?,
        val error: String?,
        val events: List<TurnProgressEvent>,
    ) : TurnProgressUi

    data class Connected(val events: List<TurnProgressEvent>) : TurnProgressUi
    data class Failed(val error: String, val events: List<TurnProgressEvent>) : TurnProgressUi
}

object TurnProgressTracker {
    private const val TAG = "WireGuard/TurnProgress"
    private const val POLL_MS = 350L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow<TurnProgressUi>(TurnProgressUi.Idle)
    val state: StateFlow<TurnProgressUi> = _state.asStateFlow()

    private var pollJob: Job? = null
    private var seenEvents = 0          // сколько событий из ring уже отдано в UI
    private var lastError: String? = null

    /** Начать отслеживание (при показе экрана прогресса). */
    fun start() {
        if (pollJob?.isActive == true) return
        seenEvents = fetch()?.optJSONArray("events")?.length() ?: 0
        lastError = null
        pollJob = scope.launch {
            while (isActive) {
                val json = fetch() ?: run { delay(POLL_MS); continue }
                val events = ArrayList<TurnProgressEvent>()
                val arr = json.optJSONArray("events")
                val total = arr?.length() ?: 0
                for (i in seenEvents until total) {
                    val o = arr?.optJSONObject(i) ?: continue
                    events.add(
                        TurnProgressEvent(
                            o.optInt("stage", 0), o.optString("detail", ""), o.optLong("ts", 0)
                        )
                    )
                }
                seenEvents = maxOf(seenEvents, total)
                val cur = json.optInt("stage", 0)
                val curDetail = json.optString("detail", "")
                val curEvent = if (cur in TurnProgressEvent.stageNames.keys)
                    TurnProgressEvent(cur, curDetail, json.optLong("ts", 0)) else null
                if (events.isNotEmpty() || curEvent != null) {
                    val prev = _state.value
                    val all = (prev.eventsOrNull() + events).takeLast(50)
                    // Ошибка старта публикуется Go-слоем со stage=7; запоминаем для показа.
                    events.lastOrNull { it.stage == 7 }?.let { lastError = it.detail }
                    if (cur == 7)
                        _state.value = TurnProgressUi.Connecting(null, lastError, all)
                    else
                        _state.value = TurnProgressUi.Connecting(curEvent, lastError, all)
                }
                delay(POLL_MS)
            }
        }
    }

    private fun TurnProgressUi.eventsOrNull(): List<TurnProgressEvent> = when (this) {
        is TurnProgressUi.Connecting -> events
        is TurnProgressUi.Connected -> events
        is TurnProgressUi.Failed -> events
        TurnProgressUi.Idle -> emptyList()
    }

    fun stop() {
        pollJob?.cancel()
        pollJob = null
    }

    /** Туннель поднялся — короткая зелёная пауза, UI закроется сам. */
    fun onConnected() {
        val prev = _state.value.eventsOrNull()
        _state.value = TurnProgressUi.Connected(prev)
    }

    /** setStateAsync бросил исключение — показываем человекочитаемую ошибку. */
    fun onFailed(error: String) {
        val prev = _state.value.eventsOrNull()
        _state.value = TurnProgressUi.Failed(error, prev)
    }

    fun reset() {
        _state.value = TurnProgressUi.Idle
        seenEvents = 0
        lastError = null
    }

    private fun fetch(): JSONObject? = try {
        val raw = TurnBackend.wgTurnProgressState()
        if (raw.isNullOrBlank()) null else JSONObject(raw)
    } catch (e: Throwable) {
        Log.d(TAG, "progress fetch failed: ${e.message}")
        null
    }
}
