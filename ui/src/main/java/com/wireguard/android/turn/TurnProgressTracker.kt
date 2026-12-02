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
 * Единый источник состояния прогресса подключения (задачи 98b/98c). Один
 * StateFlow, на который подписаны виджет в списке и виджет на детальном экране.
 *
 * Стадийный прогресс (не фейковый %): DNS 5% → вход в VK 15% → капча 35% →
 * TURN/DTLS 55% → рукопожатие WireGuard 75% → маршруты 90% → 100%.
 * Детекторы застревания по стадиям + подсказки человеческим языком. Для стадий
 * логина VK показывается остаток до таймаута (5 минут, см. loginTimeout в Go).
 *
 * Задача 98c: отслеживание стартует из ЛЮБОГО пути подключения — тумблер,
 * восстановление после рестарта приложения, переподключение при смене сети
 * (ensureTracking из TurnProxyManager) — и завершается по состоянию туннеля
 * (ObservableTunnel.onStateChanged → onConnected / onTunnelDown).
 */

enum class TurnPhase { Idle, Connecting, NetworkChange, Connected, Failed }

enum class TurnStage(
    val label: String,
    val pct: Int,
    val stuckAfterMs: Long,
    val isLogin: Boolean = false,
) {
    DNS("Поиск сервера", 5, 10_000),
    AUTH("Вход в VK", 15, 45_000, isLogin = true),
    CAPTCHA("Проверка капчи", 35, 120_000, isLogin = true),
    TURN("Соединение с релеем", 55, 20_000),
    DTLS("Защищённый канал", 55, 20_000),
    WG("Рукопожатие WireGuard", 75, 15_000),
    ROUTES("Настройка маршрутов", 90, 10_000),
}

data class TurnProgressEvent(val stage: Int, val detail: String, val ts: Long)

data class TurnProgressUi(
    val phase: TurnPhase = TurnPhase.Idle,
    val tunnelName: String? = null,
    val stage: TurnStage? = null,
    val detail: String = "",
    val stuckMs: Long? = null,          // застревание: сколько уже на этой стадии
    val hint: String? = null,           // подсказка человеческим языком
    val error: String? = null,
    val activePath: String? = null,     // «VK-релей (vk_link)» / «Прямое подключение»
    val events: List<TurnProgressEvent> = emptyList(),
    val stageDurations: Map<TurnStage, Long> = emptyMap(),  // мс на каждую завершённую стадию
    val startedAt: Long? = null,        // момент начала подключения
    val loginDeadlineAt: Long? = null,  // дедлайн логина VK (5 минут), пока идёт вход
)

object TurnProgressTracker {
    private const val TAG = "WireGuard/TurnProgress"
    private const val POLL_MS = 350L
    private const val CONNECTED_FLASH_MS = 2000L
    private const val ROUTES_STEP_MS = 700L
    const val LOGIN_TIMEOUT_MS = 5 * 60 * 1000L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow(TurnProgressUi())
    val state: StateFlow<TurnProgressUi> = _state.asStateFlow()

    private var pollJob: Job? = null
    private var seenEvents = 0
    private var stageEnteredAt = 0L
    private var lastStage: TurnStage? = null
    private val durations = HashMap<TurnStage, Long>()
    private var demoMode = false            // debug-демо: poll-цикл не перетирает сценарий
    private val suppressDown = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Начать отслеживание подключения туннеля (сбрасывает предыдущее состояние). */
    fun beginTracking(tunnelName: String, phase: TurnPhase = TurnPhase.Connecting) {
        demoMode = false
        seenEvents = fetch()?.optJSONArray("events")?.length() ?: 0
        durations.clear()
        lastStage = null
        stageEnteredAt = 0
        _state.value = TurnProgressUi(
            tunnelName = tunnelName, phase = phase,
            activePath = _state.value.activePath, startedAt = System.currentTimeMillis(),
        )
        startPolling()
    }

    /**
     * Задача 98c: гарантировать, что подключение туннеля отслеживается.
     * Вызывается из TurnProxyManager.startForTunnelInternal — общего узла всех
     * путей (тумблер, рестарт приложения, смена сети). Если отслеживание уже
     * идёт — не сбрасывает его.
     */
    fun ensureTracking(tunnelName: String) {
        val st = _state.value
        // Задача 98d: новый запуск не наследует прошлую ошибку — иначе после OFF→ON
        // карточка мгновенно показывала старую «Ошибку» вместо «Подключения».
        if (!isRelevant(tunnelName) || (st.tunnelName == tunnelName && st.phase == TurnPhase.Failed)) {
            Log.d(TAG, "ensureTracking: begin tracking \"$tunnelName\" (phase was ${st.phase})")
            beginTracking(tunnelName)
        }
        // После ошибки poll-цикл остановлен — новый прогон Go должен оживить индикатор
        startPolling()
    }

    /** Задача 98d: следующий onTunnelDown — откат оптимистичного UP протухшего запуска; пропустить. */
    fun suppressNextDown() { suppressDown.set(true) }

    /** Пользователь сам выключил туннель — прогресс уходит без «ошибки». */
    fun onUserStop(tunnelName: String) {
        if (_state.value.tunnelName == tunnelName) reset()
    }

    fun reset() {
        stopPolling()
        _state.value = TurnProgressUi(activePath = _state.value.activePath)
    }

    /** Туннель поднялся: короткая стадия «Маршруты» → зелёная вспышка → Idle. */
    fun onConnected(tunnelName: String) {
        val prev = _state.value
        if (!isRelevant(tunnelName) || prev.phase == TurnPhase.Connected) return
        // Тумблер, TunnelManager и переподключение при смене сети сообщают об успехе
        // независимо — обрабатываем только первый вызов серии.
        if (prev.phase == TurnPhase.Connecting && prev.stage == TurnStage.ROUTES) return
        _state.value = prev.copy(
            phase = TurnPhase.Connecting, stage = TurnStage.ROUTES, detail = "",
            stuckMs = null, hint = null, error = null, loginDeadlineAt = null,
        )
        scope.launch {
            delay(ROUTES_STEP_MS)
            if (_state.value.tunnelName != tunnelName || _state.value.phase != TurnPhase.Connecting) return@launch
            _state.value = _state.value.copy(
                phase = TurnPhase.Connected, stage = null, detail = "",
                stuckMs = null, hint = null, error = null,
            )
            delay(CONNECTED_FLASH_MS)
            if (_state.value.phase == TurnPhase.Connected) reset()
        }
    }

    /** setStateAsync бросил исключение — красный статус с этапом, на котором застряло. */
    fun onFailed(tunnelName: String, error: String) {
        val prev = _state.value
        if (prev.tunnelName != tunnelName || prev.phase == TurnPhase.Connected) return
        // При быстром сбое poll мог не успеть увидеть стадию — берём последнюю из Go
        var stage = prev.stage
        if (stage == null) fetch()?.let { j -> goStageMap[j.optInt("stage", 0)]?.let { stage = it } }
        _state.value = prev.copy(
            phase = TurnPhase.Failed,
            stage = stage,
            stuckMs = if (stage == prev.stage) stuckFor(prev) else null,
            hint = hintFor(error) ?: hintFor(prev.detail),
            error = error,
            loginDeadlineAt = null,
        )
        stopPolling()
    }

    /**
     * Туннель ушёл в DOWN, пока шло подключение (сбой восстановления после
     * рестарта и т.п.) — показываем это как ошибку, если причина ещё не известна.
     */
    fun onTunnelDown(tunnelName: String) {
        if (suppressDown.compareAndSet(true, false)) {
            Log.d(TAG, "onTunnelDown: suppressed (rollback of a superseded start)")
            return
        }
        val prev = _state.value
        if (prev.tunnelName != tunnelName) return
        if (prev.phase == TurnPhase.Connecting || prev.phase == TurnPhase.NetworkChange)
            onFailed(tunnelName, "подключение прервано")
    }

    /** Смена сети (сценарий 21:42:26): «Смена сети — переподключаемся». */
    fun onNetworkChange(tunnelName: String?) {
        if (tunnelName == null) return
        val prev = _state.value
        _state.value = if (isRelevant(tunnelName))
            prev.copy(phase = TurnPhase.NetworkChange, stuckMs = null, hint = null)
        else
            TurnProgressUi(
                tunnelName = tunnelName, phase = TurnPhase.NetworkChange,
                activePath = prev.activePath, startedAt = System.currentTimeMillis(),
            )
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
                delay(POLL_MS)
                if (demoMode) continue
                val cur = _state.value
                if (cur.phase == TurnPhase.Idle || cur.phase == TurnPhase.Connected) continue
                val json = fetch() ?: continue
                val arr = json.optJSONArray("events")
                val total = arr?.length() ?: 0
                val wrapped = total < seenEvents             // кольцо Go переполнилось — начался новый прогон
                if (wrapped) seenEvents = 0
                val newEvents = ArrayList<TurnProgressEvent>()
                for (i in seenEvents until total) {
                    val o = arr?.optJSONObject(i) ?: continue
                    newEvents.add(TurnProgressEvent(o.optInt("stage", 0), o.optString("detail", ""), o.optLong("ts", 0)))
                }
                seenEvents = maxOf(seenEvents, total)
                val now = System.currentTimeMillis()

                val goStage = json.optInt("stage", 0)
                val detail = json.optString("detail", "")
                // Новый прогон Go: первое событие любого старта — стадия DNS.
                val newRun = wrapped || newEvents.any { it.stage == 1 }

                // Фазы «смена сети» и «ошибка» держатся, пока Go не начал новый прогон
                // (иначе устаревшая стадия 7 / READY перетирала бы их сразу).
                if ((cur.phase == TurnPhase.NetworkChange || cur.phase == TurnPhase.Failed) && !newRun) {
                    if (newEvents.isNotEmpty())
                        _state.value = cur.copy(events = (cur.events + newEvents).takeLast(50))
                    continue
                }
                if (newRun) {
                    lastStage = null
                    stageEnteredAt = 0
                    durations.clear()
                }
                if (goStage == 7) {
                    _state.value = cur.copy(
                        phase = TurnPhase.Failed, error = detail.ifEmpty { "ошибка подключения" },
                        stuckMs = stuckFor(cur), hint = hintFor(detail), loginDeadlineAt = null,
                        events = (cur.events + newEvents).takeLast(50),
                    )
                    stopPolling()
                    continue
                }

                val stage = goStageMap[goStage]
                if (stage == null) {
                    if (newEvents.isNotEmpty())
                        _state.value = cur.copy(events = (cur.events + newEvents).takeLast(50))
                    continue
                }
                if (stage != lastStage) {
                    lastStage?.let { prev -> if (stageEnteredAt > 0) durations[prev] = now - stageEnteredAt }
                    lastStage = stage
                    stageEnteredAt = now
                }
                var updated = cur.copy(
                    phase = TurnPhase.Connecting, stage = stage, detail = detail,
                    events = (cur.events + newEvents).takeLast(50),
                    stageDurations = HashMap(durations),
                    loginDeadlineAt = if (stage.isLogin)
                        (cur.loginDeadlineAt ?: (cur.startedAt ?: now) + LOGIN_TIMEOUT_MS) else null,
                    error = null,
                    startedAt = cur.startedAt ?: now,
                )
                val inStage = now - stageEnteredAt
                if (inStage > stage.stuckAfterMs) {
                    updated = updated.copy(stuckMs = inStage, hint = hintFor(detail) ?: defaultStuckHint(stage))
                } else {
                    updated = updated.copy(stuckMs = null, hint = hintFor(detail))
                }
                _state.value = updated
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
            "9005" in t || "anonymous calls are disabled" in t || "анонимный вход" in t ->
                "VK закрыл анонимный вход в этот звонок. Нужна свежая ссылка звонка (создать новый VK-звонок и обновить её в конфиге туннеля) или вход в VK"
            "did not finish in 5 minutes" in t || "login timeout" in t ->
                "вход в VK не завершился за 5 минут: сеть слишком медленная или VK недоступен; смените сеть и попробуйте снова"
            "no turn stream became ready" in t ->
                "релей не ответил вовремя; попробуйте ещё раз или смените сеть"
            "i/o timeout" in t || "read timed out" in t || "deadline exceeded" in t ->
                "сеть блокирует соединение; смена сети может помочь"
            "check status: bot" in t || "captcha_wait" in t || "error_limit" in t ||
                ("captcha" in t && "rate" in t) || ("капч" in t && "повтор" in t) ->
                "капча: попробуйте позже"
            "network is unreachable" in t || "no route to host" in t ->
                "сеть недоступна; проверьте интернет"
            "operation not permitted" in t || "eperm" in t ->
                "нет разрешения на VPN-соединение"
            "resolve" in t && ("dns" in t || "адрес" in t) ->
                "не удаётся найти сервер (DNS); смена сети может помочь"
            "all known ips" in t || "все известные ip" in t || "exhausted" in t ->
                "сеть оператора блокирует адреса VK; смена сети может помочь"
            "create interface" in t ->
                "не удалось создать VPN-интерфейс; перезапустите приложение"
            "прервано" in t ->
                "подключение прервано; попробуйте ещё раз"
            else -> null
        }
    }

    private fun defaultStuckHint(stage: TurnStage): String = when (stage) {
        TurnStage.DNS -> "DNS не отвечает; смена сети может помочь"
        TurnStage.AUTH -> "вход в VK на слабой сети может занять до 5 минут"
        TurnStage.CAPTCHA -> "капча на слабой сети может идти до 5 минут"
        TurnStage.TURN, TurnStage.DTLS -> "релей не отвечает; смена сети может помочь"
        TurnStage.WG -> "рукопожатие WireGuard не проходит; проверьте интернет"
        TurnStage.ROUTES -> "маршруты применяются медленно"
    }

    /* ==================== debug-инструменты (только debug-сборки) ==================== */

    /** Демо-прогон стадий для снятия скриншотов без реальной сети. */
    fun debugDemo(tunnelName: String) {
        if (!BuildConfig.DEBUG) return
        beginTracking(tunnelName)
        demoMode = true
        setActivePath("vk_link")
        scope.launch {
            val stages = listOf(
                TurnStage.DNS to "определяем адрес сервера",
                TurnStage.AUTH to "вход в VK (новые учётные данные)",
                TurnStage.CAPTCHA to "капча: сеть мешает пройти проверку, повторяем",
                TurnStage.TURN to "соединение с TURN-сервером",
                TurnStage.DTLS to "защищённый канал (DTLS)",
                TurnStage.WG to "рукопожатие WireGuard",
            )
            var acc = emptyList<TurnProgressEvent>()
            stages.forEachIndexed { i, (s, d) ->
                acc = acc + TurnProgressEvent(i + 1, d, System.currentTimeMillis())
                lastStage?.let { prev -> durations[prev] = 650 + i * 210L }
                lastStage = s
                _state.value = _state.value.copy(
                    phase = TurnPhase.Connecting, stage = s, detail = d, events = acc,
                    stuckMs = null, hint = null, error = null,
                    stageDurations = HashMap(durations),
                    loginDeadlineAt = if (s.isLogin) _state.value.startedAt?.plus(LOGIN_TIMEOUT_MS) else null,
                )
                delay(900)
            }
            onConnected(tunnelName)
        }
    }

    /** Демо «застревания»: надолго замирает на указанной стадии. */
    fun debugDemoStuck(tunnelName: String, stage: TurnStage = TurnStage.CAPTCHA) {
        if (!BuildConfig.DEBUG) return
        beginTracking(tunnelName)
        demoMode = true
        scope.launch {
            delay(300)
            val hint = defaultStuckHint(stage)
            // Правдоподобная картина для скриншотов: пройденные этапы с временем,
            // «Путь» и время старта, согласованное с «уже N с на этапе»
            val stuck = if (stage.isLogin) 95_000L else 24_000L
            durations.clear()
            var before = 0L
            TurnStage.values().take(stage.ordinal).forEachIndexed { i, s ->
                val d = 400L + i * 900L
                durations[s] = d
                before += d
            }
            lastStage = stage
            stageEnteredAt = System.currentTimeMillis() - stuck
            val startedAt = stageEnteredAt - before
            _state.value = TurnProgressUi(
                phase = TurnPhase.Connecting, tunnelName = tunnelName, stage = stage, detail = "",
                stuckMs = stuck, hint = hint,
                activePath = "VK-релей (vk_link)",
                stageDurations = HashMap(durations),
                startedAt = startedAt,
                loginDeadlineAt = if (stage.isLogin) startedAt + LOGIN_TIMEOUT_MS else null,
            )
        }
    }

    /** Инжект фейкового сбоя (демо красного статуса). */
    fun debugInjectFailure() {
        if (!BuildConfig.DEBUG) return
        val cur = _state.value
        if (cur.phase == TurnPhase.Idle || cur.tunnelName == null) return
        val stage = cur.stage ?: TurnStage.CAPTCHA
        demoMode = true
        _state.value = cur.copy(
            phase = TurnPhase.Failed, stage = stage, detail = cur.detail.ifEmpty { "проверка капчи" },
            stuckMs = cur.stuckMs ?: 42_000, error = "dial tcp 95.213.56.1:443: i/o timeout",
            hint = "сеть блокирует соединение; смена сети может помочь", loginDeadlineAt = null,
        )
        stopPolling()
    }

    private fun fetch(): JSONObject? = try {
        val raw = TurnBackend.wgTurnProgressState()
        if (raw.isNullOrBlank()) null else JSONObject(raw)
    } catch (e: Throwable) {
        Log.d(TAG, "progress fetch failed: ${e.message}")
        null
    }
}
