/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.wireguard.android.activity.LogViewerActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Задача 98b: расширенная карточка прогресса (тап по компакт-бару): шаги с
 * анимацией текущего прогресса (база — вариант «Шаги»), переключатель трёх
 * вариантов (Шаги/Радар/Терминал — сохраняется), активный путь (прямой /
 * VK-релей), при ошибке — застрявшая стадия + подсказка + кнопка «открыть
 * лог этапа». Используется и в списке, и на детальном экране туннеля.
 */
class TurnProgressCardView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val steps = TurnStepsView(context)
    private val radar = TurnRadarView(context)
    private val terminal = TurnTerminalView(context)
    private val variantFrame = FrameLayout(context)
    private val pathLine = TextView(context).apply { textSize = 12.5f }
    private val hintLine = TextView(context).apply { textSize = 12.5f }
    private val errorLine = TextView(context).apply { textSize = 12.5f; setTypeface(null, Typeface.BOLD) }
    private val logButton = TextView(context).apply {
        textSize = 13f
        setTypeface(null, Typeface.BOLD)
        setPadding(12.dp(), 8.dp(), 12.dp(), 8.dp())
        text = "Открыть лог этапа"
        setOnClickListener { openStageLog() }
    }
    private val chips = LinearLayout(context).apply {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_HORIZONTAL
    }
    private var tunnelName: String? = null
    private var autoVis = false
    private var variant: Int

    init {
        orientation = VERTICAL
        setPadding(0, 6.dp(), 0, 4.dp())
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        variant = prefs.getInt(KEY_VARIANT, 0)

        variantFrame.addView(steps, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        variantFrame.addView(radar, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        variantFrame.addView(terminal, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        variantFrame.layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, 260.dp())
        addView(variantFrame)

        pathLine.setPadding(0, 6.dp(), 0, 0)
        addView(pathLine)
        hintLine.setPadding(0, 2.dp(), 0, 0)
        addView(hintLine)
        errorLine.setPadding(0, 2.dp(), 0, 0)
        addView(errorLine)
        addView(logButton)

        TurnProgressViews.VARIANT_NAMES.forEachIndexed { i, name ->
            val chip = TextView(context).apply {
                text = name
                textSize = 13f
                setPadding(14.dp(), 6.dp(), 14.dp(), 6.dp())
                tag = i
                setOnClickListener { v -> selectVariant(v.tag as Int, persist = true) }
            }
            chips.addView(chip)
        }
        addView(chips)
        selectVariant(variant, persist = false)
        visibility = GONE
    }

    /**
     * Привязка к туннелю. autoVisibility=true (детальный экран): карточка сама
     * показывает/прячет себя по состоянию; false (список): видимость управляется
     * тапом по компакт-бару.
     */
    fun bind(name: String, autoVisibility: Boolean = false) {
        tunnelName = name
        autoVis = autoVisibility
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        scope.launch {
            TurnProgressTracker.state.collect { render(it) }
        }
    }

    override fun onDetachedFromWindow() {
        scope.cancel()
        steps.stopPulse()
        super.onDetachedFromWindow()
    }

    private fun render(st: TurnProgressUi) {
        val name = tunnelName
        val relevant = name != null && st.tunnelName == name && st.phase != TurnPhase.Idle
        if (autoVis) visibility = if (relevant) VISIBLE else GONE
        if (!relevant) return

        when (st.phase) {
            TurnPhase.Connecting -> {
                pathLine.text = "Путь: ${st.activePath ?: "определяется"}"
                hintLine.text = st.hint ?: ""
                hintLine.visibility = if (st.hint == null) GONE else VISIBLE
                errorLine.visibility = GONE
                logButton.visibility = GONE
                steps.render(
                    TurnProgressViews.stepStates(st.stage, failed = false),
                    st.stage?.label, connected = false,
                )
                steps.startPulse()
                radar.render(radarUi(st))
                terminal.render(st.events, failed = false, connected = false)
            }
            TurnPhase.NetworkChange -> {
                pathLine.text = "Путь: ${st.activePath ?: "определяется"}"
                hintLine.text = "Смена сети — переподключаемся"
                hintLine.visibility = VISIBLE
                errorLine.visibility = GONE
                logButton.visibility = GONE
                steps.render(TurnProgressViews.stepStates(st.stage, failed = false), "Смена сети", connected = false)
                radar.render(radarUi(st).copy(stageName = "Смена сети"))
                terminal.render(st.events, failed = false, connected = false)
            }
            TurnPhase.Connected -> {
                pathLine.text = "Путь: ${st.activePath ?: ""}"
                hintLine.visibility = GONE
                errorLine.visibility = GONE
                logButton.visibility = GONE
                steps.render(
                    TurnProgressViews.stepStates(null, failed = false),
                    null, connected = true,
                )
                steps.stopPulse()
                radar.render(radarUi(st).copy(stageName = "Подключено", connected = true, progress = 1f))
                terminal.render(st.events, failed = false, connected = true)
            }
            TurnPhase.Failed -> {
                val stuck = st.stuckMs?.let { " (застряло на ${it / 1000} с)" } ?: ""
                errorLine.text = "Не подключилось: ${st.stage?.label ?: "подключение"}$stuck"
                errorLine.setTextColor(RED)
                errorLine.visibility = VISIBLE
                hintLine.text = st.hint ?: "Попробуйте ещё раз или смените сеть"
                hintLine.visibility = VISIBLE
                logButton.visibility = VISIBLE
                pathLine.text = "Путь: ${st.activePath ?: "определяется"}"
                steps.render(TurnProgressViews.stepStates(st.stage, failed = true), st.error, connected = false)
                steps.stopPulse()
                radar.render(radarUi(st).copy(failed = true))
                terminal.render(st.events, failed = true, connected = false)
            }
            TurnPhase.Idle -> {}
        }
    }

    private val TurnProgressUi.currentEvent: TurnProgressEvent?
        get() = events.lastOrNull { it.stage in 1..6 }

    private fun radarUi(st: TurnProgressUi) = TurnRadarView.RadarUi(
        stageName = st.stage?.label ?: "",
        detail = st.error ?: st.hint ?: "",
        failed = st.phase == TurnPhase.Failed,
        connected = st.phase == TurnPhase.Connected,
        progress = (st.stage?.pct ?: 5) / 100f,
    )

    private fun selectVariant(v: Int, persist: Boolean) {
        variant = v
        steps.visibility = if (v == TurnProgressViews.VARIANT_STEPS) VISIBLE else GONE
        radar.visibility = if (v == TurnProgressViews.VARIANT_RADAR) VISIBLE else GONE
        terminal.visibility = if (v == TurnProgressViews.VARIANT_TERMINAL) VISIBLE else GONE
        if (persist)
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY_VARIANT, v).apply()
        (0 until chips.childCount).forEach { i ->
            val chip = chips.getChildAt(i) as TextView
            val active = chip.tag as Int == v
            chip.setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
            chip.setTextColor(if (active) BLUE else GRAY)
        }
    }

    /** Кнопка «Открыть лог этапа»: журнал приложения (v1 — общий лог). */
    private fun openStageLog() {
        context.startActivity(Intent(context, LogViewerActivity::class.java))
    }

    private fun Int.dp(): Int = (this * resources.displayMetrics.density).toInt()

    companion object {
        private const val PREFS = "turn_progress"
        private const val KEY_VARIANT = "ui_variant"
        private const val BLUE = 0xFF1565C0.toInt()
        private const val RED = 0xFFC62828.toInt()
        private const val GRAY = 0xFF888888.toInt()
    }
}
