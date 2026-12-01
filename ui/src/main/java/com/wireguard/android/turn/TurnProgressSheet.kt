/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.app.Dialog
import android.content.Context
import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.lifecycle.lifecycleScope
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.wireguard.android.activity.BaseActivity
import com.wireguard.android.util.ErrorMessages
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Задача 98: экран прогресса подключения. Показывается при включении туннеля,
 * рендерит стадии (DNS → VK → капча → TURN → DTLS → готово) и ошибки
 * человеческим языком.
 *
 * Три варианта дизайна: Шаги / Радар / Терминал. Переключатель:
 *  - чипы внизу листа;
 *  - долгое нажатие на логотипе (эмблема щита) — циклично;
 *  - двойной тап по логотипу (debug-сборка) — демо-прогон стадий для снятия
 *    скриншотов без реальной сети.
 * Выбранный вариант сохраняется в SharedPreferences.
 */
class TurnProgressSheet(context: Context) : BottomSheetDialog(context) {

    companion object {
        private const val PREFS = "turn_progress"
        private const val KEY_VARIANT = "ui_variant"

        fun showFor(context: Context): TurnProgressSheet {
            val sheet = TurnProgressSheet(context)
            sheet.show()
            return sheet
        }
    }

    private var collectJob: kotlinx.coroutines.Job? = null
    private var variant: Int = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        .getInt(KEY_VARIANT, TurnProgressViews.VARIANT_STEPS)
    private var lastDown = 0L

    private lateinit var steps: TurnStepsView
    private lateinit var radar: TurnRadarView
    private lateinit var terminal: TurnTerminalView
    private lateinit var title: TextView
    private lateinit var statusLine: TextView
    private lateinit var chips: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dp = context.resources.displayMetrics.density
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((20 * dp).toInt(), (16 * dp).toInt(), (20 * dp).toInt(), (12 * dp).toInt())
        }

        // Заголовок: логотип-щит (текстовый) + титул
        val header = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val logo = TextView(context).apply {
            text = "⌂"
            textSize = 26f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setOnLongClickListener { cycleVariant(); true }
            setOnClickListener {
                val now = System.currentTimeMillis()
                if (now - lastDown < 350) startDemoIfNeeded()
                lastDown = now
            }
        }
        title = TextView(context).apply {
            text = context.getString(com.wireguard.android.R.string.turn_progress_title)
            textSize = 18f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setPadding((12 * dp).toInt(), 0, 0, 0)
        }
        header.addView(logo)
        header.addView(title)
        root.addView(header)

        statusLine = TextView(context).apply {
            text = context.getString(com.wireguard.android.R.string.turn_progress_connecting)
            setPadding(0, (10 * dp).toInt(), 0, (6 * dp).toInt())
            textSize = 13f
        }
        root.addView(statusLine)

        // Три варианта, показывается выбранный
        steps = TurnStepsView(context)
        radar = TurnRadarView(context)
        terminal = TurnTerminalView(context)
        val frame = FrameLayout(context).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, (280 * dp).toInt()
            )
        }
        frame.addView(steps, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        frame.addView(radar, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        frame.addView(terminal, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        root.addView(frame)

        // Чипы переключателя вариантов
        chips = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(0, (8 * dp).toInt(), 0, 0)
        }
        TurnProgressViews.VARIANT_NAMES.forEachIndexed { i, name ->
            val chip = TextView(context).apply {
                text = name
                textSize = 13f
                setPadding((14 * dp).toInt(), (6 * dp).toInt(), (14 * dp).toInt(), (6 * dp).toInt())
                tag = i
                setOnClickListener { v -> selectVariant(v.tag as Int) }
            }
            chips.addView(chip)
        }
        root.addView(chips)

        setContentView(root)
        behavior.state = BottomSheetBehavior.STATE_EXPANDED
        behavior.skipCollapsed = true

        setOnDismissListener {
            collectJob?.cancel()
            TurnProgressTracker.stop()
        }
        TurnProgressTracker.start()
        selectVariant(variant)

        collectJob = (context as? BaseActivity)?.lifecycleScope?.launch {
            var last: TurnProgressUi = TurnProgressUi.Idle
            TurnProgressTracker.state.collect { st ->
                if (st != last || st is TurnProgressUi.Connecting) {
                    if (isShowing) render(st)
                    last = st
                }
            }
        }
    }

    /** Результат setStateAsync: null = успех, Throwable = ошибка. */
    fun onTunnelResult(error: Throwable?) {
        if (error == null) TurnProgressTracker.onConnected()
        else TurnProgressTracker.onFailed(ErrorMessages[error])
    }

    private fun render(st: TurnProgressUi) {
        when (st) {
            is TurnProgressUi.Connecting -> {
                val stepStates = TurnProgressViews.stepStates(st.events, st.current, failed = st.error != null)
                steps.render(stepStates, st.current?.detail, connected = false)
                val maxStage = st.events.lastOrNull { it.stage in 1..6 }?.stage ?: 1
                radar.render(
                    TurnRadarView.RadarUi(
                        stageName = st.current?.stageName ?: context.getString(com.wireguard.android.R.string.turn_progress_preparing),
                        detail = st.current?.detail ?: "",
                        failed = st.error != null,
                        connected = false,
                        progress = (maxStage - 1).toFloat() / 5f,
                    )
                )
                terminal.render(st.events, st.error != null, connected = false)
                if (st.error != null) {
                    statusLine.text = context.getString(com.wireguard.android.R.string.turn_progress_error_fmt, st.error)
                } else {
                    statusLine.text = st.current?.stageName ?: context.getString(com.wireguard.android.R.string.turn_progress_connecting)
                }
            }
            is TurnProgressUi.Connected -> {
                statusLine.text = context.getString(com.wireguard.android.R.string.turn_progress_done)
                steps.render(TurnProgressViews.stepStates(st.events, null, failed = false).map { it.first to TurnProgressViews.StepStatus.DONE }, null, connected = true)
                radar.render(TurnRadarView.RadarUi(context.getString(com.wireguard.android.R.string.turn_progress_done), "", failed = false, connected = true, progress = 1f))
                terminal.render(st.events, failed = false, connected = true)
                (context as? BaseActivity)?.lifecycleScope?.launch {
                    delay(1200)
                    dismiss()
                }
            }
            is TurnProgressUi.Failed -> {
                statusLine.text = context.getString(com.wireguard.android.R.string.turn_progress_error_fmt, st.error)
                val maxStage = st.events.lastOrNull { it.stage in 1..6 }?.stage ?: 1
                steps.render(TurnProgressViews.stepStates(st.events, null, failed = true), st.error, connected = false)
                radar.render(TurnRadarView.RadarUi(context.getString(com.wireguard.android.R.string.turn_progress_failed), st.error, failed = true, connected = false, progress = (maxStage - 1).toFloat() / 5f))
                terminal.render(st.events, failed = true, connected = false)
            }
            TurnProgressUi.Idle -> {}
        }
    }

    private fun selectVariant(v: Int) {
        variant = v
        steps.visibility = if (v == TurnProgressViews.VARIANT_STEPS) View.VISIBLE else View.GONE
        radar.visibility = if (v == TurnProgressViews.VARIANT_RADAR) View.VISIBLE else View.GONE
        terminal.visibility = if (v == TurnProgressViews.VARIANT_TERMINAL) View.VISIBLE else View.GONE
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY_VARIANT, v).apply()
        (0 until chips.childCount).forEach { i ->
            val chip = chips.getChildAt(i) as TextView
            val active = chip.tag as Int == v
            chip.setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
            chip.setTextColor(if (active) 0xFF1565C0.toInt() else 0xFF888888.toInt())
        }
    }

    private fun cycleVariant() {
        selectVariant((variant + 1) % 3)
    }

    /** Демо-прогон (только debug): для снятия скриншотов без реальной сети. */
    private fun startDemoIfNeeded() {
        if (!com.wireguard.android.BuildConfig.DEBUG) return
        val stages = listOf(
            1 to "определяем адрес сервера", 2 to "вход в VK", 3 to "проверка капчи",
            4 to "соединение с TURN-сервером", 5 to "защищённый канал (DTLS)", 6 to "туннель поднимается",
        )
        (context as? BaseActivity)?.lifecycleScope?.launch {
            var acc = emptyList<TurnProgressEvent>()
            stages.forEach { (s, d) ->
                acc = acc + TurnProgressEvent(s, d, System.currentTimeMillis())
                render(TurnProgressUi.Connecting(acc.last(), null, acc))
                delay(700)
            }
        }
    }
}
