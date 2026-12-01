/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.text.TextPaint
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.view.animation.LinearInterpolator
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Задача 98, часть 2 — три варианта экрана прогресса подключения.
 * Общий вход: TurnProgressViews.render(state, events).
 */

object TurnProgressViews {
    /** Состояние шага для рендера. */
    enum class StepStatus { PENDING, ACTIVE, DONE, ERROR }

    const val VARIANT_STEPS = 0
    const val VARIANT_RADAR = 1
    const val VARIANT_TERMINAL = 2
    val VARIANT_NAMES = listOf("Шаги", "Радар", "Терминал")

    /** Превращает события в состояния 6 шагов. */
    fun stepStates(events: List<TurnProgressEvent>, current: TurnProgressEvent?, failed: Boolean): List<Pair<String, StepStatus>> {
        val maxStage = events.lastOrNull { it.stage in 1..6 }?.stage ?: 0
        val stages = TurnProgressEvent.stageNames
        return (1..6).map { s ->
            val status = when {
                failed && s == (maxStage.coerceAtLeast(1)) -> StepStatus.ERROR
                s < maxStage || (s == maxStage && current == null && maxStage == 6) -> StepStatus.DONE
                s == maxStage && current != null -> if (failed) StepStatus.ERROR else StepStatus.ACTIVE
                else -> StepStatus.PENDING
            }
            stages[s]!! to status
        }
    }
}

/* ===================== Вариант 1: Шаги (вертикальный степпер) ===================== */

class TurnStepsView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {

    private val rows = ArrayList<Pair<TextView, View>>()
    private var pulse: ValueAnimator? = null

    init {
        orientation = VERTICAL
        val pad = (16 * resources.displayMetrics.density).toInt()
        setPadding(pad, pad, pad, pad)
        TurnProgressEvent.stageNames.forEach { (_, name) ->
            val row = LinearLayout(context).apply { orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val dot = View(context)
            val dotSize = (14 * resources.displayMetrics.density).toInt()
            val lp = LayoutParams(dotSize, dotSize).apply {
                marginEnd = (12 * resources.displayMetrics.density).toInt()
                topMargin = (12 * resources.displayMetrics.density).toInt()
            }
            dot.layoutParams = lp
            val label = TextView(context).apply {
                text = name
                textSize = 16f
                setPadding(0, (10 * resources.displayMetrics.density).toInt(), 0, (10 * resources.displayMetrics.density).toInt())
            }
            row.addView(dot)
            row.addView(label)
            addView(row)
            rows.add(label to dot)
        }
    }

    fun render(states: List<Pair<String, TurnProgressViews.StepStatus>>, detail: String?, connected: Boolean) {
        rows.forEachIndexed { i, (label, dot) ->
            val st = states.getOrNull(i)?.second ?: TurnProgressViews.StepStatus.PENDING
            val accent = 0xFF1565C0.toInt()
            val green = 0xFF2E7D32.toInt()
            val red = 0xFFC62828.toInt()
            val gray = 0xFF9E9E9E.toInt()
            when (st) {
                TurnProgressViews.StepStatus.PENDING -> {
                    label.setTextColor(gray); label.setTypeface(null, Typeface.NORMAL)
                    dot.setBackgroundColor(gray)
                }
                TurnProgressViews.StepStatus.ACTIVE -> {
                    label.setTextColor(accent); label.setTypeface(null, Typeface.BOLD)
                    dot.setBackgroundColor(accent)
                }
                TurnProgressViews.StepStatus.DONE -> {
                    label.setTextColor(green); label.setTypeface(null, Typeface.NORMAL)
                    dot.setBackgroundColor(green)
                }
                TurnProgressViews.StepStatus.ERROR -> {
                    label.setTextColor(red); label.setTypeface(null, Typeface.BOLD)
                    dot.setBackgroundColor(red)
                }
            }
        }
        // Подсказка-деталь под активным шагом
        tag = detail
        animate().setDuration(0).start()
    }

    fun startPulse() {
        pulse?.cancel()
    }
    fun stopPulse() {
        pulse?.cancel()
    }
}

/* ===================== Вариант 2: Радар (пульсирующие кольца) ===================== */

class TurnRadarView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    data class RadarUi(
        val stageName: String,
        val detail: String,
        val failed: Boolean,
        val connected: Boolean,
        val progress: Float, // 0..1 по стадии (stage-1)/5
    )

    private var ui = RadarUi("", "", false, false, 0f)
    private val startedAt = System.currentTimeMillis()
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val textPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        textSize = 18f * resources.displayMetrics.density
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    private val detailPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        textSize = 13f * resources.displayMetrics.density
    }
    private val arcRect = RectF()

    fun render(ui: RadarUi) {
        this.ui = ui
        if (!ui.connected && !ui.failed) postInvalidateOnAnimation()
        else invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val maxR = minOf(cx, cy) * 0.9f
        val accent = 0xFF1565C0.toInt()
        val red = 0xFFC62828.toInt()
        val green = 0xFF2E7D32.toInt()
        val color = when {
            ui.failed -> red
            ui.connected -> green
            else -> accent
        }

        // Базовые кольца
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2f * resources.displayMetrics.density
        paint.alpha = 60
        for (i in 1..3) {
            paint.color = color
            canvas.drawCircle(cx, cy, maxR * i / 3f, paint)
        }

        if (!ui.connected && !ui.failed) {
            // Расширяющиеся импульсы (3 фазы)
            val t = (System.currentTimeMillis() - startedAt) % 1800 / 1800f
            paint.alpha = (120 * (1 - t)).toInt().coerceIn(0, 120)
            for (k in 0 until 3) {
                val phase = (t + k / 3f) % 1f
                paint.strokeWidth = 4f * resources.displayMetrics.density * (1 - phase)
                canvas.drawCircle(cx, cy, maxR * phase, paint)
            }
        }

        // Дуга прогресса по периметру
        paint.alpha = 255
        paint.strokeWidth = 5f * resources.displayMetrics.density
        arcRect.set(cx - maxR, cy - maxR, cx + maxR, cy + maxR)
        paint.strokeCap = Paint.Cap.ROUND
        canvas.drawArc(arcRect, -90f, 360f * ui.progress.coerceIn(0f, 1f), false, paint)

        // Центр: точка + название стадии
        paint.style = Paint.Style.FILL
        canvas.drawCircle(cx, cy, 8f * resources.displayMetrics.density, paint)
        textPaint.color = color
        canvas.drawText(ui.stageName, cx, cy + 44f * resources.displayMetrics.density, textPaint)
        detailPaint.color = 0xFF666666.toInt()
        if (ui.detail.isNotEmpty())
            canvas.drawText(ui.detail, cx, cy + 64f * resources.displayMetrics.density, detailPaint)

        if (!ui.connected && !ui.failed) postInvalidateOnAnimation()
    }
}

/* ===================== Вариант 3: Терминал (моно-фид) ===================== */

class TurnTerminalView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private var events: List<TurnProgressEvent> = emptyList()
    private var tail: String = ""
    private var failed = false
    private var connected = false

    private val bgPaint = Paint().apply { color = 0xFF101418.toInt() }
    private val linePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = 12.5f * resources.displayMetrics.density
        typeface = Typeface.MONOSPACE
    }

    fun render(events: List<TurnProgressEvent>, failed: Boolean, connected: Boolean) {
        this.events = events
        this.failed = failed
        this.connected = connected
        postInvalidateOnAnimation()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), bgPaint)
        val pad = 12f * resources.displayMetrics.density
        val lineH = linePaint.textSize * 1.55f
        val maxLines = ((height - 2 * pad) / lineH).toInt().coerceAtLeast(1)
        val shown = events.takeLast(maxLines - if (tail.isEmpty()) 0 else 1)
        var y = pad + linePaint.textSize
        shown.forEach { e ->
            val hh = (e.ts / 1000L % 86400).let { String.format("%02d:%02d:%02d", it / 3600, it % 3600 / 60, it % 60) }
            linePaint.color = when {
                e.stage == 7 -> 0xFFEF5350.toInt()
                e.stage == 6 -> 0xFF66BB6A.toInt()
                else -> 0xFFB0BEC5.toInt()
            }
            canvas.drawText("$hh  ${e.stageName} — ${e.detail}", pad, y, linePaint)
            y += lineH
        }
        // Курсор с миганием
        if (!connected) {
            val blink = (System.currentTimeMillis() / 500) % 2 == 0L
            linePaint.color = if (failed) 0xFFEF5350.toInt() else 0xFF4FC3F7.toInt()
            if (tail.isNotEmpty()) {
                canvas.drawText(tail, pad, y, linePaint)
                y += lineH
            }
            if (blink) {
                val cx = pad + linePaint.measureText(tail)
                canvas.drawRect(cx, y - linePaint.textSize, cx + 7f * resources.displayMetrics.density, y - linePaint.textSize * 0.15f, linePaint)
            }
            postInvalidateOnAnimation()
        }
    }
}
