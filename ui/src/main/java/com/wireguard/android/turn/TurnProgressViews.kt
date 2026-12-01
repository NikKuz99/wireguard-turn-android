/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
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
 * Задача 98/98b: варианты expanded-отображения прогресса (Шаги / Радар /
 * Терминал). Общий вход рендера — см. TurnProgressCardView.
 */

object TurnProgressViews {
    enum class StepStatus { PENDING, ACTIVE, DONE, ERROR }

    const val VARIANT_STEPS = 0
    const val VARIANT_RADAR = 1
    const val VARIANT_TERMINAL = 2
    val VARIANT_NAMES = listOf("Шаги", "Радар", "Терминал")

    /** Состояния шагов по текущей стадии: прошлые DONE, текущая ACTIVE/ERROR, будущие PENDING. */
    fun stepStates(stage: TurnStage?, failed: Boolean): List<Pair<String, StepStatus>> =
        TurnStage.values().map { s ->
            val status = when {
                stage == null -> StepStatus.DONE
                s.ordinal < stage.ordinal -> StepStatus.DONE
                s.ordinal == stage.ordinal -> if (failed) StepStatus.ERROR else StepStatus.ACTIVE
                else -> StepStatus.PENDING
            }
            s.label to status
        }
}

/* ===================== Вариант 1: Шаги (вертикальный степпер) ===================== */

private val BLUE = 0xFF1565C0.toInt()
private val GREEN = 0xFF2E7D32.toInt()
private val RED = 0xFFC62828.toInt()
private val GRAY = 0xFF9E9E9E.toInt()

class TurnStepsView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {

    private fun Int.dp(): Int = (this * resources.displayMetrics.density).toInt()

    private val rows = ArrayList<Pair<TextView, View>>()
    private var pulse: ValueAnimator? = null
    private var activeDot: View? = null

    init {
        orientation = VERTICAL
        setPadding(16.dp(), 8.dp(), 16.dp(), 8.dp())
        TurnStage.values().forEach { stage ->
            val row = LinearLayout(context).apply { orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val dot = View(context)
            val lp = LayoutParams(14.dp(), 14.dp()).apply {
                marginEnd = 12.dp()
                topMargin = 12.dp()
            }
            dot.layoutParams = lp
            val label = TextView(context).apply {
                text = stage.label
                textSize = 16f
                setPadding(0, 10.dp(), 0, 10.dp())
            }
            row.addView(dot)
            row.addView(label)
            addView(row)
            rows.add(label to dot)
        }
    }

    fun render(states: List<Pair<String, TurnProgressViews.StepStatus>>, detail: String?, connected: Boolean) {
        var activeIndex = -1
        rows.forEachIndexed { i, (label, dot) ->
            val st = states.getOrNull(i)?.second ?: TurnProgressViews.StepStatus.PENDING
            when (st) {
                TurnProgressViews.StepStatus.PENDING -> {
                    label.setTextColor(GRAY); label.setTypeface(null, Typeface.NORMAL); dot.setBackgroundColor(GRAY)
                }
                TurnProgressViews.StepStatus.ACTIVE -> {
                    label.setTextColor(BLUE); label.setTypeface(null, Typeface.BOLD); dot.setBackgroundColor(BLUE)
                    activeIndex = i
                }
                TurnProgressViews.StepStatus.DONE -> {
                    label.setTextColor(GREEN); label.setTypeface(null, Typeface.NORMAL); dot.setBackgroundColor(GREEN)
                }
                TurnProgressViews.StepStatus.ERROR -> {
                    label.setTextColor(RED); label.setTypeface(null, Typeface.BOLD); dot.setBackgroundColor(RED)
                    activeIndex = i
                }
            }
            if (st != TurnProgressViews.StepStatus.ACTIVE) dot.alpha = 1f
        }
        activeDot = if (activeIndex >= 0) rows[activeIndex].second else null
        tag = detail
        if (connected || activeIndex < 0) stopPulse() else startPulse()
    }

    /** Пульсация активной точки: видно, что стадия живая и работа идёт. */
    fun startPulse() {
        if (pulse?.isRunning == true) return
        pulse = ValueAnimator.ofFloat(1f, 0.25f).apply {
            duration = 550
            repeatMode = ValueAnimator.REVERSE
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener { anim -> activeDot?.alpha = anim.animatedValue as Float }
            start()
        }
    }

    fun stopPulse() {
        pulse?.cancel()
        pulse = null
        activeDot?.alpha = 1f
        activeDot = null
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
        val progress: Float,
    )

    private var ui = RadarUi("", "", failed = false, connected = false, progress = 0f)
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
        if (!ui.connected) postInvalidateOnAnimation() else invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val maxR = minOf(cx, cy) * 0.9f
        val color = when {
            ui.failed -> RED
            ui.connected -> GREEN
            else -> BLUE
        }

        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2f * resources.displayMetrics.density
        paint.alpha = 60
        for (i in 1..3) {
            paint.color = color
            canvas.drawCircle(cx, cy, maxR * i / 3f, paint)
        }

        if (!ui.connected) {
            val t = (System.currentTimeMillis() - startedAt) % 1800 / 1800f
            paint.alpha = (120 * (1 - t)).toInt().coerceIn(0, 120)
            for (k in 0 until 3) {
                val phase = (t + k / 3f) % 1f
                paint.strokeWidth = 4f * resources.displayMetrics.density * (1 - phase)
                canvas.drawCircle(cx, cy, maxR * phase, paint)
            }
        }

        paint.alpha = 255
        paint.strokeWidth = 5f * resources.displayMetrics.density
        arcRect.set(cx - maxR, cy - maxR, cx + maxR, cy + maxR)
        paint.strokeCap = Paint.Cap.ROUND
        canvas.drawArc(arcRect, -90f, 360f * ui.progress.coerceIn(0f, 1f), false, paint)

        paint.style = Paint.Style.FILL
        canvas.drawCircle(cx, cy, 8f * resources.displayMetrics.density, paint)
        textPaint.color = color
        canvas.drawText(ui.stageName, cx, cy + 44f * resources.displayMetrics.density, textPaint)
        detailPaint.color = 0xFF666666.toInt()
        if (ui.detail.isNotEmpty())
            canvas.drawText(ui.detail, cx, cy + 64f * resources.displayMetrics.density, detailPaint)

        if (!ui.connected) postInvalidateOnAnimation()
    }
}

/* ===================== Вариант 3: Терминал (моно-фид) ===================== */

class TurnTerminalView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private var events: List<TurnProgressEvent> = emptyList()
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
        val shown = events.takeLast(maxLines)
        var y = pad + linePaint.textSize
        shown.forEach { e ->
            val hh = (e.ts / 1000L % 86400).let { String.format("%02d:%02d:%02d", it / 3600, it % 3600 / 60, it % 60) }
            linePaint.color = when {
                e.stage == 7 -> RED
                e.stage == 6 -> GREEN
                else -> 0xFFB0BEC5.toInt()
            }
            canvas.drawText("$hh  ${goStageName(e.stage)} — ${e.detail}", pad, y, linePaint)
            y += lineH
        }
        if (!connected) {
            val blink = (System.currentTimeMillis() / 500) % 2 == 0L
            linePaint.color = if (failed) RED else 0xFF4FC3F7.toInt()
            if (blink) {
                val cx = pad
                canvas.drawRect(cx, y - linePaint.textSize, cx + 7f * resources.displayMetrics.density, y - linePaint.textSize * 0.15f, linePaint)
            }
            postInvalidateOnAnimation()
        }
    }

    private fun goStageName(stage: Int): String = when (stage) {
        1 -> "DNS"; 2 -> "VK"; 3 -> "CAPTCHA"; 4 -> "TURN"; 5 -> "DTLS"; 6 -> "WG"; 7 -> "ERR"; else -> "…"
    }
}
