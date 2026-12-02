/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.animation.ValueAnimator
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.util.AttributeSet
import android.view.GestureDetector
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.LinearInterpolator
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.widget.TextViewCompat
import androidx.appcompat.R as AR
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.color.MaterialColors
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.R as MR
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.activity.BaseActivity
import com.wireguard.android.activity.LogViewerActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Задача 98c (итерация 3 UI): единый виджет прогресса подключения.
 *
 * Свернуто (список): карточка под строкой туннеля — точка-статус, название
 * стадии, процент, полоса прогресса и, если нужно, одна строка-подсказка.
 * Развёрнуто (тап по карточке; на детальном экране — всегда): список шагов с
 * галочками и временем этапа, путь подключения, а при ошибке — единый блок:
 * техническая причина, этап и кнопка «Открыть лог этапа».
 *
 * Цвета берутся из темы Material 3 (светлая/тёмная). Виджет сам подписан на
 * TurnProgressTracker и сам управляет своей видимостью.
 */
class TurnProgressView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {

    private var scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tunnelName: String? = null
    private var expandedAlways = false     // детальный экран: шаги показываются всегда
    private var expanded = false           // список: свернуто/развёрнуто тапом
    private var last: TurnProgressUi? = null

    private val dot = StepIconView(context, dotOnly = true)
    private val title = TextView(context)
    private val percent = TextView(context)
    private val affordance = TextView(context)     // «Детали» / «Свернуть» (только в списке)
    private val progress = LinearProgressIndicator(context)
    private val hint = TextView(context)
    private val steps = LinearLayout(context)
    private val rows = ArrayList<Triple<StepIconView, TextView, TextView>>()
    private val divider = View(context)
    private val footer = TextView(context)
    private val errorBox = LinearLayout(context)
    private val errorReason = TextView(context)
    private val errorStage = TextView(context)
    private val logButton = MaterialButton(context, null, MR.attr.materialButtonOutlinedStyle)
    private var fab: View? = null                 // FAB «+» списка: прячем, пока карточка развёрнута

    init {
        orientation = VERTICAL
        background = GradientDrawable().apply {
            cornerRadius = dp(16f).toFloat()
            setColor(color(MR.attr.colorSurfaceContainerHigh))
        }
        setPadding(dp(16f), dp(12f), dp(16f), dp(14f))

        // ── шапка: статус-точка · стадия · процент · «Детали»
        val header = LinearLayout(context).apply { orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        dot.layoutParams = LayoutParams(dp(14f), dp(14f)).apply { marginEnd = dp(10f) }
        title.appear(MR.attr.textAppearanceTitleSmall, bold = true)
        title.maxLines = 2
        title.ellipsize = TextUtils.TruncateAt.END
        percent.appear(MR.attr.textAppearanceBodySmall)
        percent.setTextColor(color(MR.attr.colorOnSurfaceVariant))
        affordance.appear(MR.attr.textAppearanceLabelMedium, bold = true)
        affordance.setTextColor(color(AR.attr.colorPrimary))
        header.addView(dot)
        header.addView(title, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f))
        header.addView(percent, LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply { marginStart = dp(8f) })
        header.addView(affordance, LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply { marginStart = dp(12f) })
        addView(header)

        // ── полоса прогресса
        progress.isIndeterminate = false
        progress.max = 100
        progress.trackThickness = dp(6f)
        progress.trackCornerRadius = dp(3f)
        progress.trackStopIndicatorSize = 0
        progress.setPadding(0, 0, 0, 0)
        addView(progress, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10f) })

        // ── строка-подсказка (застревание, смена сети, рекомендация)
        hint.appear(MR.attr.textAppearanceBodySmall)
        hint.maxLines = MAX_HINT_LINES_COMPACT
        hint.ellipsize = TextUtils.TruncateAt.END
        hint.visibility = GONE
        addView(hint, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8f) })

        // ── шаги
        steps.orientation = VERTICAL
        TurnStage.values().forEach { stage ->
            val icon = StepIconView(context)
            val label = TextView(context).apply { appear(MR.attr.textAppearanceBodyMedium); text = stage.label }
            val time = TextView(context).apply {
                appear(MR.attr.textAppearanceBodySmall)
                setTextColor(color(MR.attr.colorOnSurfaceVariant))
                visibility = GONE
            }
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(36f)
            }
            row.addView(icon, LayoutParams(dp(22f), dp(22f)).apply { marginEnd = dp(14f) })
            row.addView(label, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f))
            row.addView(time, LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply { marginStart = dp(12f) })
            steps.addView(row)
            rows.add(Triple(icon, label, time))
        }
        steps.visibility = GONE
        addView(steps, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(6f) })

        divider.setBackgroundColor(color(MR.attr.colorOutlineVariant))
        divider.visibility = GONE
        addView(divider, LayoutParams(LayoutParams.MATCH_PARENT, dp(1f)).apply { topMargin = dp(8f) })

        footer.appear(MR.attr.textAppearanceBodySmall)
        footer.setTextColor(color(MR.attr.colorOnSurfaceVariant))
        footer.maxLines = 1
        footer.ellipsize = TextUtils.TruncateAt.END
        footer.visibility = GONE
        addView(footer, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10f) })

        // ── блок ошибки (только в развёрнутом виде)
        errorBox.orientation = VERTICAL
        errorBox.background = GradientDrawable().apply {
            cornerRadius = dp(12f).toFloat()
            setColor(color(MR.attr.colorErrorContainer))
        }
        errorBox.setPadding(dp(12f), dp(10f), dp(12f), dp(12f))
        errorBox.visibility = GONE
        errorReason.appear(MR.attr.textAppearanceBodySmall)
        errorReason.setTextColor(color(MR.attr.colorOnErrorContainer))
        errorReason.setTextIsSelectable(true)
        errorStage.appear(MR.attr.textAppearanceBodySmall, bold = true)
        errorStage.setTextColor(color(MR.attr.colorOnErrorContainer))
        logButton.text = "Открыть лог этапа"
        logButton.isAllCaps = false
        logButton.textSize = 13f
        logButton.insetTop = 0
        logButton.insetBottom = 0
        logButton.minHeight = dp(36f)
        logButton.minWidth = 0
        logButton.setPadding(dp(16f), 0, dp(16f), 0)
        logButton.cornerRadius = dp(18f)
        logButton.setOnClickListener {
            context.startActivity(Intent(context, LogViewerActivity::class.java))
        }
        errorBox.addView(errorStage, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
        errorBox.addView(errorReason, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2f) })
        errorBox.addView(logButton, LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10f) })
        addView(errorBox, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10f) })

        // Тап — развернуть/свернуть. Debug-жесты (долгое нажатие по третям ширины
        // карточки): слева — инжект сбоя, в центре — демо-прогон, справа — демо
        // «застревания». Двойной тап тоже запускает демо-прогон.
        val detector = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
            override fun onDown(e: MotionEvent) = true
            override fun onSingleTapConfirmed(e: MotionEvent): Boolean { toggleExpanded(); return true }
            override fun onDoubleTap(e: MotionEvent): Boolean {
                if (BuildConfig.DEBUG) tunnelName?.let { TurnProgressTracker.debugDemo(it) }
                return true
            }
            override fun onLongPress(e: MotionEvent) {
                if (!BuildConfig.DEBUG) return
                val third = width / 3f
                when {
                    e.x < third -> TurnProgressTracker.debugInjectFailure()
                    e.x > 2 * third -> tunnelName?.let { TurnProgressTracker.debugDemoStuck(it) }
                    else -> tunnelName?.let { TurnProgressTracker.debugDemo(it) }
                }
            }
        })
        setOnTouchListener { _, ev -> detector.onTouchEvent(ev); true }

        visibility = GONE
    }

    /** Привязка к туннелю. expandedAlways — детальный экран (шаги видны всегда). */
    fun bind(name: String?, expandedAlways: Boolean = false) {
        if (tunnelName != name) expanded = false      // RecyclerView переиспользует строки
        tunnelName = name
        this.expandedAlways = expandedAlways
        if (expandedAlways) expanded = false
        render(TurnProgressTracker.state.value)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        fab = rootView.findViewById(R.id.create_fab)
        applyExpanded()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        scope.launch { TurnProgressTracker.state.collect { render(it) } }
    }

    override fun onDetachedFromWindow() {
        scope.cancel()
        setFabHidden(false)
        super.onDetachedFromWindow()
    }

    private fun toggleExpanded() {
        if (expandedAlways) return
        (parent as? ViewGroup)?.let { p ->
            runCatching { TransitionManager.beginDelayedTransition(p, AutoTransition().setDuration(180)) }
        }
        expanded = !expanded
        applyExpanded()
        if (expanded) post { revealBottom() }
    }

    /** Развёрнутая карточка не должна уходить под нижний край списка — докручиваем. */
    private fun revealBottom() {
        if (!expanded || expandedAlways) return
        val rv = recyclerView() ?: return
        val cardLoc = IntArray(2)
        val rvLoc = IntArray(2)
        getLocationInWindow(cardLoc)
        rv.getLocationInWindow(rvLoc)
        val limit = rvLoc[1] + rv.height - rv.paddingBottom - dp(8f)
        val overflow = cardLoc[1] + height - limit
        if (overflow > 0) rv.smoothScrollBy(0, overflow)
    }

    private fun recyclerView(): RecyclerView? {
        var p = parent
        while (p != null) {
            if (p is RecyclerView) return p
            p = p.parent
        }
        return null
    }

    private fun setFabHidden(hidden: Boolean) {
        fab?.visibility = if (hidden) GONE else VISIBLE
    }

    private fun render(st: TurnProgressUi) {
        last = st
        val name = tunnelName ?: return
        val relevant = st.tunnelName == name && st.phase != TurnPhase.Idle
        // В двухпанельном режиме не дублируем виджет, если детальный экран этого туннеля открыт
        val detailOpen = !expandedAlways && isTwoPane() &&
            (context as? BaseActivity)?.selectedTunnel?.name == name
        visibility = if (relevant && !detailOpen) VISIBLE else GONE
        if (visibility == GONE) {
            if (expanded) { expanded = false; applyExpanded() }
            return
        }

        val primary = color(AR.attr.colorPrimary)
        val error = color(AR.attr.colorError)
        val success = successColor()
        val onSurfaceVariant = color(MR.attr.colorOnSurfaceVariant)
        val now = System.currentTimeMillis()
        percent.setTextColor(onSurfaceVariant)

        when (st.phase) {
            TurnPhase.Connecting -> {
                title.text = st.stage?.label ?: "Подготовка…"
                title.setTextColor(primary)
                percent.visibility = VISIBLE
                percent.text = "${st.stage?.pct ?: 0} %"
                tintBar(primary)
                progress.setProgress(st.stage?.pct ?: 0, true)
                dot.status = StepStatus.ACTIVE
                dot.color = primary
                hint.setTextColor(onSurfaceVariant)
                hint.text = when {
                    st.stuckMs != null -> buildString {
                        append("Уже ${st.stuckMs / 1000} с на этом этапе. ")
                        val h = capitalize(st.hint ?: "")
                        append(if (h.isEmpty() || h.endsWith('.')) h else "$h.")
                        st.loginDeadlineAt?.let {
                            val rem = ((it - now) / 1000).coerceAtLeast(0)
                            append(" До таймаута входа ${rem / 60}:${String.format(Locale.ROOT, "%02d", rem % 60)}.")
                        }
                    }
                    else -> st.detail.takeIf { it.isNotBlank() && !isDuplicate(it, title.text.toString()) } ?: ""
                }
                hint.visibility = if (hint.text.isNullOrBlank()) GONE else VISIBLE
            }
            TurnPhase.NetworkChange -> {
                title.text = "Смена сети — переподключаемся"
                title.setTextColor(primary)
                percent.visibility = VISIBLE
                percent.text = "…"
                tintBar(primary)
                dot.status = StepStatus.ACTIVE
                dot.color = primary
                hint.visibility = GONE
            }
            TurnPhase.Connected -> {
                title.text = "Подключено"
                title.setTextColor(success)
                percent.visibility = VISIBLE
                percent.text = "100 %"
                tintBar(success)
                progress.setProgress(100, true)
                dot.status = StepStatus.DONE
                dot.color = success
                hint.visibility = GONE
            }
            TurnPhase.Failed -> {
                title.text = "Не удалось подключиться"
                title.setTextColor(error)
                // Полоса остаётся на этапе сбоя — процент рядом поясняет уровень
                percent.visibility = VISIBLE
                percent.setTextColor(error)
                percent.text = "${maxOf(st.stage?.pct ?: 5, 8)} %"
                tintBar(error)
                progress.setProgress(maxOf(st.stage?.pct ?: 5, 8), true)
                dot.status = StepStatus.ERROR
                dot.color = error
                hint.setTextColor(onSurfaceVariant)
                hint.text = st.hint ?: "Попробуйте ещё раз или смените сеть"
                hint.visibility = VISIBLE
                errorStage.text = st.stage?.let { s ->
                    "Этап: ${s.label}" + (st.stuckMs?.let { " · ${it / 1000} с" } ?: "")
                } ?: "Этап не определён"
                errorStage.visibility = if (st.stage == null) GONE else VISIBLE
                errorReason.text = st.error ?: "подключение прервано"
                logButton.setTextColor(error)
                logButton.strokeColor = ColorStateList.valueOf(error)
                logButton.strokeWidth = dp(1f)
            }
            TurnPhase.Idle -> Unit
        }

        // Шаги: прошлые — галочки, текущая — пульс, при ошибке — крестик
        val failed = st.phase == TurnPhase.Failed
        rows.forEachIndexed { i, (icon, label, time) ->
            val stage = TurnStage.values()[i]
            val status = when {
                st.phase == TurnPhase.Connected -> StepStatus.DONE
                st.phase == TurnPhase.NetworkChange || st.stage == null -> StepStatus.PENDING
                stage.ordinal < st.stage.ordinal -> StepStatus.DONE
                stage.ordinal == st.stage.ordinal -> if (failed) StepStatus.ERROR else StepStatus.ACTIVE
                else -> StepStatus.PENDING
            }
            icon.color = when (status) {
                StepStatus.DONE -> success
                StepStatus.ACTIVE -> primary
                StepStatus.ERROR -> error
                StepStatus.PENDING -> color(MR.attr.colorOutline)
            }
            icon.status = status
            label.setTextColor(when (status) {
                StepStatus.DONE -> color(MR.attr.colorOnSurface)
                StepStatus.ACTIVE -> primary
                StepStatus.ERROR -> error
                StepStatus.PENDING -> onSurfaceVariant
            })
            label.setTypeface(null, if (status == StepStatus.ACTIVE || status == StepStatus.ERROR)
                android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
            val ms = st.stageDurations[stage]
            time.text = when {
                status == StepStatus.DONE && ms != null -> formatSeconds(ms)
                (status == StepStatus.ERROR || status == StepStatus.ACTIVE) && st.stuckMs != null -> "${st.stuckMs / 1000} с"
                else -> ""
            }
            time.visibility = if (time.text.isNullOrEmpty()) GONE else VISIBLE
        }

        footer.text = "Путь: ${st.activePath ?: "определяется"}" +
            (st.startedAt?.let { " · ${(now - it) / 1000} с" } ?: "")
        applyExpanded()
        if (expanded && !expandedAlways) post { revealBottom() }
    }

    private fun applyExpanded() {
        val show = expandedAlways || expanded
        val failed = last?.phase == TurnPhase.Failed
        steps.visibility = if (show) VISIBLE else GONE
        divider.visibility = if (show) VISIBLE else GONE
        footer.visibility = if (show) VISIBLE else GONE
        errorBox.visibility = if (show && failed) VISIBLE else GONE
        hint.maxLines = if (show) MAX_HINT_LINES_EXPANDED else MAX_HINT_LINES_COMPACT
        // В списке: «Детали/Свернуть»; развёрнутая карточка высокая — FAB «+» прячем,
        // чтобы не наезжал на неё. На детальном экране шаги раскрыты всегда.
        if (expandedAlways) {
            affordance.visibility = GONE
        } else {
            affordance.visibility = VISIBLE
            affordance.text = if (expanded) "Свернуть" else "Детали"
            setFabHidden(expanded)
        }
    }

    private fun capitalize(s: String): String =
        if (s.isEmpty()) s else s.replaceFirstChar { it.uppercase(Locale.ROOT) }

    private fun tintBar(c: Int) {
        progress.setProgressTintList(ColorStateList.valueOf(c))
        progress.trackColor = MaterialColors.compositeARGBWithAlpha(color(MR.attr.colorOnSurface), 0x24)
    }

    /** «стадия — деталь» не должна повторять сама себя: отбрасываем дубли. */
    private fun isDuplicate(detail: String, label: String): Boolean {
        fun norm(s: String) = s.lowercase().filter { it.isLetterOrDigit() }
        val a = norm(detail)
        val b = norm(label)
        if (a.isEmpty() || b.isEmpty()) return true
        if (a.contains(b) || b.contains(a)) return true
        return detail.trim().split(' ').first().lowercase() == label.trim().split(' ').first().lowercase()
    }

    private fun formatSeconds(ms: Long): String =
        if (ms < 10_000) String.format(Locale.ROOT, "%.1f с", ms / 1000.0).replace('.', ',')
        else "${ms / 1000} с"

    private fun successColor(): Int = if (isDarkMode()) 0xFF81C784.toInt() else 0xFF2E7D32.toInt()

    private fun isDarkMode(): Boolean =
        (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

    private fun isTwoPane(): Boolean = resources.configuration.screenWidthDp >= 600

    private fun color(attr: Int): Int =
        MaterialColors.getColor(context, attr, MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, 0xFF9E9E9E.toInt()))

    private fun TextView.appear(attr: Int, bold: Boolean = false) {
        val a = context.obtainStyledAttributes(intArrayOf(attr))
        val res = a.getResourceId(0, 0)
        a.recycle()
        if (res != 0) TextViewCompat.setTextAppearance(this, res)
        setTypeface(typeface, if (bold) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
    }

    private fun dp(v: Float): Int = (v * resources.displayMetrics.density).roundToInt()

    companion object {
        private const val MAX_HINT_LINES_COMPACT = 3
        private const val MAX_HINT_LINES_EXPANDED = 6
    }
}

private enum class StepStatus { PENDING, ACTIVE, DONE, ERROR }

/** Иконка шага: кольцо (ждёт) · пульсирующая точка (идёт) · галочка (готово) · крестик (ошибка). */
private class StepIconView(context: Context, val dotOnly: Boolean = false) : View(context) {

    var status = StepStatus.PENDING
        set(value) {
            if (field != value) { field = value; restartPulse(); invalidate() }
        }
    var color = Color.GRAY
        set(value) { field = value; invalidate() }

    private var phase = 0f
    private var anim: ValueAnimator? = null
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val glyph = Path()

    private val dp2 = 2f * resources.displayMetrics.density

    private fun restartPulse() {
        anim?.cancel()
        anim = null
        if (status != StepStatus.ACTIVE || !isAttachedToWindow) { phase = 0f; return }
        anim = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 1100
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener { phase = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onAttachedToWindow() { super.onAttachedToWindow(); restartPulse() }
    override fun onDetachedFromWindow() { anim?.cancel(); anim = null; super.onDetachedFromWindow() }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val r = minOf(width, height) / 2f
        val glyphColor = MaterialColors.getColor(this, if (status == StepStatus.ERROR) MR.attr.colorOnError else MR.attr.colorOnPrimary)
        when (status) {
            StepStatus.PENDING -> {
                paint.style = Paint.Style.STROKE
                paint.strokeWidth = dp2
                paint.color = color
                canvas.drawCircle(cx, cy, r - dp2 / 2, paint)
            }
            StepStatus.ACTIVE -> {
                if (dotOnly) {
                    paint.style = Paint.Style.FILL
                    paint.color = color
                    paint.alpha = (255 * (1f - 0.65f * phase)).toInt()
                    canvas.drawCircle(cx, cy, r, paint)
                    paint.alpha = 255
                } else {
                    paint.style = Paint.Style.STROKE
                    paint.strokeWidth = dp2
                    paint.color = color
                    paint.alpha = (110 * (1f - phase)).toInt()
                    canvas.drawCircle(cx, cy, r * (0.55f + 0.45f * phase), paint)
                    paint.alpha = 255
                    paint.style = Paint.Style.FILL
                    canvas.drawCircle(cx, cy, r * 0.52f, paint)
                }
            }
            StepStatus.DONE -> {
                paint.style = Paint.Style.FILL
                paint.color = color
                canvas.drawCircle(cx, cy, r, paint)
                if (!dotOnly) {
                    glyph.reset()
                    glyph.moveTo(cx - r * 0.42f, cy)
                    glyph.lineTo(cx - r * 0.12f, cy + r * 0.32f)
                    glyph.lineTo(cx + r * 0.46f, cy - r * 0.30f)
                    paint.style = Paint.Style.STROKE
                    paint.strokeWidth = dp2
                    paint.strokeCap = Paint.Cap.ROUND
                    paint.strokeJoin = Paint.Join.ROUND
                    paint.color = glyphColor
                    canvas.drawPath(glyph, paint)
                }
            }
            StepStatus.ERROR -> {
                paint.style = Paint.Style.FILL
                paint.color = color
                canvas.drawCircle(cx, cy, r, paint)
                if (!dotOnly) {
                    paint.style = Paint.Style.STROKE
                    paint.strokeWidth = dp2
                    paint.strokeCap = Paint.Cap.ROUND
                    paint.color = glyphColor
                    val k = r * 0.36f
                    canvas.drawLine(cx - k, cy - k, cx + k, cy + k, paint)
                    canvas.drawLine(cx - k, cy + k, cx + k, cy - k, paint)
                }
            }
        }
    }
}
