/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import com.wireguard.android.BuildConfig
import com.wireguard.android.activity.BaseActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Задача 98b: компактный статус-бар ПОД туннелем в списке. Цветная полоса =
 * стадийный прогресс, одна строка текста = текущая стадия. Сам подписан на
 * TurnProgressTracker и сам управляет видимостью (бар — только у активного
 * туннеля; скрывается, если детальный экран этого туннеля открыт).
 *
 * Тап — развернуть/свернуть расширенную карточку (шаги). Debug: двойной тап —
 * демо-прогон стадий, долгое нажатие — инжект фейкового сбоя (для скриншотов).
 */
class TurnStatusBarView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : LinearLayout(context, attrs) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val bar = ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal).apply {
        isIndeterminate = false
        max = 100
        progress = 0
        layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, 6.dp()).apply {
            marginEnd = 8.dp()
        }
    }
    private val text = TextView(context).apply {
        textSize = 12.5f
        maxLines = 2
        setPadding(0, 4.dp(), 0, 0)
    }
    private var tunnelName: String? = null
    private var expandedTarget: View? = null
    private var lastTapAt = 0L

    init {
        orientation = VERTICAL
        gravity = Gravity.START
        setPadding(0, 6.dp(), 0, 2.dp())
        addView(bar)
        addView(text)
        visibility = GONE
        setOnClickListener {
            val now = android.os.SystemClock.elapsedRealtime()
            if (BuildConfig.DEBUG && now - lastTapAt < 350) {
                tunnelName?.let { TurnProgressTracker.debugDemo(it) }
            } else {
                toggleExpanded()
            }
            lastTapAt = now
        }
        setOnLongClickListener {
            if (BuildConfig.DEBUG) TurnProgressTracker.debugInjectFailure()
            true
        }
    }

    /** Привязка к туннелю (вызывается адаптером списка при биндинге строки). */
    fun bind(name: String) {
        tunnelName = name
    }

    /** Карточка, которую разворачивает тап по бару. */
    fun attachExpandedTarget(card: View?) {
        expandedTarget = card
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        scope.launch {
            TurnProgressTracker.state.collect { render(it) }
        }
    }

    override fun onDetachedFromWindow() {
        scope.cancel()
        super.onDetachedFromWindow()
    }

    private fun toggleExpanded() {
        val target = expandedTarget ?: return
        target.visibility = if (target.visibility == View.VISIBLE) View.GONE else View.VISIBLE
    }

    private fun render(st: TurnProgressUi) {
        val name = tunnelName ?: return
        val relevant = st.tunnelName == name && st.phase != TurnPhase.Idle
        // нет дублирования: если детальный экран этого туннеля открыт — бар скрыт
        val detailOpen = (context as? BaseActivity)?.selectedTunnel?.name == name && contextIsTablet()
        visibility = if (relevant && !detailOpen) VISIBLE else GONE
        if (visibility == GONE) {
            expandedTarget?.visibility = View.GONE
            return
        }

        when (st.phase) {
            TurnPhase.Connecting -> {
                bar.progressTintList = android.content.res.ColorStateList.valueOf(BLUE)
                bar.progress = st.stage?.pct ?: 3
                text.setTextColor(DARK)
                text.text = when {
                    st.stuckMs != null -> "Застряло: ${st.stage?.label} (${st.stuckMs / 1000} с) — ${st.hint ?: ""}"
                    else -> st.stage?.let { "${it.label}${if (st.detail.isEmpty()) "" else " — ${st.detail}"}" } ?: "Подготовка…"
                }
            }
            TurnPhase.NetworkChange -> {
                bar.progressTintList = android.content.res.ColorStateList.valueOf(BLUE)
                bar.progress = maxOf(bar.progress, 20)
                text.setTextColor(DARK)
                text.text = "Смена сети, переподключение…"
            }
            TurnPhase.Connected -> {
                bar.progressTintList = android.content.res.ColorStateList.valueOf(GREEN)
                bar.progress = 100
                text.setTextColor(GREEN)
                text.text = "Подключено"
            }
            TurnPhase.Failed -> {
                bar.progressTintList = android.content.res.ColorStateList.valueOf(RED)
                bar.progress = maxOf(st.stage?.pct ?: 5, 10)
                text.setTextColor(RED)
                text.text = "Ошибка: ${st.error ?: "подключение не удалось"}" +
                    (st.stage?.let { " (застряло на: ${it.label})" } ?: "")
            }
            TurnPhase.Idle -> visibility = GONE
        }
    }

    private fun contextIsTablet(): Boolean =
        resources.configuration.screenWidthDp >= 600

    private fun Int.dp(): Int = (this * resources.displayMetrics.density).toInt()

    companion object {
        private const val BLUE = 0xFF1565C0.toInt()
        private const val GREEN = 0xFF2E7D32.toInt()
        private const val RED = 0xFFC62828.toInt()
        private const val DARK = 0xFF37474F.toInt()
    }
}
