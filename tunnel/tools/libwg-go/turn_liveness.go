/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"sync/atomic"
	"time"
)

// turn_liveness.go — keepalive стримов и Doze-liveness (задача TZ93.3b, по
// мотивам MRTT liveness.go; реализация своя).
//
// Зачем keepalive стримов при простое туннеля:
//   - NAT оператора и разрешения TURN-аллокаций переживают тишину: без
//     исходящих пакетов маппинг клиента умирает (30–60 с на мобильных), и
//     первый пакет после простоя уходит в чёрную дыру до переподключения;
//   - регyлярные мелкие кадры на каждом релее выглядят как активный
//     голосовой звонок (DPI-камуфляж): keepalive-кадр после wrap-слоя —
//     маленький RTP/OPUS-кадр (~41–56 Б на проводе).
//
// Экран выключен (low-power): интервал длиннее — радио спит, трафик
// экономим. Выход из заморозки (Doze/сон устройства — провал монотонных
// часов между тиками > livenessFreezeGap): сразу keepalive на все стримы —
// пережить NAT-таймауты и быстро перепроверить путь.
//
// Отличие от MRTT: наш сервер не отвечает на keepalive (протокола pong нет),
// поэтому смерть стрима по тишине RX НЕ детектим (MRTT различает «пусто» и
// «мёртв» только по факту ответов). Мёртвый путь ловят существующие
// механизмы: watchdog (runDTLS, TX-drop по тишине RX), ретраи стримов и
// handshake-watchdog UI. Keepalive — про живость пути, не про детект.

const (
	// livenessTick — период проверки планировщика.
	livenessTick = time.Second

	// keepaliveInterval — экран включён.
	keepaliveInterval = 5 * time.Second
	// keepaliveIntervalLow — экран выключен (Doze, радио спит).
	keepaliveIntervalLow = 20 * time.Second

	// livenessFreezeGap — провал между тиками больше этого = процесс был
	// заморожен (Doze/сон) — сразу keepalive, тишину заморозки не считаем.
	livenessFreezeGap = 5 * time.Second

	// keepalivePayloadMin/Max — размер полезной нагрузки keepalive-кадра
	// (Б). В wrap-режиме на проводе это ~41–56 Б — мелкий OPUS-кадр.
	keepalivePayloadMin = 1
	keepalivePayloadMax = 16
)

// livenessLowPower — экран выключен (сигнал из Kotlin, wgTurnSetLowPower).
var livenessLowPower atomic.Bool

// livenessSetLowPower устанавливает признак выключенного экрана.
func livenessSetLowPower(on bool) {
	prev := livenessLowPower.Swap(on)
	if prev != on {
		turnLog("[LIVENESS] low-power=%v", on)
	}
}

// livenessPlanner — планировщик keepalive (чистая логика, отдельно от сети:
// все переходы проверяются юнит-тестами).
type livenessPlanner struct {
	nextKeepalive time.Time
	lastTick      time.Time
	wasLow        bool
}

func newLivenessPlanner(now time.Time) *livenessPlanner {
	return &livenessPlanner{
		nextKeepalive: now.Add(keepaliveInterval),
		lastTick:      now,
	}
}

// livenessStep — решение одного тика.
type livenessStep struct {
	sendKeepalive bool // разослать keepalive на все готовые стримы
	woke          bool // пробуждение из заморозки/включение экрана
}

// step — один тик планировщика. now — настенное время: оно идёт и во время
// сна устройства, поэтому провал между тиками виден и при заморозке.
func (p *livenessPlanner) step(now time.Time, lowPower bool) livenessStep {
	var st livenessStep

	froze := now.Sub(p.lastTick) > livenessFreezeGap
	screenOn := p.wasLow && !lowPower
	p.lastTick = now

	if froze || screenOn {
		// Пока процесс стоял или радио спало, ответы прийти не могли —
		// это не мёртвый путь. Проверяем немедленно и не считаем тишину
		// заморозки простоем.
		st.sendKeepalive = true
		st.woke = true
		p.nextKeepalive = now.Add(intervalFor(lowPower))
		p.wasLow = lowPower
		return st
	}

	interval := intervalFor(lowPower)
	if p.wasLow != lowPower {
		// Переход экрана без заморозки — пересчитать расписание.
		p.nextKeepalive = now.Add(interval)
	}
	p.wasLow = lowPower

	if !now.Before(p.nextKeepalive) {
		st.sendKeepalive = true
		p.nextKeepalive = now.Add(interval)
	}
	return st
}

func intervalFor(lowPower bool) time.Duration {
	if lowPower {
		return keepaliveIntervalLow
	}
	return keepaliveInterval
}

// keepalivePayload заполняет кадр keepalive (dst уже нужного размера) и
// возвращает число байт. Размер меняется от кадра к кадру (25–44 Б духом:
// постоянный размер сам по себе — сигнатура), содержимое — нули (снаружи
// всё равно AEAD-шифротекст wrap-слоя или DTLS).
func keepalivePayload(dst []byte, now time.Time) int {
	n := len(dst)
	if n > keepalivePayloadMax {
		n = keepalivePayloadMax
	}
	if n < keepalivePayloadMin {
		n = keepalivePayloadMin
	}
	if cap(dst) < n {
		return 0
	}
	// Псевдослучайный размер 1..n по времени кадра (детерминированно —
	// для тестов предсказуемо).
	size := keepalivePayloadMin + int(now.UnixNano()/int64(time.Millisecond))%(n-keepalivePayloadMin+1)
	for i := 0; i < size; i++ {
		dst[i] = 0
	}
	return size
}
