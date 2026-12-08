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
// часов между тиками > wakeGap): сразу служебный кадр на все стримы —
// пережить NAT-таймауты и быстро перепроверить путь.
//
// Отличие от MRTT: наш сервер не отвечает на keepalive (протокола pong нет),
// поэтому смерть стрима по тишине RX НЕ детектим (MRTT различает «пусто» и
// «мёртв» только по факту ответов). Мёртвый путь ловят существующие
// механизмы: watchdog (runDTLS, TX-drop по тишине RX), ретраи стримов и
// handshake-watchdog UI. Keepalive — про живость пути, не про детект.

const (
	// tickPeriod — как часто планировщик просыпается и пересматривает
	// расписание пингов.
	tickPeriod = time.Second

	// pingIdle — целевой шаг пингов при активном экране.
	pingIdle = 5 * time.Second
	// pingIdleDim — шаг пингов при погашенном экране: радио в Doze, трафик
	// дороже, стримы реже, но живые.
	pingIdleDim = 20 * time.Second

	// wakeGap — порог «часы слишком долго не тикали»: превышение значит
	// спячку процесса, и тишину этого провала нельзя принимать за мёртвый путь.
	wakeGap = 5 * time.Second

	// Размер полезной нагрузки служебного кадра (Б). В wrap-режиме на проводе
	// это ~41–56 Б — мелкий OPUS-кадр.
	pingPayloadFloor = 1
	pingPayloadCeil  = 16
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

// pingScheduler — когда слать следующий служебный кадр стримам. Чистая
// арифметика времени без сети; юнит-тесты проверяют каждое решение.
//
// Идея: расписание строится от «сейчас», а не от прошлой отправки. Три
// источника событий: (а) спячка процесса — стеновые часы ушли далеко
// вперёд между тиками; (б) экран зажёгся — радио просыпается; (в) просто
// истёк текущий шаг. События (а)/(б) требуют внеочередного кадра.
type pingScheduler struct {
	due    time.Time // крайний срок следующего служебного кадра
	anchor time.Time // тик, от которого меряем спячку
	dimmed bool      // предыдущее состояние экрана
}

func newPingScheduler(now time.Time) *pingScheduler {
	return &pingScheduler{due: now.Add(pingIdle), anchor: now}
}

// pingTick — решение по итогам одного пробуждения планировщика. Аргумент
// wall — настенное время: при сне устройства оно продолжает идти, и разница
// между соседними пробуждениями выдаёт глубину спячки.
type pingTick struct {
	ping bool // отправить служебный кадр на все готовые стримы
	gap  bool // «проснулись» (спячка кончилась / экран зажёгся)
}

func (s *pingScheduler) pingTick(wall time.Time, dim bool) pingTick {
	var d pingTick

	// Разница с прошлым пробуждением больше wakeGap — процесс спал.
	// Отдельно: экран зажёгся, пока радио было выключено.
	sleepLift := wall.Sub(s.anchor) > wakeGap
	litUp := s.dimmed && !dim
	s.anchor = wall // меряем спячку всегда от текущего пробуждения

	// Любой из поводов — прямой сигнал «жив ли путь»: и NAT-маппинг, и
	// TURN-разрешения могли протухнуть за спячку; тишина того периода не
	// была честным простоем.
	if sleepLift || litUp {
		d.ping = true
		d.gap = true
		s.due = wall.Add(pingStep(dim))
		s.dimmed = dim
		return d
	}

	if s.dimmed != dim {
		// Экран переключился без спячки — сдвигаем крайний срок под новый
		// шаг, не дожидаясь сгорания старого.
		s.due = wall.Add(pingStep(dim))
	}
	s.dimmed = dim

	if !wall.Before(s.due) {
		d.ping = true
		s.due = wall.Add(pingStep(dim))
	}
	return d
}

// pingStep — текущий интервал между служебными кадрами.
func pingStep(dim bool) time.Duration {
	if dim {
		return pingIdleDim
	}
	return pingIdle
}

// pingPayload заполняет служебный кадр (dst уже нужного размера) и
// возвращает число байт. Размер меняется от кадра к кадру (25–44 Б духом:
// постоянный размер сам по себе — сигнатура), содержимое — нули (снаружи
// всё равно AEAD-шифротекст wrap-слоя или DTLS).
func pingPayload(dst []byte, now time.Time) int {
	n := len(dst)
	if n > pingPayloadCeil {
		n = pingPayloadCeil
	}
	if n < pingPayloadFloor {
		n = pingPayloadFloor
	}
	if cap(dst) < n {
		return 0
	}
	// Псевдослучайный размер 1..n по времени кадра (детерминированно —
	// для тестов предсказуемо).
	size := pingPayloadFloor + int(now.UnixNano()/int64(time.Millisecond))%(n-pingPayloadFloor+1)
	for i := 0; i < size; i++ {
		dst[i] = 0
	}
	return size
}
