/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "time"

// turn_dispatch.go — адаптивная чанковая раздача пакетов WG по стримам
// (задача TZ93.3a, по мотивам диспетчера MRTT; реализация своя).
//
// Проблема чистого round-robin (как было): каждый пакет летит через
// другой TURN-релей с другой задержкой → reorder → TCP внутри туннеля
// считает это потерями → коллапс окна → single-flow деградирует. Решение:
// N подряд пакетов идут в один стрим (in-order внутри чанка), между чанками
// — разные релеи (агрегат по числу стримов). Крупные пакеты группируем
// длиннее (меньше переключений релея на мегабайт), мелкие — короче.
//
// Пауза в потоке (>10 мс) обнуляет аффинность: новый чанк начинается со
// следующего стрима. Если релей держит чанк дольше dispatchMaxDwellMs —
// переключаемся, не дожидаясь конца чанка по счётчику (медленный релей).
// Мелкие пакеты (dispatchPrioMax — ACK/keepalive внутри WG-шифротекста)
// идут через приоритетный канал стрима, минуя очередь объёмных данных.
//
// Пакет — массив байт WG (в WG-режиме весь трафик один зашифрованный поток,
// внутрь не заглянуть — поэтому закрепление отдельных UDP-потоков за
// стримом, как в rawtun-режиме MRTT, здесь неприменимо: только размер).

const (
	// dispatchPauseResetMs — пауза между пакетами больше этой — предыдущий
	// чанк аффинности уже не даёт (приёмник TCP уже пережил разрыв) — новый
	// чанк начинается со следующего стрима. Крупнее, чем у MRTT (10 мс):
	// наш профиль скоростей 0.1–2 Мбит/с — пакеты идут каждые ~10–100 мс,
	// и порог 10 мс резал бы чанк на каждом пакете (снова чистый RR).
	dispatchPauseResetMs = 100

	// dispatchMaxDwellMs — максимум, сколько один стрим держит текущий
	// чанк, даже если счётчик чанка не исчерпан. Медленный релей виден
	// и так (переполненный канал → skip), поэтому это эвристика темпа:
	// пакеты, растянутые дольше этого, — уже не burst.
	dispatchMaxDwellMs = 500

	// dispatchPrioMax — пакеты до этого размера идут в приоритетный канал
	// стрима (мелкий WG-пакет почти наверняка — ACK/keepalive внутреннего
	// TCP: ему нельзя застревать за большим чанком данных).
	dispatchPrioMax = 160
)

// chunkSizeFor — сколько подряд пакетов такого размера отправлять в один
// стрим до переключения. Крупные данные — длинная аффинность, мелочь —
// короткая. Таблица своя (TZ93.3a), дух — как у диспетчера MRTT.
func chunkSizeFor(pktSize int) int {
	switch {
	case pktSize > 1000:
		return 32
	case pktSize > 600:
		return 16
	case pktSize > 200:
		return 8
	case pktSize > 100:
		return 4
	default:
		return 1
	}
}

// hubDispatcher — состояние чанковой раздачи хаба. Используется только из
// горутины чтения локального сокета WG (одна горутина — без мьютекса).
type hubDispatcher struct {
	rrIndex      int   // текущий стрим чанка
	rrCount      int   // сколько пакетов уже ушло в текущий чанк
	lastPktMs    int64 // монотонное время прошлого пакета (мс)
	chunkStartMs int64 // монотонное время начала текущего чанка
}

// dispatchDecision — выбор стрима для пакета.
type dispatchDecision struct {
	index int  // индекс стрима (по модулю числа готовых стримов вызывающего)
	prio  bool // приоритетный путь (мелкий пакет)
}

// next выбирает стрим для пакета pktSize в момент nowMs (монотонные мс от
// старта хаба). Обновляет состояние чанка.
func (d *hubDispatcher) next(nStreams int, pktSize int, nowMs int64) dispatchDecision {
	if nStreams <= 0 {
		return dispatchDecision{}
	}
	// Пауза между пакетами — аффинность прошлого чанка бесполезна.
	if d.lastPktMs != 0 && nowMs-d.lastPktMs > dispatchPauseResetMs {
		d.rrIndex = (d.rrIndex + 1) % nStreams
		d.rrCount = 0
		d.chunkStartMs = 0
	}
	d.lastPktMs = nowMs

	// Мелкий пакет — приоритетный канал ТЕКУЩЕГО стрима; состояние чанка
	// не двигаем (мелочь не должна влиять на аффинность объёмных данных).
	if pktSize <= dispatchPrioMax {
		return dispatchDecision{index: d.rrIndex % nStreams, prio: true}
	}

	if d.chunkStartMs == 0 {
		d.chunkStartMs = nowMs
	} else if nowMs-d.chunkStartMs >= dispatchMaxDwellMs {
		// Текущий стрим держит чанк слишком долго — переключаемся раньше
		// счётчика.
		d.rrIndex = (d.rrIndex + 1) % nStreams
		d.rrCount = 0
		d.chunkStartMs = nowMs
	}

	idx := d.rrIndex % nStreams
	d.rrCount++
	if d.rrCount >= chunkSizeFor(pktSize) {
		d.rrIndex = (idx + 1) % nStreams
		d.rrCount = 0
		d.chunkStartMs = nowMs
	}
	return dispatchDecision{index: idx}
}

// skip — выбранный стрим захлебнулся (канал полон): следующий пакет уходит
// на следующий стрим с новым чанком.
func (d *hubDispatcher) skip(nStreams int) {
	if nStreams <= 0 {
		return
	}
	d.rrIndex = (d.rrIndex + 1) % nStreams
	d.rrCount = 0
	d.chunkStartMs = 0
}

// dispatchNowMs — монотонное время в мс от старта хаба.
type dispatchClock struct {
	start time.Time
}

func newDispatchClock() dispatchClock {
	return dispatchClock{start: time.Now()}
}

func (c dispatchClock) nowMs() int64 {
	return time.Since(c.start).Milliseconds()
}
