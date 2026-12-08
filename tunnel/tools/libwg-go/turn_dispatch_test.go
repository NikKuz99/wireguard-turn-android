/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"testing"
)

func TestChunkSizeForAdaptive(t *testing.T) {
	cases := []struct {
		size int
		want int
	}{
		{1400, 32}, {1001, 32}, // крупные данные — длинная аффинность
		{1000, 16}, {601, 16},
		{600, 8}, {201, 8},
		{200, 4}, {101, 4},
		{100, 1}, {40, 1}, // мелочь — сразу переключение
	}
	for _, c := range cases {
		if got := chunkSizeFor(c.size); got != c.want {
			t.Errorf("chunkSizeFor(%d) = %d, want %d", c.size, got, c.want)
		}
	}
}

func TestDispatchChunkAffinity(t *testing.T) {
	var d hubDispatcher
	// 32 пакета по 1400Б одним burst (в одну мс — dwell/pause не мешают):
	// первый чанк — все 32 в один стрим (0), потом переключение на стрим 1.
	for i := 0; i < 32; i++ {
		dec := d.next(4, 1400, 100)
		if !dec.prio && dec.index != 0 {
			t.Fatalf("пакет %d: index=%d, want 0 (аффинность чанка)", i, dec.index)
		}
	}
	dec := d.next(4, 1400, 100)
	if dec.index != 1 {
		t.Errorf("после чанка 32 index=%d, want 1", dec.index)
	}
}

func TestDispatchChunkShorterForSmallPackets(t *testing.T) {
	var d hubDispatcher
	// Мелкие bulk-пакеты (161-200Б, выше dispatchPrioMax=160): чанк = 4.
	for i := 0; i < 4; i++ {
		if dec := d.next(4, 180, 10); dec.prio || dec.index != 0 {
			t.Fatalf("пакет %d: %+v, want bulk idx0", i, dec)
		}
	}
	if dec := d.next(4, 180, 10); dec.index != 1 {
		t.Errorf("после чанка 4 index=%d, want 1", dec.index)
	}
}

func TestDispatchPrioShortCircuit(t *testing.T) {
	var d hubDispatcher
	// Мелкий пакет <= dispatchPrioMax — всегда prio-путь, состояние чанка
	// не двигается.
	before := d
	dec := d.next(4, 100, 1000)
	if !dec.prio {
		t.Fatalf("пакет 100Б: prio=false, want true")
	}
	if d.rrIndex != before.rrIndex || d.rrCount != before.rrCount {
		t.Errorf("prio-пакет сдвинул состояние чанка: %+v -> %+v", before, d)
	}
	// Пакет ровно на границе — тоже prio.
	if dec := d.next(4, dispatchPrioMax, 1001); !dec.prio {
		t.Errorf("пакет = dispatchPrioMax: prio=false")
	}
	// Пакет на 1 больше границы — bulk.
	if dec := d.next(4, dispatchPrioMax+1, 1002); dec.prio {
		t.Errorf("пакет > dispatchPrioMax: prio=true")
	}
}

func TestDispatchPauseResetsAffinity(t *testing.T) {
	var d hubDispatcher
	d.next(4, 1400, 100) // начало чанка на стриме 0
	// Пауза > dispatchPauseResetMs — новый чанк со СЛЕДУЮЩЕГО стрима.
	dec := d.next(4, 1400, 100+dispatchPauseResetMs+1)
	if dec.index != 1 {
		t.Errorf("после паузы index=%d, want 1", dec.index)
	}
}

func TestDispatchMaxDwellSwitchesEarly(t *testing.T) {
	var d hubDispatcher
	// Пакеты каждые 50 мс (пауза < 100 мс — аффинность жива), но чанк
	// длится дольше dispatchMaxDwellMs — переключение раньше счётчика
	// чанка (32 для 1400Б). Начинаем не с 0 мс: ноль занят «инициализацией».
	for i := 0; i < 10; i++ {
		if dec := d.next(4, 1400, 100+int64(i)*50); dec.index != 0 {
			t.Fatalf("пакет %d: index=%d, want 0 (внутри dwell-окна)", i, dec.index)
		}
	}
	if dec := d.next(4, 1400, 600); dec.index != 1 {
		t.Errorf("после dwell index=%d, want 1 (переключение раньше счётчика)", dec.index)
	}
}

func TestDispatchSkipMovesToNextStream(t *testing.T) {
	var d hubDispatcher
	d.next(4, 1400, 100)
	d.skip(4) // стрим 0 захлебнулся
	dec := d.next(4, 1400, 101)
	if dec.index != 1 {
		t.Errorf("после skip index=%d, want 1", dec.index)
	}
}

func TestDispatchZeroStreams(t *testing.T) {
	var d hubDispatcher
	dec := d.next(0, 1400, 100)
	if dec.index != 0 || dec.prio {
		t.Errorf("next(0 стримов) = %+v, want нулевое решение", dec)
	}
	d.skip(0) // не должен паниковать
}

func TestDispatchClockMonotonic(t *testing.T) {
	c := newDispatchClock()
	a := c.nowMs()
	b := c.nowMs()
	if b < a {
		t.Errorf("часы пошли назад: %d -> %d", a, b)
	}
}
