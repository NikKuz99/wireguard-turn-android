/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"testing"
	"time"
)

func TestLivenessKeepaliveSchedule(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := newLivenessPlanner(t0)

	// Тики каждую секунду: до 5-й секунды keepalive не нужен.
	for i := 1; i <= 4; i++ {
		st := p.step(t0.Add(time.Duration(i)*time.Second), false)
		if st.sendKeepalive {
			t.Fatalf("тик %d с: keepalive раньше интервала", i)
		}
	}
	// На 5-й секунде — отправка.
	if st := p.step(t0.Add(5*time.Second), false); !st.sendKeepalive {
		t.Fatal("тик 5 с: keepalive не отправлен")
	}
	// Следующие 4 тика — тишина, на 10-й — снова.
	for i := 6; i <= 9; i++ {
		if st := p.step(t0.Add(time.Duration(i)*time.Second), false); st.sendKeepalive {
			t.Fatalf("тик %d с: лишний keepalive", i)
		}
	}
	if st := p.step(t0.Add(10*time.Second), false); !st.sendKeepalive {
		t.Fatal("тик 10 с: keepalive не отправлен")
	}
}

func TestLivenessLowPowerLongerInterval(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := newLivenessPlanner(t0)

	// Экран выключили на 1-й секунде — переход пересчитал расписание на 20 с.
	st := p.step(t0.Add(1*time.Second), true)
	if st.sendKeepalive {
		t.Fatal("переход в low-power не должен сразу стрелять keepalive")
	}
	for i := 2; i <= 20; i++ {
		st = p.step(t0.Add(time.Duration(i)*time.Second), true)
		if i < 21 && st.sendKeepalive {
			t.Fatalf("тик %d с (low): keepalive раньше 20-с интервала", i)
		}
	}
	// 21-я секунда от старта = 20 с после перехода — отправка.
	if st := p.step(t0.Add(21*time.Second), true); !st.sendKeepalive {
		t.Fatal("тик 21 с (low): keepalive не отправлен")
	}
}

func TestLivenessFreezeGapWakesImmediately(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := newLivenessPlanner(t0)

	// Тик на 1-й секунде, потом процесс заморожен (Doze): следующий тик
	// через 2 минуты. Провал > livenessFreezeGap — немедленный keepalive,
	// помеченный woke, и расписание пересчитано от «сейчас».
	st := p.step(t0.Add(1*time.Second), false)
	if st.sendKeepalive || st.woke {
		t.Fatalf("первый тик: %+v, want обычный", st)
	}
	st = p.step(t0.Add(2*time.Minute), false)
	if !st.sendKeepalive || !st.woke {
		t.Fatalf("после заморозки: %+v, want woke+keepalive", st)
	}
	// И сразу после пробуждения — не стреляем повторно: интервал от wake.
	if st := p.step(t0.Add(2*time.Minute+1*time.Second), false); st.sendKeepalive {
		t.Fatal("тик сразу после пробуждения: лишний keepalive")
	}
}

func TestLivenessScreenOnAfterLowPowerWakes(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := newLivenessPlanner(t0)
	p.step(t0.Add(1*time.Second), true) // экран выкл

	// Включение экрана — immediate keepalive + короткое расписание обратно.
	st := p.step(t0.Add(30*time.Second), false)
	if !st.sendKeepalive || !st.woke {
		t.Fatalf("включение экрана: %+v, want woke+keepalive", st)
	}
	// Дальше — обычный 5-с интервал.
	for i := 31; i <= 34; i++ {
		if st := p.step(t0.Add(time.Duration(i)*time.Second), false); st.sendKeepalive {
			t.Fatalf("тик %d с: лишний keepalive", i)
		}
	}
	if st := p.step(t0.Add(35*time.Second), false); !st.sendKeepalive {
		t.Fatal("тик 35 с: keepalive не отправлен (5 с после wake)")
	}
}

func TestKeepalivePayloadSizeVaries(t *testing.T) {
	dst := make([]byte, 64)
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		now := time.Unix(0, int64(i)*int64(time.Millisecond))
		n := keepalivePayload(dst, now)
		if n < keepalivePayloadMin || n > keepalivePayloadMax {
			t.Fatalf("размер keepalive %d вне [%d,%d]", n, keepalivePayloadMin, keepalivePayloadMax)
		}
		seen[n] = true
	}
	if len(seen) < 3 {
		t.Errorf("размер keepalive не варьируется: %v", seen)
	}
}

func TestKeepalivePayloadBounds(t *testing.T) {
	if n := keepalivePayload(nil, time.Now()); n != 0 {
		t.Errorf("nil dst: n=%d, want 0", n)
	}
	small := make([]byte, 1)
	if n := keepalivePayload(small, time.Now()); n != 1 {
		t.Errorf("dst 1Б: n=%d, want 1", n)
	}
}

func TestLivenessSetLowPowerToggles(t *testing.T) {
	livenessSetLowPower(true)
	if !livenessLowPower.Load() {
		t.Fatal("low-power не установлен")
	}
	livenessSetLowPower(false)
	if livenessLowPower.Load() {
		t.Fatal("low-power не снят")
	}
}
