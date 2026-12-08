/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsTransportError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("TURN UDP dial failed: i/o timeout"), true},
		{errors.New("TURN TCP dial failed: connection refused"), true},
		{errors.New("TURN listen failed: some stun problem"), true},
		{errors.New("TURN allocation failed: 403"), true},
		{fmt.Errorf("DTLS handshake timeout: %w", errors.New("context deadline")), true},
		{errors.New("TURN creds failed: VK API error"), false}, // креды — не транспорт
		{errors.New("CAPTCHA_WAIT_REQUIRED"), false},           // капча — не транспорт
		{errors.New("read: connection reset by peer"), false},  // рантайм RX — не стартовая фаза
	}
	for _, c := range cases {
		if got := isTransportError(c.err); got != c.want {
			t.Errorf("isTransportError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestTransportFallbackThreshold(t *testing.T) {
	// На UDP: 1-2 сбоя — ещё нет, 3 — фолбэк.
	if transportFallback(true, 1) {
		t.Error("фолбэк на 1-м сбое")
	}
	if transportFallback(true, 2) {
		t.Error("фолбэк на 2-м сбое")
	}
	if !transportFallback(true, 3) {
		t.Error("нет фолбэка на 3-м сбое")
	}
	if !transportFallback(true, 7) {
		t.Error("нет фолбэка после 7 сбоев")
	}
}

func TestTransportFallbackOnlyFromUDP(t *testing.T) {
	// Ручной выбор TCP пользователем не переключаем обратно на UDP.
	if transportFallback(false, 100) {
		t.Error("фолбэк с TCP-настройки на UDP запрещён")
	}
}
