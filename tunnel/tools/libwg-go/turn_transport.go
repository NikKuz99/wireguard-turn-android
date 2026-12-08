/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "strings"

// turn_transport.go — фолбэк TURN-over-TCP при UDP-шейпинге (задача
// TZ93.3c, по мотивам транспортной стратегии MRTT; реализация своя).
//
// Симптом UDP-шейпинга: TURN-аллокация может даже проходить, но данные по
// UDP-реллею чернодырятся (DTLS-хендшейк таймаутится) — либо dial/allocate
// по UDP падают вовсе. TCP-путь TURN (RFC 5766, тот же сервер, порт 3478/
// 5349) шейпинг медиа-каналов обычно не задевает. После threshold
// транспортных сбоев подряд стрим переезжает на TURN-over-TCP.
//
// Фолбэк однонаправленный (UDP→TCP): ручной выбор TCP в настройках
// пользователя не трогаем — переключения туда-сюда дали бы хаос вместо
// устойчивости.

// transportFailThreshold — сколько транспортных сбоев подряд до фолбэка.
const transportFailThreshold = 3

// transportErrorMarkers — фрагменты ошибок транспортной фазы (Dial /
// Listen / Allocate / DTLS-хендшейк). Ошибки кредов VK не транспортные:
// они не зависят от транспорта (фолбэк их не лечит).
var transportErrorMarkers = []string{
	"TURN UDP dial failed",
	"TURN TCP dial failed",
	"TURN listen failed",
	"TURN allocation failed",
	"DTLS handshake",
}

// isTransportError — сбой транспортной фазы (кандидат на фолбэк).
func isTransportError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, m := range transportErrorMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// transportFallback — пора ли переезжать на TCP: только из UDP и только
// после threshold сбоев подряд.
func transportFallback(useUDP bool, transportFails int) bool {
	return useUDP && transportFails >= transportFailThreshold
}
