/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 NikKuz99. All Rights Reserved.
 */

package main

// Прогресс подключения (задача 98): Go-слой публикует текущую стадию
// подключения и кольцевой буфер последних событий. Kotlin-слой опрашивает
// wgTurnProgressState() пока открыт экран прогресса (polling вместо
// JNI-колбэка: нулевой риск падения сетевого слоя из-за UI).
//
// Стадии идут в порядке подключения:
//   1 DNS        — определяем адрес сервера
//   2 AUTH       — получение учётных данных VK
//   3 CAPTCHA    — прохождение капчи
//   4 TURN       — соединение с TURN-сервером
//   5 DTLS       — защищённый канал до релея
//   6 READY      — первый стрим готов, туннель стартует
//   7 ERROR      — ошибка (detail — человекочитаемое описание)

import (
	"C"
	"encoding/json"
	"sync"
	"time"
)

const (
	ProgressDns      int32 = 1
	ProgressAuth     int32 = 2
	ProgressCaptcha  int32 = 3
	ProgressTurn     int32 = 4
	ProgressDtls     int32 = 5
	ProgressReady    int32 = 6
	ProgressError    int32 = 7
	progressEventMax       = 50
)

type progressEvent struct {
	Stage  int32  `json:"stage"`
	Detail string `json:"detail"`
	Ts     int64  `json:"ts"`
}

var progressMu sync.Mutex
var progressCur progressEvent
var progressRing []progressEvent

// reportProgress фиксирует переход стадии и кладёт событие в кольцевой буфер.
func reportProgress(stage int32, detail string) {
	progressMu.Lock()
	progressCur = progressEvent{Stage: stage, Detail: detail, Ts: time.Now().UnixMilli()}
	progressRing = append(progressRing, progressCur)
	if len(progressRing) > progressEventMax {
		progressRing = progressRing[len(progressRing)-progressEventMax:]
	}
	progressMu.Unlock()
}

//export wgTurnProgressState
func wgTurnProgressState() *C.char {
	progressMu.Lock()
	cur := progressCur
	events := make([]progressEvent, len(progressRing))
	copy(events, progressRing)
	progressMu.Unlock()
	b, err := json.Marshal(struct {
		Stage  int32           `json:"stage"`
		Detail string          `json:"detail"`
		Ts     int64           `json:"ts"`
		Events []progressEvent `json:"events"`
	}{cur.Stage, cur.Detail, cur.Ts, events})
	if err != nil {
		b = []byte(`{"stage":0,"detail":"","ts":0,"events":[]}`)
	}
	return C.CString(string(b))
}
