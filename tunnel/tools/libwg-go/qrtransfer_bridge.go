/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC.
 */

package main

/*
#include <stdlib.h>
*/
import "C"

// TZ99-QR: JNI-мост qrtransfer — экспорт/импорт сессии VK между
// устройствами (см. docs/qr_transfer.md). Криптография в qrtransfer,
// здесь только склейка с vkLoginStore и конверсия base64 (QR-канал
// юзеру отдаётся как base64-текст: zxing BitMatrix строит Kotlin).

import "C"

import (
	"encoding/base64"
	"encoding/json"
	"unsafe"

	"golang.zx2c4.com/wireguard/android/qrtransfer"
)

// wgTurnQrExportLogin — упаковать сохранённый вход в WGQT-контейнер,
// вернуть base64 (UI рендерит QR). Пустой пароль/сессия — "" + ошибка в
// errOut (выделенные C-строки освобождаются Kotlin-стороной через
// wgTurnFreeString, по образцу wgTurnVkLoginState).
//
//export wgTurnQrExportLogin
func wgTurnQrExportLogin(passwordC *C.char, errOut **C.char) *C.char {
	password := C.GoString(passwordC)
	cookie, account := vkLoginStore.get()
	if cookie == "" {
		*errOut = C.CString("нет сохранённого входа VK")
		return nil
	}
	sess := qrtransfer.Session{Cookie: cookie, Account: account}
	packed, err := qrtransfer.ExportPacked(sess, password, deviceID())
	if err != nil {
		*errOut = C.CString(err.Error())
		return nil
	}
	return C.CString(base64.StdEncoding.EncodeToString(packed))
}

// wgTurnQrImportLogin — распаковать контейнер (base64), проверить паролем
// и сохранить вход (vkLoginStore.save — 0600, путь уже установлен).
// Возвращает JSON {"account","srcDeviceId"} или "" с ошибкой в errOut.
//
//export wgTurnQrImportLogin
func wgTurnQrImportLogin(b64C *C.char, passwordC *C.char, errOut **C.char) *C.char {
	b64 := C.GoString(b64C)
	password := C.GoString(passwordC)
	packed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		*errOut = C.CString("QR не читается (не base64-контейнер)")
		return nil
	}
	sess, err := qrtransfer.ImportPacked(packed, password)
	if err != nil {
		*errOut = C.CString(err.Error())
		return nil
	}
	vkLoginStore.save(sess.Cookie, sess.Account)
	res, _ := json.Marshal(map[string]string{"account": sess.Account, "srcDeviceId": sess.SrcDevice})
	return C.CString(string(res))
}

// wgTurnFreeString — освободить C-строку, выделенную мостом.
//
//export wgTurnFreeString
func wgTurnFreeString(s *C.char) {
	C.free(unsafe.Pointer(s))
}

// deviceID — идентификатор ЭТОГО устройства-источника: Kotlin передаёт
// Settings.Secure.ANDROID_ID (hex, 16 симв.) через wgTurnSetQrDeviceID при
// инициализации моста; префикс wgt — как device_id ОК-сессий vkauth.
// fallback-константа не уникальна, но device_id — метка юзеру, не крипто-ключ.
var qrDeviceID string

//export wgTurnSetQrDeviceID
func wgTurnSetQrDeviceID(idC *C.char) {
	id := C.GoString(idC)
	if id == "" {
		return
	}
	// ANDROID_ID — hex 16 симв., но стенды (redroid) могут отдавать
	// короткий: паддим хвостом, длина фиксированная (метка юзеру, не ключ).
	for len(id) < 16 {
		id += "0"
	}
	qrDeviceID = "wgt" + id[:16]
}

// deviceID — идентификатор устройства-источника (qrDeviceID или fallback).
func deviceID() string {
	if qrDeviceID != "" {
		return qrDeviceID
	}
	return "wgt0000000000000000000000000000000"
}
