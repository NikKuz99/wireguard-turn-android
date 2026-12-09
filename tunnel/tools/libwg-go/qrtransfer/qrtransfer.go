/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC.
 */

// Package qrtransfer — контейнер переноса VK-сессии между устройствами
// по QR-коду (TZ99-QR, дизайн docs/qr_transfer.md).
//
// Формат v1 (байтовый режим QR, ёмкость v40-L = 2953 Б):
//
//	"WGQT"(4) + ver(1) + salt(16) + nonce(12) + AES-256-GCM(payload)(+tag16)
//	payload(plaintext) = gzip(JSON{cookie,account,savedAt,srcDeviceId})
//
// Ключ: PBKDF2-HMAC-SHA256(пароль, salt, 600000 итераций) — пароль вводится
// на обоих устройствах, ключа в APK нет (обоснование выбора — в дизайне).
// Ошибка GCM-тега = неверный пароль ИЛИ битый QR: возвращаем классифицированную
// ошибку, не тихий фейл.
package qrtransfer

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// Параметры формата (см. docs/qr_transfer.md).
const (
	Magic          = "WGQT"
	Version        = 1
	SaltLen        = 16
	NonceLen       = 12
	TagLen         = 16
	PBKDF2Iter     = 600000 // NIST SP 800-63B
	KeyLen         = 32     // AES-256
	MaxPayload     = 2900   // предохранитель против QR > v40
	DeviceIDLen    = 35     // "wgt" + 32 hex
	MinPasswordLen = 4
)

// Session — переносимое содержимое vk_login.json.
type Session struct {
	Cookie    string    `json:"cookie"`
	Account   string    `json:"account"`
	SavedAt   time.Time `json:"savedAt"`
	SrcDevice string    `json:"srcDeviceId"`
}

// Ошибки — классифицируемые, UI показывает их по-разному.
var (
	ErrBadContainer  = errors.New("qrtransfer: не WGQT-контейнер")
	ErrBadVersion    = errors.New("qrtransfer: неподдерживаемая версия формата")
	ErrTooLarge      = errors.New("qrtransfer: payload не влезает в QR v40")
	ErrAuth          = errors.New("qrtransfer: неверный пароль или повреждённый QR (тег GCM не сошёлся)")
	ErrBadPayload    = errors.New("qrtransfer: повреждённый payload (gzip/JSON)")
	ErrNoSession     = errors.New("qrtransfer: сессия VK не сохранена (вход не выполнен)")
	ErrShortPassword = errors.New("qrtransfer: пароль короче 4 символов")
)

func deriveKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, PBKDF2Iter, KeyLen, sha256.New)
}

// ExportPacked — собрать контейнер из сессии и пароля. srcDeviceId
// передаётся вызывающим (vkLoginStore устройства-источника; в тестах —
// фикстура).
func ExportPacked(sess Session, password, srcDeviceId string) ([]byte, error) {
	if len(password) < MinPasswordLen {
		return nil, ErrShortPassword
	}
	if sess.Cookie == "" {
		return nil, ErrNoSession
	}
	if srcDeviceId == "" {
		return nil, fmt.Errorf("qrtransfer: пустой srcDeviceId")
	}
	sess.SrcDevice = srcDeviceId

	plaintext, err := marshalPayload(sess)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, SaltLen)
	nonce := make([]byte, NonceLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("qrtransfer: salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("qrtransfer: nonce: %w", err)
	}

	aead, err := newAEAD(deriveKey(password, salt))
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, nil)

	out := make([]byte, 0, len(Magic)+1+SaltLen+NonceLen+len(ct))
	out = append(out, Magic...)
	out = append(out, Version)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	if len(out) > MaxPayload {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ImportPacked — разобрать контейнер паролем; возвращает сессию
// (srcDeviceId — устройство-источник, юзеру показывается усечённо).
func ImportPacked(container []byte, password string) (Session, error) {
	var sess Session
	if len(container) < len(Magic)+1+SaltLen+NonceLen+TagLen+gzipMinLen {
		return sess, fmt.Errorf("%w: длина %d", ErrBadContainer, len(container))
	}
	if !bytes.Equal(container[:len(Magic)], []byte(Magic)) {
		return sess, ErrBadContainer
	}
	if container[4] != Version {
		return sess, fmt.Errorf("%w: %d", ErrBadVersion, container[4])
	}
	salt := container[5 : 5+SaltLen]
	nonce := container[5+SaltLen : 5+SaltLen+NonceLen]
	ct := container[5+SaltLen+NonceLen:]

	aead, err := newAEAD(deriveKey(password, salt))
	if err != nil {
		return sess, err
	}
	plaintext, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return sess, ErrAuth // неверный пароль или битые байты — одна ошибка
	}

	sess, err = unmarshalPayload(plaintext)
	if err != nil {
		return sess, err
	}
	if sess.Cookie == "" {
		return sess, ErrBadPayload
	}
	return sess, nil
}

// gzip-минимум для проверки нижней границы контейнера.
const gzipMinLen = 18 // заголовок 10 + пустые данные + футер 8

func marshalPayload(sess Session) ([]byte, error) {
	j, err := json.Marshal(sess)
	if err != nil {
		return nil, fmt.Errorf("qrtransfer: json: %w", err)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("qrtransfer: gzip init: %w", err)
	}
	if _, err := zw.Write(j); err != nil {
		return nil, fmt.Errorf("qrtransfer: gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("qrtransfer: gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

func unmarshalPayload(b []byte) (Session, error) {
	var sess Session
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return sess, ErrBadPayload
	}
	defer zr.Close()
	j, err := io.ReadAll(io.LimitReader(zr, 1<<20))
	if err != nil {
		return sess, ErrBadPayload
	}
	if err := json.Unmarshal(j, &sess); err != nil {
		return sess, ErrBadPayload
	}
	return sess, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("qrtransfer: aes: %w", err)
	}
	return cipher.NewGCM(block)
}
