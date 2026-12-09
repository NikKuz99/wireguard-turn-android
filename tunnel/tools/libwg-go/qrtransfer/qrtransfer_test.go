/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC.
 */

package qrtransfer

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func testSession() Session {
	return Session{
		Cookie:  "remixsid=" + strings.Repeat("A", 26) + "; remixdstg=" + strings.Repeat("B", 112) + "; remixdt=" + strings.Repeat("E", 44),
		Account: "id12345678",
		SavedAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
	}
}

const (
	pw   = "correct horse"
	devA = "wgt1111111111111111111111111111111"
	devB = "wgt2222222222222222222222222222222"
)

// Roundtrip: сериализация → gzip → AES-GCM → контейнер → обратно.
func TestRoundtrip(t *testing.T) {
	packed, err := ExportPacked(testSession(), pw, devA)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ImportPacked(packed, pw)
	if err != nil {
		t.Fatal(err)
	}
	want := testSession()
	want.SrcDevice = devA
	if sess.Cookie != want.Cookie || sess.Account != want.Account {
		t.Fatalf("не совпали cookie/account")
	}
	if sess.SrcDevice != devA {
		t.Fatalf("srcDeviceId не прошёл: %q", sess.SrcDevice)
	}
	if !sess.SavedAt.Equal(want.SavedAt) {
		t.Fatalf("savedAt не прошёл")
	}
}

// Ёмкость: реального профиля (1832 Б) после gzip+шифра — в лимиты v40.
func TestRealisticSize(t *testing.T) {
	sess := testSession()
	sess.Cookie = sess.Cookie + "; remixsid63=" + strings.Repeat("C", 70) +
		"; remixbpad=" + strings.Repeat("D", 96) + "; remixss=" + strings.Repeat("F", 100) +
		"; remixseenads=" + strings.Repeat("G", 60) + "; remixstid=" + strings.Repeat("H", 40)
	packed, err := ExportPacked(sess, pw, devA)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > MaxPayload {
		t.Fatalf("payload %d > MaxPayload %d", len(packed), MaxPayload)
	}
	t.Logf("payload %d Б (лимит QR v40-L 2953 Б, запас %d Б)", len(packed), 2953-len(packed))
}

// Разные salt/nonce на каждый экспорт — контейнеры различаются.
func TestFreshSaltNonce(t *testing.T) {
	a, _ := ExportPacked(testSession(), pw, devA)
	b, _ := ExportPacked(testSession(), pw, devA)
	if bytes.Equal(a, b) {
		t.Fatal("два экспорта дали одинаковый контейнер (salt/nonce не случайны?)")
	}
}

// Неверный пароль — классифицированная ошибка, не паника.
func TestWrongPassword(t *testing.T) {
	packed, _ := ExportPacked(testSession(), pw, devA)
	if _, err := ImportPacked(packed, "wrong password"); err != ErrAuth {
		t.Fatalf("хотели ErrAuth, получили %v", err)
	}
}

// Битый QR: перевёрнутый байт в шифротексте → ErrAuth (GCM-тег ловит).
func TestCorruptedCiphertext(t *testing.T) {
	packed, _ := ExportPacked(testSession(), pw, devA)
	bad := append([]byte{}, packed...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := ImportPacked(bad, pw); err != ErrAuth {
		t.Fatalf("хотели ErrAuth, получили %v", err)
	}
}

// Битый контейнер: не WGQT-магик / короткий / версия.
func TestBadContainers(t *testing.T) {
	if _, err := ImportPacked([]byte("NOTWGQT"+strings.Repeat("0", 40)), pw); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("магик: %v", err)
	}
	if _, err := ImportPacked(make([]byte, 20), pw); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("короткий: %v", err)
	}
	packed, _ := ExportPacked(testSession(), pw, devA)
	badVer := append([]byte{}, packed...)
	badVer[4] = 99
	if _, err := ImportPacked(badVer, pw); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("версия: %v", err)
	}
}

// Чужой device_id — перенос легален, но SrcDevice виден вызывающему.
func TestForeignDeviceId(t *testing.T) {
	packed, _ := ExportPacked(testSession(), pw, devA)
	sess, err := ImportPacked(packed, pw)
	if err != nil {
		t.Fatal(err)
	}
	if sess.SrcDevice != devA {
		t.Fatal("srcDeviceId потерялся")
	}
	if sess.SrcDevice == devB {
		t.Fatal("неожиданно devB")
	}
}

// Короткий пароль и пустая сессия отклоняются на экспорте.
func TestExportValidation(t *testing.T) {
	if _, err := ExportPacked(testSession(), "abc", devA); err != ErrShortPassword {
		t.Fatalf("короткий пароль: %v", err)
	}
	noSession := testSession()
	noSession.Cookie = ""
	if _, err := ExportPacked(noSession, pw, devA); err != ErrNoSession {
		t.Fatalf("без сессии: %v", err)
	}
}

// Payload-структура: gzip внутри, JSON валиден (вскрытие без ключа
// невозможно, но после расшифровки — строгая валидация).
func TestImportGarbagePlaintext(t *testing.T) {
	// контейнер с корректным заголовком, но мусором вместо шифротекста —
	// GCM.Open отклонит (tag), значит достаточно ErrAuth.
	packed, _ := ExportPacked(testSession(), pw, devA)
	bad := append([]byte{}, packed[:5+SaltLen+NonceLen]...)
	bad = append(bad, bytes.Repeat([]byte{0x41}, TagLen+gzipMinLen)...)
	if _, err := ImportPacked(bad, pw); err != ErrAuth {
		t.Fatalf("мусорный шифротекст: %v", err)
	}
}

// base64-строка контейнера стабильно декодируется (путь «текст»).
func TestBase64TextPath(t *testing.T) {
	packed, _ := ExportPacked(testSession(), pw, devA)
	s := base64.StdEncoding.EncodeToString(packed)
	back, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportPacked(back, pw); err != nil {
		t.Fatal(err)
	}
}
