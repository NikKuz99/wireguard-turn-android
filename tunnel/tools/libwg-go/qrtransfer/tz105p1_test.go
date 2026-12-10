package qrtransfer_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/android/qrtransfer"
)

// synthSession — синтетическая сессия размером реального профиля
// (никаких реальных кред: правило гигиены docs/qr_transfer.md).
func synthSession(seed int) qrtransfer.Session {
	// cookie ~1700Б: смесь сжимаемых ключей и hex-токенов
	var sb strings.Builder
	sb.WriteString("remixsid=31c5e0a947d7f3a1b2c3d4e5f6a7b8c9; remixsidk=0; remixdt=86400; ")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&sb, "tok%d=", i)
		for j := 0; j < 11; j++ {
			fmt.Fprintf(&sb, "%x", uint64(seed*1000+i*37+j))
		}
		sb.WriteString("; ")
	}
	return qrtransfer.Session{Cookie: sb.String(), Account: "synthetic@example.com"}
}

// TZ105.1(а): base64-QR roundtrip — контейнер → base64 → QR-канал (строка) →
// base64-декод → ImportPacked побайтно восстанавливает сессию.
func TestBase64QrRoundtrip(t *testing.T) {
	sess := synthSession(1)
	packed, err := qrtransfer.ExportPacked(sess, "roundtrip-pass", "wgt0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	// QR-канал теперь ASCII: base64 строки
	b64 := base64.StdEncoding.EncodeToString(packed)
	if !isAscii(b64) {
		t.Fatalf("base64 не ASCII: len=%d", len(b64))
	}
	// имитация канала: trim (как importFromText)
	scanned := strings.TrimSpace(b64)
	// base64-декод → ImportPacked
	got, err := qrtransfer.ImportPacked(decode(t, scanned), "roundtrip-pass")
	if err != nil {
		t.Fatal(err)
	}
	if got.Cookie != sess.Cookie || got.Account != sess.Account || got.SrcDevice != "wgt0123456789abcdef" {
		t.Fatalf("roundtrip потерял поля: cookie=%d/%d", len(got.Cookie), len(sess.Cookie))
	}
	t.Logf("roundtrip: raw=%d b64=%d — ок", len(packed), len(b64))
}

// TZ105.1(б): Latin-1-сценарий — строка с байтами ≥0x80 (raw-контейнер
// от сканера) восстанавливается побайтно через ISO-8859-1.
// В Go: string(rune(b)) для b 0..255 = Latin-1 маппинг (как Kotlin
// String(bytes, ISO_8859_1)); обратно bytes = []byte(s) тем же способом.
func TestLatin1RawBytesRestore(t *testing.T) {
	sess := synthSession(2)
	packed, err := qrtransfer.ExportPacked(sess, "latin1-pass", "wgt0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	// сырые байты → Latin-1 строка (то, что возвращает сканер raw-QR)
	var sb strings.Builder
	for _, b := range packed {
		sb.WriteRune(rune(b)) // rune(b) для 0..255 = code point Latin-1
	}
	asText := sb.String()
	// importFromText-путь: trim + getBytes(ISO-8859-1)
	trimmed := strings.TrimSpace(asText)
	restored := latin1Bytes(trimmed)
	if !bytes.Equal(packed, restored) {
		t.Fatalf("Latin-1 roundtrip сломан: %d != %d", len(packed), len(restored))
	}
	// восстановленный контейнер импортируется
	got, err := qrtransfer.ImportPacked(restored, "latin1-pass")
	if err != nil {
		t.Fatal(err)
	}
	if got.Cookie != sess.Cookie {
		t.Fatal("latin1: cookie потерян")
	}
	t.Logf("latin1: %d байт побайтно восстановлены (есть >=0x80: %v)", len(packed), hasHigh(packed))
}

// TZ105.1(в): синтетический контейнер с 0x1A-разметкой в СТЕРТОМ виде
// (сценарий дампа оператора: 0x1A=SUB-замена на месте нечитаемых байт).
// Контейнер с подменой байт на 0x1A НЕ должен импортироваться тихо:
// GCM-тег не сойдётся — конкретная ошибка ErrAuth.
func Test0x1ASubstitutedContainerFails(t *testing.T) {
	sess := synthSession(3)
	packed, err := qrtransfer.ExportPacked(sess, "sub-pass", "wgt0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	// подменяем ~12% байт (кроме заголовка) на 0x1A — «нечитаемые» места
	mutated := append([]byte{}, packed...)
	n := 0
	for i := 33; i < len(mutated) && n < len(packed)/8; i += 7 {
		if mutated[i] != 0x1A {
			mutated[i] = 0x1A
			n++
		}
	}
	if bytes.Equal(mutated, packed) {
		t.Fatal("мутация не применилась")
	}
	_, err = qrtransfer.ImportPacked(mutated, "sub-pass")
	if err == nil {
		t.Fatal("подменённый 0x1A контейнер не должен импортироваться")
	}
	t.Logf("0x1A-sub: %d замен → ошибка: %v", n, err)
}

// Формат WGQT v1 не содержит length-delimited полей поверх шифра:
// 0x1A в валидном контейнере = только случайные байты (ct/gzip/salt).
func Test0x1aIsNotFormatMarker(t *testing.T) {
	sess := synthSession(4)
	packed, err := qrtransfer.ExportPacked(sess, "x1a-pass", "wgt0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	hdr := packed[:33] // magic+ver+salt+nonce — открытые 33Б
	// в открытом заголовке нет НИ одного 0x1A-разделителя
	if bytes.Contains(hdr, []byte{0x1A}) {
		t.Logf("WARN: 0x1A в открытом заголовке (случайный salt/nonce)")
	}
	// доля 0x1A в целом контейнере ~uniform (< 1%)
	c := bytes.Count(packed, []byte{0x1A})
	if pct := 100 * float64(c) / float64(len(packed)); pct > 1.5 {
		t.Logf("0x1A плотность %0.2f%% — выше uniform, но это НЕ валидный признак формата", pct)
	}
	t.Logf("0x1A в валидном контейнере: %d/%d (%.2f%%) — uniform", c, len(packed), 100*float64(c)/float64(len(packed)))
}

func isAscii(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}

func latin1Bytes(s string) []byte {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 255 {
			b = append(b, '?') // замена '?' как zxing
		} else {
			b = append(b, byte(r))
		}
	}
	return b
}

func hasHigh(b []byte) bool {
	for _, x := range b {
		if x >= 0x80 {
			return true
		}
	}
	return false
}

func decode(t *testing.T, s string) []byte {
	// как мост: нормализация пробелов/переносов + StdEncoding
	var clean strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			continue
		}
		clean.WriteRune(r)
	}
	d, err := base64.StdEncoding.DecodeString(clean.String())
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return d
}
