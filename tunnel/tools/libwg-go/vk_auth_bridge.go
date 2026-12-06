/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

/*
#include <stdlib.h>
extern const char* requestVkLogin();
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/kiper292/tls-client"
	"github.com/kiper292/tls-client/profiles"

	"golang.zx2c4.com/wireguard/android/vkauth"
)

// vk_auth_bridge.go — мост авторизованного VK-флоу в корневой пакет
// (задача TZ93.1, «creds-swap по схеме t99_kit»).
//
// Роли:
//   - vkAuthTransport  — POST с формой через tls-client (Chrome-профиль,
//     кастомный резолвер vkHosts, защита сокетов) — как анонимная цепочка vk.go;
//   - vkLoginStore     — персистентная сессия VK (cookie-заголовок + метка
//     аккаунта) в приватном каталоге приложения, права 0600. Cookies — только
//     собственный вход конечного пользователя (креды оператора не используются);
//   - requestVkLoginFromUI — JNI-колбэк: TurnBackend.onVkLoginRequired →
//     VkLoginActivity (WebView), блокирует фетчер до завершения входа;
//   - fetchVkCredsWithLogin — фетчер для globalGetCreds: с входом —
//     авторизованная цепочка vkauth (web_token → calls.getSettings →
//     messages.getCallToken → auth.anonymLogin → calls.start →
//     vchat.joinConversationByLink), без входа — прежняя анонимная цепочка
//     (терминальная 9005 остаётся фолбэком).
//
// Схема цепочки — канон задач 98d/99/92.2 (Доп.78); реализация — своя
// (сабпакет vkauth, GPL-код MRTT не копировался).

// ---- транспорт ----

var (
	vkAuthClientOnce sync.Once
	vkAuthClient     *vkauth.Client
)

func ensureVkAuthClient() *vkauth.Client {
	vkAuthClientOnce.Do(func() {
		vkAuthClient = vkauth.New(vkAuthTransport{})
		vkAuthClient.Logf = func(format string, args ...interface{}) {
			turnLog("[VKAuth] "+format, args...)
		}
		vkAuthClient.Sleep = func(d time.Duration) {
			ms := int(d / time.Millisecond)
			vkDelayRandom(ms, ms+150) // человеческий джиттер поверх пауз пакета
		}
		if cookie, account := vkLoginStore.get(); cookie != "" {
			vkAuthClient.SetLogin(cookie, account)
		}
	})
	return vkAuthClient
}

// vkAuthTransport — POST с формой через tls-client. Браузерный профиль —
// как в анонимной цепочке (Chrome 146 / Windows), отдельные заголовки шага
// (Cookie, Authorization, Sec-Fetch-Site) прикладываются поверх общих.
type vkAuthTransport struct{}

func (vkAuthTransport) PostForm(ctx context.Context, rawURL string, form neturl.Values, header map[string]string) ([]byte, error) {
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithDialer(getCustomNetDialer()),
		tlsclient.WithDialContext(getCustomDialContext),
	)
	if err != nil {
		return nil, fmt.Errorf("create tlsclient: %w", err)
	}
	defer client.CloseIdleConnections()

	req, err := fhttp.NewRequestWithContext(ctx, "POST", rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	applyBrowserProfileFhttp(req, vkAuthBrowserProfile())
	for k, v := range header {
		req.Header.Set(k, v) // Cookie / Authorization / Sec-Fetch-Site шага
	}

	httpResp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := httpResp.Body.Close(); closeErr != nil {
			turnLog("close response body: %s", closeErr)
		}
	}()
	return io.ReadAll(httpResp.Body)
}

// vkAuthBrowserProfile — браузерный профиль запросов (как в vk.go).
func vkAuthBrowserProfile() Profile {
	return Profile{
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
		SecChUa:         `"Not(A:Brand";v="99", "Google Chrome";v="146", "Chromium";v="146"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"Windows"`,
	}
}

// ---- хранилище сессии ----

// vkLoginStore — персистентная сессия VK. Файл vk_login.json (путь передаёт
// Kotlin через wgTurnSetVkLoginPath, обычно <filesDir>/vk_login.json):
// {"cookie":"remixsid=...; ...","account":"...","savedAt":RFC3339}.
type vkLoginFileStore struct {
	mu      sync.Mutex
	path    string
	cookie  string
	account string
	savedAt time.Time
}

var vkLoginStore vkLoginFileStore

func (s *vkLoginFileStore) setPath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return // файла нет — логина нет
	}
	var data struct {
		Cookie  string    `json:"cookie"`
		Account string    `json:"account"`
		SavedAt time.Time `json:"savedAt"`
	}
	if err := json.Unmarshal(b, &data); err != nil || data.Cookie == "" {
		turnLog("[VKAuth] сохранённая сессия не читается: %v", err)
		return
	}
	s.cookie = data.Cookie
	s.account = data.Account
	s.savedAt = data.SavedAt
	turnLog("[VKAuth] восстановлен сохранённый вход (аккаунт: %q)", s.account)
}

func (s *vkLoginFileStore) save(cookie, account string) {
	if cookie == "" {
		s.clear()
		return
	}
	s.mu.Lock()
	s.cookie = cookie
	s.account = account
	s.savedAt = time.Now()
	path, b := s.path, mustJSONLoginFile(cookie, account, s.savedAt)
	s.mu.Unlock()
	if path != "" {
		if err := os.WriteFile(path, b, 0600); err != nil {
			turnLog("[VKAuth] warning: не удалось сохранить сессию: %v", err)
		}
	}
	if c := vkAuthClient; c != nil {
		c.SetLogin(cookie, account)
	}
	turnLog("[VKAuth] сессия сохранена (аккаунт: %q)", account)
}

func (s *vkLoginFileStore) clear() {
	s.mu.Lock()
	path := s.path
	s.cookie, s.account, s.savedAt = "", "", time.Time{}
	s.mu.Unlock()
	if path != "" {
		_ = os.Remove(path)
	}
	if c := vkAuthClient; c != nil {
		c.ClearLogin()
	}
	turnLog("[VKAuth] сессия удалена")
}

func (s *vkLoginFileStore) get() (cookie, account string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cookie, s.account
}

func (s *vkLoginFileStore) stateJSON() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(struct {
		HasLogin bool   `json:"hasLogin"`
		Account  string `json:"account"`
		SavedAt  string `json:"savedAt"`
	}{s.cookie != "", s.account, isoOrEmpty(s.savedAt)})
	return string(b)
}

func mustJSONLoginFile(cookie, account string, at time.Time) []byte {
	b, err := json.Marshal(struct {
		Cookie  string    `json:"cookie"`
		Account string    `json:"account"`
		SavedAt time.Time `json:"savedAt"`
	}{cookie, account, at})
	if err != nil {
		return []byte("{}")
	}
	return b
}

func isoOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// ---- вход через UI (JNI-колбэк) ----

// requestVkLoginFromUI открывает экран входа VK (VkLoginActivity через
// TurnBackend.onVkLoginRequired) и ждёт cookie-заголовок свежей сессии.
// Блокирует горутину фетчера; "" — вход не состоялся (таймаут/отмена).
func requestVkLoginFromUI() string {
	cCookie := C.requestVkLogin()
	if cCookie == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(cCookie))
	return C.GoString(cCookie)
}

// ---- фетчер для globalGetCreds ----

// fetchVkCredsWithLogin — creds-swap (TZ93.1): с входом VK креды выдаёт
// авторизованная цепочка vkauth (звонок создаёт сам клиент, calls.start без
// peer_id — как MRTT v1.4, стена 9005 входа не касается); без входа и после
// неудачного интерактивного входа — прежняя анонимная цепочка по ссылке из
// конфига. Сигнатура — fetchFunc (как fetchVkCreds).
func fetchVkCredsWithLogin(ctx context.Context, link string) (string, string, string, error) {
	client := ensureVkAuthClient()

	// Нет входа — просим UI один раз (экран логина открывается здесь же,
	// при подключении; вычисляется за 5-минутный логин-дедлайн задачи 98c).
	if !client.HasLogin() {
		if cookie := requestVkLoginFromUI(); cookie != "" {
			vkLoginStore.save(cookie, "")
		}
	}
	if !client.HasLogin() {
		turnLog("[VKAuth] вход не выполнен — анонимная цепочка (фолбэк)")
		return fetchVkCreds(ctx, link)
	}

	creds, err := client.FetchTurnCreds(ctx)
	if errors.Is(err, vkauth.ErrCookiesDead) {
		// Сессия протухла за время простоя: один повторный вход и ретрай.
		turnLog("[VKAuth] сохранённая сессия истекла — повторный вход через UI")
		if cookie := requestVkLoginFromUI(); cookie != "" {
			vkLoginStore.save(cookie, "")
			creds, err = client.FetchTurnCreds(ctx)
		}
	}
	if err != nil {
		if errors.Is(err, vkauth.ErrNoLogin) || errors.Is(err, vkauth.ErrCookiesDead) {
			// Вход так и не состоялся — анонимный фолбэк (9005-терминал,
			// startErrVkAuthDisabled, как до TZ93.1).
			turnLog("[VKAuth] авторизованный путь недоступен — анонимная цепочка (фолбэк)")
			return fetchVkCreds(ctx, link)
		}
		return "", "", "", err
	}
	if len(creds.URLs) == 0 {
		return "", "", "", fmt.Errorf("vkauth: turn_server.urls пуст")
	}

	reportProgress(ProgressCaptcha, "авторизованный вход VK")
	return creds.Username, creds.Password, vkTurnAddressFromURL(creds.URLs[0]), nil
}

// vkTurnAddressFromURL — "turn:host:port?..." → "host:port" с резолвом
// через vkHosts (как в анонимной цепочке vk.go).
func vkTurnAddressFromURL(turnURL string) string {
	address := strings.TrimPrefix(strings.TrimPrefix(strings.Split(turnURL, "?")[0], "turn:"), "turns:")
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		if ip := net.ParseIP(host); ip == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if resolved, rerr := vkHosts.Resolve(ctx, host); rerr == nil {
				return net.JoinHostPort(resolved, port)
			}
			turnLog("[VKAuth] warning: TURN host %s не разрешён, используется как есть", host)
		}
	}
	return address
}

// ---- экспорты JNI (TurnBackend.java) ----

// wgTurnSetVkLogin — ручная установка/сброс сессии (из UI; пустой cookie =
// выход). Go сохраняет сессию на диск (если путь задан) и подхватывает в
// авторизованной цепочке.
//
//export wgTurnSetVkLogin
func wgTurnSetVkLogin(cookieC *C.char, accountC *C.char) {
	cookie := C.GoString(cookieC)
	account := C.GoString(accountC)
	if cookie == "" {
		vkLoginStore.clear()
		return
	}
	vkLoginStore.save(cookie, account)
}

// wgTurnSetVkLoginPath — путь файла сессии (<filesDir>/vk_login.json);
// при установке Go восстанавливает сохранённый вход.
//
//export wgTurnSetVkLoginPath
func wgTurnSetVkLoginPath(pathC *C.char) {
	vkLoginStore.setPath(C.GoString(pathC))
}

// wgTurnVkLoginState — состояние логина для UI (JSON, без секретов).
//
//export wgTurnVkLoginState
func wgTurnVkLoginState() *C.char {
	return C.CString(vkLoginStore.stateJSON())
}
