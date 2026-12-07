/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package vkauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// requestRecord — зафиксированный запрос фейкового транспорта.
type requestRecord struct {
	URL    string
	Form   url.Values
	Header map[string]string
}

// fakeTransport — сценарный транспорт: route(url, n, form, header) возвращает
// тело ответа (n — номер обращения к этому URL, начиная с 0).
type fakeTransport struct {
	mu       sync.Mutex
	requests []requestRecord
	route    func(url string, n int, form url.Values, header map[string]string) (string, error)
}

func (f *fakeTransport) PostForm(_ context.Context, rawURL string, form url.Values, header map[string]string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if r.URL == rawURL {
			n++
		}
	}
	f.requests = append(f.requests, requestRecord{URL: rawURL, Form: form, Header: header})
	if f.route == nil {
		return nil, fmt.Errorf("no route for %s", rawURL)
	}
	body, err := f.route(rawURL, n, form, header)
	if err != nil {
		return nil, err
	}
	return []byte(body), nil
}

func (f *fakeTransport) countFor(url string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if r.URL == url {
			n++
		}
	}
	return n
}

func (f *fakeTransport) nth(url string, n int) requestRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	for _, r := range f.requests {
		if r.URL == url {
			if i == n {
				return r
			}
			i++
		}
	}
	panic(fmt.Sprintf("request #%d to %s not recorded", n, url))
}

// Адреса цепочки (совпадают с константами пакета + api_base_url из сценария).
const (
	fbDoURL       = "https://calls.okcdn.ru/fb.do"
	settingsURL   = APIVKHost + "calls.getSettings"
	callTokenURL  = APIVKHost + "messages.getCallToken"
	callsStartURL = APIVKHost + "calls.start"
)

// happyRoute — сценарий полного успешного флоу. Дополнения поверх — через
// closure-переменные (см. конкретные тесты).
func happyRoute(url string, form url.Values) string {
	switch url {
	case LoginVKURL:
		return `{"data":{"access_token":"WEBTOK1"}}`
	case settingsURL:
		return `{"response":{"settings":{"public_key":"APPKEY123"}}}`
	case callTokenURL:
		return `{"response":{"token":"CALLTOK9","api_base_url":"https://calls.okcdn.ru/"}}`
	case callsStartURL:
		return `{"response":{"call_id":"c1","join_link":"https://vk.ru/call/join/abc","ok_join_link":"okjtoken"}}`
	case fbDoURL:
		switch form.Get("method") {
		case "auth.anonymLogin":
			return `{"session_key":"SESSKEY77"}`
		case "vchat.joinConversationByLink":
			return `{"turn_server":{"urls":["turn:t1.vk.ru:3478?transport=udp","turn:t2.vk.ru:3478?transport=udp"],"username":"user1","credential":"pass1"}}`
		}
	}
	return "{}"
}

// newTestClient — клиент с no-op паузами и сценарием.
func newTestClient(route func(url string, n int, form url.Values, header map[string]string) (string, error)) (*Client, *fakeTransport) {
	tt := &fakeTransport{route: route}
	c := New(tt)
	c.Sleep = func(time.Duration) {}
	c.SetLogin("remixsid=abc; remixsidh=def", "test-user")
	return c, tt
}

func TestFetchTurnCredsHappyPath(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		return happyRoute(url, form), nil
	})

	creds, err := c.FetchTurnCreds(context.Background())
	if err != nil {
		t.Fatalf("FetchTurnCreds: %v", err)
	}
	if creds.Username != "user1" || creds.Password != "pass1" {
		t.Fatalf("creds = %q/%q, want user1/pass1", creds.Username, creds.Password)
	}
	if len(creds.URLs) != 2 || !strings.HasPrefix(creds.URLs[0], "turn:") {
		t.Fatalf("urls = %v", creds.URLs)
	}

	// Шаг 1: web_token — форма и Cookie.
	wt := tt.nth(LoginVKURL, 0)
	if got := wt.Form.Get("version"); got != "1" {
		t.Errorf("web_token version = %q, want 1", got)
	}
	if got := wt.Form.Get("app_id"); got != DefaultAppID {
		t.Errorf("web_token app_id = %q, want %s", got, DefaultAppID)
	}
	if got := wt.Header["Cookie"]; got != "remixsid=abc; remixsidh=def" {
		t.Errorf("web_token Cookie = %q", got)
	}

	// Шаги 2-3: Bearer-заголовок и параметры.
	st := tt.nth(settingsURL, 0)
	if got := st.Header["Authorization"]; got != "Bearer WEBTOK1" {
		t.Errorf("getSettings Authorization = %q", got)
	}
	ct := tt.nth(callTokenURL, 0)
	if got := ct.Form.Get("env"); got != "production" {
		t.Errorf("getCallToken env = %q, want production", got)
	}

	// Шаг 4: session_data — client_version ВНУТРИ (канон Доп.78).
	al := tt.nth(fbDoURL, 0)
	if al.Form.Get("method") != "auth.anonymLogin" {
		t.Fatalf("первый fb.do method = %q", al.Form.Get("method"))
	}
	if got := al.Form.Get("application_key"); got != "APPKEY123" {
		t.Errorf("anonymLogin application_key = %q", got)
	}
	var sd map[string]interface{}
	if err := json.Unmarshal([]byte(al.Form.Get("session_data")), &sd); err != nil {
		t.Fatalf("session_data не JSON: %v", err)
	}
	if sd["client_version"] != DefaultClientVersion {
		t.Errorf("session_data.client_version = %v, want %s (внутри session_data)", sd["client_version"], DefaultClientVersion)
	}
	if sd["client_type"] != "SDK_JS" {
		t.Errorf("session_data.client_type = %v", sd["client_type"])
	}
	if sd["auth_token"] != "CALLTOK9" {
		t.Errorf("session_data.auth_token = %v", sd["auth_token"])
	}
	if sd["version"] != float64(3) {
		t.Errorf("session_data.version = %v, want 3", sd["version"])
	}
	if dev, _ := sd["device_id"].(string); !strings.HasPrefix(dev, "wgt") || len(dev) < 10 {
		t.Errorf("session_data.device_id = %v", sd["device_id"])
	}

	// Шаг 5: calls.start без peer_id (как MRTT v1.4).
	cs := tt.nth(callsStartURL, 0)
	if got := cs.Form.Encode(); strings.Contains(got, "peer_id") {
		t.Errorf("calls.start не должен содержать peer_id: %s", got)
	}
	if got := cs.Header["Authorization"]; got != "Bearer WEBTOK1" {
		t.Errorf("calls.start Authorization = %q", got)
	}

	// Шаг 6: join — isVideo=true и точный mediaSettings.
	jo := tt.nth(fbDoURL, 1)
	if jo.Form.Get("method") != "vchat.joinConversationByLink" {
		t.Fatalf("второй fb.do method = %q", jo.Form.Get("method"))
	}
	if got := jo.Form.Get("joinLink"); got != "okjtoken" {
		t.Errorf("joinLink = %q, want okjtoken", got)
	}
	if got := jo.Form.Get("isVideo"); got != "true" {
		t.Errorf("isVideo = %q, want true", got)
	}
	if got := jo.Form.Get("session_key"); got != "SESSKEY77" {
		t.Errorf("session_key = %q", got)
	}
	wantMS := `{"isAudioEnabled":false,"isVideoEnabled":true,"isScreenSharingEnabled":false}`
	if got := jo.Form.Get("mediaSettings"); got != wantMS {
		t.Errorf("mediaSettings = %q, want %q", got, wantMS)
	}
	if got := jo.Header["Sec-Fetch-Site"]; got != "cross-site" {
		t.Errorf("fb.do Sec-Fetch-Site = %q", got)
	}
}

func TestWebTokenAndAppKeyCached(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		return happyRoute(url, form), nil
	})

	for i := 0; i < 2; i++ {
		if _, err := c.FetchTurnCreds(context.Background()); err != nil {
			t.Fatalf("fetch #%d: %v", i+1, err)
		}
	}
	if n := tt.countFor(LoginVKURL); n != 1 {
		t.Errorf("web_token запрошен %d раз, want 1 (кэш 12ч)", n)
	}
	if n := tt.countFor(settingsURL); n != 1 {
		t.Errorf("getSettings запрошен %d раз, want 1 (кэш 24ч)", n)
	}
	// Шаги 3-6 — свежие на каждый фетч (callToken/session_key/звонок).
	if n := tt.countFor(callTokenURL); n != 2 {
		t.Errorf("getCallToken запрошен %d раз, want 2", n)
	}
	if n := tt.countFor(callsStartURL); n != 2 {
		t.Errorf("calls.start запрошен %d раз, want 2 (свежий звонок на фетч)", n)
	}
}

func TestWebTokenTTLExpiry(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	// Имитируем истечение 12-часового кэша.
	c.mu.Lock()
	c.webTokenAt = time.Now().Add(-13 * time.Hour)
	c.mu.Unlock()
	if _, err := c.FetchTurnCreds(context.Background()); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if n := tt.countFor(LoginVKURL); n != 2 {
		t.Errorf("web_token запрошен %d раз, want 2 после истечения TTL", n)
	}
}

func TestError5ReissueWebToken(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		switch url {
		case LoginVKURL:
			return fmt.Sprintf(`{"data":{"access_token":"WEBTOK%d"}}`, n+1), nil
		case callsStartURL:
			if n == 0 {
				// Первый звонок: токен отозван.
				return `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, nil
			}
			return happyRoute(url, form), nil
		default:
			return happyRoute(url, form), nil
		}
	})

	creds, err := c.FetchTurnCreds(context.Background())
	if err != nil {
		t.Fatalf("FetchTurnCreds с перевыпуском: %v", err)
	}
	if creds.Username != "user1" {
		t.Fatalf("creds.Username = %q", creds.Username)
	}
	if n := tt.countFor(LoginVKURL); n != 2 {
		t.Errorf("web_token запрошен %d раз, want 2 (перевыпуск по error 5)", n)
	}
	// Повторный calls.start обязан идти с новым токеном.
	cs2 := tt.nth(callsStartURL, 1)
	if got := cs2.Header["Authorization"]; got != "Bearer WEBTOK2" {
		t.Errorf("повторный calls.start Authorization = %q, want Bearer WEBTOK2", got)
	}
}

func TestError5NotRetriedTwice(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == callsStartURL {
			// error 5 всегда: после одного перевыпуска — сдаться (не циклиться).
			return `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, nil
		}
		return happyRoute(url, form), nil
	})

	_, err := c.FetchTurnCreds(context.Background())
	if err == nil {
		t.Fatal("ожидали ошибку при вечном error 5")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 5 {
		t.Fatalf("err = %v, want APIError{code:5}", err)
	}
}

func TestNoLogin(t *testing.T) {
	c := New(&fakeTransport{})
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("err = %v, want ErrNoLogin", err)
	}
}

func TestCookiesDead(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == LoginVKURL {
			return `{"data":{}}`, nil
		}
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrCookiesDead) {
		t.Fatalf("err = %v, want ErrCookiesDead", err)
	}
}

func TestCaptchaOnAuthorizedPath(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == callsStartURL {
			return `{"error":{"error_code":14,"error_msg":"Captcha needed"}}`, nil
		}
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrCaptcha) {
		t.Fatalf("err = %v, want ErrCaptcha", err)
	}
}

func TestRateLimit(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == settingsURL {
			return `{"error":{"error_code":29,"error_msg":"Rate limit reached"}}`, nil
		}
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("err = %v, want ErrRateLimit", err)
	}
}

func TestCallUnavailable9005OnJoin(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == fbDoURL && form.Get("method") == "vchat.joinConversationByLink" {
			return `{"error_code":9005,"error_msg":"Call requires auth: anonymous calls are disabled"}`, nil
		}
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrCallUnavailable) {
		t.Fatalf("err = %v, want ErrCallUnavailable (9005)", err)
	}
}

func TestFbDoStringErrorForm(t *testing.T) {
	// Старая форма ошибок fb.do — строка error (как в цепочке vk.go).
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == fbDoURL && form.Get("method") == "auth.anonymLogin" {
			return `{"error":"SESSION_EXPIRED"}`, nil
		}
		return happyRoute(url, form), nil
	})
	_, err := c.FetchTurnCreds(context.Background())
	if err == nil {
		t.Fatal("ожидали ошибку SESSION_EXPIRED")
	}
	if !strings.Contains(err.Error(), "SESSION_EXPIRED") {
		t.Fatalf("err = %v, хочу упоминание SESSION_EXPIRED", err)
	}
}

func TestMalformedResponsesPerStep(t *testing.T) {
	steps := []struct {
		url      string
		garbage  string
		stepName string
	}{
		{LoginVKURL, `{"data":{}}`, "web_token"}, // пустой access_token → CookiesDead (особый случай)
		{settingsURL, `not json`, "calls.getSettings"},
		{callTokenURL, `{"response":{}}`, "messages.getCallToken"},
		{callsStartURL, `{"response":{}}`, "calls.start"},
		{fbDoURL, `{"unexpected":true}`, "vchat.joinConversationByLink"},
	}
	for _, step := range steps {
		c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
			if url == step.url && (step.url != fbDoURL || form.Get("method") == "vchat.joinConversationByLink") {
				return step.garbage, nil
			}
			return happyRoute(url, form), nil
		})
		_, err := c.FetchTurnCreds(context.Background())
		if err == nil {
			t.Errorf("%s: ожидали ошибку на %q", step.stepName, step.garbage)
			continue
		}
		if step.url == LoginVKURL {
			if !errors.Is(err, ErrCookiesDead) {
				t.Errorf("%s: err = %v, want ErrCookiesDead", step.stepName, err)
			}
			continue
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Errorf("%s: err = %v (%T), want APIError", step.stepName, err, err)
		}
	}
}

func TestSetLoginResetsCaches(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		return happyRoute(url, form), nil
	})
	if _, err := c.FetchTurnCreds(context.Background()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	// Перезалили cookies (перелогин) — кэш web_token сбрасывается.
	c.SetLogin("remixsid=newsession", "test-user-2")
	if _, err := c.FetchTurnCreds(context.Background()); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if n := tt.countFor(LoginVKURL); n != 2 {
		t.Errorf("web_token запрошен %d раз, want 2 после смены cookies", n)
	}
	wt2 := tt.nth(LoginVKURL, 1)
	if got := wt2.Header["Cookie"]; got != "remixsid=newsession" {
		t.Errorf("второй web_token Cookie = %q", got)
	}
	if st := c.LoginState(); !st.HasLogin || st.Account != "test-user-2" {
		t.Errorf("LoginState = %+v", st)
	}
}

func TestClearLogin(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		return happyRoute(url, form), nil
	})
	c.ClearLogin()
	if _, err := c.FetchTurnCreds(context.Background()); !errors.Is(err, ErrNoLogin) {
		t.Fatalf("err = %v, want ErrNoLogin после ClearLogin", err)
	}
}

func TestTransportErrorWrapped(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		if url == LoginVKURL {
			return "", fmt.Errorf("dial tcp: connection refused")
		}
		return happyRoute(url, form), nil
	})
	_, err := c.FetchTurnCreds(context.Background())
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v, хочу transport-ошибку с причиной", err)
	}
}


// TZ93-STAND-4: error 5 на messages.getCallToken — перевыпуск web_token и повтор.
func TestCallTokenError5Reissue(t *testing.T) {
	c, tt := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		switch url {
		case LoginVKURL:
			return fmt.Sprintf(`{"data":{"access_token":"WEBTOK%d"}}`, n+1), nil
		case APIVKHost + "messages.getCallToken":
			if n == 0 {
				return `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, nil
			}
			return `{"response":{"token":"CALLTOK","api_base_url":"https://calls.okcdn.ru/"}}`, nil
		default:
			return happyRoute(url, form), nil
		}
	})

	creds, err := c.FetchTurnCreds(context.Background())
	if err != nil {
		t.Fatalf("FetchTurnCreds с перевыпуском callToken: %v", err)
	}
	if creds.Username != "user1" {
		t.Fatalf("creds.Username = %q", creds.Username)
	}
	if n := tt.countFor(LoginVKURL); n != 2 {
		t.Errorf("web_token запрошен %d раз, want 2 (перевыпуск по error 5)", n)
	}
}

// TZ93-STAND-4: вечный error 5 на callToken (даже со свежим web_token) —
// ErrCookiesDead, чтобы мост открыл повторный вход через UI.
func TestCallTokenError5PersistentCookiesDead(t *testing.T) {
	c, _ := newTestClient(func(url string, n int, form url.Values, header map[string]string) (string, error) {
		switch url {
		case LoginVKURL:
			return fmt.Sprintf(`{"data":{"access_token":"WEBTOK%d"}}`, n+1), nil
		case APIVKHost + "messages.getCallToken":
			return `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, nil
		default:
			return happyRoute(url, form), nil
		}
	})

	_, err := c.FetchTurnCreds(context.Background())
	if !errors.Is(err, ErrCookiesDead) {
		t.Fatalf("err = %v, want ErrCookiesDead", err)
	}
}
