/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

// Package vkauth — авторизованный VK-флоу выдачи TURN-кредов (задача TZ93.1).
//
// Цепочка («creds-swap по схеме t99_kit», канон задач 98d/99/92.2):
//
//  1. POST login.vk.ru/?act=web_token        (Cookie: сессия vk.ru)
//     version=1&app_id=<AppID>            → data.access_token
//  2. POST api.vk.ru/method/calls.getSettings (Bearer web_token)
//     → response.settings.public_key (appKey)
//  3. POST api.vk.ru/method/messages.getCallToken (Bearer, env=production)
//     → response.token + response.api_base_url
//  4. POST <api_base>/fb.do method=auth.anonymLogin
//     session_data{device_id, client_version, client_type=SDK_JS,
//     auth_token=<callToken>, version=3} → session_key
//     (client_version передаётся ВНУТРИ session_data — канон Доп.78;
//     авторизованный звонковый путь VK идёт через бэкенд ОК, fb.do/vchat.*)
//  5. POST api.vk.ru/method/calls.start (Bearer web_token)
//     → response.call_id + response.ok_join_link
//  6. POST <api_base>/fb.do method=vchat.joinConversationByLink
//     (session_key, joinLink=ok_join_link, isVideo=true, mediaSettings)
//     → turn_server{urls, username, credential}
//
// Звонок создаёт сам клиент (calls.start без peer_id — как MRTT v1.4),
// поэтому звонок принадлежит вошедшему аккаунту и стена 9005
// (requireAuthToJoin, закрытие анонимного входа 01-02.12.2026, задача 98d)
// вход не касается.
//
// web_token кэшируется (TTL 12 ч — как MRTT v1.4); при VK API error 5
// токен перевыпускается автоматически и шаг повторяется один раз.
// Умершая сессия (web_token не выдаётся по сохранённым cookies) →
// ErrCookiesDead: вызывающий должен организовать повторный вход.
//
// Пакет не зависит от main и от cgo: транспорт внедряется интерфейсом
// Transport, логгер — полем Logf, паузы — полем Sleep. Это позволяет гонять
// юнит-тесты на любом хосте (прецедент: diagnostics/). TLS-маскировка
// (Chrome-профиль tls-client) и кастомный резолвер живут в мосте
// libwg-go/vk_auth_bridge.go.
package vkauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Transport — HTTP-транспорт цепочки. Реализация в libwg-go (vk_auth_bridge.go):
// tls-client с профилем Chrome и резолвером vkHosts.
type Transport interface {
	// PostForm отправляет POST rawURL с формой form (application/x-www-form-urlencoded)
	// и дополнительными заголовками header, возвращает тело ответа целиком.
	PostForm(ctx context.Context, rawURL string, form url.Values, header map[string]string) ([]byte, error)
}

// Creds — результат цепочки: TURN-креды для аллокации к пиру.
type Creds struct {
	Username string   // turn_server.username
	Password string   // turn_server.credential
	URLs     []string // turn_server.urls ("turn:host:port?..." / "turns:...")
}

// Значения по умолчанию — те же, что в анонимной цепочке vk.go (app_id 6287487);
// client_version "1.1" — значение веб-клиента звонков (живой проект
// whitelist-bypass на этой цепочке, проверено 17.11.2026).
const (
	DefaultAppID         = "6287487"
	DefaultAPIVersion    = "5.275"
	DefaultClientVersion = "1.1"

	LoginVKURL = "https://login.vk.ru/?act=web_token"
	APIVKHost  = "https://api.vk.ru/method/"
)

// TTL кэшей. webTokenTTL — фиксированный срок вместо expires_in (как
// MRTT v1.4: отклонённый токен перевыпускается по error 5 и раньше).
const (
	webTokenTTL = 12 * time.Hour
	appKeyTTL   = 24 * time.Hour
)

// Ошибки цепочки. Мост (vk_auth_bridge.go) различает их для ретраев,
// повторного входа и анонимного фолбэка.
var (
	// ErrNoLogin — cookies не заданы: флоу не может начаться.
	ErrNoLogin = errors.New("vkauth: нет сессии VK (не выполнен вход)")
	// ErrCookiesDead — сохранённые cookies больше не дают web_token:
	// нужен повторный вход (VkLoginActivity).
	ErrCookiesDead = errors.New("vkauth: сессия VK истекла — нужен повторный вход")
	// ErrCaptcha — VK потребовал капчу на авторизованном пути.
	ErrCaptcha = errors.New("vkauth: VK требует капчу")
	// ErrCallUnavailable — VK API 9005 на авторизованном пути.
	ErrCallUnavailable = errors.New("vkauth: VK API 9005 (call unavailable)")
	// ErrRateLimit — VK API error 29 (flood control).
	ErrRateLimit = errors.New("vkauth: VK API rate limit (flood control)")
)

// APIError — ошибка VK API или OK-бэкенда (fb.do) с кодом и шагом.
type APIError struct {
	Step    string // имя шага, например "calls.start"
	Code    int    // error_code
	Message string // error_msg
	Body    string // усечённое тело ответа (диагностика)
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("vkauth: %s: error_code=%d", e.Step, e.Code)
	}
	return fmt.Sprintf("vkauth: %s: error_code=%d: %s", e.Step, e.Code, e.Message)
}

// IsTokenExpired — VK API error 5: токен отозван/истёк (перевыпуск web_token).
func (e *APIError) IsTokenExpired() bool { return e.Code == 5 }

// LoginState — состояние логина для UI/экспорта (без самих cookies).
type LoginState struct {
	HasLogin bool
	Account  string    // метка аккаунта (best-effort, может быть пустой)
	SavedAt  time.Time // время последнего обновления cookies
}

// Client — состояние авторизованной цепочки для одного аккаунта.
// Потокобезопасен: FetchTurnCreds/SetLogin/ClearLogin сериализуются мьютексом.
type Client struct {
	Transport Transport

	AppID         string // VK web app id (default DefaultAppID)
	APIVersion    string // версия VK API (default DefaultAPIVersion)
	ClientVersion string // client_version внутри session_data (default DefaultClientVersion)

	// Logf — логгер (nil = тихо). Sleep — пауза между шагами (nil = нет пауз;
	// мост подставляет рандомизированные человеческие паузы, тесты — no-op).
	Logf  func(format string, args ...interface{})
	Sleep func(d time.Duration)

	mu         sync.Mutex
	cookie     string // Cookie-заголовок сессии (remixsid=...; ...)
	account    string
	savedAt    time.Time
	webToken   string
	webTokenAt time.Time
	appKey     string
	appKeyAt   time.Time
}

// New — клиент с дефолтами и заданным транспортом.
func New(t Transport) *Client {
	return &Client{
		Transport:     t,
		AppID:         DefaultAppID,
		APIVersion:    DefaultAPIVersion,
		ClientVersion: DefaultClientVersion,
	}
}

func (c *Client) logf(format string, args ...interface{}) {
	if c.Logf != nil {
		c.Logf("vkauth: "+format, args...)
	}
}

func (c *Client) sleep(d time.Duration) {
	if c.Sleep != nil {
		c.Sleep(d)
	}
}

// SetLogin устанавливает cookies сессии (Cookie-заголовок "k=v; k2=v2") и
// метку аккаунта. При смене cookies кэш web_token/appKey сбрасывается.
func (c *Client) SetLogin(cookieHeader, account string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cookieHeader == c.cookie && account == c.account {
		return
	}
	c.cookie = cookieHeader
	c.account = account
	c.savedAt = time.Now()
	c.webToken = ""
	c.appKey = ""
	c.logf("сессия обновлена (аккаунт: %q)", account)
}

// ClearLogin удаляет сессию и кэши.
func (c *Client) ClearLogin() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cookie = ""
	c.account = ""
	c.savedAt = time.Time{}
	c.webToken = ""
	c.appKey = ""
}

// LoginState возвращает состояние логина без secrets.
func (c *Client) LoginState() LoginState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return LoginState{
		HasLogin: c.cookie != "",
		Account:  c.account,
		SavedAt:  c.savedAt,
	}
}

// HasLogin — есть ли сохранённая сессия.
func (c *Client) HasLogin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cookie != ""
}

// randomDeviceID — уникальный device_id сессии OK-бэкенда (16 байт → hex).
func randomDeviceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "wgt0000000000000000000000000000000"
	}
	return "wgt" + hex.EncodeToString(b)
}

// FetchTurnCreds выполняет полную цепочку и возвращает TURN-креды.
// Поток вызова один (мьютекс на всю цепочку — см. serializeFetch в мосте).
func (c *Client) FetchTurnCreds(ctx context.Context) (Creds, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cookie == "" {
		return Creds{}, ErrNoLogin
	}

	// Шаги 1-2: web_token + appKey (кэшируются).
	if _, err := c.webTokenLocked(ctx); err != nil {
		return Creds{}, err
	}
	appKey, err := c.appKeyLocked(ctx)
	if err != nil {
		return Creds{}, err
	}

	c.sleep(humanPause(100, 250))

	// Шаг 3: свежий callToken + api_base_url (короткоживущие — не кэшируем).
	callToken, apiBase, err := c.callToken(ctx)
	if err != nil {
		return Creds{}, err
	}

	c.sleep(humanPause(100, 250))

	// Шаг 4: session_key OK-бэкенда (client_version ВНУТРИ session_data).
	sessionKey, err := c.okSession(ctx, apiBase, appKey, callToken)
	if err != nil {
		return Creds{}, err
	}

	c.sleep(humanPause(200, 500))

	// Шаг 5: звонок создаёт сам клиент (calls.start, без peer_id).
	// При error 5 — перевыпуск web_token и один повтор.
	okJoinLink, err := c.callsStart(ctx)
	if err != nil {
		return Creds{}, err
	}

	c.sleep(humanPause(200, 500))

	// Шаг 6: вход в свой же звонок → TURN-креды.
	return c.joinConversation(ctx, apiBase, appKey, sessionKey, okJoinLink)
}

// webTokenLocked — шаг 1: web_token (кэш TTL 12 ч). Считает вызов с мьютексом.
func (c *Client) webTokenLocked(ctx context.Context) (string, error) {
	if c.webToken != "" && time.Since(c.webTokenAt) < webTokenTTL {
		return c.webToken, nil
	}
	form := url.Values{"version": {"1"}, "app_id": {c.AppID}}
	body, err := c.Transport.PostForm(ctx, LoginVKURL, form, map[string]string{"Cookie": c.cookie})
	if err != nil {
		return "", fmt.Errorf("web_token: %w", err)
	}
	var r struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", &APIError{Step: "web_token", Code: -1, Body: truncate(body)}
	}
	if r.Data.AccessToken == "" {
		// Cookies есть, но web_token не выдаётся: сессия мертва.
		return "", fmt.Errorf("%w (web_token: %s)", ErrCookiesDead, truncate(body))
	}
	c.webToken = r.Data.AccessToken
	c.webTokenAt = time.Now()
	c.logf("web_token получен (%d симв.)", len(c.webToken))
	return c.webToken, nil
}

// appKeyLocked — шаг 2: calls.getSettings → public_key (кэш TTL 24 ч).
func (c *Client) appKeyLocked(ctx context.Context) (string, error) {
	if c.appKey != "" && time.Since(c.appKeyAt) < appKeyTTL {
		return c.appKey, nil
	}
	form := url.Values{"v": {c.APIVersion}}
	body, err := c.bearer(ctx, "calls.getSettings", c.webToken, form)
	if err != nil {
		return "", err
	}
	var r struct {
		Response struct {
			Settings struct {
				PublicKey string `json:"public_key"`
			} `json:"settings"`
		} `json:"response"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", &APIError{Step: "calls.getSettings", Code: -1, Body: truncate(body)}
	}
	if r.Response.Settings.PublicKey == "" {
		return "", &APIError{Step: "calls.getSettings", Code: -1, Body: truncate(body)}
	}
	c.appKey = r.Response.Settings.PublicKey
	c.appKeyAt = time.Now()
	c.logf("appKey получен")
	return c.appKey, nil
}

// callToken — шаг 3: messages.getCallToken → token + api_base_url.
func (c *Client) callToken(ctx context.Context) (token, apiBase string, err error) {
	form := url.Values{"v": {c.APIVersion}, "env": {"production"}}
	body, err := c.bearer(ctx, "messages.getCallToken", c.webToken, form)
	if err != nil {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !apiErr.IsTokenExpired() {
			return "", "", err
		}
		// TZ93-STAND-4: error 5 на callToken — перевыпуск web_token и один
		// повтор (как calls.start). Свежий web_token тоже не принят — cookie-
		// сессия мертва: ErrCookiesDead -> мост откроет повторный вход (UI).
		c.logf("callToken: web_token отозван (error 5) — перевыпуск и повтор")
		c.webToken = ""
		c.webTokenAt = time.Time{}
		if _, werr := c.webTokenLocked(ctx); werr != nil {
			return "", "", werr
		}
		body, err = c.bearer(ctx, "messages.getCallToken", c.webToken, form)
		if err != nil {
			var apiErr2 *APIError
			if errors.As(err, &apiErr2) && apiErr2.IsTokenExpired() {
				return "", "", fmt.Errorf("%w (messages.getCallToken: %v)", ErrCookiesDead, err)
			}
			return "", "", err
		}
	}
	var r struct {
		Response struct {
			Token      string `json:"token"`
			APIBaseURL string `json:"api_base_url"`
		} `json:"response"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", "", &APIError{Step: "messages.getCallToken", Code: -1, Body: truncate(body)}
	}
	if r.Response.Token == "" || r.Response.APIBaseURL == "" {
		return "", "", &APIError{Step: "messages.getCallToken", Code: -1, Body: truncate(body)}
	}
	c.logf("callToken получен, api_base_url=%s", r.Response.APIBaseURL)
	return r.Response.Token, strings.TrimRight(r.Response.APIBaseURL, "/"), nil
}

// okSession — шаг 4: auth.anonymLogin на бэкенде ОК.
// client_version передаётся ВНУТРИ session_data (канон Доп.78).
func (c *Client) okSession(ctx context.Context, apiBase, appKey, callToken string) (string, error) {
	sessionData := map[string]interface{}{
		"device_id":      randomDeviceID(),
		"client_version": c.ClientVersion,
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
		"version":        3,
	}
	sd, err := json.Marshal(sessionData)
	if err != nil {
		return "", fmt.Errorf("session_data: %w", err)
	}
	form := url.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {appKey},
		"format":          {"json"},
		"session_data":    {string(sd)},
	}
	// fb.do — кросс-сайтовый вызов веб-клиента звонков.
	body, err := c.Transport.PostForm(ctx, apiBase+"/fb.do", form,
		map[string]string{"Sec-Fetch-Site": "cross-site"})
	if err != nil {
		return "", fmt.Errorf("auth.anonymLogin: %w", err)
	}
	if apiErr := fbDoError(body, "auth.anonymLogin"); apiErr != nil {
		return "", apiErr
	}
	var r struct {
		SessionKey string `json:"session_key"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.SessionKey == "" {
		return "", &APIError{Step: "auth.anonymLogin", Code: -1, Body: truncate(body)}
	}
	c.logf("session_key получен (%d симв.)", len(r.SessionKey))
	return r.SessionKey, nil
}

// callsStart — шаг 5: звонок создаёт сам клиент (без peer_id, как MRTT v1.4).
// При error 5 web_token перевыпускается и шаг повторяется один раз.
func (c *Client) callsStart(ctx context.Context) (string, error) {
	var okJoinLink string
	err := c.withBearerRetry(ctx, "calls.start", func() error {
		form := url.Values{"v": {c.APIVersion}}
		body, err := c.bearer(ctx, "calls.start", c.webToken, form)
		if err != nil {
			return err
		}
		var r struct {
			Response struct {
				CallID     string `json:"call_id"`
				JoinLink   string `json:"join_link"`
				OKJoinLink string `json:"ok_join_link"`
			} `json:"response"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return &APIError{Step: "calls.start", Code: -1, Body: truncate(body)}
		}
		if r.Response.OKJoinLink == "" {
			return &APIError{Step: "calls.start", Code: -1, Body: truncate(body)}
		}
		okJoinLink = r.Response.OKJoinLink
		c.logf("звонок создан (call_id=%s)", r.Response.CallID)
		return nil
	})
	if err != nil {
		return "", err
	}
	return okJoinLink, nil
}

// joinConversation — шаг 6: vchat.joinConversationByLink(+isVideo) → TURN-креды.
func (c *Client) joinConversation(ctx context.Context, apiBase, appKey, sessionKey, okJoinLink string) (Creds, error) {
	mediaSettings := `{"isAudioEnabled":false,"isVideoEnabled":true,"isScreenSharingEnabled":false}`
	form := url.Values{
		"method":          {"vchat.joinConversationByLink"},
		"session_key":     {sessionKey},
		"application_key": {appKey},
		"format":          {"json"},
		"joinLink":        {okJoinLink},
		"isVideo":         {"true"},
		"isAudio":         {"false"},
		"mediaSettings":   {mediaSettings},
	}
	body, err := c.Transport.PostForm(ctx, apiBase+"/fb.do", form,
		map[string]string{"Sec-Fetch-Site": "cross-site"})
	if err != nil {
		return Creds{}, fmt.Errorf("vchat.joinConversationByLink: %w", err)
	}
	if apiErr := fbDoError(body, "vchat.joinConversationByLink"); apiErr != nil {
		return Creds{}, apiErr
	}
	var r struct {
		TurnServer struct {
			URLs       []string `json:"urls"`
			Username   string   `json:"username"`
			Credential string   `json:"credential"`
		} `json:"turn_server"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return Creds{}, &APIError{Step: "vchat.joinConversationByLink", Code: -1, Body: truncate(body)}
	}
	if r.TurnServer.Username == "" || r.TurnServer.Credential == "" || len(r.TurnServer.URLs) == 0 {
		return Creds{}, &APIError{Step: "vchat.joinConversationByLink", Code: -1,
			Body: truncate(body), Message: "turn_server пуст"}
	}
	c.logf("TURN-креды получены (urls=%d)", len(r.TurnServer.URLs))
	return Creds{
		Username: r.TurnServer.Username,
		Password: r.TurnServer.Credential,
		URLs:     r.TurnServer.URLs,
	}, nil
}

// bearer — POST метода VK API с Bearer web_token + разбор VK-ошибок.
func (c *Client) bearer(ctx context.Context, method, token string, form url.Values) ([]byte, error) {
	body, err := c.Transport.PostForm(ctx, APIVKHost+method, form,
		map[string]string{"Authorization": "Bearer " + token})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if apiErr := vkAPIError(body, method); apiErr != nil {
		return nil, apiErr
	}
	return body, nil
}

// withBearerRetry повторяет fn при VK API error 5 после перевыпуска web_token.
func (c *Client) withBearerRetry(ctx context.Context, step string, fn func() error) error {
	err := fn()
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !apiErr.IsTokenExpired() {
		return err
	}
	c.logf("%s: web_token отозван (error 5) — перевыпуск и повтор шага", step)
	c.webToken = ""
	c.webTokenAt = time.Time{}
	if _, werr := c.webTokenLocked(ctx); werr != nil {
		return werr
	}
	return fn()
}

// vkAPIError разбирает VK-ошибку {"error":{"error_code":N,"error_msg":"..."}}
// и маппит известные коды на sentinel-ошибки (капча/9005/rate limit).
func vkAPIError(body []byte, step string) error {
	var r struct {
		Error struct {
			Code    int    `json:"error_code"`
			Message string `json:"error_msg"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.Error.Code == 0 && r.Error.Message == "" {
		return nil
	}
	apiErr := &APIError{Step: step, Code: r.Error.Code, Message: r.Error.Message, Body: truncate(body)}
	switch {
	case r.Error.Code == 5:
		return apiErr // перевыпуск на уровне шага
	case r.Error.Code == 14:
		return fmt.Errorf("%w: %v", ErrCaptcha, apiErr)
	case r.Error.Code == 29:
		return fmt.Errorf("%w: %v", ErrRateLimit, apiErr)
	case isCallUnavailableCode(r.Error.Code, r.Error.Message):
		return fmt.Errorf("%w: %v", ErrCallUnavailable, apiErr)
	}
	return apiErr
}

// fbDoError разбирает ошибки OK-бэкенда: числовой error_code на верхнем
// уровне (как vchat.*-ответы MRTT) или строку error (как в цепочке vk.go).
func fbDoError(body []byte, step string) error {
	var r struct {
		Code    int    `json:"error_code"`
		Message string `json:"error_msg"`
		StrErr  string `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil // невалидный JSON поймается ниже по потоку
	}
	if r.Code == 0 && r.StrErr == "" {
		return nil
	}
	msg := r.Message
	code := r.Code
	if code == 0 {
		msg = r.StrErr
	}
	apiErr := &APIError{Step: step, Code: code, Message: msg, Body: truncate(body)}
	switch {
	case code == 5:
		return apiErr
	case isCallUnavailableCode(code, msg):
		return fmt.Errorf("%w: %v", ErrCallUnavailable, apiErr)
	}
	return apiErr
}

// isCallUnavailableCode — 9005 или текст стены requireAuthToJoin (задача 98d).
func isCallUnavailableCode(code int, message string) bool {
	return code == 9005 ||
		strings.Contains(message, "anonymous calls are disabled") ||
		strings.Contains(message, "Call requires auth")
}

// humanPause — пауза между шагами (середина диапазона; джиттер добавляет
// Sleep-реализация моста, тесты подставляют no-op).
func humanPause(minMs, maxMs int) time.Duration {
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	spread := maxMs - minMs
	return time.Duration(minMs+spread/2) * time.Millisecond
}

// truncate урезает тело ответа для диагностических сообщений.
func truncate(b []byte) string {
	const max = 240
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
