/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2023 The Pion community <https://pion.ly>
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

/*
#include <stdlib.h>
#include <android/log.h>
extern int wgProtectSocket(int fd);
extern const char* getNetworkDnsServers(long long network_handle);
*/
import "C"

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/cbeuw/connutil"
	"github.com/google/uuid"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

var turnClientTag = C.CString("WireGuard/TurnClient")

func turnLog(format string, args ...interface{}) {
	l := AndroidLogger{level: C.ANDROID_LOG_INFO, tag: turnClientTag}
	l.Printf(format, args...)
}

// BUG-016 (2026-10-04): Android 16 applies VPN traffic rules the moment the
// VpnService starts, BEFORE the tunnel is established. An allocation socket
// created in that window gets EPERM on the first send unless protect()
// succeeded. wgProtectSocket returns -1 on failure - propagate it as a dial
// error instead of silently continuing with an unprotected socket.
var errProtectFailed = errors.New("wgProtectSocket failed (VPN service not ready?)")

func protectControl(network, address string, c syscall.RawConn) error {
	var protErr error
	if err := c.Control(func(fd uintptr) {
		if rc := C.wgProtectSocket(C.int(fd)); rc != 0 {
			protErr = fmt.Errorf("%w: fd=%d %s/%s", errProtectFailed, int(fd), network, address)
		}
	}); err != nil {
		return err
	}
	return protErr
}

// diagProtectFailCount: monotonic since process start; read by the diagnostics bridge.
var diagProtectFailCount atomic.Uint64

func isProtectFailure(err error) bool {
	if errors.Is(err, errProtectFailed) {
		diagProtectFailCount.Add(1)
		return true
	}
	return false
}

// diagEpermCount: monotonic since process start; read by the diagnostics
// bridge (Task 25, BUG-016 signal).
var diagEpermCount atomic.Uint64

func isEPERM(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.EPERM {
		diagEpermCount.Add(1)
		return true
	}
	// Д-3: pion wraps via %v and drops the %w chain - fall back to the
	// canonical string form so the BUG-016 retry loop still classifies it.
	if strings.Contains(err.Error(), "operation not permitted") {
		diagEpermCount.Add(1)
		return true
	}
	return false
}

func init() {
	os.Setenv("GODEBUG", "netdns=go")
}

//export wgNotifyNetworkChange
func wgNotifyNetworkChange() {
	// Clear DNS cache
	ClearCache()

	turnHTTPClient.CloseIdleConnections()
	turnLog("[NETWORK] Network change notified: HTTP connections cleared, DNS cache cleared")
}

var turnHTTPClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 30 * time.Second,
			Control: protectControl,
		}).DialContext,
		MaxIdleConns: 100,
		IdleConnTimeout: 90 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: loadCABundle()},
	},
}

type stream struct {
	ctx       context.Context
	id        int
	in        chan []byte
	// prio — приоритетный канал (TZ93.3a): мелкие пакеты (ACK/keepalive
	// внутреннего TCP внутри WG-шифротекста) и keepalive-кадры ливнесса идут
	// мимо очереди объёмных данных, чтобы не застревать за большим чанком.
	prio      chan []byte
	out       net.PacketConn
	peer      atomic.Pointer[net.Addr] // Last seen addr from WireGuard
	ready     atomic.Bool
	sessionID []byte
	cert      *tls.Certificate
	watchdogTimeout int
	// onFirstFail вызывается один раз при первой неудаче стрима (используется
	// wgTurnProxyStart для детекта «все стримы упали на первой попытке»).
	onFirstFail func()
}

const iPacketBuffMaxSize = 2048;

var packetPool = sync.Pool{
    New: func() interface{} {
        return make([]byte, iPacketBuffMaxSize)
    },
}

// Metrics for diagnostics
var (
	dtlsTxDropCount   atomic.Uint64      // Drops in DTLS TX goroutine
	dtlsRxErrorCount  atomic.Uint64      // Errors in DTLS RX goroutine
	relayTxErrorCount atomic.Uint64      // Errors in relay TX
	relayRxErrorCount atomic.Uint64      // Errors in relay RX
	noDtlsTxDropCount atomic.Uint64      // Drops in NoDTLS TX
	noDtlsRxErrorCount atomic.Uint64     // Errors in NoDTLS RX
)

func (s *stream) run(link string, peer *net.UDPAddr, udp bool, okchan chan<- struct{}, turnIp string, turnPort int, peerType string) {
	firstFailReported := false
	credsFails := 0 // повторные creds-ошибки: нарастающий бэкофф (задача 98d)
	// TZ93.3c: фолбэк TURN-over-TCP при UDP-шейпинге — см. turn_transport.go.
	// Фолбэк однонаправленный (UDP→TCP): ручной выбор TCP не трогаем.
	transportFails := 0
	useUDP := udp
	for {
		select {
		case <-s.ctx.Done(): return
		default:
		}

		err := func() error {
			s.ready.Store(false)
			sCtx, sCancel := context.WithCancel(s.ctx)
			defer sCancel()

			if globalGetCreds == nil {
				return fmt.Errorf("credentials function not initialized")
			}
			user, pass, addr, err := globalGetCreds(sCtx, link, s.id)
			if err != nil {
				if s.ctx.Err() != nil || sCtx.Err() != nil || isCancelledStartupError(err) {
					// Ручной стоп (тумблер OFF): отмена фетча — не «не удалось
					// получить доступ VK», в статус это не попадает (задача 98d).
					turnLog("[STREAM %d] Creds fetch cancelled (tunnel stopping)", s.id)
					return context.Canceled
				}
				if isVkAuthDisabledError(err) {
					// 9005 — терминальная ошибка: репорт с человеческим текстом
					// уже ушёл из noteFatalAuth, общую формулировку не пишем.
				} else if isCaptchaRateLimitError(err) {
					reportProgress(ProgressCaptcha, "капча: сеть мешает пройти проверку, повторяем")
				} else {
					reportProgress(ProgressError, fmt.Sprintf("не удалось получить доступ VK: %v", err))
				}
				return fmt.Errorf("TURN creds failed: %w", err)
			}
			credsFails = 0

			// Override TURN address if provided
			if turnIp != "" {
				_, origPort, _ := net.SplitHostPort(addr)
				if turnPort != 0 {
					addr = net.JoinHostPort(turnIp, fmt.Sprintf("%d", turnPort))
				} else if origPort != "" {
					addr = net.JoinHostPort(turnIp, origPort)
				} else {
					addr = turnIp
				}
				turnLog("[STREAM %d] Using custom TURN IP: %s", s.id, addr)
			} else if turnPort != 0 {
				origHost, _, _ := net.SplitHostPort(addr)
				addr = net.JoinHostPort(origHost, fmt.Sprintf("%d", turnPort))
				turnLog("[STREAM %d] Using custom TURN port: %s", s.id, addr)
			}

			turnLog("[STREAM %d] Dialing TURN server %s...", s.id, addr)
			reportProgress(ProgressTurn, "соединение с TURN-сервером")
			// addr is already resolved during credential fetch via cascading DNS, so use DialContext without Resolver
			dialer := &net.Dialer{
				Timeout: 30 * time.Second,
				Control: protectControl,
			}
			var turnConn net.PacketConn
			if useUDP {
				c, err := dialer.DialContext(sCtx, "udp", addr)
				if err != nil { return fmt.Errorf("TURN UDP dial failed: %w", err) }
				defer c.Close()
				turnConn = &connectedUDPConn{c.(*net.UDPConn)}
			} else {
				c, err := dialer.DialContext(sCtx, "tcp", addr)
				if err != nil { return fmt.Errorf("TURN TCP dial failed: %w", err) }
				defer c.Close()
				turnConn = turn.NewSTUNConn(c)
			}

			client, err := turn.NewClient(&turn.ClientConfig{
				STUNServerAddr: addr, TURNServerAddr: addr, Username: user, Password: pass,
				Conn: turnConn, LoggerFactory: logging.NewDefaultLoggerFactory(),
			})
			if err != nil { return fmt.Errorf("TURN client creation failed: %w", err) }
			defer client.Close()
			if err := client.Listen(); err != nil {
				// Check if this is an authentication error (stale credentials)
				if isAuthError(err) {
					handleAuthError(s.id)
				}
				return fmt.Errorf("TURN listen failed: %w", err)
			}

			turnLog("[STREAM %d] Requesting TURN allocation...", s.id)
			relayConn, err := client.Allocate()
			if err != nil {
				// Check if this is an authentication error (stale credentials)
				if isAuthError(err) {
					handleAuthError(s.id)
				}
				return fmt.Errorf("TURN allocation failed: %w", err)
			}
			defer relayConn.Close()

			turnLog("[STREAM %d] Allocated relay address: %s", s.id, relayConn.LocalAddr())

			// Delegate to mode-specific handler
			if peerType == "wireguard" {
				return s.runNoDTLS(sCtx, relayConn, peer, okchan)
			}
			// proxy_v2 and proxy_v1 both use DTLS, but v2 sends session+stream handshake
			sendHandshake := peerType != "proxy_v1"
			return s.runDTLS(sCtx, relayConn, peer, okchan, sendHandshake)
		}()

		if err != nil && s.ctx.Err() == nil {
			// Задача 98d: терминальные ошибки не ретраятся — VK 9005 закрыл
			// анонимный вход (нужна свежая ссылка, повторы лишь плодят запросы),
			// отмена запуска тоже не повод для нового фетча.
			if isVkAuthDisabledError(err) {
				turnLog("[STREAM %d] Terminal VK auth error 9005 — stopping stream retries", s.id)
				return
			}
			if isCancelledStartupError(err) {
				turnLog("[STREAM %d] Startup cancelled — stopping stream retries", s.id)
				return
			}
			// TZ93.3c: транспортный сбой (dial/allocate/DTLS) копим к фолбэку
			// на TURN-over-TCP; не-транспортный сбой сбрасывает счётчик.
			if isTransportError(err) {
				transportFails++
				if transportFallback(useUDP, transportFails) {
					useUDP = false
					turnLog("[STREAM %d] TZ93.3c: %d транспортных сбоев подряд на UDP — фолбэк на TURN-over-TCP", s.id, transportFails)
					reportProgress(ProgressTurn, "переключение стрима на TURN-over-TCP (UDP шейпится)")
				}
			} else {
				transportFails = 0
			}
			// Первая неудача стрима — сигнал для allFailed-детекта старта.
			if !firstFailReported {
				firstFailReported = true
				if s.onFirstFail != nil {
					s.onFirstFail()
				}
			}
			// BUG-010 backoff (2026-09-10): rapid 1s retries hammer the VK captcha
			// API and escalate rate limiting (check status: BOT / ERROR_LIMIT).
			// With manual captcha disabled (BUG-009) the old 120s WebView block no
			// longer acts as an accidental pause, so back off explicitly.
			delay := 1 * time.Second
			if isProtectFailure(err) || isEPERM(err) {
				// BUG-016: protect was not ready (VPN still establishing). Retry
				// until the tunnel finishes establishing instead of hammering.
				delay = 3 * time.Second
				turnLog("[STREAM %d] Protect not ready (VPN establishing), retrying in %v...", s.id, delay)
			} else if isCaptchaRateLimitError(err) {
				delay = 20 * time.Second
				turnLog("[STREAM %d] Captcha rate-limited, backing off %v...", s.id, delay)
			} else if isCredsError(err) {
				// Задача 98d: нарастающий бэкофф повторных creds-ошибок вместо
				// фиксированной 1 с (1→5→15→30→60 с), чтобы не долбить VK.
				credsFails++
				delay = credsBackoffDelay(credsFails)
				turnLog("[STREAM %d] Creds failure #%d, backing off %v...", s.id, credsFails, delay)
			}
			turnLog("[STREAM %d] Error: %v. Reconnecting in %v...", s.id, err, delay)
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}
}

// isCaptchaRateLimitError reports whether err is caused by VK captcha rate
// limiting (BOT / ERROR_LIMIT / CAPTCHA_WAIT_REQUIRED) and needs a longer
// reconnect backoff instead of the fast 1s retry.
func isCaptchaRateLimitError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "CAPTCHA_WAIT_REQUIRED") ||
		strings.Contains(s, "check status: BOT") ||
		strings.Contains(s, "check status: ERROR_LIMIT")
}

// isVkAuthDisabledError: VK API 9005 «Call requires auth: anonymous calls are
// disabled» — VK закрыл анонимный вход именно в этот звонок (анти-абьюз, закрытие
// звонка или смена политики). Повторные анонимные входы бесполезны и лишь плодят
// запросы к VK (задача 98d, лог 9: 84 попытки за 10 минут), поэтому сессия
// завершается терминально (noteFatalAuth -> startErrVkAuthDisabled).
func isVkAuthDisabledError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "anonymous calls are disabled") ||
		strings.Contains(s, "error_code:9005")
}

// isCancelledStartupError — отмена запуска (ручной стоп тумблером). Это не ошибка
// подключения: раньше отмена фетча репортилась как ProgressError «не удалось
// получить доступ VK: context canceled» и карточка мигала красным после
// выключения тумблера (отзыв оператора, задача 98d).
func isCancelledStartupError(err error) bool {
	return err != nil && (errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "context canceled"))
}

// isCredsError — ошибка получения кредов VK/WB (обёртка TURN creds failed).
func isCredsError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "TURN creds failed")
}

// credsBackoffDelay — бэкофф повторных ошибок получения кредов (задача 98d):
// вместо фиксированной 1 с растём 1→5→15→30→60 с, чтобы не долбить VK
// анонимными входами десятки раз в минуту. Сбрасывается первым успехом стрима.
func credsBackoffDelay(fails int) time.Duration {
	switch {
	case fails <= 1:
		return 1 * time.Second
	case fails == 2:
		return 5 * time.Second
	case fails == 3:
		return 15 * time.Second
	case fails == 4:
		return 30 * time.Second
	default:
		return 60 * time.Second
	}
}

// runNoDTLS handles packet relay without DTLS obfuscation
func (s *stream) runNoDTLS(ctx context.Context, relayConn net.PacketConn, peer *net.UDPAddr, okchan chan<- struct{}) error {
	sCtx, sCancel := context.WithCancel(ctx)
	defer sCancel()

	// WRAP integration: same as runDTLS, wrap relayConn if wrap key set
	if len(wrapKeyBytes) == wrapKeyLen {
		wc, werr := newWrapConn(wrapKeyBytes, false)
		if werr != nil {
			turnLog("[STREAM %d] WRAP init failed: %v", s.id, werr)
		} else {
			relayConn = &wrappedPacketConn{relay: relayConn, peer: peer, wc: wc}
			turnLog("[STREAM %d] WRAP enabled in NoDTLS mode", s.id)
		}
	}

	turnLog("[STREAM %d] No DTLS mode - direct relay", s.id)
	turnLog("[STREAM %d] Forwarding to WireGuard server: %s", s.id, peer.String())

	wg := sync.WaitGroup{}
	wg.Add(2)

	// WireGuard backend (s.prio/s.in channel) -> TURN -> WireGuard server (TX).
	// TZ93.3a: prio-канал читается первым — мелкие пакеты (ACK/keepalive
	// внутреннего TCP) и keepalive-кадры ливнесса не застревают за большим
	// чанком объёмных данных.
	go func() {
		defer wg.Done(); defer sCancel()
		send := func(b []byte) bool {
			_, err := relayConn.WriteTo(b, peer)
			packetPool.Put(b[:cap(b)])
			if err != nil {
				noDtlsTxDropCount.Add(1)
				turnLog("[STREAM %d] TX error: %v", s.id, err)
				return false
			}
			return true
		}
		for {
			select {
			case b := <-s.prio:
				if !send(b) {
					return
				}
				continue
			default:
			}
			select {
			case <-sCtx.Done(): return
			case b := <-s.prio:
				if !send(b) { return }
			case b := <-s.in:
				if !send(b) { return }
			}
		}
	}()

	// WireGuard server -> TURN -> WireGuard backend (s.out socket) (RX)
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, from, err := relayConn.ReadFrom(buf)
			if err != nil {
				noDtlsRxErrorCount.Add(1)
				turnLog("[STREAM %d] RX error: %v", s.id, err)
				return
			}
			if from.String() == peer.String() {
				addr := s.peer.Load()
				if addr == nil {
					turnLog("[STREAM %d] RX: no peer address yet", s.id)
					continue
				}
				if _, err := s.out.WriteTo(buf[:n], *addr); err != nil {
					noDtlsRxErrorCount.Add(1)
					turnLog("[STREAM %d] RX write error: %v", s.id, err)
					return
				}
			}
		}
	}()

	s.ready.Store(true)
	select { case okchan <- struct{}{}: default: }

	wg.Wait()
	return nil
}

// runDTLS handles packet relay with DTLS obfuscation
func (s *stream) runDTLS(ctx context.Context, relayConn net.PacketConn, peer *net.UDPAddr, okchan chan<- struct{}, sendHandshake bool) error {
	sCtx, sCancel := context.WithCancel(ctx)
	defer sCancel()

	// WRAP integration: if wrapKeyBytes is set, wrap relayConn so DTLS
	// packets get AEAD-wrapped as SRTP-looking RTP packets to bypass
	// VK TURN content filter (issue #164).
	if len(wrapKeyBytes) == wrapKeyLen {
		wc, werr := newWrapConn(wrapKeyBytes, false)
		if werr != nil {
			turnLog("[STREAM %d] WRAP init failed: %v", s.id, werr)
		} else {
			relayConn = &wrappedPacketConn{relay: relayConn, peer: peer, wc: wc}
			turnLog("[STREAM %d] WRAP enabled (SRTP-mimicry)", s.id)
		}
	}

	var dtlsConn *dtls.Conn

	c1, c2 := connutil.AsyncPacketPipe()
	defer c1.Close()
	defer c2.Close()

	dtlsConn, err := dtls.Client(c1, peer, &dtls.Config{
		Certificates: []tls.Certificate{*s.cert}, InsecureSkipVerify: true,
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		CipherSuites: []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
	})
	if err != nil { return fmt.Errorf("DTLS client creation failed: %w", err) }
	defer dtlsConn.Close()

	wg := sync.WaitGroup{}
	wg.Add(3)

	// Robust cleanup
	context.AfterFunc(sCtx, func() {
		relayConn.Close()
		c1.Close() // Breaks dtlsConn
	})

	// DTLS <-> Relay (via Pipe) - MUST start before handshake
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, _, err := c2.ReadFrom(buf)
			if err != nil { return }
			if _, err := relayConn.WriteTo(buf[:n], peer); err != nil {
				relayTxErrorCount.Add(1)
				turnLog("[STREAM %d] Relay TX error: %v", s.id, err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, from, err := relayConn.ReadFrom(buf)
			if err != nil {
				relayRxErrorCount.Add(1)
				turnLog("[STREAM %d] Relay RX error: %v", s.id, err)
				return
			}
			if from.String() == peer.String() {
				if _, err := c2.WriteTo(buf[:n], peer); err != nil {
					relayTxErrorCount.Add(1)
					turnLog("[STREAM %d] Relay RX->Pipe error: %v", s.id, err)
					return
				}
			}
		}
	}()

	// Deadline updater
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sCtx.Done(): return
			case <-ticker.C:
				deadline := time.Now().Add(30 * time.Second)
				relayConn.SetDeadline(deadline)
				dtlsConn.SetDeadline(deadline)
				c2.SetDeadline(deadline)
			}
		}
	}()

	// Set explicit deadline for handshake
	turnLog("[STREAM %d] Starting DTLS handshake...", s.id)
	reportProgress(ProgressDtls, "защищённый канал (DTLS)")
	dtlsConn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := dtlsConn.HandshakeContext(sCtx); err != nil {
		turnLog("[STREAM %d] DTLS handshake FAILED: %v", s.id, err)
		return fmt.Errorf("DTLS handshake timeout: %w", err)
	}

	// Clear deadline after successful handshake
	dtlsConn.SetDeadline(time.Time{})
	turnLog("[STREAM %d] DTLS handshake SUCCESS", s.id)
	reportProgress(ProgressDtls, "защищённый канал готов")

	// Session ID + Stream ID Handshake (17 bytes total) — only for Proxy v2
	if sendHandshake {
		dtlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		handshakeBuf := make([]byte, 17)
		copy(handshakeBuf[:16], s.sessionID)
		handshakeBuf[16] = byte(s.id)

		if _, err := dtlsConn.Write(handshakeBuf); err != nil {
			return fmt.Errorf("session ID handshake failed: %w", err)
		}
		dtlsConn.SetWriteDeadline(time.Time{})
	}

	s.ready.Store(true)
	select { case okchan <- struct{}{}: default: }

	var lastRx atomic.Int64
	lastRx.Store(time.Now().Unix())

	wg.Add(2)

	// WireGuard -> DTLS (TX). TZ93.3a: prio-канал первым (см. runNoDTLS TX).
	go func() {
		defer wg.Done(); defer sCancel()
		send := func(b []byte) bool {
			// Watchdog (only active if watchdogTimeout > 0)
			if s.watchdogTimeout > 0 && time.Since(time.Unix(lastRx.Load(), 0)) > time.Duration(s.watchdogTimeout)*time.Second {
				packetPool.Put(b[:cap(b)])
				dtlsTxDropCount.Add(1)
				turnLog("[STREAM %d] TX watchdog timeout (%ds)", s.id, s.watchdogTimeout)
				return false
			}

			_, err := dtlsConn.Write(b)
			packetPool.Put(b[:cap(b)])

			if err != nil {
				dtlsTxDropCount.Add(1)
				turnLog("[STREAM %d] TX error: %v", s.id, err)
				return false
			}
			return true
		}
		for {
			select {
			case b := <-s.prio:
				if !send(b) {
					return
				}
				continue
			default:
			}
			select {
			case <-sCtx.Done(): return
			case b := <-s.prio:
				if !send(b) { return }
			case b := <-s.in:
				if !send(b) { return }
			}
		}
	}()

	// DTLS -> WireGuard (RX)
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, err := dtlsConn.Read(buf)
			if err != nil {
				dtlsRxErrorCount.Add(1)
				turnLog("[STREAM %d] RX error: %v", s.id, err)
				return
			}
			lastRx.Store(time.Now().Unix())
			if last := s.peer.Load(); last != nil {
				if _, err := s.out.WriteTo(buf[:n], *last); err != nil {
					dtlsRxErrorCount.Add(1)
					turnLog("[STREAM %d] RX write error: %v", s.id, err)
					return
				}
			}
		}
	}()

	wg.Wait()
	return nil
}

var currentTurnCancel context.CancelFunc
var turnMutex sync.Mutex

// Global credentials function for mode selection (set by wgTurnProxyStart)
var globalGetCreds getCredsFunc

// Start error codes for wgTurnProxyStart (keep in sync with TurnProxyManager.kt).
// 0 = success; -1 = legacy unknown; -1x = classified failure paths.
const (
	startErrResolvePeer    = -11 // net.ResolveUDPAddr(peer) failed (all branches)
	startErrBindLocal      = -12 // net.ListenPacket local bind failed
	startErrDtlsCert       = -13 // DTLS self-signed certificate generation failed
	startErrCancelled      = -14 // startup cancelled before first stream was ready
	startErrStreamFail     = -15 // all streams failed their first attempt, or transport startup timeout
	startErrLoginTimeout   = -16 // VK login (auth/captcha) did not finish within loginTimeout
	startErrVkAuthDisabled = -17 // VK API 9005 «anonymous calls are disabled»: терминальная ошибка сессии
)

// Дедлайн старта двухфазный. loginTimeout — лимит логина VK (auth + капча):
// до 5 минут, потому что на слабых сетях процесс затягивается, а прежние
// 60 с обрывали попытку, не дав ей завершиться (отзыв оператора, задача 98c).
// startupTimeout — лимит транспортного этапа (TURN + DTLS) с момента первого
// успешного логина. Без дедлайна wgTurnProxyStart зависал навсегда (стримы
// ретраятся бесконечно), удерживая operationMutex в Kotlin: тумблер оставался
// в «Соединение...», повторный тумблер вставал в очередь за мьютексом.
// Быстрый отказ при мёртвой сети даёт allFailed (см. ниже), а не таймаут.
const (
	loginTimeout   = 5 * time.Minute
	startupTimeout = 60 * time.Second
)
//export wgTurnProxyStart
func wgTurnProxyStart(peerAddrC *C.char, vklinkC *C.char, modeC *C.char, n C.int, udp C.int, listenAddrC *C.char, turnIpC *C.char, turnPortC C.int, peerTypeC *C.char, streamsPerCredC C.int, watchdogTimeoutC C.int, networkHandleC C.longlong, wrapKeyC *C.char, endpointIpC *C.char) int32 {
	startTs := time.Now()
	reportProgress(ProgressDns, "определяем адрес сервера")
	// Force initialization of resolver and HTTP client with current environment
	wgNotifyNetworkChange()

	// Initialize system DNS from the current network (fallback to predefined Yandex/Google)
	if networkHandleC != 0 {
		if dnsStr := C.getNetworkDnsServers(C.longlong(networkHandleC)); dnsStr != nil {
			dnsGo := C.GoString(dnsStr)
			C.free(unsafe.Pointer(dnsStr))
			servers := strings.Split(dnsGo, ",")
			InitSystemDns(servers)
		}
	}

	peerAddr := C.GoString(peerAddrC)
	vklink := C.GoString(vklinkC)
	mode := C.GoString(modeC)
	listenAddr := C.GoString(listenAddrC)
	turnIp := C.GoString(turnIpC)
	turnPort := int(turnPortC)
	peerType := C.GoString(peerTypeC)
	streamsPerCred = int(streamsPerCredC)
	watchdogTimeout := int(watchdogTimeoutC)
	networkHandle := int64(networkHandleC)

	wrapKeyStr := C.GoString(wrapKeyC)
	if wrapKeyStr != "" {
		wk, werr := decodeWrapKey(true, wrapKeyStr)
		if werr != nil {
			turnLog("[PROXY] WRAP key decode failed: %v", werr)
			wrapKeyBytes = nil
		} else {
			wrapKeyBytes = wk
			turnLog("[PROXY] WRAP mode enabled (SRTP-mimicry AEAD)")
		}
	} else {
		wrapKeyBytes = nil
	}

	// Last-known-good адрес endpoint-домена из настроек туннеля (аннотация
	// #@wgt:EndpointIP выданного конфига): используется резолвером как
	// последний резерв, когда DNS недоступен, а динамический кэш пуст.
	// Адрес не вшит в код — передаётся клиентом с каждым конфигом.
	if endpointIp := C.GoString(endpointIpC); endpointIp != "" {
		if host, _, err := net.SplitHostPort(peerAddr); err == nil && net.ParseIP(host) == nil {
			SetEndpointBaseline(host, endpointIp)
		}
	}

	turnLog("[PROXY] Hub starting on %s (streams=%d, mode=%s, peerType=%s, streamsPerCred=%d, watchdogTimeout=%d, networkHandle=%d, wrap=%v)", listenAddr, int(n), mode, peerType, streamsPerCred, watchdogTimeout, networkHandle, wrapKeyBytes != nil)
	turnMutex.Lock()
	if currentTurnCancel != nil { currentTurnCancel() }
	ctx, cancel := context.WithCancel(context.Background())
	currentTurnCancel = cancel
	turnMutex.Unlock()

	// Отменяем контекст на путях раннего выхода (-11/-12/-13): иначе ссылки и
	// горутины, привязанные к ctx, доживали до следующего старта (go vet lostcancel).
	started := false
	defer func() {
		if !started {
			cancel()
		}
	}()

	// Сигнал первого успешного логина: переключает дедлайн с loginTimeout
	// на startupTimeout (транспортный этап TURN/DTLS).
	credsReady := make(chan struct{})
	var credsOnce sync.Once
	noteCredsReady := func(err error) {
		if err == nil {
			credsOnce.Do(func() { close(credsReady) })
		}
	}

	// Задача 98d: терминальная ошибка логина VK (API 9005, anonymous calls are
	// disabled). Закрывается один раз при первом 9005: wgTurnProxyStart отменяет
	// контекст (стоп всех стримов и фетчей) и возвращает startErrVkAuthDisabled.
	// Повторные анонимные входы в закрытый звонок бесполезны — ждём действия
	// пользователя (свежая ссылка звонка или вход в VK).
	fatalAuth := make(chan struct{})
	var fatalAuthOnce sync.Once
	noteFatalAuth := func(err error) {
		if !isVkAuthDisabledError(err) {
			return
		}
		fatalAuthOnce.Do(func() {
			close(fatalAuth)
			turnLog("[PROXY] FATAL: VK disabled anonymous access to this call (error 9005) — stopping session, no retry")
			reportProgress(ProgressError, "VK закрыл анонимный вход в этот звонок (нужна свежая ссылка звонка или вход в VK)")
		})
	}

	// Setup credentials function based on mode
	if mode == "wb" {
		turnLog("[PROXY] Using WB credential mode")
		globalGetCreds = func(ctx context.Context, link string, streamID int) (string, string, string, error) {
			u, p, a, err := getCredsCached(ctx, link, streamID, wbFetch)
			noteCredsReady(err)
			noteFatalAuth(err)
			return u, p, a, err
		}
	} else {
		turnLog("[PROXY] Using VK Link credential mode")
		parts := strings.Split(vklink, "join/")
		link := parts[len(parts)-1]
		if idx := strings.IndexAny(link, "/?#"); idx != -1 { link = link[:idx] }
		// TZ93.1 (creds-swap): при входе VK креды выдаёт авторизованная
		// цепочка (vk_auth_bridge.go → vkauth: web_token → … → calls.start
		// → joinConversationByLink, звонок создаёт сам клиент); без входа —
		// прежняя анонимная цепочка по ссылке из конфига (терминальная
		// 9005 остаётся фолбэком, как в 98d).
		globalGetCreds = func(ctx context.Context, lk string, streamID int) (string, string, string, error) {
			u, p, a, err := getCredsCached(ctx, lk, streamID, fetchVkCredsWithLogin)
			noteCredsReady(err)
			noteFatalAuth(err)
			return u, p, a, err
		}
	}

	// Resolve peerAddr via cascading DNS (if it's a domain)
	var peer *net.UDPAddr
	host, port, err := net.SplitHostPort(peerAddr)
	if err == nil {
		if ip := net.ParseIP(host); ip == nil {
			// It's a domain name, resolve it
			resolvedIP, err := vkHosts.Resolve(context.Background(), host)
			if err != nil {
				turnLog("[DNS] Warning: failed to resolve peer: %v, using original", err)
				peer, err = net.ResolveUDPAddr("udp", peerAddr)
				if err != nil {
					turnLog("[DNS] Peer resolve failed: %s: %v", peerAddr, err)
					return startErrResolvePeer
				}
			} else {
				peerAddr = net.JoinHostPort(resolvedIP, port)
				turnLog("[DNS] Resolved peer %s -> %s", host, resolvedIP)
				reportProgress(ProgressAuth, "вход в VK")
				peer, err = net.ResolveUDPAddr("udp", peerAddr)
				if err != nil {
					turnLog("[DNS] Peer resolve failed: %s: %v", peerAddr, err)
					return startErrResolvePeer
				}
			}
		} else {
			peer, err = net.ResolveUDPAddr("udp", peerAddr)
			if err != nil {
				turnLog("[DNS] Peer resolve failed: %s: %v", peerAddr, err)
				return startErrResolvePeer
			}
		}
	} else {
		peer, err = net.ResolveUDPAddr("udp", peerAddr)
		if err != nil {
			turnLog("[DNS] Peer resolve failed: %s: %v", peerAddr, err)
			return startErrResolvePeer
		}
	}

	// Determine link for VK mode (for WB mode, link is just "wb")
	var link string
	if mode == "wb" {
		link = "wb"
	} else {
		parts := strings.Split(vklink, "join/")
		link = parts[len(parts)-1]
		if idx := strings.IndexAny(link, "/?#"); idx != -1 { link = link[:idx] }
	}

	lc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		turnLog("[PROXY] Local bind failed %s: %v", listenAddr, err)
		return startErrBindLocal
	}
	context.AfterFunc(ctx, func() { lc.Close() })

	// Generate fresh Session ID for every run to avoid server-side conflicts
	sessionID, _ := uuid.New().MarshalBinary()
	turnLog("[PROXY] Session ID generated: %x", sessionID)

	// Generate DTLS certificate once for all streams to save CPU
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		turnLog("[PROXY] Failed to generate DTLS certificate: %v", err)
		return startErrDtlsCert
	}

	ok := make(chan struct{}, int(n))
	// allFailed закрывается, когда КАЖДЫЙ стрим провалил свою первую попытку.
	// При мёртвой сети или отвергнутых кредах стримы ретраятся бесконечно, и без
	// этого детекта wgTurnProxyStart висел вечно, удерживая operationMutex в
	// Kotlin-слое (тумблер навечно «Соединение...», повторный тумблер в очереди).
	// Теперь старт прерывается с -15, и ретраи с сетевым гейтом берёт на себя
	// TurnProxyManager.startWithRetry.
	allFailed := make(chan struct{})
	streams := make([]*stream, int(n))
	var firstFailCount atomic.Int32
	onFirstFail := func() {
		if firstFailCount.Add(1) == int32(len(streams)) {
			close(allFailed)
		}
	}
	for i := 0; i < int(n); i++ {
		streams[i] = &stream{ctx: ctx, id: i, in: make(chan []byte, 512), prio: make(chan []byte, 64), out: lc, sessionID: sessionID, cert: &cert, watchdogTimeout: watchdogTimeout, onFirstFail: onFirstFail}
		go streams[i].run(link, peer, udp != 0, ok, turnIp, turnPort, peerType)
		time.Sleep(200 * time.Millisecond)
	}

	// Start VK hosts metrics collector (background)
	vkHosts.StartMetricsCollector(ctx)

	// TZ93.3a: адаптивная чанковая раздача вместо чистого round-robin.
	// Round-robin по одному пакету гонял каждый пакет через другой TURN-релей
	// с разной задержкой: reorder на сервере → TCP внутри туннеля считает это
	// потерями → коллапс окна. Теперь чанк из N подряд пакетов идёт в один
	// стрим (in-order внутри чанка), между чанками — разные релеи (агрегат).
	// Мелкие пакеты (dispatchPrioMax) идут через приоритетный канал стрима.
	go func() {
		nStreams := int(len(streams))
		disp := hubDispatcher{}
		clock := newDispatchClock()

		for {
			b := packetPool.Get().([]byte)[:iPacketBuffMaxSize]
			nRead, addr, err := lc.ReadFrom(b)
			if err != nil {
				packetPool.Put(b[:cap(b)])
				return
			}

			dec := disp.next(nStreams, nRead, clock.nowMs())

			returnAddr := addr
			sent := false
			if dec.prio {
				// Мелкий пакет: приоритетные каналы, начиная с текущего стрима
				// чанка; все полны — уйдёт обычным путём ниже.
				for i := 0; i < nStreams && !sent; i++ {
					st := streams[(dec.index+i)%nStreams]
					if !st.ready.Load() {
						continue
					}
					st.peer.Store(&returnAddr)
					select {
					case st.prio <- b[:nRead]:
						sent = true
					default:
					}
				}
			}
			if !sent {
				for i := 0; i < nStreams; i++ {
					st := streams[(dec.index+i)%nStreams]
					if !st.ready.Load() {
						continue
					}
					st.peer.Store(&returnAddr)
					select {
					case st.in <- b[:nRead]:
						sent = true
					default:
						// Выбранный стрим захлебнулся — новый чанк на следующем.
						disp.skip(nStreams)
					}
					if sent {
						break
					}
				}
			}
			if !sent {
				packetPool.Put(b[:cap(b)])
			}
		}
	}()

	// TZ93.3b: keepalive стримов + Doze-liveness. При простое туннеля держит
	// NAT оператора и разрешения TURN-аллокаций живыми (иначе первый пакет
	// после тишины уходит в чёрную дыру до переподключения), а регулярные
	// мелкие кадры на каждом релее выглядят как активный звонок. Выход из
	// заморозки (Doze/сон, провал монотонных часов) — немедленный keepalive.
	go func() {
		planner := newLivenessPlanner(time.Now())
		ticker := time.NewTicker(livenessTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				st := planner.step(now, livenessLowPower.Load())
				if !st.sendKeepalive {
					continue
				}
				if st.woke {
					turnLog("[LIVENESS] пробуждение (Doze/экран) — keepalive на все стримы")
				}
				for _, s := range streams {
					if !s.ready.Load() {
						continue
					}
					// Буфер из пула (полный cap) — TX-горутина вернёт его в пул.
					kb := packetPool.Get().([]byte)[:iPacketBuffMaxSize]
					n := keepalivePayload(kb, now)
					select {
					case s.prio <- kb[:n]:
					default:
						packetPool.Put(kb[:cap(kb)])
					}
				}
			}
		}
	}()

	// Дедлайн: loginTimer (5 мин) ждёт логина VK; после credsReady он
	// останавливается и включается transportTimer (60 с) на TURN/DTLS.
	loginTimer := time.NewTimer(loginTimeout)
	defer loginTimer.Stop()
	transportTimer := time.NewTimer(time.Hour)
	if !transportTimer.Stop() {
		<-transportTimer.C
	}
	defer transportTimer.Stop()
	for {
		select {
		case <-ok:
			started = true
			turnLog("[PROXY] First stream is ready, tunnel can start (in %s)", time.Since(startTs).Round(time.Millisecond))
			reportProgress(ProgressReady, "туннель поднимается")
			return 0
		case <-fatalAuth:
			// Задача 98d: VK закрыл анонимный вход (9005). Отменяем все стримы
			// и фетчи; -17 в Kotlin не ретраится — карточка объясняет, что
			// нужна свежая ссылка звонка или вход в VK.
			cancel()
			turnLog("[PROXY] Terminal VK auth error 9005 — aborting startup (in %s)", time.Since(startTs).Round(time.Millisecond))
			return startErrVkAuthDisabled
		case <-allFailed:
			// Гонка: в тот же момент, что и закрытие allFailed, последний стрим
			// мог стать готовым (ok) или закрыть терминальный fatalAuth (9005) —
			// сначала перепроверяем оба.
			select {
			case <-ok:
				started = true
				turnLog("[PROXY] First stream is ready (race with allFailed), tunnel can start (in %s)", time.Since(startTs).Round(time.Millisecond))
				return 0
			case <-fatalAuth:
				cancel()
				turnLog("[PROXY] Terminal VK auth error 9005 (race with allFailed) — aborting startup (in %s)", time.Since(startTs).Round(time.Millisecond))
				return startErrVkAuthDisabled
			default:
			}
			cancel()
			turnLog("[PROXY] All %d streams failed their first attempt — aborting startup (in %s)", len(streams), time.Since(startTs).Round(time.Millisecond))
			return startErrStreamFail
		case <-credsReady:
			// Логин получен: канал больше не нужен (nil — прием блокируется навсегда).
			credsReady = nil
			if !loginTimer.Stop() {
				<-loginTimer.C
			}
			transportTimer.Reset(startupTimeout)
			turnLog("[PROXY] VK login done in %s — transport phase deadline %v", time.Since(startTs).Round(time.Millisecond), startupTimeout)
		case <-loginTimer.C:
			cancel()
			turnLog("[PROXY] Login timeout (%v): VK login (auth/captcha) not finished", loginTimeout)
			return startErrLoginTimeout
		case <-transportTimer.C:
			cancel()
			turnLog("[PROXY] Startup timeout (%v after login): no stream became ready", startupTimeout)
			return startErrStreamFail
		case <-ctx.Done():
			turnLog("[PROXY] PROXY startup cancelled")
			return startErrCancelled
		}
	}
}

//export wgTurnProxyStop
func wgTurnProxyStop() {
	turnMutex.Lock()
	defer turnMutex.Unlock()
	if currentTurnCancel != nil {
		turnLog("[PROXY] Stopping TURN proxy")
		currentTurnCancel()
		currentTurnCancel = nil
	}
}

type connectedUDPConn struct { *net.UDPConn }
func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
