// 文件职责：提供 Web 控制面共用的安全响应头、Cookie/Bearer 鉴权原语、客户端 IP 解析、内存限流器与带前置拦截器的 JSON Handler 包装器。
package httpx

import (
	"cmp"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ConstEqual 以恒定时间比对两个字符串（防止时序侧信道）。
func ConstEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// RemoteHost 提取请求来源 IP/主机名（去除端口号）。
func RemoteHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

// IsLoopbackHost 判断主机名/IP 是否属于本机回环。
func IsLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// TrustedClientIP 仅当直接连接来自本机回环反代时才采信 X-Real-IP，否则返回 RemoteHost 解析结果。
func TrustedClientIP(r *http.Request) string {
	host := RemoteHost(r)
	if IsLoopbackHost(host) {
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			if ip := net.ParseIP(realIP); ip != nil {
				return ip.String()
			}
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// IsHTTPS 判断请求是否为直连 TLS 或经受信任反代标记为 https。
func IsHTTPS(r *http.Request) bool {
	return r != nil && (r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https"))
}

// BearerToken 从 Authorization 请求头提取 Bearer 令牌。
func BearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")), true
	}
	return "", false
}

// SetSessionCookie 下发 HttpOnly + SameSite=Lax 会话 Cookie。
func SetSessionCookie(w http.ResponseWriter, name, value string, maxAge int, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie 立即失效指定会话 Cookie。
func ClearSessionCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}

// ApplySecurityHeaders 统一写入严格浏览器安全响应头与可选 CSP / Robots / no-store 指令。
func ApplySecurityHeaders(w http.ResponseWriter, csp string, noRobots, noStore bool) {
	h := w.Header()
	if noRobots {
		h.Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if csp != "" {
		h.Set("Content-Security-Policy", csp)
	}
	if noStore {
		h.Set("Cache-Control", "no-store")
	}
}

// IsStreamRequest 判断请求是否为 SSE / WebSocket 流式端点（需跳过 gzip 缓冲）。
func IsStreamRequest(r *http.Request) bool {
	return strings.HasSuffix(r.URL.Path, "/stream") ||
		r.Header.Get("Upgrade") != "" ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

// GuardWriteAndCompression 对写请求强制校验 JSON Content-Type 与 MaxBytesReader，并按流式特征自动选择直通或 gzip 压缩。
func GuardWriteAndCompression(w http.ResponseWriter, r *http.Request, maxBody int64, next http.HandlerFunc) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			WriteError(w, NewStatusError(http.StatusUnsupportedMediaType, "Content-Type must be application/json", nil))
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, cmp.Or(maxBody, DefaultMaxBodyBytes))
		}
	}
	if IsStreamRequest(r) {
		next(w, r)
		return
	}
	ServeGzip(w, r, next)
}

// DecodeBody 解码有界 JSON 请求体；失败时写入标准 JSON 错误并返回 false。
func DecodeBody[T any](w http.ResponseWriter, r *http.Request, maxBytes int64, allowEmpty bool, badReqMsg string, prep func(http.ResponseWriter)) (T, bool) {
	out, err := DecodeJSON[T](w, r, maxBytes, allowEmpty)
	if err == nil {
		return out, true
	}
	if prep != nil {
		prep(w)
	}
	if se, ok := errors.AsType[*StatusError](err); ok && se.Code == http.StatusRequestEntityTooLarge {
		WriteError(w, err)
		return out, false
	}
	WriteError(w, BadRequest(cmp.Or(badReqMsg, err.Error())))
	return out, false
}

// HandleWithPrep 包装无请求体业务函数并在响应前执行 prep（如注入安全头）。
func HandleWithPrep[Resp any](prep func(http.ResponseWriter), fn func(*http.Request) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if prep != nil {
			prep(w)
		}
		resp, err := fn(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, resp)
	}
}

// HandleBodyWithPrep 自动解码有界 JSON 请求体、执行业务函数并在响应前注入 prep 响应头。
func HandleBodyWithPrep[Req, Resp any](prep func(http.ResponseWriter), maxBytes int64, allowEmpty bool, badReqMsg string, fn func(*http.Request, Req) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ok := DecodeBody[Req](w, r, maxBytes, allowEmpty, badReqMsg, prep)
		if !ok {
			return
		}
		if prep != nil {
			prep(w)
		}
		resp, err := fn(r, req)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, resp)
	}
}

type loginAttempt struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

// LoginLimiter 提供基于滑动时间窗口的轻量内存防爆破限流器。
type LoginLimiter struct {
	mu           sync.Mutex
	entries      map[string]*loginAttempt
	maxFailures  int
	window       time.Duration
	lockDuration time.Duration
}

// NewLoginLimiter 创建内存登录防爆破限流器。
func NewLoginLimiter(maxFailures int, window, lockDuration time.Duration) *LoginLimiter {
	return &LoginLimiter{
		entries:      make(map[string]*loginAttempt),
		maxFailures:  cmp.Or(maxFailures, 8),
		window:       cmp.Or(window, 5*time.Minute),
		lockDuration: cmp.Or(lockDuration, 5*time.Minute),
	}
}

// Allow 判断指定客户端 IP 当前是否允许发起登录校验。
func (l *LoginLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 256 {
		for k, v := range l.entries {
			if now.Sub(v.windowStart) > 2*l.window && now.After(v.lockedUntil) {
				delete(l.entries, k)
			}
		}
	}
	ent, ok := l.entries[ip]
	if !ok {
		return true
	}
	if now.Before(ent.lockedUntil) {
		return false
	}
	if now.Sub(ent.windowStart) > l.window {
		delete(l.entries, ip)
	}
	return true
}

// RecordFailure 记录一次登录失败并在达到阈值时锁定。
func (l *LoginLimiter) RecordFailure(ip string) {
	if l == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[ip]
	if !ok || now.Sub(ent.windowStart) > l.window {
		ent = &loginAttempt{windowStart: now}
		l.entries[ip] = ent
	}
	ent.failures++
	if ent.failures >= l.maxFailures {
		ent.lockedUntil = now.Add(l.lockDuration)
	}
}

// Reset 清空指定 IP 的失败计数。
func (l *LoginLimiter) Reset(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}
