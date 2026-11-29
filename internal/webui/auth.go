// 文件职责：承载客户端 WebUI 多通道鉴权（Cookie/Bearer/Query/BasicAuth）、防爆破限流与会话接口。
package webui

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"

	"singctl/internal/common/httpx"
	"singctl/internal/common/netx"
)

func (s *Server) currentPassword() string {
	if p := s.passwordPtr.Load(); p != nil {
		return *p
	}
	return s.opts.Password
}

func (s *Server) setPasswordRuntime(pw string) {
	cp := pw
	s.passwordPtr.Store(&cp)
}

// SessionToken 根据访问口令派生无状态持久化 Token (HMAC-SHA256)。
func (s *Server) SessionToken() string {
	pw := s.currentPassword()
	if pw == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte("singctl-webui-session-salt-v1"))
	mac.Write([]byte(pw))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) issueAuthCookie(w http.ResponseWriter) {
	if token := s.SessionToken(); token != "" {
		httpx.SetSessionCookie(w, SessionCookieName, token, 30*86400, false)
	}
}

func (s *Server) setAuthCookie(w http.ResponseWriter, r *http.Request) {
	token := s.SessionToken()
	if token == "" {
		return
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && httpx.ConstEqual(c.Value, token) {
		return
	}
	s.issueAuthCookie(w)
}

const clientWebCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; frame-src 'self' http: https:; connect-src 'self' https://ipv4.geojs.io https://ipv6.geojs.io https://myip.ipip.net https://*.edns.ip-api.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.RecordRequestActivity()
		httpx.ApplySecurityHeaders(w, clientWebCSP, true, true)
		if !s.authorized(r) {
			if r.Header.Get("X-Requested-With") == "" {
				w.Header().Set("WWW-Authenticate", `Basic realm="SingCtl WebUI"`)
			}
			httpx.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "authRequired": true})
			return
		}
		s.setAuthCookie(w, r)
		httpx.GuardWriteAndCompression(w, r, httpx.DefaultMaxBodyBytes, func(w http.ResponseWriter, r *http.Request) {
			next(w, r)
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				s.invalidateStatusCache()
			}
		})
	}
}

func (s *Server) authOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.RecordRequestActivity()
		if !s.authorized(r) {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == "/" || r.URL.Path == "/index.html") {
				httpx.ApplySecurityHeaders(w, embeddedLoginCSP, true, false)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(embeddedLoginHTML))
				}
				return
			}
			httpx.ApplySecurityHeaders(w, clientWebCSP, true, false)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		httpx.ApplySecurityHeaders(w, clientWebCSP, true, false)
		s.setAuthCookie(w, r)
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request) bool {
	pw := s.currentPassword()
	if pw == "" {
		return true
	}
	expected := s.SessionToken()
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" && httpx.ConstEqual(c.Value, expected) {
		return true
	}
	if tok, ok := httpx.BearerToken(r); ok && httpx.ConstEqual(tok, expected) {
		return true
	}
	if qTok := r.URL.Query().Get("token"); qTok != "" && httpx.ConstEqual(qTok, expected) {
		return true
	}
	if qPass := r.URL.Query().Get("password"); qPass != "" && httpx.ConstEqual(qPass, pw) {
		return true
	}
	user, pass, ok := r.BasicAuth()
	return ok && user == "admin" && httpx.ConstEqual(pass, pw)
}

func (s *Server) guardIOSDownload(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	s.RecordRequestActivity()
	httpx.ApplySecurityHeaders(w, clientWebCSP, true, true)
	authed := s.authorized(r)
	if authed {
		s.setAuthCookie(w, r)
	}
	resp := map[string]any{"ok": true, "authRequired": s.currentPassword() != "", "authenticated": authed}
	if authed && s.opts.Version != "" {
		resp["version"] = s.opts.Version
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	httpx.ApplySecurityHeaders(w, clientWebCSP, true, true)
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		httpx.WriteError(w, httpx.NewStatusError(http.StatusUnsupportedMediaType, "Content-Type must be application/json", nil))
		return
	}
	clientIP := httpx.RemoteHost(r)
	if s.loginLimiter != nil && !s.loginLimiter.Allow(clientIP) {
		httpx.WriteError(w, httpx.NewStatusError(http.StatusTooManyRequests, "登录尝试过于频繁，请 5 分钟后再试", nil))
		return
	}
	body, ok := httpx.DecodeBody[struct {
		Password string `json:"password"`
	}](w, r, 64<<10, false, "请求格式错误", nil)
	if !ok {
		return
	}
	curPW := s.currentPassword()
	if curPW == "" {
		if s.loginLimiter != nil {
			s.loginLimiter.Reset(clientIP)
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "token": ""})
		return
	}
	if !httpx.ConstEqual(body.Password, curPW) {
		if s.loginLimiter != nil {
			s.loginLimiter.RecordFailure(clientIP)
		}
		httpx.WriteError(w, httpx.Unauthorized("访问口令错误，请重试"))
		return
	}
	if s.loginLimiter != nil {
		s.loginLimiter.Reset(clientIP)
	}
	s.issueAuthCookie(w)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "token": s.SessionToken()})
}

func (s *Server) handleAuthPasswordPut(w http.ResponseWriter, r *http.Request) {
	body, ok := httpx.DecodeBody[struct {
		CurrentPassword string `json:"currentPassword"`
		Password        string `json:"password"`
	}](w, r, httpx.DefaultMaxBodyBytes, false, "请求格式错误", nil)
	if !ok {
		return
	}
	if curPW := s.currentPassword(); curPW != "" && !httpx.ConstEqual(body.CurrentPassword, curPW) {
		httpx.WriteError(w, httpx.Forbidden("当前访问口令校验未通过"))
		return
	}
	if strings.ContainsAny(body.Password, "\r\n\x00") {
		httpx.WriteError(w, httpx.BadRequest("访问口令包含非法换行或控制字符"))
		return
	}
	if body.Password != "" && (len(body.Password) < 6 || len(body.Password) > 128) {
		httpx.WriteError(w, httpx.BadRequest("访问口令长度须在 6～128 位之间"))
		return
	}
	if err := WriteWebPasswordFile(WebPasswordFilePath(s.opts.ConfigPath), body.Password); err != nil {
		httpx.WriteError(w, httpx.Internal("持久化 WebUI 口令文件失败: "+err.Error()))
		return
	}
	s.setPasswordRuntime(body.Password)
	if body.Password != "" {
		s.issueAuthCookie(w)
	} else {
		httpx.ClearSessionCookie(w, SessionCookieName)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "authRequired": body.Password != "", "token": s.SessionToken()})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	httpx.ClearSessionCookie(w, SessionCookieName)
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"message": "已退出登录"})
}

func (s *Server) handleSessionURL(_ *http.Request) (any, error) {
	lanIP := "127.0.0.1"
	if ni, err := netx.Get(); err == nil && ni.LANIPv4 != "" {
		lanIP = ni.LANIPv4
	}
	_, port, err := net.SplitHostPort(s.opts.Listen)
	if err != nil || port == "" {
		port = "8090"
	}
	targetURL := fmt.Sprintf("http://%s:%s/", lanIP, port)
	token := s.SessionToken()
	if token != "" {
		targetURL += "?token=" + token
	}
	return map[string]string{"url": targetURL, "token": token}, nil
}
