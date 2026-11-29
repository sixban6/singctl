// 文件职责：负责服务端 Web 会话认证、网关令牌校验、防爆破登录、请求体上限门禁（guard）与账号凭据管理。
package serverweb

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/common/netx"
	"singctl/internal/config"
)

func resolveStateFilePath(override, configPath, name string) string {
	if override != "" {
		return override
	}
	if configPath != "" {
		return filepath.Join(filepath.Dir(configPath), name)
	}
	if st, err := os.Stat("/etc/singctl"); err == nil && st.IsDir() {
		return filepath.Join("/etc/singctl", name)
	}
	return ""
}

func resolveBanFilePath(opts Options) string {
	return resolveStateFilePath(opts.BanFilePath, opts.ConfigPath, ".serverweb_bans.json")
}

// ResolveBanFilePath 返回指定配置文件对应的防爆破封禁持久化文件路径。
func ResolveBanFilePath(configPath string) string {
	return resolveStateFilePath("", configPath, ".serverweb_bans.json")
}

// ResolveCLITokenPath 返回本机 root CLI 管理令牌文件路径 (0600)。
func ResolveCLITokenPath(configPath string) string {
	return resolveStateFilePath("", configPath, ".serverweb_cli.token")
}

func ensureCLIToken(tokenPath string) string {
	if strings.TrimSpace(tokenPath) == "" {
		return ""
	}
	if raw, err := os.ReadFile(tokenPath); err == nil {
		if tok := strings.TrimSpace(string(raw)); len(tok) >= 32 {
			_ = os.Chmod(tokenPath, 0600)
			return tok
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf)
	_ = os.MkdirAll(filepath.Dir(tokenPath), 0700)
	if err := os.WriteFile(tokenPath, []byte(tok+"\n"), 0600); err != nil {
		return ""
	}
	_ = os.Chmod(tokenPath, 0600)
	return tok
}

func (s *Server) GetUsername() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cmp.Or(s.opts.Username, "singctl")
}

func (s *Server) GetPassword() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.opts.Password
}

func (s *Server) pendingAck() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.passwordPendingAck
}

// GatewayToken 返回当前 Caddy -> ServerWeb 内部网关校验令牌。
func (s *Server) GatewayToken() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gatewayToken
}

func sessionValidLocked(rec SessionRecord, now time.Time) bool {
	return now.Sub(rec.Created) < sessionAbsoluteTTL && now.Sub(rec.Last) < sessionIdleTTL
}

func (s *Server) IssueSession() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	id, now := hex.EncodeToString(buf), time.Now()
	s.SessionsMu.Lock()
	defer s.SessionsMu.Unlock()
	for k, rec := range s.Sessions {
		if !sessionValidLocked(rec, now) {
			delete(s.Sessions, k)
		}
	}
	for len(s.Sessions) >= MaxActiveSessions {
		var oldestID string
		var oldestTime time.Time
		for k, rec := range s.Sessions {
			if oldestID == "" || rec.Last.Before(oldestTime) {
				oldestID, oldestTime = k, rec.Last
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.Sessions, oldestID)
	}
	s.Sessions[id] = SessionRecord{Created: now, Last: now}
	return id
}

func (s *Server) useSession(id string) bool {
	if id == "" {
		return false
	}
	now := time.Now()
	s.SessionsMu.Lock()
	defer s.SessionsMu.Unlock()
	rec, ok := s.Sessions[id]
	if !ok || !sessionValidLocked(rec, now) {
		delete(s.Sessions, id)
		return false
	}
	rec.Last = now
	s.Sessions[id] = rec
	return true
}

func (s *Server) sessionAlive(id string) bool {
	if id == "" {
		return false
	}
	now := time.Now()
	s.SessionsMu.Lock()
	defer s.SessionsMu.Unlock()
	rec, ok := s.Sessions[id]
	return ok && sessionValidLocked(rec, now)
}

func (s *Server) deleteSession(id string) {
	if id == "" {
		return
	}
	s.SessionsMu.Lock()
	delete(s.Sessions, id)
	s.SessionsMu.Unlock()
}

func (s *Server) revokeAllSessions() {
	s.SessionsMu.Lock()
	s.Sessions = make(map[string]SessionRecord)
	s.SessionsMu.Unlock()
}

func (s *Server) setAuthCookie(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && s.sessionAlive(c.Value) {
		return
	}
	if id := s.IssueSession(); id != "" {
		httpx.SetSessionCookie(w, sessionCookieName, id, 0, httpx.IsHTTPS(r))
	}
}

func (s *Server) authorized(r *http.Request) bool {
	if s.GetPassword() == "" {
		return false
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && s.useSession(cookie.Value) {
		return true
	}
	if token, ok := httpx.BearerToken(r); ok {
		if s.useSession(token) {
			return true
		}
		if s.cliToken != "" && httpx.IsLoopbackHost(httpx.RemoteHost(r)) && httpx.ConstEqual(token, s.cliToken) {
			return true
		}
	}
	if user, pass, ok := r.BasicAuth(); ok && httpx.ConstEqual(user, s.GetUsername()) {
		return config.VerifyPassword(s.GetPassword(), pass)
	}
	return false
}

func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		applySecurityResponseHeaders(w)
		clientIP := s.getClientIPAndSeedGeo(r)
		if !s.authorized(r) {
			if s.sniff != nil && clientIP != "" && clientIP != "loopback-direct" {
				s.sniff.Observe(clientIP, "Web 管理路径嗅探", "observing", 1)
			}
			writeJSONError(w, http.StatusUnauthorized, "未授权访问，请先登录")
			return
		}
		if s.sniff != nil && clientIP != "" && clientIP != "loopback-direct" {
			s.sniff.MarkTrustedClientIPs(clientIP)
		}
		httpx.GuardWriteAndCompression(w, r, httpx.DefaultMaxBodyBytes, next)
	}
}

func (s *Server) getClientIPAndSeedGeo(r *http.Request) string {
	host := httpx.RemoteHost(r)
	gw := s.GatewayToken()
	gwMatch := gw == "" || httpx.ConstEqual(strings.TrimSpace(r.Header.Get("X-Singctl-Gateway")), gw)
	if httpx.IsLoopbackHost(host) && gw != "" && !gwMatch {
		return "loopback-direct"
	}
	ip := GetClientIP(r)
	if s.geo != nil && httpx.IsLoopbackHost(host) && gwMatch {
		if country := strings.TrimSpace(r.Header.Get("X-Geo-Country")); country != "" {
			s.geo.SeedCountry(ip, country)
		}
	}
	return ip
}

func (s *Server) recordAudit(r *http.Request, action string) {
	if s.audit != nil {
		s.audit.Record(s.getClientIPAndSeedGeo(r), action)
	}
}

func (s *Server) handleSessionURL(r *http.Request) (any, error) {
	cfg, _ := s.getConfigSnapshot(150 * time.Millisecond)
	var subDomain, adminPath string
	if cfg != nil {
		subDomain = cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain())
		adminPath = cfg.Server.GetWebAdminPath()
	}
	targetURL := ""
	if subDomain != "" && adminPath != "" {
		targetURL = fmt.Sprintf("https://%s%s/", subDomain, adminPath)
	} else {
		lanIP := "127.0.0.1"
		if ni, err := netx.Get(); err == nil && ni.LANIPv4 != "" {
			lanIP = ni.LANIPv4
		}
		port := "8092"
		if _, p, err := strings.Cut(s.opts.Listen, ":"); err && p != "" {
			port = p
		}
		targetURL = fmt.Sprintf("http://%s:%s/", lanIP, port)
	}
	return map[string]string{"url": targetURL}, nil
}

func writeBanTooManyRequests(w http.ResponseWriter, clientIP string, remaining time.Duration) {
	mins := int(remaining.Minutes()) + 1
	w.Header().Set("Retry-After", fmt.Sprintf("%d", int(remaining.Seconds())))
	writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("密码错误已达 3 次，该 IP (%s) 已被安全封锁，请在 %d 分钟后再试", clientIP, mins))
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := s.getClientIPAndSeedGeo(r)
	if remaining, banned := s.limiter.CheckBan(clientIP); banned {
		writeBanTooManyRequests(w, clientIP, remaining)
		return
	}

	body, _ := httpx.DecodeJSON[struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}](w, r, 4096, true)

	user, pass := s.GetUsername(), s.GetPassword()
	inputUser := strings.TrimSpace(body.Username)
	userMatch := inputUser == "" || httpx.ConstEqual(inputUser, user)
	passMatch := pass != "" && config.VerifyPassword(pass, body.Password)

	if !userMatch || !passMatch {
		banned, remaining, fails := s.limiter.RecordFailure(clientIP)
		if banned {
			s.recordAudit(r, fmt.Sprintf("连续密码错误 %d 次，触发封锁 %d 分钟", fails, int(remaining.Minutes())+1))
			writeBanTooManyRequests(w, clientIP, remaining)
			return
		}
		rem := s.limiter.maxAttempts - fails
		s.recordAudit(r, fmt.Sprintf("登录失败 (密码错误，剩余尝试机会 %d 次)", rem))
		writeJSONError(w, http.StatusUnauthorized, fmt.Sprintf("用户名或密码错误 (还剩 %d 次尝试机会)", rem))
		return
	}

	s.limiter.RecordSuccess(clientIP)
	s.setAuthCookie(w, r)
	s.recordAudit(r, fmt.Sprintf("管理员 [%s] 登录成功", user))
	writeJSON(w, http.StatusOK, map[string]any{"username": user, "message": "登录成功"})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.recordAudit(r, "管理员退出登录")
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.deleteSession(c.Value)
	}
	httpx.ClearSessionCookie(w, sessionCookieName)
	writeJSON(w, http.StatusOK, map[string]string{"message": "已安全退出登录"})
}

func (s *Server) handleUnban(r *http.Request, body struct {
	IP       string `json:"ip"`
	Target   string `json:"target"`
	Node     string `json:"node"`
	ViewNode string `json:"viewNode"`
}) (any, error) {
	targetIP := cmp.Or(strings.TrimSpace(cmp.Or(body.IP, body.Target)), "all")
	nodeScope := cmp.Or(strings.TrimSpace(body.Node), "all")
	viewScope := cmp.Or(strings.TrimSpace(body.ViewNode), nodeScope)

	s.limiter.Unban(targetIP)
	appliedNodes, canonicalTarget := 1, targetIP
	if s.sniff != nil {
		if unblocked, n, err := s.sniff.UnblockTargetForNode(r.Context(), targetIP, nodeScope); err == nil {
			canonicalTarget = unblocked
			if n > 0 {
				appliedNodes = n
			}
		} else if targetIP != "all" && targetIP != "*" {
			return nil, httpx.BadRequest(err.Error())
		}
	}

	s.recordAudit(r, fmt.Sprintf("全链路解除封禁 [%s] (范围: %s, 生效主机: %d 台)", canonicalTarget, nodeScope, appliedNodes))
	resp := map[string]any{
		"message":      fmt.Sprintf("已全链路解除封禁: %s（同步清理防火墙与限流表，共 %d 台主机）", canonicalTarget, appliedNodes),
		"unbanned":     canonicalTarget,
		"appliedNodes": appliedNodes,
	}
	if s.sniff != nil {
		resp["summary"] = s.sniff.SnapshotForNode(r.Context(), viewScope, false)
	}
	return resp, nil
}

func (s *Server) enrichGeo(item map[string]any, ip string) {
	if s.geo != nil {
		g := s.geo.Resolve(ip)
		item["geo"] = g.Geo
		item["isp"] = g.ISP
		item["country"] = g.Country
		item["countryCode"] = g.CountryCode
		item["flag"] = g.Flag
	}
}

func (s *Server) buildEnrichedAuditLogs() []map[string]any {
	if s.audit == nil {
		return []map[string]any{}
	}
	rawLogs := s.audit.List()
	logs := make([]map[string]any, 0, len(rawLogs))
	for _, entry := range rawLogs {
		item := map[string]any{
			"time": entry.Time, "action": entry.Action, "ip": entry.IP,
			"category": ClassifyAuditCategory(entry.Action),
		}
		s.enrichGeo(item, entry.IP)
		logs = append(logs, item)
	}
	return logs
}

func (s *Server) handleListBans(r *http.Request) (any, error) {
	details := s.limiter.ListBanDetails()
	banList := make([]map[string]any, 0, len(details))
	loginFailCount, manualSniffCount := 0, 0
	for _, d := range details {
		if d.Source == BanSourceManualSniff {
			manualSniffCount++
		} else {
			loginFailCount++
		}
		item := map[string]any{
			"ip": d.IP, "remainingSeconds": int(d.Remaining.Seconds()),
			"remainingMinutes": int(d.Remaining.Minutes()) + 1, "remainingText": FormatDurationCN(d.Remaining),
			"bannedUntil": d.BannedUntil.Local().Format("2006-01-02 15:04:05"),
			"failCount":   d.FailCount, "source": d.Source, "sourceLabel": d.SourceLabel, "reason": d.Reason,
		}
		s.enrichGeo(item, d.IP)
		banList = append(banList, item)
	}
	return map[string]any{
		"bans": banList, "loginFailCount": loginFailCount, "manualSniffCount": manualSniffCount,
	}, nil
}

func (s *Server) handleListAuditLogs(_ *http.Request) (any, error) {
	return map[string]any{"logs": s.buildEnrichedAuditLogs()}, nil
}

func (s *Server) handleUpdateCredentials(w http.ResponseWriter, r *http.Request) {
	type reqBody struct {
		CurrentPassword string `json:"currentPassword"`
		NewUsername     string `json:"newUsername"`
		NewPassword     string `json:"newPassword"`
	}
	body, ok := httpx.DecodeBody[reqBody](w, r, httpx.DefaultMaxBodyBytes, false, "无效的 JSON 数据", applySecurityResponseHeaders)
	if !ok {
		return
	}
	if cur := s.GetPassword(); cur != "" && !config.VerifyPassword(cur, body.CurrentPassword) {
		writeJSONError(w, http.StatusForbidden, "当前管理密码错误，禁止修改")
		return
	}
	newPass := strings.TrimSpace(body.NewPassword)
	if !validatePasswordRules(newPass) {
		writeJSONError(w, http.StatusBadRequest, "新管理密码需至少 8 位且必须同时包含大写字母、小写字母和数字")
		return
	}
	newUser := cmp.Or(strings.TrimSpace(body.NewUsername), s.GetUsername())
	if strings.EqualFold(newUser, "admin") {
		writeJSONError(w, http.StatusBadRequest, "管理账号禁止使用通用的 admin，请设置个性化用户名")
		return
	}
	hashed, err := config.HashPassword(newPass)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "密码加密失败: "+err.Error())
		return
	}
	if _, err := s.mutateConfig("保存配置文件失败: ", func(cfg *config.Config) error {
		cfg.Server.WebAdmin.Username = newUser
		cfg.Server.WebAdmin.Password = hashed
		cfg.Server.WebAdmin.PasswordPendingAck = false
		return nil
	}); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.mu.Lock()
	s.opts.Username, s.opts.Password, s.passwordPendingAck = newUser, hashed, false
	s.mu.Unlock()
	s.revokeAllSessions()
	s.setAuthCookie(w, r)
	s.recordAudit(r, fmt.Sprintf("修改管理账号为 [%s] 并更新管理密码", newUser))
	writeJSON(w, http.StatusOK, map[string]any{"message": "账号与密码修改成功，新凭据已生效", "username": newUser})
}

func (s *Server) handleAckCredentials(r *http.Request, _ map[string]any) (any, error) {
	hashedPass := s.GetPassword()
	if _, err := s.mutateConfig("保存配置文件失败: ", func(cfg *config.Config) error {
		if plain := strings.TrimSpace(cfg.Server.WebAdmin.Password); plain != "" && !config.IsHashedPassword(plain) {
			if h, hashErr := config.HashPassword(plain); hashErr == nil {
				cfg.Server.WebAdmin.Password = h
				hashedPass = h
			}
		}
		cfg.Server.WebAdmin.PasswordPendingAck = false
		return nil
	}); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if hashedPass != "" {
		s.opts.Password = hashedPass
	}
	s.passwordPendingAck = false
	s.mu.Unlock()
	s.recordAudit(r, "在面板确认已保存初始密码")
	return map[string]string{"message": "已确认密码保存，密码已单向哈希加密存储"}, nil
}

func validatePasswordRules(pass string) bool {
	if len(pass) < 8 {
		return false
	}
	var up, lo, dig bool
	for _, r := range pass {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			dig = true
		}
	}
	return up && lo && dig
}
