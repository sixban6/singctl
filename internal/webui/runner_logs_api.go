// 文件职责：提供客户端 WebUI 流式 CLI 动作编排、NDJSON 输出器、sing-box config.json 校验保存还原与日志查询清理接口。
package webui

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/singbox"
	ruleset_snapshot "singctl/internal/singbox/ruleset_snapshot"
	"singctl/internal/tailscale"
)

const (
	defaultHandoffShutdownDelay = 300 * time.Millisecond
	actionTimeout               = 30 * time.Minute
)

var (
	ansiRe       = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	LookPathFunc = exec.LookPath
)

type ActionDef struct {
	Title string
	Build func(params map[string]any) []string
}

var Actions = map[string]ActionDef{
	"sb-start": {Title: "启动 sing-box", Build: fixed("sb", "start")}, "sb-stop": {Title: "停止 sing-box", Build: fixed("sb", "stop")},
	"sb-restart": {Title: "重启 sing-box", Build: fixed("sb", "restart")}, "sb-gen": {Title: "生成 sing-box 配置", Build: fixed("sb", "gen")},
	"sb-install": {Title: "安装 sing-box", Build: fixed("sb", "install")}, "sb-update": {Title: "更新 sing-box", Build: fixed("sb", "update")},
	"cache-update": {Title: "刷新规则集缓存", Build: fixed("sb", "cache", "update")}, "cache-clear": {Title: "清空规则集缓存", Build: fixed("sb", "cache", "clear")},
	"dm-start": {Title: "启动守护进程", Build: fixed("dm", "start")}, "dm-stop": {Title: "停止守护进程", Build: fixed("dm", "stop")},
	"dm-restart": {Title: "重启守护进程", Build: fixed("dm", "restart")},
	"ts-start":   {Title: "启动 Tailscale", Build: TsStartArgs}, "ts-stop": {Title: "停止 Tailscale", Build: fixed("ts", "stop")},
	"ts-install": {Title: "安装 Tailscale", Build: fixed("ts", "install")}, "ts-update": {Title: "零失联更新 Tailscale", Build: TsUpdateArgs},
	"ts-fix-tun": {Title: "一键修复 Tailscale 内核 TUN 模式", Build: fixed("ts", "fix-tun")},
	"fw-enable":  {Title: "启用防火墙加固", Build: fixed("fw", "enable")}, "fw-disable": {Title: "禁用防火墙加固", Build: fixed("fw", "disable")},
	"dns-install": {Title: "安装并启用防劫持 DNS 引擎", Build: DnsInstallArgs}, "dns-switch": {Title: "零断网切换防劫持 DNS 引擎", Build: DnsSwitchArgs},
	"dns-update": {Title: "更新防劫持 DNS 引擎核心版本", Build: DnsUpdateArgs}, "dns-start": {Title: "启用防劫持 DNS 并接管 sing-box", Build: DnsStartArgs},
	"dns-stop": {Title: "安全停用外部防劫持 DNS (自动回退 sing-box 纯 IP 加密 DoH)", Build: DnsStopArgs}, "dns-restart": {Title: "重启防劫持 DNS 服务", Build: DnsRestartArgs},
	"dns-uninstall": {Title: "安全卸载外部防劫持 DNS 引擎", Build: DnsUninstallArgs},
	"update-self":   {Title: "更新 singctl 自身", Build: fixed("update", "self")}, "speedtest": {Title: "带宽测速", Build: fixed("ut", "testbd")},
}

func fixed(args ...string) func(map[string]any) []string {
	return func(map[string]any) []string { return args }
}

func TsStartArgs(p map[string]any) []string {
	args := []string{"ts", "start"}
	switch mode := paramString(p, "mode"); mode {
	case "client", "router", "exit", "gateway":
		args = append(args, "--mode", mode)
	case "":
		if paramBool(p, "exitNode") {
			args = append(args, "--exit-node")
		}
		if paramBool(p, "router") {
			args = append(args, "--router")
		}
	}
	if b, ok := p["acceptRoutes"].(bool); ok {
		if b {
			args = append(args, "--accept-routes")
		} else {
			args = append(args, "--accept-routes=false")
		}
	}
	if paramBool(p, "reconfigure") {
		args = append(args, "--reconfigure")
	}
	return args
}

func TsUpdateArgs(p map[string]any) []string {
	if paramBool(p, "force") {
		return []string{"ts", "update", "--no-wait", "--force"}
	}
	return []string{"ts", "update", "--no-wait"}
}

func appendValidDNSEngineArg(args []string, p map[string]any) []string {
	if eng := paramString(p, "engine"); eng != "" && config.IsValidDNSEngine(eng) {
		return append(args, "--engine", eng)
	}
	return args
}

func appendFlagIf(args []string, p map[string]any, key, flag string) []string {
	if paramBool(p, key) {
		return append(args, flag)
	}
	return args
}

func DnsInstallArgs(p map[string]any) []string {
	args := appendValidDNSEngineArg([]string{"dns", "install", "--non-interactive"}, p)
	return appendFlagIf(appendFlagIf(args, p, "force", "--force"), p, "forceLowMemory", "--force-low-memory")
}

func DnsSwitchArgs(p map[string]any) []string {
	eng := paramString(p, "engine")
	if eng == "" || !config.IsValidDNSEngine(eng) {
		eng = constant.DNSEngineAuto
	}
	return appendFlagIf([]string{"dns", "switch", "--engine", eng}, p, "forceLowMemory", "--force-low-memory")
}

func DnsUpdateArgs(p map[string]any) []string {
	return appendFlagIf(appendValidDNSEngineArg([]string{"dns", "install", "--non-interactive", "--force"}, p), p, "forceLowMemory", "--force-low-memory")
}

func DnsStartArgs(p map[string]any) []string {
	return appendValidDNSEngineArg([]string{"dns", "start"}, p)
}
func DnsStopArgs(p map[string]any) []string {
	return appendValidDNSEngineArg([]string{"dns", "stop"}, p)
}
func DnsRestartArgs(p map[string]any) []string {
	return appendValidDNSEngineArg([]string{"dns", "restart"}, p)
}
func DnsUninstallArgs(p map[string]any) []string {
	return appendFlagIf(appendValidDNSEngineArg([]string{"dns", "uninstall"}, p), p, "purge", "--purge")
}

func paramString(p map[string]any, key string) string {
	if v, ok := p[key].(string); ok {
		return strings.TrimSpace(strings.ToLower(v))
	}
	return ""
}

func paramBool(p map[string]any, key string) bool {
	v, _ := p[key].(bool)
	return v
}

func (s *Server) resolveExecutable() (string, error) {
	if exe := strings.TrimSpace(s.opts.ExecutablePath); exe != "" {
		return exe, nil
	}
	return resolveOnDiskExecutable()
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	body, ok := httpx.DecodeBody[struct {
		Name             string         `json:"name"`
		Params           map[string]any `json:"params"`
		SafeCommit       bool           `json:"safeCommit,omitempty"`
		SafeCommitTTLSec int            `json:"safeCommitTtlSec,omitempty"`
	}](w, r, httpx.DefaultMaxBodyBytes, false, "", nil)
	if !ok {
		return
	}
	def, ok := Actions[body.Name]
	if !ok {
		httpx.WriteError(w, httpx.BadRequest("未知动作: "+body.Name))
		return
	}
	if !s.actionBusy.CompareAndSwap(false, true) {
		httpx.WriteError(w, httpx.Conflict("已有任务在执行中,请稍候"))
		return
	}
	defer s.actionBusy.Store(false)
	if body.SafeCommit || paramBool(body.Params, "safeCommit") {
		ttlSec := body.SafeCommitTTLSec
		if ttlSec <= 0 {
			switch v := body.Params["safeCommitTtlSec"].(type) {
			case float64:
				ttlSec = int(v)
			case int:
				ttlSec = v
			}
		}
		if _, err := s.armSafeCommit(r.Context(), ttlSec, "高危动作: "+def.Title); err != nil {
			httpx.WriteError(w, httpx.BadRequest(err.Error()))
			return
		}
	}
	exe, err := s.resolveExecutable()
	if err != nil {
		httpx.WriteError(w, httpx.Internal("定位 singctl 可执行文件失败: "+err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	stream := NewNDJSONWriter(w)
	builtArgs := def.Build(body.Params)
	stream.write(map[string]any{"t": "start", "title": def.Title, "cmd": "singctl " + strings.Join(builtArgs, " ")})

	if body.Name == "dns-install" || body.Name == "dns-update" || body.Name == "dns-switch" {
		targetEng, forceLowMem, cfg := paramString(body.Params, "engine"), paramBool(body.Params, "forceLowMemory"), s.readConfigOrEmpty()
		if (body.Name == "dns-install" || body.Name == "dns-update") && (targetEng == "" || targetEng == constant.DNSEngineAdGuard) && !forceLowMem {
			if warn := s.newAdGuardManager(cfg).LowMemoryGuardWarning(); warn != "" {
				stream.emitLine("[ERROR] 🛡️ " + warn)
				stream.write(map[string]any{"t": "exit", "code": 1, "restarting": false, "lowMemoryBlocked": true, "lowMemoryWarning": warn})
				return
			}
		} else if targetEng == constant.DNSEngineAdGuard || targetEng == constant.DNSEngineSmartDNS {
			reg := s.newDNSRegistry(cfg)
			elig := reg.ResolveSelection().Eligibility[targetEng]
			if !reg.InstalledMap()[targetEng] && (elig.DiskBlocked || (elig.MemoryBlocked && !forceLowMem)) {
				stream.emitLine("[ERROR] 🛡️ " + elig.BlockedReason)
				stream.write(map[string]any{"t": "exit", "code": 1, "restarting": false, "lowMemoryBlocked": elig.MemoryBlocked && !elig.DiskBlocked, "lowMemoryWarning": elig.BlockedReason})
				return
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, append([]string{"--config", s.opts.ConfigPath}, builtArgs...)...)
	cmd.Env = BuildCleanSubprocessEnv("TERM=dumb", "SINGCTL_FROM_WEBUI=1")
	cmd.Stdout, cmd.Stderr = stream, stream
	code := 0
	if waitErr := cmd.Run(); waitErr != nil {
		code = 1
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
	}
	selfUpdateRestart := body.Name == "update-self" && code == 0 && stream.sawSelfUpdated
	handoffToUnified := s.shouldHandoffToUnifiedDaemon(body.Name, code)
	if selfUpdateRestart {
		stream.emitLine("[INFO] 🔄 正在自动热重启 WebUI 服务以应用新版本，页面将在 3 秒后自动刷新...")
	} else if handoffToUnified {
		stream.emitLine("[INFO] 🔄 守护进程已启用单进程合体模式，独立 WebUI 将优雅让渡端口，页面即将自动重连...")
	}
	stream.write(map[string]any{
		"t": "exit", "code": code, "restarting": selfUpdateRestart || handoffToUnified,
		"tailscaleSwapping": body.Name == "ts-update" && code == 0 && stream.sawTailscaleSwapHandoff,
	})
	if selfUpdateRestart {
		ScheduleDetachedRestart(s.opts.ConfigPath, s.opts.Listen, s.opts.Password)
	} else if handoffToUnified {
		delay := s.opts.HandoffShutdownDelay
		if delay <= 0 {
			delay = defaultHandoffShutdownDelay
		}
		go func() { time.Sleep(delay); s.RequestShutdown() }()
	}
}

func (s *Server) shouldHandoffToUnifiedDaemon(actionName string, code int) bool {
	if code != 0 || (actionName != "sb-start" && actionName != "sb-restart" && actionName != "dm-start" && actionName != "dm-restart") {
		return false
	}
	if s.opts.EmbeddedInDaemon || os.Getenv("SINGCTL_DAEMONIZED") == "1" {
		return false
	}
	if s.opts.UnifiedHandoffCheck != nil {
		return s.opts.UnifiedHandoffCheck()
	}
	if _, ok := daemon.ReadWebEmbeddedState(); ok {
		return true
	}
	return daemon.IsDaemonRunning() && daemon.IsLowMemoryDevice()
}

type ndjsonWriter struct {
	w                       http.ResponseWriter
	flush                   func()
	buf                     []byte
	sawSelfUpdated          bool
	sawTailscaleSwapHandoff bool
}

func NewNDJSONWriter(w http.ResponseWriter) *ndjsonWriter {
	flush := func() {}
	if f, ok := w.(http.Flusher); ok {
		flush = f.Flush
	}
	return &ndjsonWriter{w: w, flush: flush}
}

func (nw *ndjsonWriter) SawTailscaleSwapHandoff() bool {
	return nw != nil && nw.sawTailscaleSwapHandoff
}

func (nw *ndjsonWriter) write(v any) {
	if b, err := json.Marshal(v); err == nil {
		_, _ = nw.w.Write(append(b, '\n'))
		nw.flush()
	}
}

func (nw *ndjsonWriter) Write(p []byte) (int, error) {
	nw.buf = append(nw.buf, p...)
	for i := bytes.IndexByte(nw.buf, '\n'); i >= 0; i = bytes.IndexByte(nw.buf, '\n') {
		line := strings.TrimRight(string(nw.buf[:i]), "\r")
		nw.buf = nw.buf[i+1:]
		nw.emitLine(line)
	}
	if len(nw.buf) >= 4096 {
		nw.emitLine(string(nw.buf))
		nw.buf = nil
	}
	return len(p), nil
}

func (nw *ndjsonWriter) emitLine(line string) {
	line = ansiRe.ReplaceAllString(line, "")
	if strings.TrimSpace(line) == "" {
		return
	}
	if strings.Contains(line, tailscale.TailscaleSwapHandoffMarker) {
		nw.sawTailscaleSwapHandoff = true
		return
	}
	if strings.Contains(line, "SingCtl updated successfully") {
		nw.sawSelfUpdated = true
	}
	nw.write(map[string]any{"t": "out", "line": line})
}

func sbconfigBackups(path string) []string {
	matches, _ := filepath.Glob(path + ".webui-bak-*")
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, filepath.Base(m))
	}
	return out
}

func singboxBinaryPath() string {
	if fileExists(constant.SingBoxInstallDir) {
		return constant.SingBoxInstallDir
	}
	if p, err := LookPathFunc("sing-box"); err == nil {
		return p
	}
	return ""
}

func (s *Server) singboxBinaryPath() string {
	if s.opts.SingBoxLookPath != nil {
		if p, err := s.opts.SingBoxLookPath("sing-box"); err == nil {
			return p
		}
		return ""
	}
	return singboxBinaryPath()
}

func checkSingBoxConfig(exe, content string) error {
	tmp, err := os.CreateTemp("", "sbcheck-*.json")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	tmp.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, exe, "check", "-c", tmp.Name()).CombinedOutput(); err != nil {
		msg := cmp.Or(strings.TrimSpace(string(out)), err.Error())
		if len(msg) > 800 {
			msg = msg[:800] + "…"
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func (s *Server) handleSbConfigGet(_ *http.Request) (any, error) {
	path, content, exists := s.sbConfigPath(), "", false
	if data, err := os.ReadFile(path); err == nil {
		exists, content = true, string(data)
	}
	preserveManual := true
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil {
		preserveManual = cfg.Watchdog.ShouldPreserveManualConfig()
	}
	return map[string]any{
		"path": path, "exists": exists, "content": content, "backups": sbconfigBackups(path),
		"checkable": s.singboxBinaryPath() != "", "preserveManualConfig": preserveManual,
	}, nil
}

func (s *Server) applySbConfigContent(ctx context.Context, path string, data []byte, isRestore bool) (bool, error) {
	if !json.Valid(data) {
		msg := "内容不是合法的 JSON"
		if isRestore {
			msg = "备份内容不是合法的 JSON"
		}
		return false, httpx.BadRequest(msg)
	}
	checked := false
	if exe := s.singboxBinaryPath(); exe != "" {
		if err := checkSingBoxConfig(exe, string(data)); err != nil {
			prefix := "sing-box check 未通过: "
			if isRestore {
				prefix = "备份配置 sing-box check 未通过: "
			}
			return false, httpx.BadRequest(prefix + err.Error())
		}
		checked = true
	}
	if !isRestore {
		singbox.EnsureInitialBaseSnapshot(path)
	}
	if err := backupConfig(path); err != nil {
		return false, httpx.Internal("备份失败: " + err.Error())
	}
	if err := fsx.WriteAtomic0600(path, data); err != nil {
		return false, httpx.Internal("写入失败: " + err.Error())
	}
	if err := singbox.SyncSandboxWorkConfig(ctx, path, s.sbWorkConfigPath(), string(data), ".webui.tmp"); err != nil {
		return false, httpx.BadRequest("同步沙盒配置失败: " + err.Error())
	}
	singbox.ReloadSingBoxProcess()
	s.invalidateIOSCache()
	s.invalidateClashCache()
	return checked, nil
}

func (s *Server) handleSbConfigPut(r *http.Request, body struct {
	Content string `json:"content"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	checked, err := s.applySbConfigContent(r.Context(), s.sbConfigPath(), []byte(body.Content), false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "checked": checked}, nil
}

func (s *Server) handleSbConfigPreservePut(_ *http.Request, body struct {
	Preserve bool `json:"preserve"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	cfg.Watchdog.SetPreserveManualConfig(body.Preserve)
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存配置失败: " + err.Error())
	}
	_ = daemon.NotifyReload()
	return map[string]any{"ok": true, "preserveManualConfig": cfg.Watchdog.ShouldPreserveManualConfig()}, nil
}

func (s *Server) handleSbConfigRestore(r *http.Request, body struct {
	Name string `json:"name"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	path, name := s.sbConfigPath(), filepath.Base(body.Name)
	if name == "" || !strings.HasPrefix(name, filepath.Base(path)+".webui-bak-") {
		return nil, httpx.BadRequest("非法的备份名称")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), name))
	if err != nil {
		return nil, httpx.NotFound("读取备份失败: " + err.Error())
	}
	checked, err := s.applySbConfigContent(r.Context(), path, data, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "checked": checked}, nil
}

func (s *Server) handleCache(_ *http.Request) (any, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil {
		return nil, httpx.Internal("加载配置失败: " + err.Error())
	}
	entries := singbox.CacheStatus(singbox.LocalizeOptions{MirrorURL: cfg.GitHub.MirrorURL})
	snap := ruleset_snapshot.Load()
	list := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		state := "ok"
		if !e.FileOK {
			state = "missing"
			if e.InSnapshot {
				state = "snapshot"
			}
		}
		list = append(list, map[string]any{"tag": e.Tag, "format": e.Format, "updatedAt": e.UpdatedAt, "fileOK": e.FileOK, "inSnapshot": e.InSnapshot, "state": state})
	}
	return map[string]any{"cacheDir": singbox.RuleSetCacheDir(), "snapshotCount": snap.Count(), "snapshotTime": snap.GeneratedAt(), "entries": list}, nil
}

func resolveClientLogTarget(name string) (canonicalName, path string, eventsOnly bool) {
	switch name {
	case "watchdog", "events":
		return "events", daemon.GetDaemonLogPath(), true
	case "webui":
		return "webui", WebLogPath(), false
	default:
		return "daemon", daemon.GetDaemonLogPath(), false
	}
}

func (s *Server) handleLogs(r *http.Request) (any, error) {
	tail := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &tail); err != nil || n != 1 || tail <= 0 || tail > 5000 {
			tail = 200
		}
	}
	name, path, eventsOnly := resolveClientLogTarget(r.URL.Query().Get("name"))
	content := "(日志文件不存在,启动相应服务后才会生成)"
	if data, err := os.ReadFile(path); err == nil {
		var lines []string
		for line := range strings.SplitSeq(strings.TrimRight(string(data), "\n"), "\n") {
			if strings.TrimSpace(line) == "" || daemon.IsLegacyDaemonSpamLine(line) || (eventsOnly && !daemon.IsKeyWatchdogLogLine(line)) {
				continue
			}
			lines = append(lines, line)
		}
		if len(lines) > tail {
			lines = lines[len(lines)-tail:]
		}
		slices.Reverse(lines)
		if len(lines) == 0 {
			content = "(暂无日志记录)"
			if eventsOnly {
				content = "(暂无看门狗/容灾/热同步事件记录，运行平稳)"
			}
		} else {
			content = strings.Join(lines, "\n")
		}
	}
	return map[string]any{"name": name, "path": path, "tail": tail, "content": content}, nil
}

func (s *Server) handleLogsClear(r *http.Request) (any, error) {
	var body struct {
		Name string `json:"name"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	}
	canonicalName, path, _ := resolveClientLogTarget(cmp.Or(strings.TrimSpace(body.Name), strings.TrimSpace(r.URL.Query().Get("name"))))
	if err := os.Truncate(path, 0); err != nil && !os.IsNotExist(err) {
		return nil, httpx.Internal("清空日志失败: " + err.Error())
	}
	return map[string]any{"ok": true, "name": canonicalName, "path": path, "message": "日志已清空"}, nil
}
