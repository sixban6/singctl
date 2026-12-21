// 文件职责：提供 AdGuard Home 系统服务单元生成、进程启停卸载、低内存护栏计算、版本缓存与 DNS/TCP 探活。
package adguard

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	"singctl/internal/common/semver"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

type binVerCacheEntry struct {
	mtimeNano int64
	size      int64
	version   string
}

type binVerFlightKey struct {
	path      string
	mtimeNano int64
	size      int64
}

type binVerCall struct {
	done chan struct{}
	ver  string
}

var (
	binVerCacheMu  sync.RWMutex
	binVerCache    = make(map[string]binVerCacheEntry)
	binVerInflight = make(map[binVerFlightKey]*binVerCall)
)

func invalidateBinaryVersionCache(binPath string) {
	if binPath == "" {
		return
	}
	binVerCacheMu.Lock()
	delete(binVerCache, binPath)
	binVerCacheMu.Unlock()
}

func ComputeMemoryEnv(totalRAMBytes uint64) map[string]string {
	const mib uint64 = 1024 * 1024
	switch {
	case totalRAMBytes == 0:
		return nil
	case sysinfo.IsUltraLowMemoryRAM(totalRAMBytes):
		return map[string]string{"GOMEMLIMIT": "96MiB", "GOGC": "30"}
	case sysinfo.IsLowMemoryRAM(totalRAMBytes):
		return map[string]string{"GOMEMLIMIT": "128MiB", "GOGC": "50"}
	case totalRAMBytes <= 1024*mib:
		return map[string]string{"GOMEMLIMIT": "160MiB"}
	case totalRAMBytes <= 2048*mib:
		return map[string]string{"GOMEMLIMIT": "256MiB"}
	default:
		return map[string]string{"GOMEMLIMIT": "384MiB"}
	}
}
func EnsureMemoryLimitServiceEnv(initdPath, systemdPath string, totalRAMBytes uint64) (bool, string, error) {
	env := ComputeMemoryEnv(totalRAMBytes)
	if len(env) == 0 {
		return false, "", nil
	}
	for _, svc := range []struct {
		path, kind, marker string
		perm               os.FileMode
		strip              func(string) bool
		render             func(string) (string, error)
	}{
		{initdPath, "procd", "procd_open_instance", 0755,
			func(t string) bool {
				return strings.HasPrefix(t, "procd_set_param env ") && (strings.Contains(t, "GOMEMLIMIT=") || strings.Contains(t, "GOGC="))
			},
			func(b string) (string, error) {
				return servicemgr.RenderProcdBody(servicemgr.UnitSpec{Name: "AdGuardHome", ProcdBody: b, Env: env})
			}},
		{systemdPath, "systemd", "[Service]", 0644,
			func(t string) bool {
				return strings.HasPrefix(t, `Environment="GOMEMLIMIT=`) || strings.HasPrefix(t, `Environment="GOGC=`)
			},
			func(b string) (string, error) {
				return servicemgr.RenderSystemdBody(servicemgr.UnitSpec{Name: "AdGuardHome", SystemdBody: b, Env: env})
			}},
	} {
		if raw, err := os.ReadFile(svc.path); strings.TrimSpace(svc.path) != "" && err == nil && strings.Contains(string(raw), svc.marker) {
			orig, kept := string(raw), []string(nil)
			for line := range strings.SplitSeq(orig, "\n") {
				if !svc.strip(strings.TrimSpace(line)) {
					kept = append(kept, line)
				}
			}
			rendered, rErr := svc.render(strings.Join(kept, "\n"))
			if rErr != nil {
				return false, svc.kind, rErr
			}
			if rendered != orig {
				if wErr := os.WriteFile(svc.path, []byte(rendered), svc.perm); wErr != nil {
					return false, svc.kind, wErr
				}
				return true, svc.kind, nil
			}
			return false, svc.kind, nil
		}
	}
	return false, "", nil
}
func ParseVersionOutput(raw string) string {
	if v := semver.Extract(raw); v != "" {
		return "v" + v
	}
	return ""
}

func CachedBinaryVersion(binPath string) string {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return ""
	}
	mtime, size := info.ModTime().UnixNano(), info.Size()
	binVerCacheMu.RLock()
	if ent, ok := binVerCache[binPath]; ok && ent.mtimeNano == mtime && ent.size == size && ent.version != "" {
		binVerCacheMu.RUnlock()
		return ent.version
	}
	binVerCacheMu.RUnlock()

	flightKey := binVerFlightKey{path: binPath, mtimeNano: mtime, size: size}
	binVerCacheMu.Lock()
	if ent, ok := binVerCache[binPath]; ok && ent.mtimeNano == mtime && ent.size == size && ent.version != "" {
		binVerCacheMu.Unlock()
		return ent.version
	}
	if call, ok := binVerInflight[flightKey]; ok {
		binVerCacheMu.Unlock()
		<-call.done
		return call.ver
	}
	call := &binVerCall{done: make(chan struct{})}
	binVerInflight[flightKey] = call
	binVerCacheMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, execErr := exec.CommandContext(ctx, binPath, "--version").Output()
	cancel()
	ver := ""
	if execErr == nil {
		ver = ParseVersionOutput(string(out))
	}

	binVerCacheMu.Lock()
	call.ver = ver
	if ver != "" {
		binVerCache[binPath] = binVerCacheEntry{mtimeNano: mtime, size: size, version: ver}
	}
	delete(binVerInflight, flightKey)
	close(call.done)
	binVerCacheMu.Unlock()
	return ver
}
func BuildSystemdUnit(binPath, configFile, workDir string) string {
	return fmt.Sprintf(`[Unit]
Description=AdGuard Home: Network-level blocker (managed by singctl)
ConditionFileIsExecutable=%s
After=syslog.target network-online.target
Wants=network-online.target

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=%s -s run -c %s -w %s --no-check-update
WorkingDirectory=%s
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, binPath, binPath, configFile, workDir, workDir)
}
func BuildOpenWrtInitScript(binPath, configFile, workDir string) string {
	return fmt.Sprintf(`#!/bin/sh /etc/rc.common

START=90
STOP=15
USE_PROCD=1

PROG="%s"
CONF="%s"
WORKDIR="%s"

start_service() {
    mkdir -p "$WORKDIR"
    chmod 700 "$WORKDIR" 2>/dev/null || true
    [ -f "$CONF" ] && chmod 600 "$CONF" 2>/dev/null || true
    procd_open_instance "AdGuardHome"
    procd_set_param command "$PROG" -s run -c "$CONF" -w "$WORKDIR" --no-check-update
    procd_set_param respawn 3600 5 5
    procd_set_param limits nofile="65536 65536"
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
`, binPath, configFile, workDir)
}
func (m *Manager) serviceManager() (servicemgr.InitKind, servicemgr.Manager) {
	switch kind := servicemgr.DetectHost().Kind; kind {
	case servicemgr.InitProcd:
		if m.initdScript != "" {
			return kind, servicemgr.NewProcd(nil, filepath.Dir(m.initdScript))
		}
	case servicemgr.InitSystemd:
		if m.systemdUnit != "" {
			return kind, servicemgr.NewSystemdWithDir(nil, filepath.Dir(m.systemdUnit))
		}
		return kind, servicemgr.NewSystemd(nil)
	}
	return servicemgr.InitUnknown, nil
}
func (m *Manager) unitSpec() servicemgr.UnitSpec {
	return servicemgr.UnitSpec{
		Name: "AdGuardHome", SystemdPath: m.systemdUnit, SystemdBody: BuildSystemdUnit(m.binPath, m.aghConfigFile, m.aghWorkDir),
		ProcdPath: m.initdScript, ProcdBody: BuildOpenWrtInitScript(m.binPath, m.aghConfigFile, m.aghWorkDir), Env: ComputeMemoryEnv(sysinfo.TotalRAMBytes()),
	}
}
func (m *Manager) installAndStartService() error {
	if err := os.MkdirAll(m.aghWorkDir, 0700); err != nil {
		return err
	}
	kind, svc := m.serviceManager()
	ctx, spec := context.Background(), m.unitSpec()
	switch {
	case kind == servicemgr.InitProcd && svc != nil:
		sanitizeOpenWrtDnsmasqTTL()
		if err := svc.InstallUnit(ctx, spec); err != nil {
			if startErr := svc.Start(ctx, "AdGuardHome"); startErr != nil {
				logger.Warn("procd 启动 AdGuardHome 返回异常 (%v / %v)，尝试直接守护拉起", err, startErr)
			}
		}
		time.Sleep(300 * time.Millisecond)
		if !isProcessRunning() {
			return startBackgroundDirect(m.binPath, m.aghConfigFile, m.aghWorkDir)
		}
		return nil
	case kind == servicemgr.InitSystemd && svc != nil && m.systemdUnit != "":
		if err := svc.InstallUnit(ctx, spec); err != nil {
			return fmt.Errorf("启动 systemd AdGuardHome 服务失败: %w", err)
		}
		return nil
	default:
		_ = m.Stop()
		return startBackgroundDirect(m.binPath, m.aghConfigFile, m.aghWorkDir)
	}
}
func sanitizeOpenWrtDnsmasqTTL() {
	if _, err := exec.LookPath("uci"); err != nil {
		return
	}
	changed := false
	for _, key := range []string{"min_cache_ttl", "mini_ttl", "minttl", "use_stale_cache"} {
		target := "dhcp.@dnsmasq[0]." + key
		if out, err := exec.Command("uci", "-q", "get", target).Output(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
			if exec.Command("uci", "-q", "delete", target).Run() == nil {
				changed = true
			}
		}
	}
	if changed {
		_ = exec.Command("uci", "commit", "dhcp").Run()
		_ = servicemgr.NewProcd(nil, "").Reload(context.Background(), "dnsmasq")
	}
}
func (m *Manager) waitDNSReady(maxWait time.Duration) error {
	dnsAddr, deadline, lastErr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.DNS.GetDNSPort())), time.Now().Add(maxWait), error(nil)
	for time.Now().Before(deadline) {
		if lastErr = ProbeDNS(dnsAddr, 800*time.Millisecond); lastErr == nil {
			return nil
		}
		time.Sleep(400 * time.Millisecond)
	}
	return fmt.Errorf("等待 AdGuard Home DNS 端口 (%s) 就绪超时: %v", dnsAddr, lastErr)
}
func (m *Manager) Start() error {
	if !m.isBinaryPresent() {
		return fmt.Errorf("AdGuard Home 尚未安装 (%s)，请先运行: singctl dns install", m.binPath)
	}
	lanIP := sanitizeWebBindIP(netx.GetPrimaryLANIPv4())
	if _, err := os.Stat(m.aghConfigFile); os.IsNotExist(err) {
		m.cfg.DNS.EnsureCredentials("")
		if m.configPath != "" {
			_ = config.Save(m.configPath, m.cfg)
		}
		if err := m.ensureConfigFile(lanIP, true); err != nil {
			return err
		}
	} else {
		_, _ = SyncExistingConfig(m.aghConfigFile, m.baseSyncOpts(lanIP))
	}
	if err := m.startService(); err != nil {
		return err
	}
	if err := m.waitReady(10 * time.Second); err != nil {
		return err
	}
	_ = os.Chmod(m.aghConfigFile, 0600)
	return nil
}
func (m *Manager) Stop() error {
	if m.installHooks.Stop != nil {
		return m.installHooks.Stop()
	}
	if _, svc := m.serviceManager(); svc != nil {
		_ = svc.Stop(context.Background(), "AdGuardHome")
	}
	if m.isRunning() {
		_ = exec.Command("pkill", "-x", "AdGuardHome").Run()
		_ = exec.Command("killall", "AdGuardHome").Run()
		for range 10 {
			if !m.isRunning() {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}
func (m *Manager) Disable() error {
	_ = m.Stop()
	if _, svc := m.serviceManager(); svc != nil {
		_ = svc.Disable(context.Background(), "AdGuardHome")
	}
	return nil
}
func (m *Manager) ConfigFilePath() string {
	if m == nil {
		return ""
	}
	return m.aghConfigFile
}
func (m *Manager) Restart() error { _ = m.Stop(); return m.Start() }
func (m *Manager) Uninstall(purgeConfig bool) error {
	_ = m.Stop()
	if _, svc := m.serviceManager(); svc != nil {
		_ = svc.RemoveUnit(context.Background(), m.unitSpec())
	}
	if m.binPath != "" {
		_ = os.Remove(m.binPath)
	}
	if purgeConfig && m.aghConfigDir != "" {
		_ = os.RemoveAll(m.aghConfigDir)
	}
	m.cfg.DNS.SetEnabled(false)
	if m.configPath != "" {
		_ = config.Save(m.configPath, m.cfg)
	}
	return nil
}
func ProbeDNS(addr string, timeout time.Duration) error {
	timeout = cmp.Or(max(0, timeout), 2*time.Second)
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	query, txid, _ := BuildDNSQueryPacket("localhost")
	if _, err := conn.Write(query); err != nil {
		return err
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return err
	}
	switch {
	case n < 12:
		return fmt.Errorf("short DNS response (%d bytes)", n)
	case resp[0] != txid[0] || resp[1] != txid[1]:
		return fmt.Errorf("mismatched DNS transaction ID")
	case resp[2]&0x80 == 0:
		return fmt.Errorf("response missing QR flag")
	default:
		return nil
	}
}
func ProbeDNSWithRetry(addr string, timeout time.Duration, attempts int, retryDelay time.Duration) error {
	var lastErr error
	for i := range max(1, attempts) {
		if lastErr = ProbeDNS(addr, timeout); lastErr == nil {
			return nil
		}
		if i+1 < attempts && retryDelay > 0 {
			time.Sleep(retryDelay)
		}
	}
	return lastErr
}
func ProbeUpstreamResolution(dnsAddr, domain string, timeout time.Duration) ([]string, time.Duration, error) {
	timeout = cmp.Or(max(0, timeout), 4*time.Second)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	addrs, err := r.LookupHost(ctx, domain)
	return addrs, time.Since(start), err
}
func ProbeTCPPort(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, cmp.Or(max(0, timeout), time.Second))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
func SelectAvailableWebPort(bindIP string, preferredPort int) int {
	if preferredPort <= 0 || preferredPort > 65535 {
		preferredPort = 3000
	}
	for _, p := range []int{preferredPort, 3000, 3002, 3003, 3080} {
		if ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, strconv.Itoa(p))); err == nil {
			_ = ln.Close()
			return p
		}
	}
	return preferredPort
}
func isProcessRunning() bool {
	if proc.PgrepMatch("AdGuardHome") {
		return true
	}
	out, err := exec.Command("ps", "w").Output()
	if err != nil {
		out, err = exec.Command("ps", "-ef").Output()
	}
	if err == nil {
		for line := range strings.SplitSeq(string(out), "\n") {
			if strings.Contains(line, "AdGuardHome") &&
				!strings.Contains(line, "grep") &&
				!strings.Contains(line, "singctl") &&
				!strings.Contains(line, "--version") &&
				!strings.Contains(line, "--check-config") &&
				!strings.Contains(line, ".test") {
				return true
			}
		}
	}
	return false
}
func startBackgroundDirect(binPath, configFile, workDir string) error {
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()
	logPath := "/var/log/AdGuardHome.log"
	if os.MkdirAll(filepath.Dir(logPath), 0755) != nil {
		logPath = filepath.Join(os.TempDir(), "AdGuardHome.log")
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		logFile = devNull
	} else {
		defer logFile.Close()
	}
	cmd := exec.Command(binPath, "-s", "run", "-c", configFile, "-w", workDir, "--no-check-update")
	if memEnv := ComputeMemoryEnv(sysinfo.TotalRAMBytes()); len(memEnv) > 0 {
		env := os.Environ()
		for k, v := range memEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = workDir, devNull, logFile, logFile
	proc.SetDetachedAttr(cmd)
	return cmd.Start()
}
