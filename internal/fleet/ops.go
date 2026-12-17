// 文件职责：维护 Fleet 主控管理器核心、OpenSSH/原生 SSH 远端剧本执行器以及节点订阅同步/体检/重置/升级编排。
package fleet

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"singctl/internal/config"
	"singctl/internal/subhub"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ansiEscapeRe, doctorScoreRe, versionLineRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`), regexp.MustCompile(`综合健康指数:\s*(\d+)\s*/\s*100`), regexp.MustCompile(`SingCtl\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)`)

type RunnerFunc func(ctx context.Context, node Node, script string) (stdout string, latencyMs int, err error)
type NodeActionResult struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Success        bool     `json:"success"`
	LatencyMs      int      `json:"latencyMs"`
	SingctlVersion string   `json:"singctlVersion,omitempty"`
	DoctorScore    int      `json:"doctorScore,omitempty"`
	SyncedNodes    int      `json:"syncedNodes,omitempty"`
	Message        string   `json:"message"`
	Output         string   `json:"output,omitempty"`
	Protocols      []string `json:"protocols,omitempty"`
}
type Manager struct {
	Store         *Store
	SubStore      *subhub.Store
	ConfigPath    string
	CFClient      *CloudflareDNSClient
	GeoProber     GeoProberFunc
	HTTPProber    HTTPSProberFunc
	Runner        RunnerFunc
	patrolStarted atomic.Bool
	probeMu       sync.Mutex
}

func NewManager(fleetStore *Store, subStore *subhub.Store) *Manager {
	cfgPath := ""
	if fleetStore != nil && fleetStore.FilePath != "" {
		if cand := filepath.Join(filepath.Dir(fleetStore.FilePath), "singctl.yaml"); func() bool { _, err := os.Stat(cand); return err == nil }() {
			cfgPath = cand
		}
	}
	return &Manager{Store: fleetStore, SubStore: subStore, ConfigPath: cfgPath, CFClient: NewCloudflareDNSClient(), GeoProber: DefaultGeoProber, HTTPProber: DefaultHTTPSProber, Runner: DefaultSSHRunner}
}
func (m *Manager) loadMasterConfig() *config.Config {
	p := strings.TrimSpace(m.ConfigPath)
	if p == "" && m.Store != nil && m.Store.FilePath != "" {
		p = filepath.Join(filepath.Dir(m.Store.FilePath), "singctl.yaml")
	}
	if cfg, err := config.Load(cmp.Or(p, "/etc/singctl/singctl.yaml")); err == nil && cfg != nil {
		return cfg
	}
	return &config.Config{}
}
func selectFleetNodes(nodes []Node, targetIDs []string, enabledOnlyWhenEmpty bool) []Node {
	var want map[string]bool
	if len(targetIDs) > 0 {
		want = make(map[string]bool, len(targetIDs))
		for _, id := range targetIDs {
			want[strings.TrimSpace(id)] = true
		}
	}
	var out []Node
	for _, n := range nodes {
		if (want != nil && want[n.ID]) || (want == nil && (!enabledOnlyWhenEmpty || n.Enabled)) {
			out = append(out, n)
		}
	}
	return out
}
func runBoundedFleetFanout[T any](items []Node, limit int, fn func(Node) T) []T {
	results := make([]T, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i, n := range items {
		wg.Go(func() { sem <- struct{}{}; defer func() { <-sem }(); results[i] = fn(n) })
	}
	wg.Wait()
	return results
}
func parseSingctlVersionRaw(raw string) string {
	clean := ansiEscapeRe.ReplaceAllString(raw, "")
	if m := versionLineRe.FindStringSubmatch(clean); len(m) > 1 {
		return m[1]
	}
	return ""
}
func remoteShellCmd(user string) string {
	if user != "" && user != "root" {
		return "sudo -n sh -s"
	}
	return "sh -s"
}
func extractKVVal(out, prefix string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok {
			return strings.TrimSpace(after)
		}
	}
	return ""
}
func sshExecErr(action, stdout string, errBuf *bytes.Buffer, rtt int, err error) (string, int, error) {
	if errMsg := strings.TrimSpace(errBuf.String()); errMsg != "" {
		return stdout, rtt, fmt.Errorf("%s: %s", action, truncateLine(errMsg, 200))
	}
	return stdout, rtt, fmt.Errorf("%s: %w", action, err)
}
func DefaultSSHRunner(ctx context.Context, node Node, script string) (string, int, error) {
	start := time.Now()
	if node.AuthType == AuthSSHAlias {
		alias := cmp.Or(strings.TrimSpace(node.SSHAlias), strings.TrimSpace(node.Host))
		if err := ValidateHostTarget(alias); err != nil {
			return "", 0, err
		}
		target, effUser := alias, strings.TrimSpace(node.User)
		if before, _, hasAt := strings.Cut(alias, "@"); hasAt {
			effUser = before
		} else if effUser != "" {
			target = effUser + "@" + alias
		}
		cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", target, remoteShellCmd(effUser))
		var outBuf, errBuf bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(script), &outBuf, &errBuf
		err := cmd.Run()
		rtt := int(time.Since(start).Milliseconds())
		if err != nil {
			return sshExecErr("SSH 执行失败", outBuf.String(), &errBuf, rtt, err)
		}
		return outBuf.String(), rtt, nil
	}
	if err := ValidateHostTarget(node.Host); err != nil {
		return "", 0, err
	}
	var authMethods []ssh.AuthMethod
	switch node.AuthType {
	case AuthKeyFile, AuthInlineKey:
		keyBytes, err := os.ReadFile(expandHomePath(node.KeyPath))
		if err != nil {
			return "", 0, fmt.Errorf("读取 SSH 私钥失败: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(keyBytes)
		if err != nil {
			return "", 0, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	case AuthPassword:
		if node.Password == "" {
			return "", 0, errors.New("未配置 SSH 密码")
		}
		pw := node.Password
		authMethods = append(authMethods, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			ans := make([]string, len(q))
			for i := range q {
				ans[i] = pw
			}
			return ans, nil
		}))
	default:
		return "", 0, fmt.Errorf("未知认证类型: %s", node.AuthType)
	}
	addr := net.JoinHostPort(strings.TrimSpace(node.Host), strconv.Itoa(validPortOr(node.Port, 22)))
	rawConn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", 0, fmt.Errorf("TCP 连接 %s 失败: %w", addr, err)
	}
	rtt := int(time.Since(start).Milliseconds())
	dl := time.Now().Add(90 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}
	_ = rawConn.SetDeadline(dl)
	sshCfg := &ssh.ClientConfig{User: cmp.Or(node.User, "root"), Auth: authMethods, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return "", rtt, fmt.Errorf("SSH 握手失败: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", rtt, fmt.Errorf("创建 SSH 会话失败: %w", err)
	}
	defer sess.Close()
	var outBuf, errBuf bytes.Buffer
	sess.Stdout, sess.Stderr, sess.Stdin = &outBuf, &errBuf, strings.NewReader(script)
	if err := sess.Run(remoteShellCmd(sshCfg.User)); err != nil {
		return sshExecErr("远程命令执行失败", outBuf.String(), &errBuf, rtt, err)
	}
	return outBuf.String(), rtt, nil
}

const remoteProbeScript = `
set -e
MASTER_IP=$(printf '%s' "${SSH_CLIENT:-}" | awk '{print $1}')
LOCAL_SSH_PORT=$(printf '%s' "${SSH_CONNECTION:-}" | awk '{print $4}')
if [ -n "$MASTER_IP" ]; then
  if command -v nft >/dev/null 2>&1 && nft list table inet security >/dev/null 2>&1; then
    nft delete element inet security protected_ports { 1080 } >/dev/null 2>&1 || true
    [ -n "$LOCAL_SSH_PORT" ] && nft delete element inet security protected_ports { "$LOCAL_SSH_PORT" } >/dev/null 2>&1 || true
    case "$MASTER_IP" in
      *:*)
        nft add element inet security whitelist_ip6 { "$MASTER_IP" } >/dev/null 2>&1 || true
        nft delete element inet security blocklist_ip6 { "$MASTER_IP" } >/dev/null 2>&1 || true
        nft delete element inet security ssh_rate_v6 { "$MASTER_IP" } >/dev/null 2>&1 || true
        ;;
      *)
        nft add element inet security whitelist_ip { "$MASTER_IP" } >/dev/null 2>&1 || true
        nft delete element inet security blocklist_ip4 { "$MASTER_IP" } >/dev/null 2>&1 || true
        nft delete element inet security ssh_rate_v4 { "$MASTER_IP" } >/dev/null 2>&1 || true
        ;;
    esac
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qw active; then
    ufw delete deny from "$MASTER_IP" to any port 2222 >/dev/null 2>&1 || true
    [ -n "$LOCAL_SSH_PORT" ] && ufw delete deny from "$MASTER_IP" to any port "$LOCAL_SSH_PORT" >/dev/null 2>&1 || true
    ufw delete deny from "$MASTER_IP" >/dev/null 2>&1 || true
  fi
fi
VER=$(singctl version 2>&1 | tr '\n' ' ' || true)
LOAD=$(awk '{print $1" "$2" "$3}' /proc/loadavg 2>/dev/null || echo "-")
MEM=$(awk '/MemTotal:/ {t=$2} /MemAvailable:/ {a=$2} END {if (t>0) printf "%.1f", (t-a)*100/t; else print "0"}' /proc/meminfo 2>/dev/null || echo "0")
CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "")
if [ ! -s /etc/sub-store/sub-store.json ] && command -v singctl >/dev/null 2>&1; then
  singctl sr sync --restart=false >/dev/null 2>&1 || true
fi
SUB_B64=""
if [ -f /etc/sub-store/sub-store.json ]; then
  SUB_B64=$(base64 /etc/sub-store/sub-store.json | tr -d '\r\n')
fi
FW_STATUS=""
FW_VER="0"
FW_DRIFT="false"
if command -v singctl >/dev/null 2>&1; then
  FW_JSON=$(singctl fw status --json 2>/dev/null || true)
  if [ -n "$FW_JSON" ]; then
    FW_VER=$(printf '%s' "$FW_JSON" | sed -n 's/.*"templateVersion":\([0-9][0-9]*\).*/\1/p')
    [ -z "$FW_VER" ] && FW_VER="0"
    if printf '%s' "$FW_JSON" | grep -q '"enabled":true'; then
      if printf '%s' "$FW_JSON" | grep -q '"unitFailed":true' || printf '%s' "$FW_JSON" | grep -q '"kernelActive":false'; then
        FW_STATUS="broken"
        FW_DRIFT="true"
      elif printf '%s' "$FW_JSON" | grep -q '"drifted":true'; then
        FW_STATUS="drifted"
        FW_DRIFT="true"
      else
        FW_STATUS="healthy"
        FW_DRIFT="false"
      fi
    else
      FW_STATUS="disabled"
    fi
  fi
fi
printf "SINGCTL_VER=%s\nSINGCTL_LOAD=%s\nSINGCTL_MEM=%s\nSINGCTL_CC=%s\nSINGCTL_SUB_B64=%s\nSINGCTL_FW_STATUS=%s\nSINGCTL_FW_VER=%s\nSINGCTL_FW_DRIFT=%s\n" "$VER" "$LOAD" "$MEM" "$CC" "$SUB_B64" "$FW_STATUS" "$FW_VER" "$FW_DRIFT"
`

func (m *Manager) SyncNode(ctx context.Context, id string) NodeActionResult {
	node, ok, err := m.Store.Get(id)
	if err != nil || !ok {
		return NodeActionResult{ID: id, Success: false, Message: fmt.Sprintf("未找到子节点 %s", id)}
	}
	return m.syncNodeObj(ctx, node)
}
func (m *Manager) syncNodeObj(ctx context.Context, node Node) NodeActionResult {
	callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, rtt, err := m.runner()(callCtx, node, remoteProbeScript)
	nowStr := time.Now().Format(time.RFC3339)
	if err != nil {
		_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) { n.Online, n.LastError, n.LastSyncAt = false, err.Error(), nowStr })
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: err.Error()}
	}
	kv := make(map[string]string, 5)
	for line := range strings.SplitSeq(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.HasPrefix(k, "SINGCTL_") {
			kv[k] = strings.TrimSpace(v)
		}
	}
	verStr := parseSingctlVersionRaw(kv["SINGCTL_VER"])
	memPct, _ := strconv.ParseFloat(kv["SINGCTL_MEM"], 64)
	uris, protos := extractAutoURIsFromSubStoreB64(kv["SINGCTL_SUB_B64"])
	if m.SubStore != nil {
		srcName := SubHubSourceName(node.ID)
		if node.Enabled && len(uris) > 0 {
			if _, uErr := m.SubStore.UpsertSource(ctx, subhub.SourceUpsertInput{
				Name: srcName, DisplayName: fmt.Sprintf("🌐 [舰队] %s", node.Name), Source: "local",
				Content: strings.Join(uris, "\n"), Remark: fmt.Sprintf("自动同步自子节点 %s (%s)", node.Name, node.ID), Enabled: new(true),
			}); uErr != nil {
				return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: fmt.Sprintf("写入主控 SubHub 失败: %v", uErr)}
			}
		} else if !node.Enabled {
			_ = m.SubStore.DeleteSource(srcName)
		}
	}
	inferredDomain := extractFirstURIHost(uris)
	inferredHy2Port, inferredVlessPort := extractProtocolURIPort(uris, "hysteria2://", "hy2://"), extractProtocolURIPort(uris, "vless://")
	fwVer, _ := strconv.Atoi(kv["SINGCTL_FW_VER"])
	fwStatus := strings.TrimSpace(kv["SINGCTL_FW_STATUS"])
	fwDrift := strings.EqualFold(strings.TrimSpace(kv["SINGCTL_FW_DRIFT"]), "true")
	_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) {
		n.Online, n.LastError, n.LastSyncAt, n.LatencyMs = true, "", nowStr, rtt
		n.SingctlVersion = cmp.Or(verStr, n.SingctlVersion)
		n.Domain = cmp.Or(n.Domain, inferredDomain)
		if n.Hy2Port == 0 && inferredHy2Port > 0 && inferredHy2Port != 443 {
			n.Hy2Port = inferredHy2Port
		}
		if n.VlessPort == 0 && inferredVlessPort > 0 && inferredVlessPort != 443 {
			n.VlessPort = inferredVlessPort
		}
		n.CPULoad, n.MemPercent, n.BBREnabled, n.SyncedNodes, n.Protocols = kv["SINGCTL_LOAD"], memPct, strings.EqualFold(kv["SINGCTL_CC"], "bbr"), len(uris), protos
		if fwStatus != "" {
			n.FirewallStatus, n.FirewallTemplateVersion, n.FirewallDrifted = fwStatus, fwVer, fwDrift
		}
	})
	msg := fmt.Sprintf("在线 (%d ms)，远端暂未读取到自动生成节点", rtt)
	if len(uris) > 0 {
		msg = fmt.Sprintf("在线 (%d ms)，已同步 %d 个协议节点至主订阅", rtt, len(uris))
	}
	return NodeActionResult{ID: node.ID, Name: node.Name, Success: true, LatencyMs: rtt, SingctlVersion: verStr, SyncedNodes: len(uris), Protocols: protos, Message: msg}
}
func extractAutoURIsFromSubStoreB64(b64 string) ([]string, []string) {
	if b64 == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, nil
	}
	var doc struct {
		Subs []struct{ Name, Content string } `json:"subs"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil, nil
	}
	var uris []string
	protoSet := make(map[string]bool)
	for _, sub := range doc.Subs {
		if sub.Name != "auto_generated_hy2" && sub.Name != "auto_generated_vless" {
			continue
		}
		for line := range strings.SplitSeq(sub.Content, "\n") {
			if u := strings.TrimSpace(line); u != "" {
				uris = append(uris, u)
				lower := strings.ToLower(u)
				if strings.HasPrefix(lower, "hysteria2://") || strings.HasPrefix(lower, "hy2://") {
					protoSet["Hysteria2"] = true
				} else if strings.HasPrefix(lower, "vless://") {
					protoSet["VLESS-Reality"] = true
				}
			}
		}
	}
	var protos []string
	for _, name := range []string{"Hysteria2", "VLESS-Reality"} {
		if protoSet[name] {
			protos = append(protos, name)
		}
	}
	return uris, protos
}
func (m *Manager) RunAcross(ctx context.Context, action string, targetIDs []string) ([]NodeActionResult, error) {
	if action == "fw-sync" {
		rep, err := m.SyncFirewallFleet(ctx, targetIDs)
		if err != nil {
			return nil, err
		}
		return rep.Results, nil
	}
	nodes, err := m.Store.List()
	if err != nil {
		return nil, err
	}
	selected := selectFleetNodes(nodes, targetIDs, false)
	if len(selected) == 0 {
		return []NodeActionResult{}, nil
	}
	handlers := map[string]func(context.Context, Node) NodeActionResult{
		"sync":   m.syncNodeObj,
		"probe":  m.probeNodeActionObj,
		"doctor": m.doctorNodeObj,
		"reset":  m.resetNodeObj,
		"update": m.updateNodeObj,
	}
	return runBoundedFleetFanout(selected, 6, func(node Node) NodeActionResult {
		if fn := handlers[action]; fn != nil {
			return fn(ctx, node)
		}
		return NodeActionResult{ID: node.ID, Name: node.Name, Message: "未知舰队指令: " + action}
	}), nil
}
func (m *Manager) runner() RunnerFunc {
	if m.Runner != nil {
		return m.Runner
	}
	return DefaultSSHRunner
}
func (m *Manager) doctorNodeObj(ctx context.Context, node Node) NodeActionResult {
	callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, rtt, err := m.runner()(callCtx, node, "printf 'SINGCTL_VER=%s\\n' \"$(singctl version 2>&1 | tr '\\n' ' ' || true)\"; singctl sr doctor 2>&1")
	var verStr string
	var filtered []string
	for line := range strings.SplitSeq(out, "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "SINGCTL_VER="); ok {
			verStr = parseSingctlVersionRaw(after)
			continue
		}
		filtered = append(filtered, line)
	}
	clean := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(strings.Join(filtered, "\n"), ""))
	if err != nil {
		_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) { n.Online, n.LastError = false, err.Error() })
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: err.Error(), Output: clean}
	}
	score := 0
	if match := doctorScoreRe.FindStringSubmatch(clean); len(match) > 1 {
		score, _ = strconv.Atoi(match[1])
	}
	summary := fmt.Sprintf("健康指数 %d / 100", score)
	_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) {
		n.Online, n.LastError, n.LatencyMs = true, "", rtt
		n.SingctlVersion = cmp.Or(verStr, n.SingctlVersion)
		if score > 0 {
			n.DoctorScore, n.DoctorSummary = score, summary
		}
	})
	return NodeActionResult{ID: node.ID, Name: node.Name, Success: true, LatencyMs: rtt, DoctorScore: score, Message: fmt.Sprintf("%s (RTT %d ms)", summary, rtt), Output: clean}
}
func (m *Manager) runCommandAndSync(ctx context.Context, node Node, timeout time.Duration, script, errPrefix string, formatSuccess func(NodeActionResult) string) NodeActionResult {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	_, rtt, err := m.runner()(callCtx, node, script)
	cancel()
	if err != nil {
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: errPrefix + err.Error()}
	}
	syncRes := m.syncNodeObj(ctx, node)
	if syncRes.Success {
		syncRes.Message = formatSuccess(syncRes)
	}
	return syncRes
}
func (m *Manager) resetNodeObj(ctx context.Context, node Node) NodeActionResult {
	return m.runCommandAndSync(ctx, node, 60*time.Second, "set -e\nsingctl sr reset sb >/dev/null 2>&1\nsingctl sr sync >/dev/null 2>&1\n", "远端重置节点凭证失败: ",
		func(r NodeActionResult) string {
			return fmt.Sprintf("凭证已轮换并自动回传 %d 个新节点至主订阅", r.SyncedNodes)
		})
}
func (m *Manager) updateNodeObj(ctx context.Context, node Node) NodeActionResult {
	const script = "set -e\nsingctl update self >/dev/null 2>&1\nsingctl fw reconcile --if-managed --persist-caller-ip >/dev/null 2>&1\nsingctl fw sync-f2b >/dev/null 2>&1\nsystemctl list-unit-files singctl-sub.service >/dev/null 2>&1 && systemctl restart singctl-sub >/dev/null 2>&1 || true\nsingctl sr ui restart >/dev/null 2>&1 || true\n"
	return m.runCommandAndSync(ctx, node, 90*time.Second, script, "远端升级失败: ",
		func(r NodeActionResult) string {
			return fmt.Sprintf("已升级至 %s 并同步状态", cmp.Or(r.SingctlVersion, "最新版"))
		})
}
func (m *Manager) RemoveNodeWithOptions(ctx context.Context, id string, keepDNS bool) (dnsDeleted bool, err error) {
	existing, hasNode, _ := m.Store.Get(id)
	if err := m.Store.Delete(id); err != nil {
		return false, err
	}
	if m.SubStore != nil {
		_ = m.SubStore.DeleteSource(SubHubSourceName(id))
	}
	if !keepDNS && hasNode && existing.DNSAutoManaged && existing.Domain != "" && existing.Host != "" && m.CFClient != nil {
		if cfKey := cmp.Or(strings.TrimSpace(m.loadMasterConfig().Server.CFDNSKey), strings.TrimSpace(os.Getenv("CF_DNS_API_TOKEN"))); cfKey != "" {
			dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			dnsDeleted, _ = m.CFClient.DeleteNodeDNSIfMatching(dCtx, cfKey, existing.Domain, existing.Host)
			cancel()
		}
	}
	return dnsDeleted, nil
}
func extractFirstURIHost(uris []string) string {
	for _, raw := range uris {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
			if h := u.Hostname(); h != "" && net.ParseIP(h) == nil {
				return strings.ToLower(h)
			}
		}
	}
	return ""
}
func extractProtocolURIPort(uris []string, schemePrefixes ...string) int {
	for _, raw := range uris {
		trimmed := strings.TrimSpace(raw)
		lower := strings.ToLower(trimmed)
		matched := len(schemePrefixes) == 0
		for _, prefix := range schemePrefixes {
			if strings.HasPrefix(lower, strings.ToLower(prefix)) {
				matched = true
				break
			}
		}
		if matched {
			if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
				if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return 0
}
func truncateLine(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " | ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
func normalizeFleetTargetHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, after, ok := strings.Cut(s, "@"); ok {
		s = after
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), ".")))
}
