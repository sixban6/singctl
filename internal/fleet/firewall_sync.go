// 文件职责：实现全舰队安全防火墙与 fail2ban 金丝雀优先滚动同步（30s 自动回滚保险丝 + 熔断保护）。
package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"singctl/internal/firewall"
)

type FleetFirewallSyncReport struct {
	CircuitBreakerHit  bool               `json:"circuitBreakerHit"`
	CircuitBreakerNote string             `json:"circuitBreakerNote,omitempty"`
	Results            []NodeActionResult `json:"results"`
}

func validatePeerIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return "", false
	}
	return addr.String(), true
}

// PeerIPs 收集所有启用舰队节点的严格校验公网/单播 IP（可排除指定 nodeID），去重排序后返回。
func (m *Manager) PeerIPs(excludeID string) []string {
	if m == nil || m.Store == nil {
		return nil
	}
	nodes, err := m.Store.List()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(nodes))
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if !n.Enabled || (excludeID != "" && n.ID == excludeID) {
			continue
		}
		norm, ok := validatePeerIP(n.Host)
		if !ok {
			continue
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out
}

func formatPeerIPFlags(peerIPs []string) string {
	var parts []string
	seen := make(map[string]struct{}, len(peerIPs))
	for _, raw := range peerIPs {
		norm, ok := validatePeerIP(raw)
		if !ok {
			continue
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			parts = append(parts, "--peer-ip "+norm)
		}
	}
	return strings.Join(parts, " ")
}

func appendPeerFlags(cmd, peerFlags string) string {
	if peerFlags == "" {
		return cmd
	}
	return cmd + " " + peerFlags
}

func buildRemoteFirewallSyncScript(peerIPs []string) string {
	pf := formatPeerIPFlags(peerIPs)
	return fmt.Sprintf(`set -e
MASTER_IP=$(printf '%%s' "${SSH_CLIENT:-}" | awk '{print $1}')
BAK_DIR=$(mktemp -d /tmp/singctl-fw-bak.XXXXXX)
chmod 700 "$BAK_DIR"
[ -f /etc/singctl/sec_block.nft ] && cp -a /etc/singctl/sec_block.nft "$BAK_DIR/sec_block.nft" || true
[ -f /etc/sing-box/sec_block.nft ] && cp -a /etc/sing-box/sec_block.nft "$BAK_DIR/legacy.nft" || true
OK_MARK="/tmp/singctl-fw-ok.$$"
rm -f "$OK_MARK"
nohup sh -c "sleep 30; if [ ! -f '$OK_MARK' ]; then if [ -f '$BAK_DIR/sec_block.nft' ]; then cp -a '$BAK_DIR/sec_block.nft' /etc/singctl/sec_block.nft && nft -f /etc/singctl/sec_block.nft 2>/dev/null || true; elif [ -f '$BAK_DIR/legacy.nft' ]; then cp -a '$BAK_DIR/legacy.nft' /etc/sing-box/sec_block.nft && nft -f /etc/sing-box/sec_block.nft 2>/dev/null || true; else nft delete table inet security 2>/dev/null || true; fi; fi; rm -rf '$BAK_DIR' '$OK_MARK'" </dev/null >/dev/null 2>&1 &
if [ -n "$MASTER_IP" ]; then
  %s >/dev/null 2>&1
else
  %s >/dev/null 2>&1
fi
%s >/dev/null 2>&1 || true
printf 'SINGCTL_FW_OK_MARK=%%s\nSINGCTL_FW_BAK=%%s\n' "$OK_MARK" "$BAK_DIR"
`,
		appendPeerFlags(`singctl fw reconcile --persist-caller-ip --whitelist-add "$MASTER_IP"`, pf),
		appendPeerFlags(`singctl fw reconcile --persist-caller-ip`, pf),
		appendPeerFlags(`singctl fw sync-f2b`, pf),
	)
}

func (m *Manager) syncFirewallNode(ctx context.Context, node Node) NodeActionResult {
	applyCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	out, rtt, err := m.runner()(applyCtx, node, buildRemoteFirewallSyncScript(m.PeerIPs(node.ID)))
	cancel()
	if err != nil {
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: "防火墙同步脚本执行失败: " + err.Error()}
	}
	var okMark, bakDir string
	for line := range strings.SplitSeq(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			switch k {
			case "SINGCTL_FW_OK_MARK":
				okMark = strings.TrimSpace(v)
			case "SINGCTL_FW_BAK":
				bakDir = strings.TrimSpace(v)
			}
		}
	}

	// 以全新 SSH 会话探测远端可达性及 Template v2 内核生效态（防 ct state established,related 假阳性锁死）。
	verifyCtx, vCancel := context.WithTimeout(ctx, 20*time.Second)
	statusOut, vRtt, vErr := m.RunFresh(verifyCtx, node, "singctl fw status --json")
	vCancel()
	if vErr != nil {
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: "防火墙重载后新建 SSH 校验失败 (已触发自动回滚): " + vErr.Error()}
	}
	var st firewall.QuickStatus
	if json.Unmarshal([]byte(strings.TrimSpace(statusOut)), &st) != nil {
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: vRtt, Message: "解析远端防火墙状态 JSON 失败"}
	}
	if !st.KernelActive || st.UnitFailed || st.TemplateDrifted || (st.Backend == firewall.BackendNFTables && st.TemplateVersion < firewall.CurrentTemplateVersion) {
		return NodeActionResult{
			ID: node.ID, Name: node.Name, LatencyMs: vRtt,
			Message: fmt.Sprintf("远端防火墙校验未达标 (kernel=%v, unitFailed=%v, ver=%d, drift=%v)", st.KernelActive, st.UnitFailed, st.TemplateVersion, st.TemplateDrifted),
		}
	}
	if okMark != "" || bakDir != "" {
		disarmCtx, dCancel := context.WithTimeout(ctx, 10*time.Second)
		_, _, _ = m.runner()(disarmCtx, node, fmt.Sprintf("touch %q 2>/dev/null || true; rm -rf %q 2>/dev/null || true\n", okMark, bakDir))
		dCancel()
	}
	_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) {
		n.FirewallStatus = "healthy"
		n.FirewallTemplateVersion = max(st.TemplateVersion, firewall.CurrentTemplateVersion)
		n.FirewallDrifted = false
	})
	return NodeActionResult{
		ID: node.ID, Name: node.Name, Success: true, LatencyMs: vRtt,
		Message: fmt.Sprintf("防火墙 v%d 与 fail2ban 已同步并通过新建 SSH 校验 (RTT %d ms)", max(st.TemplateVersion, firewall.CurrentTemplateVersion), vRtt),
	}
}

// SyncFirewallFleet 采用 1 号金丝雀节点优先 + 新建 SSH 校验 + 熔断保护滚动同步全舰队防火墙规则。
func (m *Manager) SyncFirewallFleet(ctx context.Context, targetIDs []string) (FleetFirewallSyncReport, error) {
	nodes, err := m.Store.List()
	if err != nil {
		return FleetFirewallSyncReport{}, err
	}
	selected := selectFleetNodes(nodes, targetIDs, false)
	if len(selected) == 0 {
		return FleetFirewallSyncReport{Results: []NodeActionResult{}}, nil
	}
	canary := selected[0]
	canaryRes := m.syncFirewallNode(ctx, canary)
	if !canaryRes.Success {
		return FleetFirewallSyncReport{
			CircuitBreakerHit:  true,
			CircuitBreakerNote: fmt.Sprintf("金丝雀节点 [%s (%s)] 防火墙同步校验失败，已触发熔断并保留其余 %d 台节点不变: %s", canary.Name, canary.ID, len(selected)-1, canaryRes.Message),
			Results:            []NodeActionResult{canaryRes},
		}, nil
	}
	rest := runBoundedFleetFanout(selected[1:], 6, func(node Node) NodeActionResult {
		return m.syncFirewallNode(ctx, node)
	})
	return FleetFirewallSyncReport{Results: append([]NodeActionResult{canaryRes}, rest...)}, nil
}
