// 文件职责：在 OpenWrt 启动或守护进程初始化时零断网幂等升级既有 SingCtl 托管 VLAN 隔离规则（singctl_block_up_* / singctl_side_iso_*）至 fw3/fw4 兼容的全私网与 Tailscale 列表格式。
package vlan

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"singctl/internal/platform/servicemgr"
)

// IsolationReconcileDeps 显式注入既有 VLAN 隔离规则对账所需的宿主平台与 UCI 依赖。
type IsolationReconcileDeps struct {
	IsOpenWrt      func() bool
	RunUCI         func(ctx context.Context, args ...string) (string, error)
	BatchUCI       func(ctx context.Context, cmds []string) error
	ReloadFirewall func(ctx context.Context) error
}

func defaultIsolationIsOpenWrt() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, fwErr := os.Stat("/etc/config/firewall")
	_, uciErr := exec.LookPath("uci")
	return fwErr == nil && uciErr == nil
}

func hasExactIsolatedIPv4List(sec *UCISection) bool {
	if sec == nil {
		return false
	}
	list := sec.Lists["dest_ip"]
	if len(list) != len(isolatedPrivateIPv4CIDRs) {
		return false
	}
	for _, want := range isolatedPrivateIPv4CIDRs {
		if !slices.Contains(list, want) {
			return false
		}
	}
	return true
}

func hasValidUpstreamIPv6Rule(fwUCI *UCIConfig, segID string) bool {
	sec := fwUCI.ByName("singctl_block_up6_" + segID)
	if sec == nil || sec.Type != "rule" {
		return false
	}
	return sec.Opt("family") == "ipv6" &&
		strings.EqualFold(sec.Opt("dest_ip"), isolatedPrivateIPv6CIDR) &&
		strings.EqualFold(sec.Opt("target"), "REJECT")
}

// ReconcileManagedIsolationRules 检查并幂等升级既有 SingCtl 托管的 VLAN 隔离规则，仅在确有变更时重载 firewall。
func ReconcileManagedIsolationRules(ctx context.Context, deps IsolationReconcileDeps) ([]string, error) {
	ctx = cmp.Or(ctx, context.Background())
	isOW := defaultIsolationIsOpenWrt
	if deps.IsOpenWrt != nil {
		isOW = deps.IsOpenWrt
	}
	if !isOW() {
		return nil, nil
	}
	svc := NewService(Env{RunUCI: deps.RunUCI, BatchUCI: deps.BatchUCI})
	rawFW, err := svc.runUCI(ctx, "show", "firewall")
	if err != nil {
		return nil, fmt.Errorf("read firewall UCI for isolation reconcile: %w", err)
	}
	fwUCI := parseUCIShow("firewall", rawFW)
	var cmds, upgraded []string
	recordUpgraded := func(segID string) {
		if !slices.Contains(upgraded, segID) {
			upgraded = append(upgraded, segID)
		}
	}
	for _, sec := range fwUCI.ByType("rule") {
		switch {
		case strings.HasPrefix(sec.Name, "singctl_block_up_"):
			segID := strings.TrimPrefix(sec.Name, "singctl_block_up_")
			if !validSegmentIDRe.MatchString(segID) {
				continue
			}
			if sec.Opt("family") == "ipv4" && hasExactIsolatedIPv4List(sec) && hasValidUpstreamIPv6Rule(fwUCI, segID) {
				continue
			}
			zoneName := cmp.Or(sec.Opt("src"), firewallZoneForSegment(fwUCI, segID))
			cmds = append(cmds, buildUpstreamIsolationCommands(fwUCI, zoneName, segID, true)...)
			recordUpgraded(segID)
		case strings.HasPrefix(sec.Name, "singctl_side_iso_"):
			segID := strings.TrimPrefix(sec.Name, "singctl_side_iso_")
			if !validSegmentIDRe.MatchString(segID) {
				continue
			}
			if sec.Opt("family") == "ipv4" && hasExactIsolatedIPv4List(sec) {
				continue
			}
			zoneName := cmp.Or(sec.Opt("src"), firewallZoneForSegment(fwUCI, segID))
			if fwUCI.ByName("singctl_side_fwd_"+segID) != nil {
				cmds = append(cmds, buildSideRouterFirewallCommands(fwUCI, zoneName, segID, true)...)
			} else {
				cmds = append(cmds, "delete firewall."+sec.Name)
				cmds = append(cmds, uciSetCmds("firewall", sec.Name, "rule",
					"name", "SingCtl-Side-Isolate-LAN-"+segID, "src", zoneName, "dest", "lan",
					"family", "ipv4", "proto", "all", "target", "REJECT")...)
				cmds = append(cmds, uciAddListCmds("firewall", sec.Name, "dest_ip", isolatedPrivateIPv4CIDRs)...)
			}
			recordUpgraded(segID)
		}
	}
	if len(cmds) == 0 {
		return nil, nil
	}
	if err := svc.batchUCI(ctx, cmds); err != nil {
		return nil, fmt.Errorf("upgrade managed VLAN isolation UCI rules: %w", err)
	}
	if deps.ReloadFirewall != nil {
		if err := deps.ReloadFirewall(ctx); err != nil {
			return upgraded, fmt.Errorf("reload firewall after VLAN isolation upgrade: %w", err)
		}
	} else if mgr := servicemgr.Detect(nil); mgr != nil && mgr.Kind() == servicemgr.InitProcd {
		if err := mgr.Reload(ctx, "firewall"); err != nil {
			return upgraded, fmt.Errorf("reload firewall after VLAN isolation upgrade: %w", err)
		}
	}
	return upgraded, nil
}
