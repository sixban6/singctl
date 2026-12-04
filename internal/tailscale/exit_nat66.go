// 文件职责：提供 OpenWrt Tailscale 出口节点 IPv6 NAT66 伪装（fw4 nftables / fw3 ip6tables + /etc/firewall.user）的安全渲染、幂等同步与自动清理。
package tailscale

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"singctl/internal/config"
)

const (
	ExitNodeNAT66TableName   = "singctl_ts_exit6"
	IPTablesChainTSExit6     = "SINGCTL_TS_EXIT6"
	tsExit6FirewallUserBegin = "# BEGIN SINGCTL_TS_EXIT6"
	tsExit6FirewallUserEnd   = "# END SINGCTL_TS_EXIT6"
	tailscaleULA6CIDR        = "fd7a:115c:a1e0::/48"
)

type ExitNodeNAT66Options struct {
	Enabled          bool
	IsOpenWrt        bool
	FirewallUserPath string
	Runner           CmdRunner
	LookPath         func(file string) (string, error)
}

// IsExitNodeRole 判断 Tailscale 组网角色是否启用了出口节点（exit 或 gateway）。
func IsExitNodeRole(roleMode string) bool {
	switch strings.ToLower(strings.TrimSpace(roleMode)) {
	case "exit", "gateway":
		return true
	default:
		return false
	}
}

// ResolveStartExitNodeNAT66 根据启动选项、运行态与配置决定 OpenWrt 启动后是否应启用出口节点 IPv6 NAT66 伪装。
func ResolveStartExitNodeNAT66(cfg *config.TailscaleConfig, opts StartOptions, alreadyRunning, liveExitNode bool) bool {
	if opts.AdvertiseExitNode {
		return true
	}
	if alreadyRunning && !opts.Reconfigure {
		return liveExitNode || (cfg != nil && IsExitNodeRole(cfg.P2PAssist.RoleMode))
	}
	return false
}

func renderExitNodeNAT66NFTScript() string {
	return fmt.Sprintf(`add table ip6 %s
flush table ip6 %s
table ip6 %s {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip6 saddr %s oifname != "tailscale*" masquerade
    }
}
`, ExitNodeNAT66TableName, ExitNodeNAT66TableName, ExitNodeNAT66TableName, tailscaleULA6CIDR)
}

// RenderExitNodeNAT66FirewallUserBlock 渲染 OpenWrt fw3 `/etc/firewall.user` 幂等持久化块（若内核不支持 ip6table_nat 则静默跳过）。
func RenderExitNodeNAT66FirewallUserBlock() string {
	return fmt.Sprintf(`%s
# Managed by SingCtl Tailscale Exit Node IPv6 NAT66 — DO NOT EDIT MANUALLY
if command -v ip6tables >/dev/null 2>&1 && ip6tables -w 5 -t nat -L POSTROUTING -n >/dev/null 2>&1; then
    ip6tables -w 5 -t nat -N %s 2>/dev/null || true
    ip6tables -w 5 -t nat -F %s
    ip6tables -w 5 -t nat -A %s -s %s ! -o tailscale+ -j MASQUERADE
    ip6tables -w 5 -t nat -C POSTROUTING -j %s 2>/dev/null || ip6tables -w 5 -t nat -I POSTROUTING 1 -j %s
fi
%s
`, tsExit6FirewallUserBegin, IPTablesChainTSExit6, IPTablesChainTSExit6, IPTablesChainTSExit6, tailscaleULA6CIDR, IPTablesChainTSExit6, IPTablesChainTSExit6, tsExit6FirewallUserEnd)
}

func resolveExit6FirewallUserPath(opts ExitNodeNAT66Options) string {
	if p := strings.TrimSpace(opts.FirewallUserPath); p != "" {
		return p
	}
	if opts.Runner != nil {
		return ""
	}
	for _, probe := range []string{"/etc/openwrt_release", DefaultFirewallUserPath} {
		if _, err := os.Stat(probe); err == nil {
			return DefaultFirewallUserPath
		}
	}
	return ""
}

func detectExitNodeNAT66Backend(opts ExitNodeNAT66Options) (useNFT, useIP6Tables bool) {
	if opts.LookPath != nil {
		if hasBinary(opts.LookPath, "nft") {
			return true, false
		}
		if hasBinary(opts.LookPath, "ip6tables") {
			return false, true
		}
		return false, false
	}
	if opts.Runner != nil {
		return true, false
	}
	if hasBinary(nil, "nft") {
		return true, false
	}
	if hasBinary(nil, "ip6tables") {
		return false, true
	}
	return false, false
}

func deleteExitNodeNAT66NFTTable(ctx context.Context, runner CmdRunner) error {
	out, err := runCmd(runner, ctx, "", "nft", "delete", "table", "ip6", ExitNodeNAT66TableName)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || isMissingErr(err, out, "no such file or directory", "enoent", "does not exist") {
			return nil
		}
		return fmt.Errorf("清理 Tailscale 出口节点 IPv6 NAT66 nftables 表失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isIP6TableNATUnavailable(err error, out []byte) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	return isMissingErr(err, out,
		"table does not exist",
		"can't initialize ip6tables table",
		"protocol not supported",
		"operation not supported",
		"no such file or directory",
		"insmod",
		"not found",
	)
}

func isIP6MasqueradeUnavailable(err error, out []byte) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	return isMissingErr(err, out,
		"no chain/target/match",
		"couldn't load target",
		"not supported",
		"no such file",
		"unknown target",
	)
}

func hasExactExit6ChainRules(raw string) bool {
	wantRule := fmt.Sprintf("-A %s -s %s ! -o tailscale+ -j MASQUERADE", IPTablesChainTSExit6, tailscaleULA6CIDR)
	var rules []string
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "-N "+IPTablesChainTSExit6 {
			continue
		}
		rules = append(rules, trimmed)
	}
	return len(rules) == 1 && rules[0] == wantRule
}

func detachIP6NatPostroutingJumps(ctx context.Context, runner CmdRunner, postRaw string) {
	for line := range strings.SplitSeq(postRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "-A POSTROUTING ") && strings.HasSuffix(trimmed, "-j "+IPTablesChainTSExit6) {
			if fields := splitIPTablesSpecFields(strings.TrimPrefix(trimmed, "-A POSTROUTING ")); len(fields) > 0 {
				_, _ = runCmd(runner, ctx, "", "ip6tables", append([]string{"-t", "nat", "-D", "POSTROUTING"}, fields...)...)
			}
		}
	}
}

func syncExitNodeNAT66IP6Tables(ctx context.Context, opts ExitNodeNAT66Options) error {
	fwPath := resolveExit6FirewallUserPath(opts)
	if out, err := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-L", "POSTROUTING", "-n"); err != nil {
		if isIP6TableNATUnavailable(err, out) {
			if !opts.Enabled {
				return syncManagedFirewallUserBlock(fwPath, tsExit6FirewallUserBegin, tsExit6FirewallUserEnd, "")
			}
			return nil
		}
		return fmt.Errorf("探测 ip6tables nat 表失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if !opts.Enabled {
		if postRaw, pErr := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-S", "POSTROUTING"); pErr == nil {
			detachIP6NatPostroutingJumps(ctx, opts.Runner, string(postRaw))
		}
		_, _ = runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-F", IPTablesChainTSExit6)
		_, _ = runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-X", IPTablesChainTSExit6)
		return syncManagedFirewallUserBlock(fwPath, tsExit6FirewallUserBegin, tsExit6FirewallUserEnd, "")
	}

	chainRaw, chainErr := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-S", IPTablesChainTSExit6)
	if chainErr != nil || !hasExactExit6ChainRules(string(chainRaw)) {
		outN, errN := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-N", IPTablesChainTSExit6)
		if outF, errF := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-F", IPTablesChainTSExit6); errF != nil {
			if errN != nil && !strings.Contains(strings.ToLower(string(outN)), "already exists") {
				return fmt.Errorf("ip6tables -t nat -N %s 失败: %w (%s)", IPTablesChainTSExit6, errN, strings.TrimSpace(string(outN)))
			}
			return fmt.Errorf("ip6tables -t nat -F %s 失败: %w (%s)", IPTablesChainTSExit6, errF, strings.TrimSpace(string(outF)))
		}
		if outA, errA := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-A", IPTablesChainTSExit6, "-s", tailscaleULA6CIDR, "!", "-o", "tailscale+", "-j", "MASQUERADE"); errA != nil {
			_, _ = runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-F", IPTablesChainTSExit6)
			_, _ = runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-X", IPTablesChainTSExit6)
			if isIP6MasqueradeUnavailable(errA, outA) {
				return nil
			}
			return fmt.Errorf("ip6tables -t nat -A %s 失败: %w (%s)", IPTablesChainTSExit6, errA, strings.TrimSpace(string(outA)))
		}
	}

	postRaw, postErr := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-S", "POSTROUTING")
	if postErr == nil {
		exactCount, totalJumps := 0, 0
		exactLine := "-A POSTROUTING -j " + IPTablesChainTSExit6
		for line := range strings.SplitSeq(string(postRaw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "-A POSTROUTING ") && strings.HasSuffix(trimmed, "-j "+IPTablesChainTSExit6) {
				totalJumps++
				if trimmed == exactLine {
					exactCount++
				}
			}
		}
		if exactCount != 1 || totalJumps != 1 {
			if totalJumps > 0 {
				detachIP6NatPostroutingJumps(ctx, opts.Runner, string(postRaw))
			}
			if outI, errI := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", IPTablesChainTSExit6); errI != nil {
				return fmt.Errorf("ip6tables -t nat -I POSTROUTING 失败: %w (%s)", errI, strings.TrimSpace(string(outI)))
			}
		}
	} else {
		if _, errC := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-C", "POSTROUTING", "-j", IPTablesChainTSExit6); errC != nil {
			if outI, errI := runCmd(opts.Runner, ctx, "", "ip6tables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", IPTablesChainTSExit6); errI != nil {
				return fmt.Errorf("ip6tables -t nat -I POSTROUTING 失败: %w (%s)", errI, strings.TrimSpace(string(outI)))
			}
		}
	}

	return syncManagedFirewallUserBlock(fwPath, tsExit6FirewallUserBegin, tsExit6FirewallUserEnd, RenderExitNodeNAT66FirewallUserBlock())
}

// SyncExitNodeNAT66 在 OpenWrt（--netfilter-mode=off）上按 fw4(nft) 或 fw3(ip6tables) 幂等同步或清理 Tailscale 出口节点 IPv6 NAT66 伪装规则。
func SyncExitNodeNAT66(ctx context.Context, opts ExitNodeNAT66Options) error {
	if !opts.IsOpenWrt {
		return nil
	}
	useNFT, useIP6Tables := detectExitNodeNAT66Backend(opts)
	if useNFT {
		if !opts.Enabled {
			if err := deleteExitNodeNAT66NFTTable(ctx, opts.Runner); err != nil {
				return err
			}
			return syncManagedFirewallUserBlock(resolveExit6FirewallUserPath(opts), tsExit6FirewallUserBegin, tsExit6FirewallUserEnd, "")
		}
		if out, err := runCmd(opts.Runner, ctx, renderExitNodeNAT66NFTScript(), "nft", "-f", "-"); err != nil {
			return fmt.Errorf("应用 Tailscale 出口节点 IPv6 NAT66 nftables 表失败: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if useIP6Tables {
		return syncExitNodeNAT66IP6Tables(ctx, opts)
	}
	if !opts.Enabled {
		return syncManagedFirewallUserBlock(resolveExit6FirewallUserPath(opts), tsExit6FirewallUserBegin, tsExit6FirewallUserEnd, "")
	}
	return nil
}
