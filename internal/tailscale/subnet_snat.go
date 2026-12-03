// 文件职责：提供 OpenWrt 旁路由 Tailscale 子网回程 SNAT 隔离 nftables 表（table inet singctl_ts_snat）的安全渲染、校验、原子同步与幂等清理。
package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

const SubnetSNATTableName = "singctl_ts_snat"

type SubnetSNATOptions struct {
	Enabled    bool
	SubnetsCSV string
	IsOpenWrt  bool
	Runner     CmdRunner
}

func parseAndCoalesceSNATSubnets(rawCSV string) (v4 []string, v6 []string, err error) {
	var p4, p6 []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for part := range strings.SplitSeq(rawCSV, ",") {
		p := strings.TrimSpace(part)
		if p == "" || p == "0.0.0.0/0" || p == "::/0" {
			continue
		}
		pfx, parseErr := netip.ParsePrefix(p)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("invalid subnet CIDR %q: %w", p, parseErr)
		}
		addr, bits := pfx.Addr(), pfx.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return nil, nil, fmt.Errorf("invalid IPv4-mapped IPv6 subnet CIDR %q", p)
			}
			addr, bits = addr.Unmap(), bits-96
		}
		pfx = netip.PrefixFrom(addr, bits).Masked()
		if !pfx.IsValid() {
			return nil, nil, fmt.Errorf("invalid subnet CIDR %q", p)
		}
		if pfx.Bits() == 0 {
			continue
		}
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		if addr.Is4() {
			p4 = append(p4, pfx)
		} else {
			p6 = append(p6, pfx)
		}
	}
	return coalescePrefixStrings(p4), coalescePrefixStrings(p6), nil
}

func coalescePrefixStrings(pfxs []netip.Prefix) []string {
	if len(pfxs) == 0 {
		return nil
	}
	out := make([]string, 0, len(pfxs))
	for i, p := range pfxs {
		covered := slices.ContainsFunc(pfxs, func(other netip.Prefix) bool {
			return other != p && other.Bits() < p.Bits() && other.Contains(p.Addr())
		})
		if !covered {
			out = append(out, pfxs[i].String())
		}
	}
	return out
}

func renderSubnetSNATScript(v4CIDRs, v6CIDRs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\nflush table inet %s\ntable inet %s {\n", SubnetSNATTableName, SubnetSNATTableName, SubnetSNATTableName)
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority -5; policy accept;\n")
	if len(v4CIDRs) > 0 {
		fmt.Fprintf(&b, "        iifname \"tailscale*\" ip daddr { %s } accept\n", strings.Join(v4CIDRs, ", "))
	}
	if len(v6CIDRs) > 0 {
		fmt.Fprintf(&b, "        iifname \"tailscale*\" ip6 daddr { %s } accept\n", strings.Join(v6CIDRs, ", "))
	}
	b.WriteString("        oifname \"tailscale*\" ct state established,related accept\n")
	b.WriteString("    }\n")
	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	if len(v4CIDRs) > 0 {
		fmt.Fprintf(&b, "        iifname \"tailscale*\" oifname != \"tailscale*\" ip daddr { %s } masquerade\n", strings.Join(v4CIDRs, ", "))
	}
	if len(v6CIDRs) > 0 {
		fmt.Fprintf(&b, "        iifname \"tailscale*\" oifname != \"tailscale*\" ip6 daddr { %s } masquerade\n", strings.Join(v6CIDRs, ", "))
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func deleteSubnetSNATTable(ctx context.Context, runner CmdRunner) error {
	if runner == nil && !hasBinary(nil, "nft") {
		return nil
	}
	out, err := runCmd(runner, ctx, "", "nft", "delete", "table", "inet", SubnetSNATTableName)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || isMissingErr(err, out, "no such file or directory", "enoent", "does not exist") {
			return nil
		}
		return fmt.Errorf("清理 Tailscale 子网 SNAT 表失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func SyncSubnetSNAT(ctx context.Context, opts SubnetSNATOptions) error {
	if !opts.IsOpenWrt {
		return nil
	}
	if !opts.Enabled {
		return deleteSubnetSNATTable(ctx, opts.Runner)
	}
	v4CIDRs, v6CIDRs, err := parseAndCoalesceSNATSubnets(opts.SubnetsCSV)
	if err != nil {
		return err
	}
	if len(v4CIDRs) == 0 && len(v6CIDRs) == 0 {
		return deleteSubnetSNATTable(ctx, opts.Runner)
	}
	if opts.Runner == nil && !hasBinary(nil, "nft") {
		return fmt.Errorf("未检测到 nft 命令，无法应用 Tailscale 子网 SNAT 表: %w", ErrNFTUnavailable)
	}
	script := renderSubnetSNATScript(v4CIDRs, v6CIDRs)
	if out, runErr := runCmd(opts.Runner, ctx, script, "nft", "-f", "-"); runErr != nil {
		return fmt.Errorf("应用 Tailscale 子网 SNAT nftables 表失败: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}
