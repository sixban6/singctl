// 文件职责：提供连接管理 TTL 封禁解析、防自锁上下文校验与持久化封禁辅助接口。
package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"

	"singctl/internal/config"
)

type AntiLockoutContext struct {
	AdminIP   string
	MasterIPs []string
	FleetIPs  []string
	Config    *config.Config
}

func ParseBanTTL(raw string) (seconds int, permanent bool, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1h":
		return 3600, false, nil
	case "24h":
		return 86400, false, nil
	case "7d":
		return 7 * 86400, false, nil
	case "30d":
		return 30 * 86400, false, nil
	case "permanent", "forever":
		return 0, true, nil
	default:
		return 0, false, fmt.Errorf("不支持的封禁时长 %q（允许 1h / 24h / 7d / 30d / permanent）", raw)
	}
}

func AntiLockoutCheck(rawTarget string, permanent bool, ctx AntiLockoutContext) error {
	scope := ternaryStr(permanent, "forever", "dynamic")
	norm, isV6, err := ValidateBanTarget(rawTarget, scope, ctx.AdminIP, ctx.Config)
	if err != nil {
		return err
	}
	_ = isV6
	prefix, err := parseNormalizedPrefix(norm)
	if err != nil {
		return err
	}
	for _, m := range ctx.MasterIPs {
		if addr, aErr := netip.ParseAddr(strings.TrimSpace(m)); aErr == nil && prefix.Contains(addr.Unmap()) {
			return fmt.Errorf("安全拦截: 目标命中主控端或活跃 SSH 管理源 IP (%s)", addr.Unmap())
		}
	}
	for _, f := range ctx.FleetIPs {
		if addr, aErr := netip.ParseAddr(strings.TrimSpace(f)); aErr == nil && prefix.Contains(addr.Unmap()) {
			return fmt.Errorf("安全拦截: 目标命中舰队节点 IP (%s)", addr.Unmap())
		}
	}
	if ctx.Config != nil {
		for _, w := range ctx.Config.Firewall.Whitelist {
			if wp, wErr := parseNormalizedPrefix(strings.TrimSpace(w)); wErr == nil && prefix.Overlaps(wp) {
				return fmt.Errorf("安全拦截: 目标已存在于防火墙白名单 (%s)，请先移出白名单再封禁", w)
			}
		}
	}
	return nil
}

type BanTTLResult struct {
	Target          string
	IsIPv6          bool
	Permanent       bool
	DurationSeconds int
	FallbackApplied bool
	Warning         string
}

func AddBanWithTTL(ctx context.Context, rawTarget, ttl, callerIP string, cfg *config.Config) (BanTTLResult, error) {
	sec, perm, err := ParseBanTTL(ttl)
	if err != nil {
		return BanTTLResult{}, err
	}
	norm, isV6, err := ValidateBanTarget(rawTarget, ternaryStr(perm, "forever", "dynamic"), callerIP, cfg)
	if err != nil {
		return BanTTLResult{}, err
	}
	res := BanTTLResult{Target: norm, IsIPv6: isV6, Permanent: perm, DurationSeconds: sec}
	if runtime.GOOS != "linux" {
		return res, nil
	}
	if DetectBackend() == BackendIPTables {
		days := max(1, sec/86400)
		_, _, err := defaultIPTablesBackend().AddLiveBan(norm, ternaryStr(perm, "forever", "dynamic"), days, callerIP, cfg)
		return res, err
	}
	if err := withActiveNFTSecurity(func(*KernelSnapshot) error {
		if perm {
			setName := ternaryStr(isV6, "blocklist_ip6_forever", "blocklist_ip4_forever")
			if err := execNFTBatch(fmt.Sprintf("add element inet security %s { %s }\n", setName, norm)); err != nil {
				if isV6 && (strings.Contains(err.Error(), "No such file or directory") || strings.Contains(err.Error(), "Could not process rule")) {
					if p, pErr := parseNormalizedPrefix(norm); pErr == nil && p.IsSingleIP() {
						res.FallbackApplied = true
						res.Permanent = false
						res.DurationSeconds = 30 * 86400
						res.Warning = "旧版防火墙规则未包含 blocklist_ip6_forever，已自动降级为 30 天动态封禁"
						return execNFTBatch(fmt.Sprintf("add element inet security blocklist_ip6 { %s timeout 2592000s }\n", norm))
					}
					return err
				}
				return err
			}
			return nil
		}
		setName := ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4")
		return execNFTBatch(fmt.Sprintf("add element inet security %s { %s timeout %ds }\n", setName, norm, sec))
	}); err != nil {
		return BanTTLResult{}, err
	}
	return res, nil
}
