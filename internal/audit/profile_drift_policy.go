// 文件职责：实现高置信度跨 IP 漂移的纯策略跟随规划与可逆自动撤销（涵盖 Tailscale P2P 白/黑名单与仅国内直连设备规则）。
package audit

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"singctl/internal/config"
)

const (
	DriftPolicyKindTSLocalRule  = "ts_local_rule"
	DriftPolicyKindDirectDevice = "direct_device"

	maxPersistedPolicyRevocations = 64
)

// IdentityPolicyGrant 记录某条漂移合并连边曾经自动继承授予的 IP 级策略，用于在冲突或人工拆分时可逆撤销。
type IdentityPolicyGrant struct {
	Kind          string `json:"k"`
	TargetIP      string `json:"t"`
	SourceIP      string `json:"s,omitempty"`
	CIDR          string `json:"c,omitempty"`
	Scope         string `json:"sc,omitempty"`
	GrantedAtUnix int64  `json:"ts,omitempty"`
}

// IdentityPolicyRevocation 记录因自动冲突拆开、人工拆分或过期解绑而待执行的策略撤销项。
type IdentityPolicyRevocation struct {
	IdentityPolicyGrant
	Reason        string `json:"rs,omitempty"`
	RevokedAtUnix int64  `json:"rts,omitempty"`
}

// IdentityDriftLink 向守护进程与 WebUI 暴露的当前生效身份合并连边快照。
type IdentityDriftLink struct {
	PrimaryIP    string
	AliasIP      string
	Source       string
	Confidence   int
	PolicyGrants []IdentityPolicyGrant
}

// IdentityDriftSnapshot 包含当前生效的合并连边与待执行策略撤销队列。
type IdentityDriftSnapshot struct {
	Links              []IdentityDriftLink
	PendingRevocations []IdentityPolicyRevocation
}

// DriftPolicyPlannedGrant 表示一条待向 Config 应用的新增策略跟随动作。
type DriftPolicyPlannedGrant struct {
	LinkKey string
	Grant   IdentityPolicyGrant
}

// DriftPolicyPlan 描述单轮漂移策略同步的增量计划（先撤销，再跟随）。
type DriftPolicyPlan struct {
	Grants      []DriftPolicyPlannedGrant
	Revocations []IdentityPolicyRevocation
}

func (p DriftPolicyPlan) IsEmpty() bool {
	return len(p.Grants) == 0 && len(p.Revocations) == 0
}

// DriftPolicyApplyResult 记录将 DriftPolicyPlan 写入 Config 后的变更明细。
type DriftPolicyApplyResult struct {
	ConfigChanged       bool
	P2PChanged          bool
	DirectChanged       bool
	DirectChangedIPs    []string
	AppliedGrants       []DriftPolicyPlannedGrant
	ConsumedRevocations []IdentityPolicyRevocation
	GrantedSummary      []string
	RevokedSummary      []string
}

func samePolicyGrantIdentity(a, b IdentityPolicyGrant) bool {
	return a.Kind == b.Kind && a.TargetIP == b.TargetIP && a.CIDR == b.CIDR
}

func samePolicyRevocation(a, b IdentityPolicyRevocation) bool {
	return samePolicyGrantIdentity(a.IdentityPolicyGrant, b.IdentityPolicyGrant) && a.Scope == b.Scope
}

func enqueuePolicyRevocations(dst *[]IdentityPolicyRevocation, grants []IdentityPolicyGrant, reason string, nowUnix int64) {
	if dst == nil || len(grants) == 0 {
		return
	}
	for _, g := range grants {
		if g.Kind == "" || g.TargetIP == "" {
			continue
		}
		item := IdentityPolicyRevocation{
			IdentityPolicyGrant: g,
			Reason:              reason,
			RevokedAtUnix:       nowUnix,
		}
		idx := slices.IndexFunc(*dst, func(cur IdentityPolicyRevocation) bool {
			return samePolicyRevocation(cur, item)
		})
		if idx >= 0 {
			(*dst)[idx] = item
		} else {
			*dst = append(*dst, item)
		}
	}
	if len(*dst) > maxPersistedPolicyRevocations {
		*dst = (*dst)[len(*dst)-maxPersistedPolicyRevocations:]
	}
}

func linkHasPolicyGrant(grants []IdentityPolicyGrant, kind, targetIP, cidr string) bool {
	probe := IdentityPolicyGrant{Kind: kind, TargetIP: targetIP, CIDR: cidr}
	return slices.ContainsFunc(grants, func(g IdentityPolicyGrant) bool {
		return samePolicyGrantIdentity(g, probe)
	})
}

// PolicyGrantLabels 返回展示给用户的已自动跟随策略简明徽标（保持顺序去重）。
func PolicyGrantLabels(grants []IdentityPolicyGrant) []string {
	if len(grants) == 0 {
		return nil
	}
	var labels []string
	add := func(lbl string) {
		if lbl != "" && !slices.Contains(labels, lbl) {
			labels = append(labels, lbl)
		}
	}
	for _, g := range grants {
		switch g.Kind {
		case DriftPolicyKindTSLocalRule:
			if g.Scope == config.TailscaleScopeDenylist {
				add("Tailscale 黑名单")
			} else {
				add("Tailscale 白名单")
			}
		case DriftPolicyKindDirectDevice:
			add("仅国内直连")
		}
	}
	return labels
}

// EvaluateIdentityDrift 刷新并返回当前生效的身份合并连边与待处理策略撤销队列。
func (c *Collector) EvaluateIdentityDrift(cfg *config.Config) *IdentityDriftSnapshot {
	if c == nil {
		return &IdentityDriftSnapshot{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// 清空 250ms stat 节流，确保跨进程（webui <-> daemon）写入的 audit-profile-history.json 立即生效
	c.lastProfileEnvStatMono = time.Time{}
	now := c.currentTimeLocked()
	env := c.prepareProfileBuildEnvLocked(cfg, now)
	out := &IdentityDriftSnapshot{}
	if env == nil || env.hist == nil {
		return out
	}
	if len(env.hist.IdentityLinks) > 0 {
		out.Links = make([]IdentityDriftLink, 0, len(env.hist.IdentityLinks))
		for _, lk := range env.hist.IdentityLinks {
			out.Links = append(out.Links, IdentityDriftLink{
				PrimaryIP:    lk.PrimaryIP,
				AliasIP:      lk.AliasIP,
				Source:       lk.Source,
				Confidence:   lk.Confidence,
				PolicyGrants: slices.Clone(lk.PolicyGrants),
			})
		}
	}
	if len(env.hist.PendingPolicyRevocations) > 0 {
		out.PendingRevocations = slices.Clone(env.hist.PendingPolicyRevocations)
	}
	return out
}

// CommitDriftPolicySync 将已生效的策略授予记录回连边，并从待撤销队列删除已处理的撤销项。
func (c *Collector) CommitDriftPolicySync(applied []DriftPolicyPlannedGrant, consumed []IdentityPolicyRevocation) bool {
	if c == nil || (len(applied) == 0 && len(consumed) == 0) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastProfileEnvStatMono = time.Time{}
	now := c.currentTimeLocked()
	nowUnix := now.Unix()
	hist := c.loadProfileHistoryLocked(now)
	if hist == nil {
		return false
	}
	mutated := false
	for _, ap := range applied {
		g := ap.Grant
		if g.GrantedAtUnix == 0 {
			g.GrantedAtUnix = nowUnix
		}
		for i := range hist.IdentityLinks {
			lk := &hist.IdentityLinks[i]
			if linkKey(lk.PrimaryIP, lk.AliasIP) != ap.LinkKey {
				continue
			}
			if !linkHasPolicyGrant(lk.PolicyGrants, g.Kind, g.TargetIP, g.CIDR) {
				lk.PolicyGrants = append(lk.PolicyGrants, g)
				mutated = true
			}
			break
		}
	}
	if len(consumed) > 0 && len(hist.PendingPolicyRevocations) > 0 {
		prevLen := len(hist.PendingPolicyRevocations)
		hist.PendingPolicyRevocations = slices.DeleteFunc(hist.PendingPolicyRevocations, func(cur IdentityPolicyRevocation) bool {
			return slices.ContainsFunc(consumed, func(cItem IdentityPolicyRevocation) bool {
				return samePolicyRevocation(cur, cItem)
			})
		})
		if len(hist.PendingPolicyRevocations) != prevLen {
			mutated = true
		}
	}
	if !mutated {
		return false
	}
	c.historyDirty = true
	c.profileSeq++
	c.cachedIdentityPlan = nil
	c.cachedHistDigest = nil
	clear(c.profileReportCache)
	clear(c.houseOverviewCache)
	c.flushProfileHistoryLocked(now)
	return true
}

func normalizeMaskedPrefix4(raw string) (netip.Prefix, string, bool) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, "", false
	}
	addr := pfx.Addr().Unmap()
	bits := pfx.Bits()
	if pfx.Addr().Is4In6() && bits >= 96 {
		bits -= 96
	}
	if !addr.Is4() {
		return netip.Prefix{}, "", false
	}
	masked := netip.PrefixFrom(addr, bits).Masked()
	return masked, masked.String(), true
}

func normalizeRuleDeviceSet(devices []string) map[string]bool {
	set := make(map[string]bool, len(devices))
	for _, raw := range devices {
		if norm, err := ValidateLANDeviceIP(raw); err == nil {
			set[norm] = true
		}
	}
	return set
}

// PlanDriftPolicySync 基于当前配置与漂移快照，纯计算本轮应撤销与应自动跟随的策略集合。
func PlanDriftPolicySync(cfg *config.Config, snap *IdentityDriftSnapshot) DriftPolicyPlan {
	var plan DriftPolicyPlan
	if cfg == nil || snap == nil {
		return plan
	}

	// 1. 先处理撤销队列（即使关闭了 policy_follow 或自动合并，仍须确保先前遗留的冲突撤销生效）
	for _, rev := range snap.PendingRevocations {
		if rev.Kind == "" || rev.TargetIP == "" {
			continue
		}
		stillOwnedByActiveLink := false
		for _, lk := range snap.Links {
			if linkHasPolicyGrant(lk.PolicyGrants, rev.Kind, rev.TargetIP, rev.CIDR) {
				stillOwnedByActiveLink = true
				break
			}
		}
		if !stillOwnedByActiveLink {
			plan.Revocations = append(plan.Revocations, rev)
		}
	}

	// 2. 自动跟随授予：须同时启用漂移合并与策略跟随，且达到置信度门槛（或由人工手动确认）
	if !cfg.Audit.ProfileMerge.IsEnabled() || !cfg.Audit.ProfileMerge.IsPolicyFollowEnabled() {
		return plan
	}
	minConf := max(cfg.Audit.ProfileMerge.EffectivePolicyThreshold(), cfg.Audit.ProfileMerge.EffectiveAutoThreshold())
	seenGrants := make(map[string]bool, 8)
	addGrant := func(lkKey string, g IdentityPolicyGrant) {
		dk := g.Kind + "|" + g.TargetIP + "|" + g.CIDR
		if seenGrants[dk] {
			return
		}
		seenGrants[dk] = true
		plan.Grants = append(plan.Grants, DriftPolicyPlannedGrant{LinkKey: lkKey, Grant: g})
	}

	for _, lk := range snap.Links {
		if lk.Source != "manual" && !(lk.Source == "auto" && lk.Confidence >= minConf) {
			continue
		}
		ipA, errA := ValidateLANDeviceIP(lk.PrimaryIP)
		ipB, errB := ValidateLANDeviceIP(lk.AliasIP)
		if errA != nil || errB != nil || ipA == ipB {
			continue
		}
		addrA, _ := netip.ParseAddr(ipA)
		addrB, _ := netip.ParseAddr(ipB)
		if !addrA.Is4() || !addrB.Is4() {
			continue
		}
		lkKey := linkKey(ipA, ipB)

		// 2a. Tailscale P2P 白/黑名单（严格同网段保护）
		if cfg.Tailscale.P2PAssist.Enabled {
			for _, r := range cfg.Tailscale.P2PAssist.LocalRules {
				normScope, ok := config.NormalizeTailscaleSubnetScope(r.Scope)
				if !ok || (normScope != config.TailscaleScopeAllowlist && normScope != config.TailscaleScopeDenylist) {
					continue
				}
				pfx, cidrStr, okPfx := normalizeMaskedPrefix4(r.CIDR)
				if !okPfx || !pfx.Contains(addrA) || !pfx.Contains(addrB) {
					continue
				}
				devSet := normalizeRuleDeviceSet(r.Devices)
				hasA, hasB := devSet[ipA], devSet[ipB]
				if hasA && !hasB && !linkHasPolicyGrant(lk.PolicyGrants, DriftPolicyKindTSLocalRule, ipB, cidrStr) {
					addGrant(lkKey, IdentityPolicyGrant{
						Kind: DriftPolicyKindTSLocalRule, TargetIP: ipB, SourceIP: ipA, CIDR: cidrStr, Scope: normScope,
					})
				} else if hasB && !hasA && !linkHasPolicyGrant(lk.PolicyGrants, DriftPolicyKindTSLocalRule, ipA, cidrStr) {
					addGrant(lkKey, IdentityPolicyGrant{
						Kind: DriftPolicyKindTSLocalRule, TargetIP: ipA, SourceIP: ipB, CIDR: cidrStr, Scope: normScope,
					})
				}
			}
		}

		// 2b. 单设备禁出海（audit.direct_devices）
		dirA, dirB := cfg.Audit.IsDeviceDirect(ipA), cfg.Audit.IsDeviceDirect(ipB)
		if dirA && !dirB && !linkHasPolicyGrant(lk.PolicyGrants, DriftPolicyKindDirectDevice, ipB, "") {
			addGrant(lkKey, IdentityPolicyGrant{
				Kind: DriftPolicyKindDirectDevice, TargetIP: ipB, SourceIP: ipA,
			})
		} else if dirB && !dirA && !linkHasPolicyGrant(lk.PolicyGrants, DriftPolicyKindDirectDevice, ipA, "") {
			addGrant(lkKey, IdentityPolicyGrant{
				Kind: DriftPolicyKindDirectDevice, TargetIP: ipA, SourceIP: ipB,
			})
		}
	}
	return plan
}

func findMatchingTSLocalRuleIndex(rules []config.TailscaleLocalSubnetRule, cidrStr, wantScope string) (int, netip.Prefix, bool) {
	wantNormScope, ok := config.NormalizeTailscaleSubnetScope(wantScope)
	if !ok {
		return -1, netip.Prefix{}, false
	}
	for i := range rules {
		pfx, rCIDR, okPfx := normalizeMaskedPrefix4(rules[i].CIDR)
		if !okPfx || rCIDR != cidrStr {
			continue
		}
		rScope, okS := config.NormalizeTailscaleSubnetScope(rules[i].Scope)
		if okS && rScope == wantNormScope {
			return i, pfx, true
		}
	}
	return -1, netip.Prefix{}, false
}

// ApplyDriftPolicyPlan 将计划的撤销与自动跟随动作原地写入 cfg，并返回精确的变更集合。
func ApplyDriftPolicyPlan(cfg *config.Config, plan DriftPolicyPlan) DriftPolicyApplyResult {
	var res DriftPolicyApplyResult
	if cfg == nil || plan.IsEmpty() {
		return res
	}
	addDirectChangedIP := func(ip string) {
		if ip != "" && !slices.Contains(res.DirectChangedIPs, ip) {
			res.DirectChangedIPs = append(res.DirectChangedIPs, ip)
		}
	}

	// 1. 先执行可逆撤销
	for _, rev := range plan.Revocations {
		targetIP, err := ValidateLANDeviceIP(rev.TargetIP)
		if err != nil {
			res.ConsumedRevocations = append(res.ConsumedRevocations, rev)
			continue
		}
		switch rev.Kind {
		case DriftPolicyKindTSLocalRule:
			if idx, _, ok := findMatchingTSLocalRuleIndex(cfg.Tailscale.P2PAssist.LocalRules, rev.CIDR, rev.Scope); ok {
				rule := &cfg.Tailscale.P2PAssist.LocalRules[idx]
				prevLen := len(rule.Devices)
				kept := make([]string, 0, len(rule.Devices))
				removed := false
				for _, dev := range rule.Devices {
					normDev, dErr := ValidateLANDeviceIP(dev)
					if dErr == nil && normDev == targetIP {
						removed = true
						continue
					}
					kept = append(kept, dev)
				}
				if removed && len(kept) != prevLen {
					rule.Devices = kept
					res.ConfigChanged = true
					res.P2PChanged = true
					label := "Tailscale 白名单"
					if rev.Scope == config.TailscaleScopeDenylist {
						label = "Tailscale 黑名单"
					}
					res.RevokedSummary = append(res.RevokedSummary, fmt.Sprintf("%s(%s): %s", label, rev.CIDR, targetIP))
				}
			}
			res.ConsumedRevocations = append(res.ConsumedRevocations, rev)
		case DriftPolicyKindDirectDevice:
			if cfg.Audit.IsDeviceDirect(targetIP) {
				if cfg.Audit.SetDeviceOverseasAllowed(targetIP, true) {
					res.ConfigChanged = true
					res.DirectChanged = true
					addDirectChangedIP(targetIP)
					res.RevokedSummary = append(res.RevokedSummary, "仅国内直连: "+targetIP)
				}
			}
			res.ConsumedRevocations = append(res.ConsumedRevocations, rev)
		default:
			res.ConsumedRevocations = append(res.ConsumedRevocations, rev)
		}
	}

	// 2. 再执行高置信度策略跟随
	for _, pg := range plan.Grants {
		g := pg.Grant
		targetIP, err := ValidateLANDeviceIP(g.TargetIP)
		if err != nil {
			continue
		}
		targetAddr, _ := netip.ParseAddr(targetIP)
		switch g.Kind {
		case DriftPolicyKindTSLocalRule:
			if !cfg.Tailscale.P2PAssist.Enabled {
				continue
			}
			idx, pfx, ok := findMatchingTSLocalRuleIndex(cfg.Tailscale.P2PAssist.LocalRules, g.CIDR, g.Scope)
			if !ok || !pfx.Contains(targetAddr) {
				continue
			}
			rule := &cfg.Tailscale.P2PAssist.LocalRules[idx]
			if !normalizeRuleDeviceSet(rule.Devices)[targetIP] {
				rule.Devices = append(rule.Devices, targetIP)
				res.ConfigChanged = true
				res.P2PChanged = true
				label := "Tailscale 白名单"
				if g.Scope == config.TailscaleScopeDenylist {
					label = "Tailscale 黑名单"
				}
				res.GrantedSummary = append(res.GrantedSummary, fmt.Sprintf("%s(%s): +%s (继承自 %s)", label, g.CIDR, targetIP, g.SourceIP))
			}
			res.AppliedGrants = append(res.AppliedGrants, pg)
		case DriftPolicyKindDirectDevice:
			if !cfg.Audit.IsDeviceDirect(targetIP) {
				if cfg.Audit.SetDeviceOverseasAllowed(targetIP, false) {
					res.ConfigChanged = true
					res.DirectChanged = true
					addDirectChangedIP(targetIP)
					res.GrantedSummary = append(res.GrantedSummary, fmt.Sprintf("仅国内直连: +%s (继承自 %s)", targetIP, g.SourceIP))
				}
			}
			res.AppliedGrants = append(res.AppliedGrants, pg)
		}
	}

	return res
}

// FormatDriftPolicySummary 生成简明的人类可读策略跟随/撤销摘要日志或通知文本。
func FormatDriftPolicySummary(res DriftPolicyApplyResult) string {
	var parts []string
	if len(res.RevokedSummary) > 0 {
		parts = append(parts, "已自动撤销 ["+strings.Join(res.RevokedSummary, "; ")+"]")
	}
	if len(res.GrantedSummary) > 0 {
		parts = append(parts, "已自动跟随 ["+strings.Join(res.GrantedSummary, "; ")+"]")
	}
	return strings.Join(parts, "；")
}
