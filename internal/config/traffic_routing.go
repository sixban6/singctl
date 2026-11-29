// 文件职责：定义客户端智能分流预设覆写与自定义定向出口规则配置模型、规范化清洗与增删改。
package config

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

const TrafficMatchDomainSuffix, TrafficMatchDomain, TrafficMatchIPCIDR, TrafficOutboundDirect = "domain_suffix", "domain", "ip_cidr", "direct"

type TrafficRuleOverride struct {
	Enabled  *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Outbound string `yaml:"outbound,omitempty" json:"outbound,omitempty"`
}
type TrafficCustomRule struct {
	Target    string `yaml:"target" json:"target"`
	MatchType string `yaml:"match_type,omitempty" json:"matchType,omitempty"`
	Outbound  string `yaml:"outbound" json:"outbound"`
	SourceIP  string `yaml:"source_ip,omitempty" json:"sourceIp,omitempty"`
	Note      string `yaml:"note,omitempty" json:"note,omitempty"`
	CreatedAt string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
}
type TrafficRoutingConfig struct {
	Presets map[string]TrafficRuleOverride `yaml:"presets,omitempty" json:"presets,omitempty"`
	Rules   []TrafficCustomRule            `yaml:"rules,omitempty" json:"rules,omitempty"`
}

func (t TrafficRoutingConfig) IsEmpty() bool {
	norm := t.Normalized()
	return len(norm.Presets) == 0 && len(norm.Rules) == 0
}
func (t TrafficRoutingConfig) IsZero() bool { return t.IsEmpty() }
func (t TrafficRoutingConfig) Clone() TrafficRoutingConfig {
	if len(t.Presets) == 0 && len(t.Rules) == 0 {
		return TrafficRoutingConfig{}
	}
	var cloned map[string]TrafficRuleOverride
	if len(t.Presets) > 0 {
		cloned = make(map[string]TrafficRuleOverride, len(t.Presets))
		for k, ov := range t.Presets {
			cloned[k] = TrafficRuleOverride{Enabled: cloneBoolPtr(ov.Enabled), Outbound: ov.Outbound}
		}
	}
	return TrafficRoutingConfig{Presets: cloned, Rules: slices.Clone(t.Rules)}
}
func CleanTrafficOutboundName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 64 {
		return "", fmt.Errorf("策略组名称过长 (最多 64 字符)")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("策略组名称 %q 包含非法控制字符", raw)
		}
	}
	return s, nil
}
func ruleIdentityKey(r TrafficCustomRule) string {
	return r.MatchType + "|" + r.Target + "|" + r.SourceIP
}
func (t TrafficRoutingConfig) Normalized() TrafficRoutingConfig {
	if len(t.Presets) == 0 && len(t.Rules) == 0 {
		return TrafficRoutingConfig{}
	}
	var outPresets map[string]TrafficRuleOverride
	if len(t.Presets) > 0 {
		keys := make([]string, 0, len(t.Presets))
		for k := range t.Presets {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		outPresets = make(map[string]TrafficRuleOverride, len(keys))
		for _, rawKey := range keys {
			id := strings.ToLower(strings.TrimSpace(rawKey))
			ov := t.Presets[rawKey]
			if id == "" {
				continue
			}
			if ob, err := CleanTrafficOutboundName(ov.Outbound); err == nil && (ov.Enabled != nil || ob != "") {
				outPresets[id] = TrafficRuleOverride{Enabled: cloneBoolPtr(ov.Enabled), Outbound: ob}
			}
		}
	}
	var outRules []TrafficCustomRule
	if len(t.Rules) > 0 {
		idxByKey := make(map[string]int, len(t.Rules))
		for _, r := range t.Rules {
			normRule, err := NormalizeTrafficCustomRule(r)
			if err != nil {
				continue
			}
			key := ruleIdentityKey(normRule)
			if idx, dup := idxByKey[key]; dup {
				outRules[idx] = normRule
			} else {
				idxByKey[key] = len(outRules)
				outRules = append(outRules, normRule)
			}
		}
	}
	if len(outPresets) == 0 && len(outRules) == 0 {
		return TrafficRoutingConfig{}
	}
	return TrafficRoutingConfig{Presets: outPresets, Rules: outRules}
}
func (t TrafficRoutingConfig) PresetState(id string, defaultOn bool, fallbackOutbound string) (enabled bool, outbound string) {
	enabled, outbound = defaultOn, strings.TrimSpace(fallbackOutbound)
	if ov, ok := t.Presets[strings.ToLower(strings.TrimSpace(id))]; ok {
		if ov.Enabled != nil {
			enabled = *ov.Enabled
		}
		outbound = cmp.Or(strings.TrimSpace(ov.Outbound), outbound)
	}
	return enabled, outbound
}
func isValidRouteDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := range len(lbl) {
			if c := lbl[i]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
func normalizeCustomRuleTarget(rawTarget, rawMatchType string) (target, matchType string, err error) {
	mt := strings.ToLower(strings.TrimSpace(rawMatchType))
	switch mt {
	case "", TrafficMatchDomainSuffix, TrafficMatchDomain, TrafficMatchIPCIDR:
	default:
		return "", "", fmt.Errorf("不支持的匹配类型: %s", rawMatchType)
	}
	s := strings.TrimSpace(rawTarget)
	if s == "" {
		return "", "", fmt.Errorf("目标域名或 IP 不能为空")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", "", fmt.Errorf("目标包含非法控制字符")
		}
	}
	if strings.ContainsAny(s, ";|&$`\"'\\<> \t\n\r") {
		return "", "", fmt.Errorf("目标格式包含非法字符: %s", rawTarget)
	}
	if pfx, isCIDR, pErr := parseIPOrPrefix(s); pErr == nil {
		if mt == TrafficMatchDomain || mt == TrafficMatchDomainSuffix {
			if isCIDR {
				return "", "", fmt.Errorf("网段目标 %s 不支持按域名规则匹配", s)
			}
			return "", "", fmt.Errorf("IP 目标 %s 不支持按域名规则匹配", s)
		}
		return pfx.String(), TrafficMatchIPCIDR, nil
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if host, _, splitErr := net.SplitHostPort(s); splitErr == nil {
		s = host
	}
	s = strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(s, "*."), "*"), "."))
	if pfx, _, aErr := parseIPOrPrefix(s); aErr == nil && !strings.Contains(s, "/") {
		if mt == TrafficMatchDomain || mt == TrafficMatchDomainSuffix {
			return "", "", fmt.Errorf("IP 目标 %s 不支持按域名规则匹配", s)
		}
		return pfx.String(), TrafficMatchIPCIDR, nil
	}
	if mt == TrafficMatchIPCIDR {
		return "", "", fmt.Errorf("域名目标 %s 不能使用 ip_cidr 匹配", s)
	}
	if !isValidRouteDomain(s) {
		return "", "", fmt.Errorf("无效的目标域名或 IP/CIDR: %s", rawTarget)
	}
	return s, cmp.Or(mt, TrafficMatchDomainSuffix), nil
}
func NormalizeTrafficCustomRule(raw TrafficCustomRule) (TrafficCustomRule, error) {
	target, matchType, err := normalizeCustomRuleTarget(raw.Target, raw.MatchType)
	if err != nil {
		return TrafficCustomRule{}, err
	}
	outbound, err := CleanTrafficOutboundName(raw.Outbound)
	if err != nil {
		return TrafficCustomRule{}, err
	}
	if outbound == "" {
		return TrafficCustomRule{}, fmt.Errorf("目标出口不能为空")
	}
	if strings.EqualFold(outbound, TrafficOutboundDirect) {
		outbound = TrafficOutboundDirect
	}
	sourceIP := ""
	if strings.TrimSpace(raw.SourceIP) != "" {
		if sourceIP = normalizeAuditDirectDeviceIP(raw.SourceIP); sourceIP == "" {
			return TrafficCustomRule{}, fmt.Errorf("来源设备 IP 无效: %s", raw.SourceIP)
		}
	}
	note := strings.TrimSpace(raw.Note)
	if len(note) > 120 {
		note = note[:120]
	}
	return TrafficCustomRule{
		Target: target, MatchType: matchType, Outbound: outbound,
		SourceIP: sourceIP, Note: note, CreatedAt: strings.TrimSpace(raw.CreatedAt),
	}, nil
}
func (t *TrafficRoutingConfig) UpsertRule(raw TrafficCustomRule) (TrafficCustomRule, error) {
	if t == nil {
		return TrafficCustomRule{}, fmt.Errorf("nil TrafficRoutingConfig")
	}
	norm, err := NormalizeTrafficCustomRule(raw)
	if err != nil {
		return TrafficCustomRule{}, err
	}
	norm.CreatedAt = cmp.Or(norm.CreatedAt, time.Now().UTC().Format(time.RFC3339))
	key := ruleIdentityKey(norm)
	for i := range t.Rules {
		if existing, errEx := NormalizeTrafficCustomRule(t.Rules[i]); errEx == nil && ruleIdentityKey(existing) == key {
			norm.Note = cmp.Or(norm.Note, existing.Note)
			t.Rules[i] = norm
			return norm, nil
		}
	}
	t.Rules = append(t.Rules, norm)
	return norm, nil
}
func (t *TrafficRoutingConfig) RemoveRule(target, matchType, sourceIP string) bool {
	if t == nil || len(t.Rules) == 0 {
		return false
	}
	normTarget, normType, err := normalizeCustomRuleTarget(target, matchType)
	if err != nil {
		return false
	}
	normSrc := ""
	if strings.TrimSpace(sourceIP) != "" {
		if normSrc = normalizeAuditDirectDeviceIP(sourceIP); normSrc == "" {
			return false
		}
	}
	wantKey, kept, removed := normType+"|"+normTarget+"|"+normSrc, make([]TrafficCustomRule, 0, len(t.Rules)), false
	for _, r := range t.Rules {
		if nr, errNorm := NormalizeTrafficCustomRule(r); errNorm == nil {
			if ruleIdentityKey(nr) == wantKey {
				removed = true
			} else {
				kept = append(kept, nr)
			}
		}
	}
	if removed {
		t.Rules = kept
	}
	return removed
}
