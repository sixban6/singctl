// 文件职责：定义服务端 WARP 出口智能分流配置模型（WarpRoutingConfig）、规则语法清洗校验与域名/CIDR 匹配器。
package config

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

const WarpModeSplit, WarpModeGlobalWarp, WarpModeBypass = "split", "global_warp", "bypass"

type WarpRoutingConfig struct {
	Mode          string          `yaml:"mode,omitempty" json:"mode"`
	Presets       map[string]bool `yaml:"presets,omitempty" json:"presets,omitempty"`
	WarpDomains   []string        `yaml:"warp_domains,omitempty" json:"warpDomains"`
	WarpCIDRs     []string        `yaml:"warp_cidrs,omitempty" json:"warpCidrs"`
	DirectDomains []string        `yaml:"direct_domains,omitempty" json:"directDomains"`
	DirectCIDRs   []string        `yaml:"direct_cidrs,omitempty" json:"directCidrs"`
}

func (w WarpRoutingConfig) IsEmpty() bool {
	mode := strings.TrimSpace(w.Mode)
	return (mode == "" || mode == WarpModeSplit) &&
		len(w.Presets) == 0 && len(w.WarpDomains) == 0 && len(w.WarpCIDRs) == 0 &&
		len(w.DirectDomains) == 0 && len(w.DirectCIDRs) == 0
}
func (w WarpRoutingConfig) IsZero() bool { return w.IsEmpty() }
func (w WarpRoutingConfig) NormalizedMode() string {
	switch m := strings.ToLower(strings.TrimSpace(w.Mode)); m {
	case WarpModeGlobalWarp, WarpModeBypass:
		return m
	}
	return WarpModeSplit
}
func (w WarpRoutingConfig) IsPresetEnabled(id string, defaultOn bool) bool {
	if v, ok := w.Presets[strings.ToLower(strings.TrimSpace(id))]; ok {
		return v
	}
	return defaultOn
}
func (w WarpRoutingConfig) Clone() WarpRoutingConfig {
	return WarpRoutingConfig{Mode: w.NormalizedMode(), Presets: maps.Clone(w.Presets), WarpDomains: slices.Clone(w.WarpDomains), WarpCIDRs: slices.Clone(w.WarpCIDRs), DirectDomains: slices.Clone(w.DirectDomains), DirectCIDRs: slices.Clone(w.DirectCIDRs)}
}
func CleanWarpDomainRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("域名规则不能为空")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("规则 %q 包含非法控制字符", raw)
		}
		if strings.ContainsRune(" \t\r\n\"'`;|&$<>()[]{}\\", r) {
			return "", fmt.Errorf("规则 %q 包含非法字符 %q", raw, r)
		}
	}
	lower, prefix := strings.ToLower(s), ""
	switch {
	case strings.HasPrefix(lower, "full:"):
		prefix, lower = "full:", strings.TrimPrefix(lower, "full:")
	case strings.HasPrefix(lower, "domain:"):
		lower = strings.TrimPrefix(lower, "domain:")
	case strings.HasPrefix(lower, "keyword:"):
		kw := strings.TrimPrefix(lower, "keyword:")
		if kw == "" || len(kw) > 128 {
			return "", fmt.Errorf("关键词规则 %q 长度必须在 1~128 之间", raw)
		}
		for _, r := range kw {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_') {
				return "", fmt.Errorf("关键词规则 %q 仅支持字母、数字、连字符、下划线或点号", raw)
			}
		}
		return "keyword:" + kw, nil
	}
	host := lower
	if strings.Contains(host, "://") {
		parsed, err := url.Parse(host)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("无法解析 URL %q 中的域名", raw)
		}
		host = parsed.Host
	} else if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
		host = host[:idx]
	}
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	if colon := strings.LastIndex(host, ":"); colon >= 0 && !strings.Contains(host[colon+1:], "]") {
		host = host[:colon]
	}
	host = strings.Trim(strings.TrimPrefix(host, "*."), ".")
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("域名 %q 格式无效或长度超限", raw)
	}
	if strings.Contains(host, "..") {
		return "", fmt.Errorf("域名 %q 格式无效（包含连续点号）", raw)
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("域名 %q 包含无效标签", raw)
		}
		for i, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return "", fmt.Errorf("域名 %q 包含非法字符 %q", raw, r)
			}
			if (i == 0 || i == len(label)-1) && r == '-' {
				return "", fmt.Errorf("域名 %q 标签不能以连字符开头或结尾", raw)
			}
		}
	}
	return prefix + host, nil
}
func CleanWarpCIDRRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("IP/CIDR 规则不能为空")
	}
	p, isCIDR, err := parseIPOrPrefix(s)
	if err != nil {
		if isCIDR {
			return "", fmt.Errorf("无效的 CIDR %q: %w", raw, err)
		}
		return "", fmt.Errorf("无效的 IP 地址 %q: %w", raw, err)
	}
	return p.String(), nil
}
func cleanWarpRuleList(items []string, cleanFn func(string) (string, error)) ([]string, error) {
	res := make([]string, 0, len(items))
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			continue
		}
		cleaned, err := cleanFn(item)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(res, cleaned) {
			res = append(res, cleaned)
		}
	}
	return res, nil
}
func NormalizeWarpRouting(in WarpRoutingConfig) (WarpRoutingConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	switch mode {
	case "", WarpModeSplit:
		mode = WarpModeSplit
	case WarpModeGlobalWarp, WarpModeBypass:
	default:
		return WarpRoutingConfig{}, fmt.Errorf("不支持的分流模式 %q（仅支持 split / global_warp / bypass）", in.Mode)
	}
	out := WarpRoutingConfig{Mode: mode, WarpDomains: []string{}, WarpCIDRs: []string{}, DirectDomains: []string{}, DirectCIDRs: []string{}}
	if len(in.Presets) > 0 {
		out.Presets = make(map[string]bool, len(in.Presets))
		for k, v := range in.Presets {
			id := strings.ToLower(strings.TrimSpace(k))
			if id == "" {
				continue
			}
			for _, r := range id {
				if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
					return WarpRoutingConfig{}, fmt.Errorf("预设 ID %q 包含非法字符", k)
				}
			}
			out.Presets[id] = v
		}
	}
	for _, pair := range []struct {
		dst *[]string
		src []string
		fn  func(string) (string, error)
	}{
		{&out.WarpDomains, in.WarpDomains, CleanWarpDomainRule}, {&out.DirectDomains, in.DirectDomains, CleanWarpDomainRule},
		{&out.WarpCIDRs, in.WarpCIDRs, CleanWarpCIDRRule}, {&out.DirectCIDRs, in.DirectCIDRs, CleanWarpCIDRRule},
	} {
		var err error
		if *pair.dst, err = cleanWarpRuleList(pair.src, pair.fn); err != nil {
			return WarpRoutingConfig{}, err
		}
	}
	return out, nil
}
func ExtractRootDomain(host string) string {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch lastTwo {
	case "co.uk", "org.uk", "ac.uk", "co.jp", "ne.jp", "or.jp",
		"com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
		"com.hk", "edu.hk", "gov.hk", "org.hk",
		"com.tw", "edu.tw", "com.sg", "edu.sg", "com.au", "edu.au", "com.br":
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + lastTwo
		}
	}
	return lastTwo
}
func MatchDomainRule(rule, host string) bool {
	r, h := strings.ToLower(strings.TrimSpace(rule)), strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if r == "" || h == "" {
		return false
	}
	if exact, ok := strings.CutPrefix(r, "full:"); ok {
		return h == exact
	}
	if kw, ok := strings.CutPrefix(r, "keyword:"); ok {
		return strings.Contains(h, kw)
	}
	suffix := strings.TrimPrefix(strings.TrimPrefix(r, "domain:"), ".")
	return h == suffix || strings.HasSuffix(h, "."+suffix)
}
func MatchCIDRRule(rule, dstIP string) bool {
	r, ipStr := strings.TrimSpace(rule), strings.TrimSpace(dstIP)
	if r == "" || ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if strings.Contains(r, "/") {
		p, err := netip.ParsePrefix(r)
		return err == nil && p.Contains(addr)
	}
	targetAddr, err := netip.ParseAddr(r)
	return err == nil && targetAddr.Unmap() == addr
}
