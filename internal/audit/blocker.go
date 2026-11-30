// 文件职责：三位一体审计封禁编排器（Enforcer），提供防自锁校验、黑/白名单及单设备外网开关管理与批量封禁。
package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox"
	"slices"
	"strings"
	"time"
)

var (
	ProtectedBootstrapIPs = []string{
		"127.0.0.1", "::1", "0.0.0.0", "223.5.5.5", "223.6.6.6",
		"119.29.29.29", "1.12.12.12", "120.53.53.53", "1.1.1.1", "8.8.8.8",
	}
	ProtectedBootstrapDomains = []string{
		"cloudflare-ech.com", "cloudflare-dns.com", "one.one.one.one",
		"dns.google", "dns.alidns.com", "doh.pub", "dot.pub",
	}
	protectedReservedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
)

func IsProtectedBootstrapDomain(raw string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	return d != "" && slices.ContainsFunc(ProtectedBootstrapDomains, func(p string) bool {
		return d == p || strings.HasSuffix(d, "."+p)
	})
}
func stripSingleHostCIDR(s string) string {
	return strings.TrimSuffix(strings.TrimSuffix(s, "/32"), "/128")
}

type BlockBatchItem struct {
	Target   string `json:"target"`
	SourceIP string `json:"sourceIp,omitempty"`
	Reason   string `json:"reason,omitempty"`
}
type BlockBatchResult struct {
	OK                bool             `json:"ok"`
	Added             int              `json:"added"`
	Skipped           int              `json:"skipped"`
	Failed            int              `json:"failed"`
	ConfigSaved       bool             `json:"configSaved"`
	SingBoxSynced     bool             `json:"singboxSynced"`
	DNSBlocked        bool             `json:"dnsBlocked"`
	DNSMode           string           `json:"dnsMode,omitempty"`
	KilledConnections int              `json:"killedConnections"`
	Applied           []BlockBatchItem `json:"applied,omitempty"`
	Errors            []string         `json:"errors,omitempty"`
	Message           string           `json:"message"`
}
type Enforcer struct {
	cfg                                                       *config.Config
	configPath, sbConfigPath, sbWorkConfigPath, aghConfigPath string
	clashEndpoints                                            []string
	clashSecret                                               string
	httpClient                                                *http.Client
	resolveSingBoxBin                                         func() string
}

func NewEnforcer(cfg *config.Config, singctlConfigPath string) *Enforcer {
	if cfg == nil {
		cfg = &config.Config{}
	}
	return &Enforcer{
		cfg: cfg, configPath: singctlConfigPath, sbConfigPath: constant.SingBoxConfigFile,
		sbWorkConfigPath: constant.SingBoxWorkConfigFile, aghConfigPath: constant.AdGuardConfigFile,
		clashEndpoints: singbox.ClashAPIEndpoints(), clashSecret: singbox.ClashAPISecret(),
	}
}
func (e *Enforcer) SetPathsForTest(sbConfigPath, aghConfigPath string, clashEndpoints []string, secret string) {
	e.sbConfigPath, e.sbWorkConfigPath, e.aghConfigPath, e.clashEndpoints, e.clashSecret = sbConfigPath, "", aghConfigPath, clashEndpoints, secret
}
func (e *Enforcer) SetDeps(httpClient *http.Client, resolveSingBoxBin func() string) {
	e.httpClient, e.resolveSingBoxBin = httpClient, resolveSingBoxBin
}
func (e *Enforcer) SetStoragePaths(sbConfigPath, sbWorkConfigPath, aghConfigPath string) {
	if s := strings.TrimSpace(sbConfigPath); s != "" {
		e.sbConfigPath, e.sbWorkConfigPath = s, strings.TrimSpace(sbWorkConfigPath)
	} else if s := strings.TrimSpace(sbWorkConfigPath); s != "" {
		e.sbWorkConfigPath = s
	}
	if s := strings.TrimSpace(aghConfigPath); s != "" {
		e.aghConfigPath = s
	}
}
func ValidateTargetSafety(cfg *config.Config, rawTarget string) (string, bool, error) {
	return validateTargetSafety(cfg, rawTarget, true)
}
func parseAuditIPPrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), true
		}
		return p.Masked(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}
func validateTargetSafety(cfg *config.Config, rawTarget string, strictMask bool) (normalized string, isIP bool, err error) {
	normalized, isIP = singbox.NormalizeBlockTarget(rawTarget)
	if normalized == "" {
		return "", false, fmt.Errorf("无效的拉黑目标: %q", rawTarget)
	}
	if strings.ContainsAny(normalized, " \t\r\n;|&$`\"'<>") {
		return "", false, fmt.Errorf("目标包含非法字符: %q", rawTarget)
	}
	plain := stripSingleHostCIDR(normalized)
	if plain == "localhost" || plain == "lan" || plain == "local" {
		return "", false, fmt.Errorf("安全拦截: 禁止拉黑本机主机名 (%s)，防止网关断网", plain)
	}
	var parsedPrefix netip.Prefix
	if isIP {
		var ok bool
		if parsedPrefix, ok = parseAuditIPPrefix(normalized); !ok {
			return "", false, fmt.Errorf("无效的 IP 或 CIDR 目标格式: %q", rawTarget)
		}
		if !parsedPrefix.IsSingleIP() {
			bits, isV4 := parsedPrefix.Bits(), parsedPrefix.Addr().Is4()
			minBits := map[bool]int{true: 8, false: 16}[isV4]
			if strictMask {
				minBits *= 2
			}
			if bits < minBits {
				return "", false, fmt.Errorf("安全拦截: 为防止大面积误伤断网，%s 网段掩码长度须在 /%d 至 /%d 之间 (%s)", map[bool]string{true: "IPv4", false: "IPv6"}[isV4], minBits, map[bool]int{true: 32, false: 128}[isV4], parsedPrefix)
			}
		}
		for _, rp := range protectedReservedPrefixes {
			if parsedPrefix.Overlaps(rp) {
				if parsedPrefix.IsSingleIP() {
					return "", false, fmt.Errorf("安全拦截: 禁止拉黑本机回环、局域网私网、Tailscale 或 FakeIP 保留地址 (%s)", plain)
				}
				return "", false, fmt.Errorf("安全拦截: 目标网段 (%s) 与本机回环、私网、Tailscale 或 FakeIP 保留网段重叠，已拒绝", parsedPrefix)
			}
		}
		for _, bIP := range ProtectedBootstrapIPs {
			if bAddr, pErr := netip.ParseAddr(bIP); pErr == nil && parsedPrefix.Contains(bAddr.Unmap()) {
				return "", false, fmt.Errorf("安全拦截: 目标 (%s) 包含核心基础 DNS 服务器 (%s)，禁止拉黑以防解析瘫痪", parsedPrefix, bIP)
			}
		}
		if lanIP := netx.GetPrimaryLANIPv4(); lanIP != "" {
			if lanAddr, pErr := netip.ParseAddr(lanIP); pErr == nil && parsedPrefix.Contains(lanAddr.Unmap()) {
				return "", false, fmt.Errorf("安全拦截: 目标 (%s) 包含本机局域网网关 IP (%s)，已拒绝", parsedPrefix, lanIP)
			}
		}
		normalized = parsedPrefix.String()
	} else if IsProtectedBootstrapDomain(plain) {
		return "", false, fmt.Errorf("安全拦截: 禁止拉黑核心加密握手/公共 DNS 基础设施域名 (%s)，防止连接中断或隐私降级", plain)
	}
	checkProtected := func(rawHost, kind string) error {
		host := strings.ToLower(strings.TrimSpace(rawHost))
		if host == "" {
			return nil
		}
		if isIP {
			if hAddr, pErr := netip.ParseAddr(host); pErr == nil && parsedPrefix.Contains(hAddr.Unmap()) {
				return fmt.Errorf("安全拦截: 目标 (%s) 包含您正在使用的%s (%s)，禁止拉黑以防断网", parsedPrefix, kind, host)
			}
		} else if plain == host || strings.HasSuffix(host, "."+plain) {
			return fmt.Errorf("安全拦截: 目标 %q 命中您正在使用的%s (%s)，禁止拉黑以防断网", plain, kind, host)
		}
		return nil
	}
	if cfg != nil {
		for _, sub := range cfg.Subs {
			if u, pErr := url.Parse(strings.TrimSpace(sub.URL)); pErr == nil && u.Hostname() != "" {
				if err := checkProtected(u.Hostname(), "订阅节点"); err != nil {
					return "", false, err
				}
			}
		}
		for _, srvDom := range []string{cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain(), strings.TrimSpace(cfg.Server.ServerIP)} {
			if !strings.EqualFold(strings.TrimSpace(srvDom), "node.example.com") {
				if err := checkProtected(srvDom, "自建代理节点"); err != nil {
					return "", false, err
				}
			}
		}
	}
	return normalized, isIP, nil
}

func isRuleSetImportInput(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "ruleset:") {
		return true
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Path != "" {
			p := strings.ToLower(u.Path)
			return strings.HasSuffix(p, ".srs") || strings.HasSuffix(p, ".json")
		}
	}
	return false
}

func upsertBlockRule(cfg *config.Config, normTarget, normSource string, rule config.BlockRule) {
	for i := range cfg.CustomRules.Block {
		t, _ := singbox.NormalizeBlockTarget(cfg.CustomRules.Block[i].Target)
		if t == normTarget && singbox.NormalizeSourceIPCIDR(cfg.CustomRules.Block[i].SourceIP) == normSource {
			cfg.CustomRules.Block[i].Target, cfg.CustomRules.Block[i].SourceIP, cfg.CustomRules.Block[i].Reason = rule.Target, rule.SourceIP, rule.Reason
			if rule.RuleSetURL != "" || rule.RuleCount > 0 || rule.Preview != "" {
				cfg.CustomRules.Block[i].RuleSetURL, cfg.CustomRules.Block[i].RuleCount, cfg.CustomRules.Block[i].Preview = rule.RuleSetURL, rule.RuleCount, rule.Preview
			}
			return
		}
	}
	rule.CreatedAt = cmp.Or(rule.CreatedAt, time.Now().Format(time.RFC3339))
	cfg.CustomRules.Block = append(cfg.CustomRules.Block, rule)
}

func normalizeSourceOpt(rawSourceIP string) (norm, display string, err error) {
	if strings.TrimSpace(rawSourceIP) == "" {
		return "", "", nil
	}
	norm = singbox.NormalizeSourceIPCIDR(rawSourceIP)
	if norm == "" {
		return "", "", fmt.Errorf("无效的源设备 IP 格式: %q", rawSourceIP)
	}
	return norm, stripSingleHostCIDR(norm), nil
}

func (e *Enforcer) saveConfigWithRollback(errPrefix string, rollback func()) (bool, error) {
	if e.configPath == "" {
		return false, nil
	}
	if err := config.Save(e.configPath, e.cfg); err != nil {
		if rollback != nil {
			rollback()
		}
		return false, fmt.Errorf("%s %s 失败: %w", errPrefix, e.configPath, err)
	}
	return true, nil
}

func (e *Enforcer) applyBlockChanges(ctx context.Context, oldBlocks, oldEffective []config.BlockRule, saveErrPrefix string, syncDNS bool, target, source string) (*BlockActionResult, error) {
	res := &BlockActionResult{Target: target, SourceIP: source}
	saved, err := e.saveConfigWithRollback(saveErrPrefix, func() {
		e.cfg.CustomRules.Block = oldBlocks
	})
	if err != nil {
		return nil, err
	}
	res.ConfigSaved = saved
	newEffective := singbox.EffectiveBlockRules(e.cfg)
	if syncDNS {
		res.DNSBlocked, res.DNSMode, _ = SyncDNSBlockRulesForEngine(ctx, e.cfg, DNSBlockSyncOptions{ConfigPath: e.configPath, AdGuardConfigPath: cmp.Or(e.aghConfigPath, constant.AdGuardConfigFile)}, newEffective)
	}
	if sbApplied, sbErr := e.syncSingBoxLayer(ctx, oldEffective, newEffective); sbErr == nil && sbApplied {
		res.SingBoxSynced = true
	}
	return res, nil
}

func (e *Enforcer) Block(ctx context.Context, rawTarget, rawSourceIP, reason string) (*BlockActionResult, error) {
	if isRuleSetImportInput(rawTarget) {
		return e.ImportAndBlockRuleSet(ctx, rawTarget, "", rawSourceIP, reason)
	}
	normTarget, _, err := ValidateTargetSafety(e.cfg, rawTarget)
	if err != nil {
		return nil, err
	}
	normSource, displaySource, err := normalizeSourceOpt(rawSourceIP)
	if err != nil {
		return nil, err
	}
	displayTarget := stripSingleHostCIDR(normTarget)
	oldBlocks, oldEffective := slices.Clone(e.cfg.CustomRules.Block), singbox.EffectiveBlockRules(e.cfg)
	upsertBlockRule(e.cfg, normTarget, normSource, config.BlockRule{Target: displayTarget, SourceIP: displaySource, Reason: cmp.Or(strings.TrimSpace(reason), "设备行为审计手动拉黑")})
	res, err := e.applyBlockChanges(ctx, oldBlocks, oldEffective, "保存黑名单至", true, displayTarget, displaySource)
	if err != nil {
		return nil, err
	}
	res.KilledConnections = e.killMatchingConnections(ctx, displayTarget, displaySource)
	res.Message = fmt.Sprintf("已将 %s 加入双层黑名单 (Sing-Box 路由阻断=%v, DNS 黑名单=%v, 斩断活跃连接=%d 条)", displayTarget, res.SingBoxSynced, res.DNSBlocked, res.KilledConnections)
	return res, nil
}

func (e *Enforcer) BlockBatch(ctx context.Context, items []BlockBatchItem) (*BlockBatchResult, error) {
	if len(items) == 0 {
		return nil, errors.New("批量拉黑列表不能为空")
	}
	oldBlocks, oldEffective := slices.Clone(e.cfg.CustomRules.Block), singbox.EffectiveBlockRules(e.cfg)
	type pending struct{ normTarget, normSource, displayTarget, displaySource, reason string }
	seen, validRules, errs, skipped := make(map[string]struct{}, len(items)), []pending(nil), []string(nil), 0
	for _, item := range items {
		rawTarget := strings.TrimSpace(item.Target)
		if rawTarget == "" || isRuleSetImportInput(rawTarget) {
			errs = append(errs, fmt.Sprintf("不支持批量导入规则集或空目标: %q", item.Target))
			continue
		}
		normTarget, _, err := ValidateTargetSafety(e.cfg, rawTarget)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", rawTarget, err))
			continue
		}
		normSource, displaySource, sErr := normalizeSourceOpt(item.SourceIP)
		if sErr != nil {
			errs = append(errs, fmt.Sprintf("%s: 无效源设备 IP %q", rawTarget, item.SourceIP))
			continue
		}
		if k := normTarget + "|" + normSource; !func() bool {
			_, dup := seen[k]
			seen[k] = struct{}{}
			return dup
		}() {
			validRules = append(validRules, pending{normTarget, normSource, stripSingleHostCIDR(normTarget), displaySource, cmp.Or(strings.TrimSpace(item.Reason), "设备行为审计批量拉黑")})
		} else {
			skipped++
		}
	}
	if len(validRules) == 0 {
		return nil, fmt.Errorf("未通过安全校验，无法执行批量拉黑: %s", strings.Join(errs, "; "))
	}
	nowStr, applied := time.Now().Format(time.RFC3339), make([]BlockBatchItem, 0, len(validRules))
	for _, r := range validRules {
		upsertBlockRule(e.cfg, r.normTarget, r.normSource, config.BlockRule{Target: r.displayTarget, SourceIP: r.displaySource, Reason: r.reason, CreatedAt: nowStr})
		applied = append(applied, BlockBatchItem{Target: r.displayTarget, SourceIP: r.displaySource, Reason: r.reason})
	}
	actRes, err := e.applyBlockChanges(ctx, oldBlocks, oldEffective, "批量保存黑名单至", true, "", "")
	if err != nil {
		return nil, err
	}
	res := &BlockBatchResult{
		OK: true, Added: len(applied), Skipped: skipped, Failed: len(errs),
		ConfigSaved: actRes.ConfigSaved, SingBoxSynced: actRes.SingBoxSynced, DNSBlocked: actRes.DNSBlocked, DNSMode: actRes.DNSMode,
		Applied: applied, Errors: errs,
	}
	for _, r := range applied {
		res.KilledConnections += e.killMatchingConnections(ctx, r.Target, r.SourceIP)
	}
	res.Message = fmt.Sprintf("已批量拉黑 %d 条目标（跳过重复 %d、受保护拒绝 %d，斩断活跃连接 %d 条）", res.Added, res.Skipped, res.Failed, res.KilledConnections)
	return res, nil
}

func (e *Enforcer) Unblock(ctx context.Context, rawTarget, rawSourceIP string) (*BlockActionResult, error) {
	normTarget, _ := singbox.NormalizeBlockTarget(rawTarget)
	if normTarget == "" {
		return nil, fmt.Errorf("无效的解封目标: %q", rawTarget)
	}
	normSource := singbox.NormalizeSourceIPCIDR(rawSourceIP)
	if normSource == "" && singbox.IsBuiltinPCDNTarget(normTarget) {
		return e.SetPCDNBlock(ctx, false)
	}
	displayTarget, displaySource := stripSingleHostCIDR(normTarget), stripSingleHostCIDR(normSource)
	oldBlocks, oldEffective := slices.Clone(e.cfg.CustomRules.Block), singbox.EffectiveBlockRules(e.cfg)
	kept := slices.DeleteFunc(slices.Clone(oldBlocks), func(b config.BlockRule) bool {
		t, _ := singbox.NormalizeBlockTarget(b.Target)
		return t == normTarget && (normSource == "" || singbox.NormalizeSourceIPCIDR(b.SourceIP) == normSource)
	})
	removed := len(oldBlocks) - len(kept)
	if removed == 0 {
		return nil, fmt.Errorf("未在黑名单中找到目标: %s", displayTarget)
	}
	e.cfg.CustomRules.Block = kept
	res, err := e.applyBlockChanges(ctx, oldBlocks, oldEffective, "更新配置文件", true, displayTarget, displaySource)
	if err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("已将 %s 从双层黑名单解封 (移除 %d 条规则)", displayTarget, removed)
	return res, nil
}

func (e *Enforcer) WhitelistAdd(rawTarget string) (string, error) {
	normTarget, isIP := singbox.NormalizeBlockTarget(rawTarget)
	if normTarget == "" || strings.ContainsAny(normTarget, " \t\r\n;|&$`\"'<>") || (!isIP && !isValidAuditDomain(normTarget)) {
		return "", fmt.Errorf("无效的白名单目标: %q", rawTarget)
	}
	displayTarget, oldList := stripSingleHostCIDR(normTarget), slices.Clone(e.cfg.Audit.Whitelist)
	if !slices.ContainsFunc(e.cfg.Audit.Whitelist, func(item string) bool {
		t, _ := singbox.NormalizeBlockTarget(item)
		return t == normTarget || strings.EqualFold(strings.TrimSpace(item), displayTarget)
	}) {
		e.cfg.Audit.Whitelist = append(e.cfg.Audit.Whitelist, displayTarget)
	}
	if _, err := e.saveConfigWithRollback("保存信任白名单至", func() { e.cfg.Audit.Whitelist = oldList }); err != nil {
		return "", err
	}
	return displayTarget, nil
}
func (e *Enforcer) WhitelistRemove(rawTarget string) (string, error) {
	normTarget, _ := singbox.NormalizeBlockTarget(rawTarget)
	trimmed := strings.ToLower(strings.TrimSpace(rawTarget))
	if normTarget == "" && trimmed == "" {
		return "", fmt.Errorf("无效的白名单目标: %q", rawTarget)
	}
	displayTarget, oldList := cmp.Or(stripSingleHostCIDR(normTarget), trimmed), slices.Clone(e.cfg.Audit.Whitelist)
	kept := slices.DeleteFunc(slices.Clone(oldList), func(item string) bool {
		t, _ := singbox.NormalizeBlockTarget(item)
		return (normTarget != "" && t == normTarget) || strings.EqualFold(strings.TrimSpace(item), displayTarget)
	})
	if len(kept) == len(oldList) {
		return "", fmt.Errorf("未在信任白名单中找到目标: %s", displayTarget)
	}
	e.cfg.Audit.Whitelist = kept
	if _, err := e.saveConfigWithRollback("更新配置文件", func() { e.cfg.Audit.Whitelist = oldList }); err != nil {
		return "", err
	}
	return displayTarget, nil
}
func blockedRuleSetSummaryPath(tag string) string {
	return filepath.Join(os.TempDir(), "singctl-block-rs-"+singbox.SanitizeRuleSetTag(tag)+".json")
}
func (e *Enforcer) ImportAndBlockRuleSet(ctx context.Context, rawInput, customTag, rawSourceIP, reason string) (*BlockActionResult, error) {
	spec, err := ParseRuleSetImportSpec(rawInput, customTag, rawSourceIP)
	if err != nil {
		return nil, err
	}
	if spec.Tag == singbox.BuiltinPCDNRuleSetTag && spec.NormSource == "" {
		return e.SetPCDNBlock(ctx, true)
	}
	ruleSetDir := e.ruleSetDir()
	_ = os.MkdirAll(ruleSetDir, 0755)
	dstSRSPath := filepath.Join(ruleSetDir, spec.Tag+".srs")
	rawData, err := e.FetchRuleSetPayload(ctx, spec, dstSRSPath)
	if err != nil {
		return nil, err
	}
	sbBin := singbox.FindSingBoxBin()
	if e != nil && e.resolveSingBoxBin != nil {
		sbBin = e.resolveSingBoxBin()
	}
	srsBytes, parsed, isJSON, err := compileOrDecompileRuleSet(ctx, rawData, sbBin)
	if err != nil {
		return nil, err
	}
	ruleCount, samples, err := ValidateDecompiledRuleSetSafety(e.cfg, spec.Tag, &parsed)
	if err != nil {
		return nil, err
	}
	if err := persistImportedRuleSetFiles(ruleSetDir, dstSRSPath, spec, srsBytes, isJSON, &parsed); err != nil {
		return nil, err
	}
	displayTarget, preview := "ruleset:"+spec.Tag, strings.Join(samples, ", ")
	if ruleCount > len(samples) && preview != "" {
		preview += fmt.Sprintf(" 等共 %d 条", ruleCount)
	}
	if strings.TrimSpace(reason) == "" || reason == "WebUI 手动拉黑" {
		if appLabel, ok := ruleSetAppDisplayNames[spec.Tag]; ok {
			reason = "规则集整包封禁: " + appLabel
		} else {
			reason = "规则集整包封禁 (" + spec.Tag + ")"
		}
	}
	oldBlocks, oldEffective := slices.Clone(e.cfg.CustomRules.Block), singbox.EffectiveBlockRules(e.cfg)
	upsertBlockRule(e.cfg, displayTarget, spec.NormSource, config.BlockRule{
		Target: displayTarget, SourceIP: spec.DisplaySource, Reason: reason,
		RuleSetURL: spec.SourceURL, RuleCount: ruleCount, Preview: preview,
	})
	res, err := e.applyBlockChanges(ctx, oldBlocks, oldEffective, "保存黑名单至", false, displayTarget, spec.DisplaySource)
	if err != nil {
		return nil, err
	}
	res.KilledConnections = e.killMatchingRuleSetConnections(ctx, &parsed, spec.DisplaySource)
	res.Message = fmt.Sprintf("已导入并封禁规则集 %s (含 %d 条规则, Sing-Box 原生阻断=%v, 斩断活跃连接=%d 条)", spec.Tag, ruleCount, res.SingBoxSynced, res.KilledConnections)
	return res, nil
}
func (e *Enforcer) ruleSetDir() string {
	dir := filepath.Dir(e.sbConfigPath)
	if dir == "" || dir == "." {
		dir = constant.SingBoxConfigDir
	}
	return filepath.Join(dir, "rule_sets")
}
func (e *Enforcer) SetPCDNBlock(ctx context.Context, enabled bool) (*BlockActionResult, error) {
	oldBlocks, oldPCDN, oldEffective := slices.Clone(e.cfg.CustomRules.Block), e.cfg.Audit.PCDNBlock, singbox.EffectiveBlockRules(e.cfg)
	e.cfg.Audit.SetPCDNBlock(enabled)
	if !enabled && len(e.cfg.CustomRules.Block) > 0 {
		e.cfg.CustomRules.Block = slices.DeleteFunc(slices.Clone(e.cfg.CustomRules.Block), func(b config.BlockRule) bool {
			norm, _ := singbox.NormalizeBlockTarget(b.Target)
			return singbox.IsBuiltinPCDNTarget(norm) && strings.TrimSpace(b.SourceIP) == ""
		})
	}
	if enabled && e.sbConfigPath != "" {
		_, _, _ = singbox.EnsureBuiltinPCDNRuleSetFile(ctx, e.ruleSetDir())
	}
	res := &BlockActionResult{Target: singbox.BuiltinPCDNRuleSetTarget}
	saved, err := e.saveConfigWithRollback("保存防 PCDN 开关至", func() {
		e.cfg.CustomRules.Block, e.cfg.Audit.PCDNBlock = oldBlocks, oldPCDN
	})
	if err != nil {
		return nil, err
	}
	res.ConfigSaved = saved
	if sbApplied, sbErr := e.syncSingBoxLayer(ctx, oldEffective, singbox.EffectiveBlockRules(e.cfg)); sbErr == nil && sbApplied {
		res.SingBoxSynced = true
	} else if sbErr != nil && e.sbConfigPath != "" {
		res.Message = fmt.Sprintf("防 PCDN 状态已保存，但 sing-box 同步异常: %v", sbErr)
		return res, sbErr
	}
	if enabled {
		res.KilledConnections = e.killMatchingBuiltinPCDNConnections(ctx)
		res.Message = fmt.Sprintf("已开启内置防 PCDN 拦截 (%d 组调度与拉流域名, Sing-Box 原生阻断=%v, 斩断存量连接=%d 条)", len(singbox.BuiltinPCDNDomainSuffixes), res.SingBoxSynced, res.KilledConnections)
	} else {
		res.Message = fmt.Sprintf("已关闭内置防 PCDN 拦截 (Sing-Box 已移除规则=%v)", res.SingBoxSynced)
	}
	return res, nil
}
func (e *Enforcer) EnsureDefaultPCDNBlock(ctx context.Context) (bool, error) {
	if e == nil || e.cfg == nil || !e.cfg.NeedsSingBox() || !e.cfg.Audit.IsPCDNBlockEnabled() || e.sbConfigPath == "" {
		return false, nil
	}
	rawBytes, err := os.ReadFile(e.sbConfigPath)
	if err != nil || hasActiveBuiltinPCDNRuleSet(rawBytes) {
		return false, nil
	}
	_, _, _ = singbox.EnsureBuiltinPCDNRuleSetFile(ctx, e.ruleSetDir())
	oldWithoutBuiltin := make([]config.BlockRule, 0, len(e.cfg.CustomRules.Block)+1)
	oldWithoutBuiltin = append(oldWithoutBuiltin, singbox.BuiltinPCDNBlockRule())
	for _, b := range e.cfg.CustomRules.Block {
		if norm, _ := singbox.NormalizeBlockTarget(b.Target); !(singbox.IsBuiltinPCDNTarget(norm) && strings.TrimSpace(b.SourceIP) == "") {
			oldWithoutBuiltin = append(oldWithoutBuiltin, b)
		}
	}
	sbApplied, sbErr := e.syncSingBoxLayer(ctx, oldWithoutBuiltin, singbox.EffectiveBlockRules(e.cfg))
	if sbErr != nil {
		return false, sbErr
	}
	if sbApplied {
		_ = e.killMatchingBuiltinPCDNConnections(ctx)
	}
	return sbApplied, nil
}
func ValidateLANDeviceIP(rawIP string) (string, error) {
	s := strings.TrimSpace(rawIP)
	if s == "" || strings.ContainsAny(s, " \t\r\n;|&$`\"'<>") {
		return "", fmt.Errorf("无效或包含非法字符的设备 IP: %q", rawIP)
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if !p.IsSingleIP() {
			return "", fmt.Errorf("仅支持对单个局域网设备 IP 配置开关: %q", rawIP)
		}
		s = p.Addr().String()
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("无效的设备 IP 格式: %q", rawIP)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("安全拦截: 禁止修改本机回环或保留地址 %s 的外网策略", addr.String())
	}
	if !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
		return "", fmt.Errorf("安全拦截: %s 非私网/局域网设备地址，拒绝加入直连控制列表", addr.String())
	}
	return addr.String(), nil
}

func (e *Enforcer) SetDeviceOverseasAccess(ctx context.Context, rawDeviceIP string, allowOverseas bool) (*DeviceAccessResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	normIP, err := ValidateLANDeviceIP(rawDeviceIP)
	if err != nil {
		return nil, err
	}
	oldList := slices.Clone(e.cfg.Audit.DirectDevices)
	e.cfg.Audit.SetDeviceOverseasAllowed(normIP, allowOverseas)
	res := &DeviceAccessResult{OK: true, DeviceIP: normIP, AllowOverseas: allowOverseas, DirectDevices: slices.Clone(e.cfg.Audit.DirectDevices)}
	saved, err := e.saveConfigWithRollback("保存设备外网开关至", func() {
		e.cfg.Audit.DirectDevices = oldList
	})
	if err != nil {
		return nil, err
	}
	res.ConfigSaved = saved
	if sbApplied, sbErr := e.syncSingBoxWith(ctx, "direct-dev", true, func(raw string) (string, error) {
		return singbox.SyncDirectDevicesInConfigJSON(raw, e.cfg.Audit.DirectDevices)
	}); sbErr == nil && sbApplied {
		res.SingBoxSynced = true
	} else if sbErr != nil && e.sbConfigPath != "" {
		res.Message = fmt.Sprintf("配置已保存，但 sing-box 同步异常: %v", sbErr)
		return res, sbErr
	}
	res.KilledConnections = e.killConnectionsMatching(ctx, normIP, func(_, _ string) bool {
		return true
	})
	if e.cfg != nil && e.cfg.IsDelegatedMode() {
		if sideIP := strings.TrimSpace(e.cfg.Gateway.SideRouterIP); sideIP != "" {
			res.Message = fmt.Sprintf("已更新主路由本地配置 %s；当前处于旁路由托管模式，单设备外网分流请前往旁路由 (%s:8090) 的「行为与审计」页面设置", normIP, sideIP)
		} else {
			res.Message = fmt.Sprintf("已更新主路由本地配置 %s；当前处于旁路由托管模式，单设备外网分流请前往旁路由「行为与审计」页面设置", normIP)
		}
		return res, nil
	}
	if allowOverseas {
		res.Message = fmt.Sprintf("已允许 %s 访问外网（恢复 sing-box 分流, 断开存量连接=%d 条）", normIP, res.KilledConnections)
	} else {
		res.Message = fmt.Sprintf("已限制 %s 禁止走海外代理（全部流量直连 Direct, 断开存量连接=%d 条）", normIP, res.KilledConnections)
	}
	return res, nil
}

// SyncDirectDevicesLive 仅同步当前 DirectDevices 列表至 sing-box 运行态并断开变更设备存量连接，不重复写入 YAML 配置。
func (e *Enforcer) SyncDirectDevicesLive(ctx context.Context, changedIPs []string) (bool, int, error) {
	if e == nil || e.cfg == nil {
		return false, 0, nil
	}
	ctx = cmp.Or(ctx, context.Background())
	applied, err := e.syncSingBoxWith(ctx, "direct-dev", true, func(raw string) (string, error) {
		return singbox.SyncDirectDevicesInConfigJSON(raw, e.cfg.Audit.DirectDevices)
	})
	if err != nil {
		return applied, 0, err
	}
	killed := 0
	for _, rawIP := range changedIPs {
		normIP, vErr := ValidateLANDeviceIP(rawIP)
		if vErr != nil {
			continue
		}
		killed += e.killConnectionsMatching(ctx, normIP, func(_, _ string) bool { return true })
	}
	return applied, killed, nil
}
