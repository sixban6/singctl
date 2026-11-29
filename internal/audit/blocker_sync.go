// 文件职责：负责审计黑名单对 DNS 层与 sing-box 路由层的原子同步、规则集整包导入解析校验及 Clash 存量连接匹配掐断。
package audit

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"singctl/internal/adguard"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/localdns"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"slices"
	"strings"
	"time"
)

func (e *Enforcer) killMatchingBuiltinPCDNConnections(ctx context.Context) int {
	var parsed DecompiledSRS
	if json.Unmarshal(singbox.BuiltinPCDNRuleSetJSON(), &parsed) != nil {
		return 0
	}
	return e.killMatchingRuleSetConnections(ctx, &parsed, "")
}
func hasActiveBuiltinPCDNRuleSet(rawBytes []byte) bool {
	var root struct {
		DNS *struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
		Route struct {
			RuleSet []map[string]any `json:"rule_set"`
			Rules   []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if json.Unmarshal(rawBytes, &root) != nil {
		return false
	}
	hasDef := false
	for _, rs := range root.Route.RuleSet {
		if tag, _ := rs["tag"].(string); tag != singbox.BuiltinPCDNRuleSetTag {
			continue
		}
		switch typ, _ := rs["type"].(string); typ {
		case "local":
			hasDef = rs["path"] != "" && singbox.IsBuiltinPCDNRuleSetFileCurrent(rs["path"].(string))
		case "inline":
			if arr, ok := rs["rules"].([]any); ok && len(arr) > 0 {
				if first, ok := arr[0].(map[string]any); ok {
					if ds, ok := first["domain_suffix"].([]any); ok && len(ds) == len(singbox.BuiltinPCDNDomainSuffixes) {
						hasDef = true
					}
				}
			}
		}
	}
	if !hasDef {
		return false
	}
	ruleMatchesBuiltin := func(rules []map[string]any) bool {
		for _, r := range rules {
			if act, _ := r["action"].(string); act != "reject" {
				continue
			}
			if _, hasSrc := r["source_ip_cidr"]; hasSrc {
				continue
			}
			switch rs := r["rule_set"].(type) {
			case string:
				if rs == singbox.BuiltinPCDNRuleSetTag {
					return true
				}
			case []any:
				if slices.Contains(rs, any(singbox.BuiltinPCDNRuleSetTag)) {
					return true
				}
			}
		}
		return false
	}
	return ruleMatchesBuiltin(root.Route.Rules) && (root.DNS == nil || ruleMatchesBuiltin(root.DNS.Rules))
}

type DNSBlockSyncOptions struct {
	ConfigPath, AdGuardBinPath, AdGuardConfigPath         string
	SmartDNSBinPath, SmartDNSConfigFile, SmartDNSRulesDir string
	ServiceMgr                                            servicemgr.Manager
}

func SyncDNSBlockRulesForEngine(ctx context.Context, cfg *config.Config, opts DNSBlockSyncOptions, blocks []config.BlockRule) (bool, string, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	configured := cfg.DNS.GetEngine()
	tryDirectAGHYAML := func() (bool, string, error) {
		if _, err := os.Stat(opts.AdGuardConfigPath); err == nil {
			_, syncErr := adguard.SyncUserBlockRulesYAML(opts.AdGuardConfigPath, blocks)
			return syncErr == nil, "yaml_file", syncErr
		}
		return false, "not_installed", nil
	}
	if configured != constant.DNSEngineSmartDNS && opts.AdGuardConfigPath != "" && opts.AdGuardConfigPath != constant.AdGuardConfigFile {
		if ok, mode, err := tryDirectAGHYAML(); ok || err != nil || configured == constant.DNSEngineAdGuard {
			return ok, mode, err
		}
	}
	reg := localdns.NewRegistry(cfg, localdns.EngineDeps{
		ConfigPath: opts.ConfigPath, AdGuardBinPath: opts.AdGuardBinPath, AdGuardConfigPath: opts.AdGuardConfigPath,
		SmartDNSBinPath: opts.SmartDNSBinPath, SmartDNSConfigFile: opts.SmartDNSConfigFile,
		SmartDNSRulesDir: opts.SmartDNSRulesDir, ServiceMgr: opts.ServiceMgr,
	})
	var eng localdns.Engine
	switch configured {
	case constant.DNSEngineSmartDNS:
		eng, _ = reg.Get(constant.DNSEngineSmartDNS)
	case constant.DNSEngineAdGuard:
		if opts.AdGuardConfigPath != "" && opts.AdGuardConfigPath != constant.AdGuardConfigFile {
			return tryDirectAGHYAML()
		}
		return adguard.NewManager(cfg, opts.ConfigPath).SyncBlockRules(ctx, blocks)
	default:
		if active := reg.ActiveEngine(); active != nil && active.IsInstalled() {
			eng = active
		}
	}
	if eng == nil {
		return false, "not_installed", nil
	}
	return eng.SyncBlockRules(ctx, blocks)
}
func (e *Enforcer) syncSingBoxWith(ctx context.Context, tag string, ignoreNotExist bool, transform func(string) (string, error)) (bool, error) {
	if strings.TrimSpace(e.sbConfigPath) == "" {
		return false, nil
	}
	rawBytes, err := os.ReadFile(e.sbConfigPath)
	if err != nil {
		if ignoreNotExist && os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	updatedJSON, err := transform(string(rawBytes))
	if err != nil {
		return false, err
	}
	if err := singbox.ApplyLiveSingBoxConfig(ctx, e.sbConfigPath, e.sbWorkConfigPath, updatedJSON, tag); err != nil {
		return false, err
	}
	if baseRaw, bErr := singbox.LoadBaseSnapshot(e.sbConfigPath); bErr == nil && strings.TrimSpace(baseRaw) != "" {
		if updatedBase, uErr := transform(baseRaw); uErr == nil {
			_ = singbox.SaveBaseSnapshot(e.sbConfigPath, updatedBase)
		}
	}
	return true, nil
}
func (e *Enforcer) syncSingBoxLayer(ctx context.Context, oldBlocks, newBlocks []config.BlockRule) (bool, error) {
	return e.syncSingBoxWith(ctx, "audit", false, func(raw string) (string, error) { return singbox.SyncBlockRulesInConfigJSON(raw, oldBlocks, newBlocks) })
}

type RuleSetImportSpec struct{ Tag, SourceURL, NormSource, DisplaySource string }

func ParseRuleSetImportSpec(rawInput, customTag, rawSourceIP string) (RuleSetImportSpec, error) {
	rawInput = strings.TrimSpace(rawInput)
	if rawInput == "" {
		return RuleSetImportSpec{}, fmt.Errorf("规则集地址不能为空")
	}
	normSource, displaySource, err := normalizeSourceOpt(rawSourceIP)
	if err != nil {
		return RuleSetImportSpec{}, err
	}
	var tag, sourceURL string
	if strings.HasPrefix(strings.ToLower(rawInput), "ruleset:") {
		tag = singbox.SanitizeRuleSetTag(rawInput[len("ruleset:"):])
		if singbox.IsBuiltinPCDNTag(tag) {
			tag = singbox.BuiltinPCDNRuleSetTag
		}
	} else {
		u, uErr := url.Parse(rawInput)
		if uErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return RuleSetImportSpec{}, fmt.Errorf("无效的规则集 URL: %q (需以 http:// 或 https:// 开头)", rawInput)
		}
		sourceURL, tag = rawInput, singbox.SanitizeRuleSetTag(cmp.Or(strings.TrimSpace(customTag), filepath.Base(u.Path)))
		if tag != "" && !strings.HasPrefix(tag, "geosite-") && !strings.HasPrefix(tag, "geoip-") && !strings.HasPrefix(tag, "block-") {
			tag = "block-" + tag
		}
	}
	if tag == "" {
		return RuleSetImportSpec{}, fmt.Errorf("无法从输入提取有效的规则集标识: %q", rawInput)
	}
	return RuleSetImportSpec{Tag: tag, SourceURL: sourceURL, NormSource: normSource, DisplaySource: displaySource}, nil
}
func (e *Enforcer) FetchRuleSetPayload(ctx context.Context, spec RuleSetImportSpec, dstSRSPath string) ([]byte, error) {
	if spec.Tag == singbox.BuiltinPCDNRuleSetTag {
		return singbox.BuiltinPCDNRuleSetJSON(), nil
	}
	if spec.SourceURL != "" {
		mirrorURL, client, lastErr := "", &http.Client{Timeout: 12 * time.Second}, error(nil)
		if e != nil && e.cfg != nil {
			mirrorURL = e.cfg.GitHub.MirrorURL
		}
		if e != nil && e.httpClient != nil {
			client = e.httpClient
		}
		for _, cand := range netx.BuildGitHubDownloadCandidates(spec.SourceURL, mirrorURL) {
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, cand, nil)
			if rErr != nil {
				lastErr = rErr
				continue
			}
			resp, doErr := client.Do(req)
			if doErr != nil {
				lastErr = doErr
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 12 {
				return body, nil
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if localBytes, err := os.ReadFile(dstSRSPath); err == nil && len(localBytes) > 16 {
			return localBytes, nil
		}
		return nil, fmt.Errorf("下载规则集失败 (%s): %v", spec.SourceURL, lastErr)
	}
	localBytes, err := os.ReadFile(dstSRSPath)
	if err != nil || len(localBytes) <= 16 {
		return nil, fmt.Errorf("本地未找到规则集文件 %s，请提供完整的 .srs / .json 下载 URL", dstSRSPath)
	}
	return localBytes, nil
}
func runSingBoxRuleSetCmd(ctx context.Context, sbBin, action, tmpExt string, rawData []byte, outFile string) ([]byte, error) {
	inPath := filepath.Join(os.TempDir(), fmt.Sprintf("singctl-rs-%d.%s", time.Now().UnixNano(), tmpExt))
	_ = os.WriteFile(inPath, rawData, 0600)
	defer os.Remove(inPath)
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, sbBin, "rule-set", action, inPath, "-o", outFile).CombinedOutput()
	if err != nil {
		return out, err
	}
	if outFile != "/dev/stdout" {
		b, _ := os.ReadFile(outFile)
		_ = os.Remove(outFile)
		return b, nil
	}
	return out, nil
}
func compileOrDecompileRuleSet(ctx context.Context, rawData []byte, sbBin string) (srsBytes []byte, parsed DecompiledSRS, isJSON bool, err error) {
	if strings.HasPrefix(strings.TrimSpace(string(rawData)), "{") {
		if json.Unmarshal(rawData, &parsed) != nil || len(parsed.Rules) == 0 {
			return nil, DecompiledSRS{}, true, fmt.Errorf("无效的 sing-box 源码规则集 JSON 格式")
		}
		if sbBin == "" {
			return append([]byte("SRS\x02"), rawData...), parsed, true, nil
		}
		outFile := filepath.Join(os.TempDir(), fmt.Sprintf("singctl-rs-%d.srs", time.Now().UnixNano()))
		srsBytes, compErr := runSingBoxRuleSetCmd(ctx, sbBin, "compile", "json", rawData, outFile)
		if compErr != nil {
			_ = os.Remove(outFile)
			return nil, DecompiledSRS{}, true, fmt.Errorf("编译 JSON 规则集为 .srs 失败: %v (%s)", compErr, strings.TrimSpace(string(srsBytes)))
		}
		return srsBytes, parsed, true, nil
	}
	if strings.HasPrefix(string(rawData), "SRS") || strings.HasPrefix(string(rawData), "RULE") {
		if sbBin != "" {
			if out, decErr := runSingBoxRuleSetCmd(ctx, sbBin, "decompile", "srs", rawData, "/dev/stdout"); decErr == nil && len(out) > 0 {
				_ = json.Unmarshal(out, &parsed)
			}
		}
		return rawData, parsed, false, nil
	}
	return nil, DecompiledSRS{}, false, fmt.Errorf("不支持的规则集文件格式（仅支持 sing-box 二进制 .srs 或源码 .json 规则集）")
}
func ValidateDecompiledRuleSetSafety(cfg *config.Config, tag string, parsed *DecompiledSRS) (ruleCount int, samples []string, err error) {
	if parsed == nil {
		return 0, nil, nil
	}
	addSample := func(s string) {
		if len(samples) < 8 && !slices.Contains(samples, s) {
			samples = append(samples, s)
		}
	}
	for _, r := range parsed.Rules {
		for _, d := range append(slices.Clone(r.Domain), r.DomainSuffix...) {
			if d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "."); d != "" {
				if _, _, safeErr := ValidateTargetSafety(cfg, d); safeErr != nil {
					return 0, nil, fmt.Errorf("规则集安全校验未通过 (%s): %w", tag, safeErr)
				}
				ruleCount++
				addSample(d)
			}
		}
		for _, kw := range r.DomainKeyword {
			if kw = strings.TrimSpace(kw); kw != "" {
				ruleCount++
				addSample("kw:" + kw)
			}
		}
		for _, cidr := range r.IPCIDR {
			if cidr = strings.TrimSpace(cidr); cidr != "" {
				if _, _, safeErr := validateTargetSafety(cfg, cidr, false); safeErr != nil {
					return 0, nil, fmt.Errorf("规则集安全校验未通过 (%s): %w", tag, safeErr)
				}
				ruleCount++
				addSample(cidr)
			}
		}
	}
	return ruleCount, samples, nil
}
func persistImportedRuleSetFiles(ruleSetDir, dstSRSPath string, spec RuleSetImportSpec, srsBytes []byte, isJSON bool, parsed *DecompiledSRS) error {
	if err := fsx.WriteAtomic(dstSRSPath, srsBytes, 0644); err != nil {
		return fmt.Errorf("保存规则集文件失败: %w", err)
	}
	if spec.SourceURL != "" && !isJSON {
		singbox.RecordRuleSetManifest(ruleSetDir, spec.Tag, spec.SourceURL, "binary")
	}
	if summaryBytes, err := json.Marshal(parsed); err == nil {
		_ = fsx.WriteAtomic0600(blockedRuleSetSummaryPath(spec.Tag), summaryBytes)
	}
	return nil
}
func (e *Enforcer) killConnectionsMatching(ctx context.Context, sourcePlain string, matchFn func(host, destIP string) bool) int {
	if e == nil || matchFn == nil || len(e.clashEndpoints) == 0 {
		return 0
	}
	cli, killed := clashapi.NewClient(clashapi.Options{RequestTimeout: 2 * time.Second, HTTPClient: e.httpClient}), 0
	for _, ep := range e.clashEndpoints {
		parsed, err := cli.ConnectionsAt(ctx, ep, e.clashSecret)
		if err != nil {
			continue
		}
		for _, conn := range parsed.Connections {
			if sourcePlain != "" && strings.TrimSpace(conn.Metadata.SourceIP) != sourcePlain {
				continue
			}
			host := strings.ToLower(cmp.Or(strings.TrimSpace(conn.Metadata.SniffHost), strings.TrimSpace(conn.Metadata.Host)))
			if matchFn(host, strings.TrimSpace(conn.Metadata.DestinationIP)) && cli.CloseConnectionAt(ctx, ep, e.clashSecret, conn.ID) == nil {
				killed++
			}
		}
		break
	}
	return killed
}
func (e *Enforcer) killMatchingConnections(ctx context.Context, targetPlain, sourcePlain string) int {
	targetPrefix, targetIsIPPrefix := parseAuditIPPrefix(targetPlain)
	return e.killConnectionsMatching(ctx, sourcePlain, func(host, destIP string) bool {
		if destIP == targetPlain || host == targetPlain || strings.HasSuffix(host, "."+targetPlain) {
			return true
		}
		if targetIsIPPrefix {
			for _, cand := range []string{destIP, host} {
				if addr, err := netip.ParseAddr(cand); err == nil && targetPrefix.Contains(addr.Unmap()) {
					return true
				}
			}
		}
		return false
	})
}
func matchDecompiledRuleSet(parsed *DecompiledSRS, host, destIP string) bool {
	if parsed == nil {
		return false
	}
	host, destIP = strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(destIP)
	parsedIP := net.ParseIP(destIP)
	if parsedIP == nil && net.ParseIP(host) != nil {
		parsedIP = net.ParseIP(host)
	}
	for _, r := range parsed.Rules {
		if host != "" && (slices.ContainsFunc(r.Domain, func(d string) bool { return strings.EqualFold(host, strings.TrimSpace(d)) }) ||
			slices.ContainsFunc(r.DomainSuffix, func(ds string) bool {
				s := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ds), "."))
				return s != "" && (host == s || strings.HasSuffix(host, "."+s))
			}) ||
			slices.ContainsFunc(r.DomainKeyword, func(kw string) bool {
				k := strings.ToLower(strings.TrimSpace(kw))
				return k != "" && strings.Contains(host, k)
			})) {
			return true
		}
		if parsedIP != nil && slices.ContainsFunc(r.IPCIDR, func(cidr string) bool {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
			return err == nil && ipNet != nil && ipNet.Contains(parsedIP)
		}) {
			return true
		}
	}
	return false
}
func loadBlockedRuleSetSummary(tag string) *DecompiledSRS {
	data, err := os.ReadFile(blockedRuleSetSummaryPath(tag))
	if err != nil || len(data) == 0 {
		return nil
	}
	var parsed DecompiledSRS
	if json.Unmarshal(data, &parsed) != nil {
		return nil
	}
	return &parsed
}
func (e *Enforcer) killMatchingRuleSetConnections(ctx context.Context, parsed *DecompiledSRS, sourcePlain string) int {
	if parsed == nil || len(parsed.Rules) == 0 {
		return 0
	}
	return e.killConnectionsMatching(ctx, sourcePlain, func(host, destIP string) bool { return matchDecompiledRuleSet(parsed, host, destIP) })
}
