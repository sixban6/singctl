// 文件职责：实现 sing-box 低内存规则集裁剪（geosite-ad2）、自适应 Go 内存上限（GOMEMLIMIT/GOGC）计算与基础日志 256KiB 限流。
package singbox

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

const (
	LowMemoryUltraRAMBytes    uint64 = sysinfo.UltraLowMemoryThresholdBytes
	LowMemoryStandardRAMBytes uint64 = sysinfo.LowMemoryThresholdBytes
	LowMemoryBasicLogMaxBytes int64  = 256 * 1024
	TmpCacheFilePath                 = "/tmp/sing-box-cache.db"
	prunedHeavyAdRuleSetTag          = "geosite-ad2"
)

func readHostTotalRAMBytes() uint64 { return sysinfo.TotalRAMBytes() }
func (g *ConfigGenerator) SetTotalRAMBytes(totalRAMBytes uint64) {
	if g != nil {
		g.totalRAMOverride.Store(&totalRAMBytes)
	}
}
func (g *ConfigGenerator) EffectiveLowMemory() bool {
	if g == nil {
		return false
	}
	if p := g.totalRAMOverride.Load(); p != nil {
		return g.config.EffectiveLowMemory(*p)
	}
	if g.config != nil {
		if norm, ok := config.NormalizeLowMemoryMode(string(g.config.LowMemory)); ok && norm != config.LowMemoryAuto {
			return norm == config.LowMemoryOn
		}
	}
	return g.config.EffectiveLowMemory(readHostTotalRAMBytes()) || sysinfo.IsLowMemoryHost()
}
func (g *ConfigGenerator) ShouldUseTmpCacheFile() bool {
	if g == nil {
		return false
	}
	if g.EffectiveLowMemory() {
		return true
	}
	isOpenWrt, isLowFlash := sysinfo.IsOpenWrt, sysinfo.IsLowFlashHost
	if g.isOpenWrtProbe != nil {
		isOpenWrt = g.isOpenWrtProbe
	}
	if g.isLowFlashProbe != nil {
		isLowFlash = g.isLowFlashProbe
	}
	return isOpenWrt() || isLowFlash()
}
func relocateTmpCacheFileInDoc(doc *sboption.Document) bool {
	if doc == nil || doc.Experimental == nil || doc.Experimental.CacheFile == nil {
		return false
	}
	cf := doc.Experimental.CacheFile
	if (cf.Enabled != nil && !*cf.Enabled) || strings.HasPrefix(strings.TrimSpace(cf.Path), "/tmp/") {
		return false
	}
	cf.Path = TmpCacheFilePath
	return true
}
func CleanupLegacyFlashCacheDB(configPath, configJSON string) bool {
	cleanCfg := strings.TrimSpace(configPath)
	if cleanCfg == "" || strings.TrimSpace(configJSON) == "" {
		return false
	}
	doc, err := sboption.ParseDocument([]byte(configJSON))
	if err != nil || doc.Experimental == nil || doc.Experimental.CacheFile == nil {
		return false
	}
	curPath, legacyPath := strings.TrimSpace(doc.Experimental.CacheFile.Path), filepath.Join(filepath.Dir(cleanCfg), "cache.db")
	if !strings.HasPrefix(curPath, "/tmp/") || filepath.Clean(legacyPath) == filepath.Clean(curPath) {
		return false
	}
	info, err := os.Stat(legacyPath)
	return err == nil && !info.IsDir() && os.Remove(legacyPath) == nil
}
func PruneLowMemoryRuleSetsJSON(rawJSON string) (string, bool, error) {
	return patchDocumentJSON(rawJSON, marshalPrettyNL, true, "", func(doc *sboption.Document) (bool, error) { return pruneLowMemoryRuleSetsInDoc(doc), nil })
}
func pruneLowMemoryRuleSetsInDoc(doc *sboption.Document) bool {
	if doc == nil {
		return false
	}
	changed := false
	if doc.DNS != nil && len(doc.DNS.Rules) > 0 {
		before, next := len(doc.DNS.Rules), stripRuleSetTagFromDNSRules(doc.DNS.Rules, prunedHeavyAdRuleSetTag)
		if len(next) != before || rulesContainTag(doc.DNS.Rules, prunedHeavyAdRuleSetTag, func(r sboption.DNSRule) ([]string, []sboption.DNSRule) {
			return r.RuleSet.Slice(), r.Rules
		}) {
			doc.DNS.Rules, changed = next, true
		}
	}
	if doc.Route != nil {
		if len(doc.Route.Rules) > 0 {
			before, next := len(doc.Route.Rules), stripRuleSetTagFromRouteRules(doc.Route.Rules, prunedHeavyAdRuleSetTag)
			if len(next) != before || rulesContainTag(doc.Route.Rules, prunedHeavyAdRuleSetTag, func(r sboption.RouteRule) ([]string, []sboption.RouteRule) {
				return r.RuleSet.Slice(), r.Rules
			}) {
				doc.Route.Rules, changed = next, true
			}
		}
		if len(doc.Route.RuleSet) > 0 {
			kept := slices.DeleteFunc(slices.Clone(doc.Route.RuleSet), func(rs sboption.RuleSet) bool { return strings.TrimSpace(rs.Tag) == prunedHeavyAdRuleSetTag })
			if len(kept) != len(doc.Route.RuleSet) {
				changed = true
				if len(kept) == 0 {
					doc.Route.RuleSet = nil
				} else {
					doc.Route.RuleSet = kept
				}
			}
		}
	}
	return changed
}
func rulesContainTag[R any](rules []R, target string, inspect func(R) ([]string, []R)) bool {
	for _, r := range rules {
		tags, subs := inspect(r)
		for _, t := range tags {
			if strings.TrimSpace(t) == target {
				return true
			}
		}
		if len(subs) > 0 && rulesContainTag(subs, target, inspect) {
			return true
		}
	}
	return false
}
func ComputeSingBoxMemoryEnvForMode(totalRAMBytes uint64, workMode string) (gomemlimit, gogc string) {
	const mib uint64 = 1024 * 1024
	switch {
	case totalRAMBytes == 0:
		return "", ""
	case sysinfo.IsUltraLowMemoryRAM(totalRAMBytes):
		if strings.EqualFold(strings.TrimSpace(workMode), config.WorkModeAudit) {
			return "20MiB", "25"
		}
		return "28MiB", "30"
	case sysinfo.IsLowMemoryRAM(totalRAMBytes):
		return "44MiB", "50"
	case totalRAMBytes <= 1024*mib:
		return "160MiB", ""
	case totalRAMBytes <= 2048*mib:
		return "256MiB", ""
	default:
		return "512MiB", ""
	}
}
func ComputeSingBoxMemoryEnv(totalRAMBytes uint64) (string, string) {
	return ComputeSingBoxMemoryEnvForMode(totalRAMBytes, "")
}
func SingBoxMemoryEnvMap(totalRAMBytes uint64) map[string]string {
	limit, gogc := ComputeSingBoxMemoryEnv(totalRAMBytes)
	if limit == "" {
		return nil
	}
	out := map[string]string{"GOMEMLIMIT": limit}
	if gogc != "" {
		out["GOGC"] = gogc
	}
	return out
}
func BuildSingBoxClientUnitSpec(binPath, configPath string, totalRAMBytes uint64) servicemgr.UnitSpec {
	exe, cfgFile := cmp.Or(strings.TrimSpace(binPath), constant.SingBoxInstallDir), cmp.Or(strings.TrimSpace(configPath), constant.SingBoxConfigFile)
	return servicemgr.UnitSpec{
		Name: "sing-box",
		SystemdBody: fmt.Sprintf(`[Unit]
Description=sing-box client TProxy service (managed by singctl)
After=network.target
[Service]
Type=simple
ExecStart=%s run -c %s
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
`, exe, cfgFile),
		ProcdBody: fmt.Sprintf(`#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance "sing-box"
    procd_set_param command %s run -c %s
    procd_set_param respawn 3600 5 5
    procd_set_param limits nofile="65536 65536"
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
`, exe, cfgFile),
		Env: SingBoxMemoryEnvMap(totalRAMBytes),
	}
}
func BuildSingBoxCommandEnv(baseEnv []string, cfg *config.Config, totalRAMBytes uint64) []string {
	lowMem, explicitOff := cfg.EffectiveLowMemory(totalRAMBytes), false
	if cfg != nil {
		if norm, valid := config.NormalizeLowMemoryMode(string(cfg.LowMemory)); valid && norm == config.LowMemoryOff {
			explicitOff = true
		}
	}
	overrides := map[string]string{"SINGCTL_LOW_MEMORY": "0"}
	if lowMem {
		overrides["SINGCTL_LOW_MEMORY"] = "1"
	}
	if !explicitOff {
		workMode := ""
		if cfg != nil {
			workMode = cfg.EffectiveWorkMode()
		}
		if limit, gogc := ComputeSingBoxMemoryEnvForMode(totalRAMBytes, workMode); limit != "" {
			overrides["GOMEMLIMIT"] = limit
			if gogc != "" {
				overrides["GOGC"] = gogc
			}
		}
	}
	out := make([]string, 0, len(baseEnv)+len(overrides))
	for _, kv := range baseEnv {
		if key, _, ok := strings.Cut(kv, "="); ok {
			if _, replaced := overrides[key]; replaced || (explicitOff && (key == "GOMEMLIMIT" || key == "GOGC")) {
				continue
			}
		}
		out = append(out, kv)
	}
	for _, k := range []string{"GOMEMLIMIT", "GOGC", "SINGCTL_LOW_MEMORY"} {
		if v, ok := overrides[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}
func CapSingBoxBasicLog(logPath string, maxBytes int64) error {
	cleanPath := strings.TrimSpace(logPath)
	if cleanPath == "" || maxBytes <= 0 {
		return nil
	}
	f, err := os.OpenFile(cleanPath, os.O_RDWR, 0600)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	_ = f.Chmod(0600)
	if info.Size() <= maxBytes {
		return nil
	}
	if _, err := f.Seek(info.Size()-maxBytes, io.SeekStart); err != nil {
		return err
	}
	tail, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return err
	}
	if nl := bytes.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
		tail = tail[nl+1:]
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	n, err := f.Write(tail)
	if err != nil {
		return err
	}
	return f.Truncate(int64(n))
}
func EnforceLowMemoryBasicLogCap(cfg *config.Config, totalRAMBytes uint64, logPath string) error {
	if !cfg.EffectiveLowMemory(totalRAMBytes) {
		return nil
	}
	return CapSingBoxBasicLog(logPath, LowMemoryBasicLogMaxBytes)
}
