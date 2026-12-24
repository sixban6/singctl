// 文件职责：实现 Template v2 版本哈希解析、漂移判定、Reconcile 幂等自愈重建与磁盘规则同步。
package firewall

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/fwtx"
	"singctl/internal/platform/servicemgr"
)

const CurrentTemplateVersion = 3

type DiskTemplateMeta struct {
	Version int
	Hash    string
}

func ParseDiskTemplateMeta(path string) DiskTemplateMeta {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return DiskTemplateMeta{}
	}
	return ParseDiskTemplateMetaFromBytes(raw)
}

func ParseDiskTemplateMetaFromBytes(raw []byte) DiskTemplateMeta {
	var meta DiskTemplateMeta
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "# singctl-fw-template-version:"); ok {
			if v, err := strconv.Atoi(strings.TrimSpace(after)); err == nil && v > 0 {
				meta.Version = v
			}
		} else if after, ok := strings.CutPrefix(trimmed, "# singctl-fw-template-hash:"); ok {
			meta.Hash = strings.TrimSpace(after)
		}
		if meta.Version > 0 && meta.Hash != "" {
			break
		}
	}
	if meta.Version == 0 && strings.Contains(string(raw), "table inet security") {
		meta.Version = 1
	}
	return meta
}

func EvaluateDrift(st QuickStatus, cfg *config.Config) bool {
	if !st.Supported || (!st.Enabled && !st.KernelActive && !st.AutostartEnabled) {
		return false
	}
	if st.UnitFailed || !st.RuleFileExists || st.LegacyPathExists || !st.KernelActive {
		return true
	}
	if st.Backend == BackendNFTables || (st.Backend == "" && st.ExpectedTemplateVersion > 0) {
		if st.TemplateVersion < CurrentTemplateVersion || st.TemplateDrifted {
			return true
		}
		mode := cmp.Or(st.Mode, "standard")
		expectSSHRate := cfg == nil || cfg.Firewall.IsSSHRateLimitEnabled(mode)
		if expectSSHRate && !st.SSHRateLimitActive {
			return true
		}
		expectSSHDaily := (cfg == nil && !strings.EqualFold(mode, "minimal")) || (cfg != nil && cfg.Firewall.IsSSHDailyLimitEnabled() && !strings.EqualFold(mode, "minimal"))
		if expectSSHDaily && !st.SSHDailyLimitActive {
			return true
		}
	}
	return false
}

type ReconcileOptions struct {
	OnlyIfManaged    bool
	PersistWhitelist bool
	CallerIP         string
	ExtraWhitelist   []string
	ConfigPath       string
	NFTPath          string
	LegacyNFTPath    string
	SystemdUnitPath  string
	BansStatePath    string
	ServiceMgr       servicemgr.Manager
	BackendOverride  string
	DetectSSHPortsFn func() []int
	ReadSnapshotFn   func(bool) (*KernelSnapshot, error)
	ApplyNFTFn       func(context.Context, string) error
	ExecBatchFn      func(string) error
}

type ReconcileResult struct {
	Applied                  bool     `json:"applied"`
	Skipped                  bool     `json:"skipped"`
	RecoveredMissingOrFailed bool     `json:"recoveredMissingOrFailed"`
	LegacyCleaned            bool     `json:"legacyCleaned"`
	RuleFilePath             string   `json:"ruleFilePath,omitempty"`
	TemplateVersion          int      `json:"templateVersion,omitempty"`
	Warnings                 []string `json:"warnings,omitempty"`
}

func Reconcile(ctx context.Context, opts ReconcileOptions) (ReconcileResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	backend := cmp.Or(strings.TrimSpace(opts.BackendOverride), DetectBackend())
	if backend == BackendNone {
		if opts.OnlyIfManaged {
			return ReconcileResult{Skipped: true}, nil
		}
		return ReconcileResult{}, fmt.Errorf("neither nft nor iptables+ipset found")
	}
	cfgPath := cmp.Or(strings.TrimSpace(opts.ConfigPath), DefaultConfigPath)
	cfg, cfgErr := config.Load(cfgPath)
	if cfgErr != nil {
		cfg = &config.Config{}
	}
	nftPath := cmp.Or(strings.TrimSpace(opts.NFTPath), constant.FirewallNftablesFile)
	legacyPath := cmp.Or(strings.TrimSpace(opts.LegacyNFTPath), constant.SingBoxNftablesFile)
	unitPath := cmp.Or(strings.TrimSpace(opts.SystemdUnitPath), constant.FirewallSystemdService)
	mgr := opts.ServiceMgr
	if mgr == nil && runtime.GOOS == "linux" && !servicemgr.IsOpenWrt() {
		mgr = servicemgr.NewSystemd(nil)
	}

	readSnap := opts.ReadSnapshotFn
	if readSnap == nil {
		readSnap = readLiveSecurityTable
	}
	liveSnap, _ := readSnap(false)
	liveActive := liveSnap != nil && liveSnap.Active

	newExists := fileExists(nftPath)
	legacyExists := legacyPath != "" && legacyPath != nftPath && fileExists(legacyPath)
	unitFailed, unitEnabled := false, fileExists(unitPath)
	if mgr != nil {
		if mgr.IsEnabled(ctx, "singctl-firewall.service") {
			unitEnabled = true
		}
		if insp, ok := mgr.(servicemgr.UnitInspector); ok {
			if props, err := insp.ShowProperties(ctx, 800*time.Millisecond, "singctl-firewall.service", "ActiveState", "SubState", "UnitFileState"); err == nil {
				if strings.TrimSpace(props["ActiveState"]) == "failed" || strings.TrimSpace(props["SubState"]) == "failed" {
					unitFailed = true
				}
				if ufs := strings.TrimSpace(props["UnitFileState"]); ufs == "enabled" || ufs == "static" {
					unitEnabled = true
				}
			}
		}
	}

	managed := liveActive || newExists || legacyExists || unitEnabled || unitFailed || !cfg.Firewall.IsEmpty()
	if opts.OnlyIfManaged && !managed {
		return ReconcileResult{Skipped: true}, nil
	}
	if opts.ApplyNFTFn == nil {
		if err := requireLinuxRoot(); err != nil {
			return ReconcileResult{}, err
		}
	}

	if opts.PersistWhitelist {
		persistCallerWhitelist(cfgPath, cfg, opts.CallerIP, opts.ExtraWhitelist)
	}

	bOpts := OptionsFromConfig(cfg, opts.CallerIP)
	if opts.DetectSSHPortsFn != nil {
		bOpts.ActiveSSHPorts = opts.DetectSSHPortsFn()
	} else {
		bOpts.ActiveSSHPorts = DetectEffectiveSSHPorts(ctx, cfg)
	}
	for _, ew := range opts.ExtraWhitelist {
		if norm, _, vErr := ValidateWhitelistTarget(ew); vErr == nil && !slices.Contains(bOpts.CustomWhitelist, norm) {
			bOpts.CustomWhitelist = append(bOpts.CustomWhitelist, norm)
		}
	}
	if liveSnap != nil && liveSnap.Active {
		for _, lw := range slices.Concat(liveSnap.WhitelistV4, liveSnap.WhitelistV6) {
			if !IsBuiltinWhitelist(lw) && !slices.Contains(bOpts.CustomWhitelist, lw) {
				bOpts.CustomWhitelist = append(bOpts.CustomWhitelist, lw)
			}
		}
	}

	if backend == BackendIPTables && opts.ApplyNFTFn == nil {
		if err := EnableWithOptions(bOpts, true); err != nil {
			return ReconcileResult{}, err
		}
		return ReconcileResult{
			Applied: true, RecoveredMissingOrFailed: !liveActive || unitFailed,
			RuleFilePath: DefaultIPTablesScriptPath, TemplateVersion: CurrentTemplateVersion,
		}, nil
	}

	var dynamicV4, dynamicV6 []BanItem
	if liveSnap != nil {
		dynamicV4, dynamicV6 = slices.Clone(liveSnap.DynamicV4), slices.Clone(liveSnap.DynamicV6)
	}
	if err := os.MkdirAll(filepath.Dir(nftPath), 0755); err != nil {
		return ReconcileResult{}, fmt.Errorf("create firewall dir %s: %w", filepath.Dir(nftPath), err)
	}
	backupPath := nftPath + ".bak"
	var backupBytes []byte
	if raw, err := os.ReadFile(nftPath); err == nil && len(raw) > 0 {
		backupBytes = raw
		_ = fsx.WriteAtomic0600(backupPath, backupBytes)
	} else if legacyExists {
		if raw, err := os.ReadFile(legacyPath); err == nil && len(raw) > 0 {
			backupBytes = raw
			_ = fsx.WriteAtomic0600(backupPath, backupBytes)
		}
	}

	atomicScript, err := fwtx.WrapAtomicNFTTable("inet", "security", BuildSecurityNFTWithOptions(bOpts))
	if err != nil {
		return ReconcileResult{}, fmt.Errorf("build atomic firewall ruleset: %w", err)
	}
	if err := fsx.WriteAtomic0600(nftPath, []byte(atomicScript)); err != nil {
		return ReconcileResult{}, fmt.Errorf("write %s: %w", nftPath, err)
	}
	applyFn := opts.ApplyNFTFn
	if applyFn == nil {
		applyFn = func(c context.Context, script string) error {
			return fwtx.ApplyAtomicNFT(c, nil, script, true)
		}
	}
	if err := applyFn(ctx, atomicScript); err != nil {
		if len(backupBytes) > 0 {
			_ = fsx.WriteAtomic0600(nftPath, backupBytes)
			_ = applyFn(ctx, string(backupBytes))
		}
		return ReconcileResult{}, fmt.Errorf("apply nftables ruleset: %w", err)
	}
	_ = os.Remove(backupPath)

	var warnings []string
	if mgr != nil {
		if err := setupFirewallSystemdWithMgr(ctx, mgr, unitPath, BuildFirewallSystemdUnit(nftPath)); err != nil {
			warnings = append(warnings, fmt.Sprintf("systemd persistence failed: %v", err))
		}
	} else if opts.ApplyNFTFn == nil {
		persistAutostartService(nftPath)
	}

	if len(dynamicV4) > 0 || len(dynamicV6) > 0 {
		restoreDynamicBanElements(dynamicV4, dynamicV6, opts.ExecBatchFn)
	}
	statePath := strings.TrimSpace(opts.BansStatePath)
	if statePath == "" && opts.ApplyNFTFn == nil {
		statePath = DefaultBansStatePath
	}
	if statePath != "" {
		if err := SaveDynamicBansState(statePath, dynamicV4, dynamicV6); err != nil {
			warnings = append(warnings, fmt.Sprintf("save ban state failed: %v", err))
		}
	}
	legacyCleaned := false
	if legacyExists {
		if rErr := os.Remove(legacyPath); rErr == nil {
			legacyCleaned = true
		}
	}

	return ReconcileResult{
		Applied:                  true,
		RecoveredMissingOrFailed: !newExists || unitFailed || !liveActive,
		LegacyCleaned:            legacyCleaned,
		RuleFilePath:             nftPath,
		TemplateVersion:          CurrentTemplateVersion,
		Warnings:                 warnings,
	}, nil
}

func persistCallerWhitelist(cfgPath string, cfg *config.Config, callerIP string, extra []string) {
	if cfg == nil || strings.TrimSpace(cfgPath) == "" {
		return
	}
	if _, err := os.Stat(cfgPath); err != nil {
		return
	}
	candidates := slices.Clone(extra)
	if strings.TrimSpace(callerIP) != "" {
		candidates = append(candidates, callerIP)
	}
	if fields := strings.Fields(strings.TrimSpace(os.Getenv("SSH_CONNECTION"))); len(fields) >= 1 {
		candidates = append(candidates, fields[0])
	}
	changed := false
	for _, raw := range candidates {
		norm, _, err := ValidateWhitelistTarget(raw)
		if err != nil || IsBuiltinWhitelist(norm) || isLoopbackOrUnspecifiedPrefix(norm) {
			continue
		}
		// 仅持久化公网地址或显式传入白名单，避免把临时回环/未指定地址写入持久配置。
		if !slices.Contains(cfg.Firewall.Whitelist, norm) {
			cfg.Firewall.Whitelist = append(cfg.Firewall.Whitelist, norm)
			changed = true
		}
	}
	if changed {
		if err := config.Save(cfgPath, cfg); err != nil {
			logger.Warn("persist firewall whitelist to %s failed: %v", cfgPath, err)
		}
	}
}

var loopbackV4Prefix = netip.MustParsePrefix("127.0.0.0/8")

func isLoopbackOrUnspecifiedPrefix(raw string) bool {
	p, err := parseNormalizedPrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr := p.Addr().Unmap()
	return addr.IsLoopback() || addr.IsUnspecified() || (addr.Is4() && loopbackV4Prefix.Contains(addr))
}

// SyncDiskRuleset 在线修改白名单或永久黑名单后同步重渲染磁盘规则，防止重启丢失与误报模板漂移。
func SyncDiskRuleset(ctx context.Context, cfg *config.Config, callerIP string) error {
	if runtime.GOOS != "linux" || DetectBackend() != BackendNFTables {
		return nil
	}
	nftPath := constant.FirewallNftablesFile
	if !fileExists(nftPath) && !fileExists(constant.SingBoxNftablesFile) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(nftPath), 0755); err != nil {
		return err
	}
	opts := OptionsFromConfig(cfg, callerIP)
	opts.ActiveSSHPorts = DetectEffectiveSSHPorts(ctx, cfg)
	if snap, err := readLiveSecurityTable(false); err == nil && snap != nil && snap.Active {
		for _, lw := range slices.Concat(snap.WhitelistV4, snap.WhitelistV6) {
			if !IsBuiltinWhitelist(lw) && !slices.Contains(opts.CustomWhitelist, lw) {
				opts.CustomWhitelist = append(opts.CustomWhitelist, lw)
			}
		}
	}
	atomicScript, err := fwtx.WrapAtomicNFTTable("inet", "security", BuildSecurityNFTWithOptions(opts))
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(nftPath, []byte(atomicScript))
}
