// 文件职责：负责宿主机软硬件流量卸载（OpenWrt UCI firewall、TurboACC、MediaTek HNAT、SFE）的状态探测、0600 快照备份与在线热启停。
package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/platform/servicemgr"
)

const (
	DefaultFlowOffloadBackupPath                                                 = "/etc/singctl/flow-offload-backup.json"
	defaultTurboACCConfigPath, defaultProcModulesPath                            = "/etc/config/turboacc", "/proc/modules"
	defaultHNATHookTogglePath, defaultHNATSettingPath, defaultFastClassifierPath = "/sys/kernel/debug/hnat/hook_toggle", "/sys/kernel/debug/hnat/hnat_setting", "/sys/fast_classifier/skip_to_bridge_ingress"
)

type FlowOffloadDeps struct {
	BackupPath, TurboACCConfigPath, ProcModulesPath, HNATHookTogglePath, HNATSettingPath, FastClassifierPath string
	IsOpenWrt                                                                                                func() bool
	HasCommand                                                                                               func(string) bool
	RunCmd                                                                                                   func(ctx context.Context, name string, args ...string) ([]byte, error)
	ReadFile                                                                                                 func(path string) ([]byte, error)
	WriteFile                                                                                                func(path string, data []byte) error
	ServiceMgr                                                                                               servicemgr.Manager
}
type FlowOffloadStatus struct {
	Supported         bool     `json:"supported"`
	IsOpenWrt         bool     `json:"isOpenWrt"`
	Enabled           bool     `json:"enabled"`
	UCISoftware       bool     `json:"uciSoftware"`
	UCIHardware       bool     `json:"uciHardware"`
	TurboACCPresent   bool     `json:"turboaccPresent"`
	TurboACCFastpath  string   `json:"turboaccFastpath,omitempty"`
	HNATSupported     bool     `json:"hnatSupported"`
	HNATActive        bool     `json:"hnatActive"`
	SFEActive         bool     `json:"sfeActive"`
	KernelFlowActive  bool     `json:"kernelFlowActive"`
	PreservedFeatures []string `json:"preservedFeatures,omitempty"`
	ActiveEngines     []string `json:"activeEngines,omitempty"`
	HasBackup         bool     `json:"hasBackup"`
}
type FlowOffloadApplyResult struct {
	Enabled        bool              `json:"enabled"`
	AppliedLive    bool              `json:"appliedLive"`
	RebootRequired bool              `json:"rebootRequired"`
	RestoredBackup bool              `json:"restoredBackup"`
	Actions        []string          `json:"actions,omitempty"`
	Message        string            `json:"message"`
	Status         FlowOffloadStatus `json:"status"`
}
type flowOffloadBackup struct {
	SavedAtUnix        int64                     `json:"savedAtUnix"`
	Firewall           map[string]uciBackupValue `json:"firewall"`
	TurboACCSection    string                    `json:"turboaccSection,omitempty"`
	TurboACCHasSection bool                      `json:"turboaccHasSection,omitempty"`
	TurboACC           map[string]uciBackupValue `json:"turboacc,omitempty"`
	HadHNAT            bool                      `json:"hadHnat,omitempty"`
	SFEModule          string                    `json:"sfeModule,omitempty"`
}

func DetectLoadedSFEModules(rawMods []byte) []string {
	var mods []string
	for line := range strings.SplitSeq(string(rawMods), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			switch fields[0] {
			case "fast_classifier", "shortcut_fe_cm", "shortcut_fe":
				mods = appendUniqueStr(mods, fields[0])
			}
		}
	}
	return mods
}

type resolvedFlowOffloadDeps struct {
	backupPath, turboACCConfigPath, procModulesPath, hnatHookTogglePath, hnatSettingPath, fastClassifierPath string
	isOpenWrt                                                                                                func() bool
	hasCommand                                                                                               func(string) bool
	runCmd                                                                                                   func(ctx context.Context, name string, args ...string) ([]byte, error)
	readFile                                                                                                 func(path string) ([]byte, error)
	writeFile                                                                                                func(path string, data []byte) error
	serviceMgr                                                                                               servicemgr.Manager
}

func resolveCmdFuncs(isOW func() bool, hasCmd func(string) bool, runCmd func(context.Context, string, ...string) ([]byte, error), mgr servicemgr.Manager) (func() bool, func(string) bool, func(context.Context, string, ...string) ([]byte, error), servicemgr.Manager) {
	if isOW == nil {
		isOW = isOpenWrtSystem
	}
	if hasCmd == nil {
		hasCmd = func(name string) bool { _, err := exec.LookPath(name); return err == nil }
		if runCmd != nil {
			hasCmd = func(string) bool { return true }
		}
	}
	if runCmd == nil {
		runCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
		if mgr == nil && runtime.GOOS == "linux" {
			mgr = servicemgr.Detect(nil)
		}
	}
	if mgr == nil {
		mgr = servicemgr.NewNoop()
	}
	return isOW, hasCmd, runCmd, mgr
}
func (d FlowOffloadDeps) resolve() resolvedFlowOffloadDeps {
	isOW, hasCmd, runCmd, mgr := resolveCmdFuncs(d.IsOpenWrt, d.HasCommand, d.RunCmd, d.ServiceMgr)
	readFile, writeFile := d.ReadFile, d.WriteFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	if writeFile == nil {
		writeFile = func(path string, data []byte) error { return os.WriteFile(path, data, 0644) }
	}
	return resolvedFlowOffloadDeps{
		backupPath: cmp.Or(strings.TrimSpace(d.BackupPath), DefaultFlowOffloadBackupPath), turboACCConfigPath: cmp.Or(strings.TrimSpace(d.TurboACCConfigPath), defaultTurboACCConfigPath),
		procModulesPath: cmp.Or(strings.TrimSpace(d.ProcModulesPath), defaultProcModulesPath), hnatHookTogglePath: cmp.Or(strings.TrimSpace(d.HNATHookTogglePath), defaultHNATHookTogglePath),
		hnatSettingPath: cmp.Or(strings.TrimSpace(d.HNATSettingPath), defaultHNATSettingPath), fastClassifierPath: cmp.Or(strings.TrimSpace(d.FastClassifierPath), defaultFastClassifierPath),
		isOpenWrt: isOW, hasCommand: hasCmd, runCmd: runCmd, readFile: readFile, writeFile: writeFile, serviceMgr: mgr,
	}
}

type turboACCConfig struct {
	section string
	options map[string]string
}

func (d resolvedFlowOffloadDeps) loadTurboACC() (turboACCConfig, bool) {
	raw, err := d.readFile(d.turboACCConfigPath)
	if err != nil {
		return turboACCConfig{section: "config", options: make(map[string]string)}, false
	}
	return parseTurboACCUCI(raw), true
}
func parseTurboACCUCI(raw []byte) turboACCConfig {
	cfg := turboACCConfig{section: "config", options: make(map[string]string)}
	currentSec, targetSec, allOpts := "", "", make(map[string]map[string]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) >= 2 && fields[0] == "config" {
			currentSec = "@turboacc[0]"
			if len(fields) >= 3 {
				currentSec = trimUCIQuote(fields[2])
			}
			if currentSec == "config" || (targetSec == "" && currentSec != "global") {
				targetSec = currentSec
			}
			if allOpts[currentSec] == nil {
				allOpts[currentSec] = make(map[string]string)
			}
		} else if len(fields) >= 3 && fields[0] == "option" && currentSec != "" {
			allOpts[currentSec][trimUCIQuote(fields[1])] = trimUCIQuote(strings.Join(fields[2:], " "))
		}
	}
	if targetSec == "" {
		for targetSec = range allOpts {
			break
		}
	}
	if targetSec != "" {
		cfg.section, cfg.options = targetSec, allOpts[targetSec]
	}
	return cfg
}
func trimUCIQuote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}
func isTurboACCFastpathEnabled(cfg turboACCConfig) (bool, string) {
	fp := strings.ToLower(strings.TrimSpace(cfg.options["fastpath"]))
	if fp != "" && fp != "none" && fp != "0" {
		return !(fp == "mediatek_hnat" && strings.TrimSpace(cfg.options["fastpath_mh_eth_hnat"]) == "0"), fp
	}
	for _, k := range []string{"sw_flow", "hw_flow", "sfe_flow"} {
		if strings.TrimSpace(cfg.options[k]) == "1" {
			return true, cmp.Or(fp, k)
		}
	}
	return false, fp
}
func appendUniqueStr(slice []string, val string) []string {
	if val == "" || slices.Contains(slice, val) {
		return slice
	}
	return append(slice, val)
}
func uciGetTrimmed(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), key string) (string, bool) {
	out, err := runCmd(ctx, "uci", "-q", "get", key)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}
func writeTextFile0600(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	return fsx.WriteAtomic0600(path, []byte(content))
}
func writeJSON0600(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeTextFile0600(path, string(append(raw, '\n')))
}
func ProbeFlowOffloadStatus(ctx context.Context, deps FlowOffloadDeps) FlowOffloadStatus {
	return probeFlowOffloadStatus(cmp.Or(ctx, context.Background()), deps.resolve())
}
func probeFlowOffloadStatus(ctx context.Context, d resolvedFlowOffloadDeps) FlowOffloadStatus {
	isOW, hasUCI := d.isOpenWrt(), d.hasCommand("uci")
	st := FlowOffloadStatus{IsOpenWrt: isOW}
	var uciFullcone bool
	if isOW && hasUCI {
		for _, item := range []struct {
			key string
			dst *bool
		}{{"firewall.@defaults[0].flow_offloading", &st.UCISoftware}, {"firewall.@defaults[0].flow_offloading_hw", &st.UCIHardware}, {"firewall.@defaults[0].fullcone", &uciFullcone}} {
			if v, ok := uciGetTrimmed(ctx, d.runCmd, item.key); ok && v == "1" {
				*item.dst = true
			}
		}
	}
	var turboConfiguredActive bool
	turboFullcone := false
	if tp, ok := d.loadTurboACC(); ok {
		st.TurboACCPresent = true
		turboConfiguredActive, st.TurboACCFastpath = isTurboACCFastpathEnabled(tp)
		if strings.EqualFold(strings.TrimSpace(tp.options["tcpcca"]), "bbr") {
			st.PreservedFeatures = appendUniqueStr(st.PreservedFeatures, "TCP BBR 拥塞控制")
		}
		turboFullcone = strings.TrimSpace(tp.options["fullcone"]) == "1"
	}
	if turboFullcone || uciFullcone {
		st.PreservedFeatures = appendUniqueStr(st.PreservedFeatures, "FullCone NAT")
	}
	if rawHook, err := d.readFile(d.hnatHookTogglePath); err == nil {
		st.HNATSupported = true
		if hv := strings.ToLower(strings.TrimSpace(string(rawHook))); hv == "enabled" || hv == "1" {
			st.HNATActive = true
		}
	}
	if rawMods, err := d.readFile(d.procModulesPath); err == nil {
		for line := range strings.SplitSeq(string(rawMods), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "mtkhnat":
				if !st.HNATSupported {
					st.HNATActive = true
				}
			case "fast_classifier", "shortcut_fe_cm", "shortcut_fe":
				st.SFEActive = true
			case "xt_FLOWOFFLOAD", "nft_flow_offload":
				if len(fields) >= 3 {
					if refcnt, _ := strconv.Atoi(fields[2]); refcnt > 0 {
						st.KernelFlowActive = true
					}
				}
			}
		}
	}
	_, bErr := d.readFile(d.backupPath)
	st.HasBackup = bErr == nil
	st.Supported = (isOW && hasUCI) || st.HNATSupported || st.TurboACCPresent
	st.Enabled = st.UCISoftware || st.UCIHardware || st.HNATActive || st.SFEActive || st.KernelFlowActive || turboConfiguredActive
	for _, eng := range []struct {
		on    bool
		label string
	}{
		{st.UCISoftware, "UCI 软件流量卸载"}, {st.UCIHardware, "UCI 硬件流量卸载"}, {st.HNATActive, "MediaTek HNAT 硬件加速"}, {st.SFEActive, "SFE 快捷转发"},
		{turboConfiguredActive && !st.HNATActive && !st.SFEActive, fmt.Sprintf("TurboACC (%s)", cmp.Or(st.TurboACCFastpath, "已启用"))}, {st.KernelFlowActive && !st.UCISoftware && !st.UCIHardware, "内核 Flowtable 快速转发"},
	} {
		if eng.on {
			st.ActiveEngines = appendUniqueStr(st.ActiveEngines, eng.label)
		}
	}
	return st
}
func ApplyFlowOffload(ctx context.Context, enable bool, deps FlowOffloadDeps) (FlowOffloadApplyResult, error) {
	ctx, d := cmp.Or(ctx, context.Background()), deps.resolve()
	before := probeFlowOffloadStatus(ctx, d)
	if !before.Supported {
		return FlowOffloadApplyResult{}, errors.New("当前宿主机不支持可控的软硬件流量卸载配置（仅支持 OpenWrt / ImmortalWrt 宿主机）")
	}
	hasUCI := d.hasCommand("uci") && d.isOpenWrt()
	var actions []string
	var restoredBackup bool
	if !enable {
		if err := ensureFlowOffloadBackup(ctx, d, before); err != nil {
			return FlowOffloadApplyResult{}, fmt.Errorf("保存流量卸载快照失败: %w", err)
		}
		if hasUCI {
			if err := runUCISetAndCommit(ctx, d.runCmd, "firewall", "firewall.@defaults[0].flow_offloading=0", "firewall.@defaults[0].flow_offloading_hw=0"); err != nil {
				return FlowOffloadApplyResult{}, err
			}
			actions = append(actions, "已置零 OpenWrt 防火墙软/硬件流量卸载 (flow_offloading=0)")
		}
		if before.TurboACCPresent {
			turboActions, tErr := disableTurboACCFastpath(ctx, d)
			if tErr != nil {
				return FlowOffloadApplyResult{}, tErr
			}
			actions = append(actions, turboActions...)
		}
		if _, err := d.readFile(d.hnatHookTogglePath); err == nil {
			if wErr := d.writeFile(d.hnatHookTogglePath, []byte("0\n")); wErr != nil {
				return FlowOffloadApplyResult{}, fmt.Errorf("写入 %s=0 失败: %w", d.hnatHookTogglePath, wErr)
			}
			actions = append(actions, "已热关闭 MediaTek HNAT 内核 Hook（无线驱动零影响）")
		}
		if _, err := d.readFile(d.fastClassifierPath); err == nil {
			_ = d.writeFile(d.fastClassifierPath, []byte("0\n"))
			actions = append(actions, "已关闭 SFE 快速分类器桥接转发")
		}
		if before.SFEActive && d.hasCommand("rmmod") {
			if rawMods, mErr := d.readFile(d.procModulesPath); mErr == nil {
				for _, mod := range DetectLoadedSFEModules(rawMods) {
					if _, rErr := d.runCmd(ctx, "rmmod", mod); rErr == nil {
						actions = append(actions, fmt.Sprintf("已在线卸载 SFE 内核模块 (%s)", mod))
					}
				}
			}
		}
	} else {
		turboCfg, _ := d.loadTurboACC()
		var err error
		var acts []string
		if snap, hasSnap := readFlowOffloadBackup(d); hasSnap {
			restoredBackup = true
			acts, err = restoreFlowOffloadFromBackup(ctx, d, snap, hasUCI)
		} else {
			acts, err = enableFlowOffloadDefaults(ctx, d, before, turboCfg, hasUCI)
		}
		if err != nil {
			return FlowOffloadApplyResult{}, err
		}
		actions = append(actions, acts...)
	}
	reloadAct, reloadErr := reloadFirewallSoftly(ctx, d.hasCommand, d.runCmd, d.serviceMgr, "已执行 fw4 reload 平滑刷新防火墙规则（sing-box 透明代理表零中断）", "已重载 firewall 服务生效")
	if reloadErr != nil {
		return FlowOffloadApplyResult{}, reloadErr
	}
	actions = append(actions, reloadAct)
	if enable {
		if tCfg, ok := d.loadTurboACC(); ok {
			if active, fp := isTurboACCFastpathEnabled(tCfg); active && fp == "mediatek_hnat" {
				if _, hookErr := d.readFile(d.hnatHookTogglePath); hookErr == nil {
					_ = d.writeFile(d.hnatHookTogglePath, []byte("1\n"))
					syncHNATKernelSettings(d, tCfg)
				}
			}
		}
	}
	after := probeFlowOffloadStatus(ctx, d)
	appliedLive := after.Enabled == enable
	msg := "已开启软/硬件流量卸载并在线热生效（无需重启路由器；新建连接立即生效，老长连接重连后进入加速）"
	switch {
	case !appliedLive:
		msg = "配置已保存并写入，但内核流量卸载状态未立即翻转；当前固件驱动需重启路由器后完全生效"
	case !enable:
		suffix := ""
		if len(after.PreservedFeatures) > 0 {
			suffix = "，已保留 " + strings.Join(after.PreservedFeatures, " 与 ")
		}
		msg = fmt.Sprintf("已关闭软/硬件流量卸载并在线热生效（无需重启路由器%s）", suffix)
	case restoredBackup:
		msg = "已按原厂配置还原并开启流量卸载（无需重启路由器；新建连接立即生效，老长连接重连后进入加速）"
	}
	return FlowOffloadApplyResult{Enabled: after.Enabled, AppliedLive: appliedLive, RebootRequired: !appliedLive, RestoredBackup: restoredBackup, Actions: actions, Message: msg, Status: after}, nil
}
func runUCICommand(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), args ...string) error {
	return cmdErr("uci "+strings.Join(args, " "), func() ([]byte, error) { return runCmd(ctx, "uci", args...) })
}
func cmdErr(action string, fn func() ([]byte, error)) error {
	if out, err := fn(); err != nil {
		if detail := strings.TrimSpace(string(out)); detail != "" {
			return fmt.Errorf("%s 失败: %w (%s)", action, err, detail)
		}
		return fmt.Errorf("%s 失败: %w", action, err)
	}
	return nil
}
func runUCISetAndCommit(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), pkg string, kvs ...string) error {
	for _, kv := range kvs {
		if err := runUCICommand(ctx, runCmd, "set", kv); err != nil {
			return err
		}
	}
	return runUCICommand(ctx, runCmd, "commit", pkg)
}

var managedTurboACCOffloadKeys = []string{"fastpath", "fastpath_mh_eth_hnat", "fastpath_mh_eth_hnat_v6", "fastpath_mh_eth_hnat_bind_rate", "fastpath_mh_eth_hnat_macvlan", "fastpath_fc_br", "fastpath_fc_ipv6", "sw_flow", "hw_flow", "sfe_flow"}

func ensureFlowOffloadBackup(ctx context.Context, d resolvedFlowOffloadDeps, before FlowOffloadStatus) error {
	if _, err := d.readFile(d.backupPath); err == nil {
		return nil
	}
	snap := flowOffloadBackup{SavedAtUnix: time.Now().Unix(), Firewall: make(map[string]uciBackupValue), HadHNAT: before.HNATActive || before.TurboACCFastpath == "mediatek_hnat"}
	if rawMods, mErr := d.readFile(d.procModulesPath); mErr == nil {
		if mods := DetectLoadedSFEModules(rawMods); len(mods) > 0 {
			snap.SFEModule = mods[0]
		}
	}
	if d.hasCommand("uci") && d.isOpenWrt() {
		for _, k := range []string{"firewall.@defaults[0].flow_offloading", "firewall.@defaults[0].flow_offloading_hw"} {
			val, ok := uciGetTrimmed(ctx, d.runCmd, k)
			snap.Firewall[k] = uciBackupValue{Set: ok, Value: val}
		}
	}
	if parsed, ok := d.loadTurboACC(); ok {
		snap.TurboACCHasSection, snap.TurboACCSection = true, parsed.section
		snap.TurboACC = make(map[string]uciBackupValue, len(managedTurboACCOffloadKeys))
		for _, k := range managedTurboACCOffloadKeys {
			val, exists := parsed.options[k]
			snap.TurboACC[k] = uciBackupValue{Set: exists, Value: val}
		}
	}
	return writeJSON0600(d.backupPath, snap)
}
func readFlowOffloadBackup(d resolvedFlowOffloadDeps) (flowOffloadBackup, bool) {
	raw, err := d.readFile(d.backupPath)
	var snap flowOffloadBackup
	return snap, err == nil && len(raw) > 0 && json.Unmarshal(raw, &snap) == nil
}
func disableTurboACCFastpath(ctx context.Context, d resolvedFlowOffloadDeps) ([]string, error) {
	parsed, ok := d.loadTurboACC()
	if !ok || !d.hasCommand("uci") || !d.isOpenWrt() {
		return nil, nil
	}
	sec, kvs := cmp.Or(parsed.section, "config"), []string(nil)
	for _, pair := range [][2]string{{"fastpath", "none"}, {"fastpath_mh_eth_hnat", "0"}, {"sw_flow", "0"}, {"hw_flow", "0"}, {"sfe_flow", "0"}} {
		if _, exists := parsed.options[pair[0]]; exists {
			kvs = append(kvs, fmt.Sprintf("turboacc.%s.%s=%s", sec, pair[0], pair[1]))
		}
	}
	if len(kvs) == 0 {
		kvs = append(kvs, fmt.Sprintf("turboacc.%s.fastpath=none", sec))
	}
	if err := runUCISetAndCommit(ctx, d.runCmd, "turboacc", kvs...); err != nil {
		return nil, err
	}
	return []string{"已停用 TurboACC 快速转发路径（保留 tcpcca/fullcone 原配置）"}, nil
}
func restoreFlowOffloadFromBackup(ctx context.Context, d resolvedFlowOffloadDeps, snap flowOffloadBackup, hasUCI bool) ([]string, error) {
	var actions []string
	hasRestoredRule := false
	replayMap := func(pkg, keyPrefix string, m map[string]uciBackupValue, isActive func(k, v string) bool) error {
		var kvs []string
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if orig := m[k]; orig.Set && orig.Value != "" {
				kvs = append(kvs, keyPrefix+k+"="+orig.Value)
				if isActive(k, orig.Value) {
					hasRestoredRule = true
				}
			}
		}
		return runUCISetAndCommit(ctx, d.runCmd, pkg, kvs...)
	}
	if hasUCI && len(snap.Firewall) > 0 {
		if err := replayMap("firewall", "", snap.Firewall, func(_, v string) bool { return v == "1" }); err != nil {
			return nil, err
		}
		actions = append(actions, "已从快照恢复 OpenWrt 防火墙流量卸载配置")
	}
	if snap.TurboACCHasSection && hasUCI {
		sec := cmp.Or(snap.TurboACCSection, "config")
		if err := replayMap("turboacc", "turboacc."+sec+".", snap.TurboACC, func(k, v string) bool {
			return (k == "fastpath" && v != "none" && v != "0") || ((k == "sw_flow" || k == "hw_flow" || k == "sfe_flow") && v == "1")
		}); err != nil {
			return nil, err
		}
		actions = append(actions, "已从快照还原 TurboACC 加速配置")
	}
	if !hasRestoredRule {
		turboCfg, _ := d.loadTurboACC()
		fallbackActs, fErr := enableFlowOffloadDefaults(ctx, d, probeFlowOffloadStatus(ctx, d), turboCfg, hasUCI)
		if fErr != nil {
			return nil, fErr
		}
		return append(actions, fallbackActs...), nil
	}
	if _, err := d.readFile(d.hnatHookTogglePath); err == nil && (snap.TurboACC["fastpath"].Value == "mediatek_hnat" || snap.HadHNAT) {
		if wErr := d.writeFile(d.hnatHookTogglePath, []byte("1\n")); wErr != nil {
			return nil, fmt.Errorf("恢复 %s=1 失败: %w", d.hnatHookTogglePath, wErr)
		}
		turboCfg, _ := d.loadTurboACC()
		syncHNATKernelSettings(d, turboCfg)
		actions = append(actions, "已热重新启用 MediaTek HNAT 内核 Hook")
	}
	targetSFEMod, origFP := "", strings.ToLower(strings.TrimSpace(snap.TurboACC["fastpath"].Value))
	switch {
	case origFP == "fast_classifier" || origFP == "shortcut_fe_cm" || origFP == "shortcut_fe":
		targetSFEMod = origFP
	case snap.SFEModule != "":
		targetSFEMod = snap.SFEModule
	case strings.TrimSpace(snap.TurboACC["sfe_flow"].Value) == "1":
		targetSFEMod = "fast_classifier"
	}
	if targetSFEMod != "" {
		if d.hasCommand("modprobe") {
			if _, mErr := d.runCmd(ctx, "modprobe", targetSFEMod); mErr == nil {
				actions = append(actions, fmt.Sprintf("已在线加载恢复 SFE 内核模块 (%s)", targetSFEMod))
			}
		}
		if targetSFEMod == "fast_classifier" {
			if _, fErr := d.readFile(d.fastClassifierPath); fErr == nil {
				_ = d.writeFile(d.fastClassifierPath, []byte(cmp.Or(strings.TrimSpace(snap.TurboACC["fastpath_fc_br"].Value), "0")+"\n"))
			}
		}
	}
	return actions, nil
}
func enableFlowOffloadDefaults(ctx context.Context, d resolvedFlowOffloadDeps, before FlowOffloadStatus, turboCfg turboACCConfig, hasUCI bool) ([]string, error) {
	if before.TurboACCPresent && before.HNATSupported && hasUCI {
		sec := cmp.Or(turboCfg.section, "config")
		if err := runUCISetAndCommit(ctx, d.runCmd, "turboacc", fmt.Sprintf("turboacc.%s.fastpath=mediatek_hnat", sec), fmt.Sprintf("turboacc.%s.fastpath_mh_eth_hnat=1", sec)); err != nil {
			return nil, err
		}
		if err := d.writeFile(d.hnatHookTogglePath, []byte("1\n")); err != nil {
			return nil, fmt.Errorf("开启 %s 失败: %w", d.hnatHookTogglePath, err)
		}
		syncHNATKernelSettings(d, turboCfg)
		return []string{"已启用 TurboACC MediaTek HNAT 硬件加速"}, nil
	}
	if hasUCI {
		if err := runUCISetAndCommit(ctx, d.runCmd, "firewall", "firewall.@defaults[0].flow_offloading=1"); err != nil {
			return nil, err
		}
		return []string{"已开启 OpenWrt UCI 软件流量卸载 (flow_offloading=1)"}, nil
	}
	return nil, nil
}
func syncHNATKernelSettings(d resolvedFlowOffloadDeps, turboCfg turboACCConfig) {
	_ = d.writeFile(d.hnatSettingPath, []byte("8 "+cmp.Or(strings.TrimSpace(turboCfg.options["fastpath_mh_eth_hnat_v6"]), "1")+"\n"))
	_ = d.writeFile(d.hnatSettingPath, []byte("11 "+cmp.Or(strings.TrimSpace(turboCfg.options["fastpath_mh_eth_hnat_bind_rate"]), "30")+"\n"))
	if macvlan := strings.TrimSpace(turboCfg.options["fastpath_mh_eth_hnat_macvlan"]); macvlan != "" {
		_ = d.writeFile(d.hnatSettingPath, []byte("12 "+macvlan+"\n"))
	}
}
func reloadFirewallSoftly(ctx context.Context, hasCmd func(string) bool, runCmd func(context.Context, string, ...string) ([]byte, error), mgr servicemgr.Manager, fw4Msg, svcMsg string) (string, error) {
	if hasCmd("fw4") {
		if err := cmdErr("fw4 reload", func() ([]byte, error) { return runCmd(ctx, "fw4", "reload") }); err != nil {
			return "", err
		}
		return fw4Msg, nil
	}
	if err := mgr.Reload(ctx, "firewall"); err != nil {
		return "", fmt.Errorf("重载 firewall 服务失败: %w", err)
	}
	return svcMsg, nil
}
