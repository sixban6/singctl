// 文件职责：实现 Wi-Fi 安全一键优化、双频合一与单频参数微调引擎（含 0600 备份、批量 UCI、单次重载与网桥就绪校验回滚）。
package wifiopt

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type uciOp struct{ Key, Value string }

// PreparedReload 封装已提交 UCI 无线变更后延迟执行 wifi reload 与网桥验收所需的不可变上下文。
type PreparedReload struct {
	origWireless    []byte
	haveOrig        bool
	expectedBridges map[string][]string
}

func pickTarget5GConfig(req5GCh int, pref5GWidth string) (int, string) {
	if !valid5GChannels[req5GCh] || isDFSChannel(req5GCh) {
		req5GCh = 149
	}
	w := "HE80"
	if pref5GWidth == "HE160" {
		w = "HE160"
	}
	return req5GCh, w
}

// Apply 执行一键全自动优化、一键双频合一或单频微调。
func (s *Service) Apply(ctx context.Context, req ApplyRequest) (*ApplyResult, error) {
	res, prep, err := s.CommitWithoutReload(ctx, req)
	if err != nil || prep == nil {
		return res, err
	}
	waitMs, err := s.ExecutePreparedReload(ctx, prep)
	if err != nil {
		return nil, err
	}
	res.Reloaded, res.BridgeVerified, res.BridgeWaitMs = true, true, waitMs
	res.Summary = fmt.Sprintf("已成功应用 %d 项无线优化，全部射频与网桥已就绪。", len(res.Changes))
	return res, nil
}

// CommitWithoutReload 仅执行参数校验、0600 快照、批量 uci set 与单次 uci commit。
func (s *Service) CommitWithoutReload(ctx context.Context, req ApplyRequest) (*ApplyResult, *PreparedReload, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ov, err := s.Overview(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !ov.Supported {
		return nil, nil, ErrUnsupported
	}
	st, _, _, err := s.probe(ctx)
	if err != nil {
		return nil, nil, err
	}
	action := strings.TrimSpace(req.Action)
	var ops []uciOp
	var changes []OptimizationStep
	var expectedBridges map[string][]string
	switch action {
	case "auto_optimize":
		ops, changes, expectedBridges, err = buildAutoOptimizeOps(ov, st, req)
	case "dual_band_merge":
		ops, changes, expectedBridges, err = buildDualBandMergeOps(ov, st, req)
	case "tune_radio":
		ops, changes, expectedBridges, err = buildTuneRadioOps(ov, st, req)
	default:
		return nil, nil, fmt.Errorf("%w: 不支持的操作类型 %q", ErrInvalidRequest, req.Action)
	}
	if err != nil {
		return nil, nil, err
	}
	if changes == nil {
		changes = []OptimizationStep{}
	}
	if req.DryRun || len(ops) == 0 {
		summary := "当前配置已是推荐状态，无需修改。"
		if len(changes) > 0 {
			summary = fmt.Sprintf("预览共 %d 项无线优化，确认后将单次提交并带防失联回滚生效。", len(changes))
		}
		return &ApplyResult{OK: true, DryRun: req.DryRun, Action: action, Summary: summary, Changes: changes}, nil, nil
	}
	origWireless, backupErr := s.readFile(s.wirelessFile())
	for _, op := range ops {
		if _, err := s.runCmd(ctx, "uci", "set", op.Key+"="+op.Value); err != nil {
			s.rollbackWirelessFile(ctx, origWireless, backupErr == nil)
			return nil, nil, fmt.Errorf("写入 UCI 无线参数失败: %w", err)
		}
	}
	if _, err := s.runCmd(ctx, "uci", "commit", "wireless"); err != nil {
		s.rollbackWirelessFile(ctx, origWireless, backupErr == nil)
		return nil, nil, fmt.Errorf("提交 UCI 无线配置失败: %w", err)
	}
	return &ApplyResult{OK: true, Action: action, Summary: fmt.Sprintf("已提交 %d 项无线优化配置，即将平滑重载无线（约 8 秒瞬断）。", len(changes)), Changes: changes}, &PreparedReload{origWireless: origWireless, haveOrig: backupErr == nil, expectedBridges: expectedBridges}, nil
}

// ExecutePreparedReload 执行单次纯无线重载与 25 秒网桥就绪验收，失败自动 0600 还原并重拉无线。
func (s *Service) ExecutePreparedReload(ctx context.Context, prep *PreparedReload) (int64, error) {
	if prep == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.reloadWifi(ctx); err != nil {
		s.rollbackWirelessFile(ctx, prep.origWireless, prep.haveOrig)
		return 0, fmt.Errorf("重载无线服务失败并已自动回滚: %w", err)
	}
	start := s.now()
	verified := s.waitBridgesReady(ctx, prep.expectedBridges)
	waitMs := s.now().Sub(start).Milliseconds()
	if !verified {
		s.rollbackWirelessFile(ctx, prep.origWireless, prep.haveOrig)
		return waitMs, ErrBridgeVerifyFailed
	}
	s.recordStatsBaseline("post_optimize")
	return waitMs, nil
}
func (s *Service) rollbackWirelessFile(ctx context.Context, orig []byte, haveOrig bool) {
	if haveOrig && len(orig) > 0 {
		_ = s.writeFile0600(s.wirelessFile(), orig)
		_ = s.reloadWifi(ctx)
	}
}
func (s *Service) waitBridgesReady(ctx context.Context, expected map[string][]string) bool {
	if len(expected) == 0 {
		return true
	}
	deadline := s.now().Add(s.verifyTimeout())
	for range max(1, int(s.verifyTimeout()/s.pollInterval())+1) {
		if s.sleep(ctx, s.pollInterval()) != nil {
			return false
		}
		if raw, err := s.runCmd(ctx, "brctl", "show"); err == nil && bridgesMatchExpected(parseBrctlShow(string(raw)), expected) {
			return true
		}
		if s.now().After(deadline) {
			break
		}
	}
	return false
}
func bridgesMatchExpected(actual, expected map[string][]string) bool {
	for br, needIfs := range expected {
		if slices.ContainsFunc(needIfs, func(need string) bool { return !slices.Contains(actual[br], need) }) {
			return false
		}
	}
	return true
}
func buildDualBandMergeOps(ov *Overview, st *probeState, req ApplyRequest) ([]uciOp, []OptimizationStep, map[string][]string, error) {
	srcName := strings.TrimSpace(req.SourceSection)
	if !isValidUCISectionName(srcName) {
		return nil, nil, nil, fmt.Errorf("%w: 非法源无线节名 %q", ErrInvalidRequest, srcName)
	}
	src := st.IfaceBySec[srcName]
	if src == nil || src.Type != "wifi-iface" {
		return nil, nil, nil, fmt.Errorf("%w: %q", ErrInterfaceNotFound, srcName)
	}
	r5 := findRadioByBand(ov, "5g")
	if r5 == nil {
		return nil, nil, nil, fmt.Errorf("%w: 未检测到 5 GHz 射频", ErrRadioNotFound)
	}
	targetSecName := pickPrimary5GIfaceSection(st, r5.Device)
	if targetSecName == "" {
		return nil, nil, nil, fmt.Errorf("%w: 5G 射频下未找到主 AP 接口节", ErrInterfaceNotFound)
	}
	target5Ch, target5W := pickTarget5GConfig(req.Recommended5GCh, req.Preferred5GWidth)
	ssid := src.opt("ssid")
	if ssid == "" {
		return nil, nil, nil, fmt.Errorf("%w: 源接口 %q 未配置 SSID", ErrInvalidRequest, srcName)
	}
	enc, netName := cmp.Or(src.opt("encryption"), "sae-mixed"), cmp.Or(src.opt("network"), "lan")
	ops := []uciOp{
		{"wireless." + r5.Device + ".disabled", "0"},
		{"wireless." + r5.Device + ".channel", strconv.Itoa(target5Ch)},
		{"wireless." + r5.Device + ".htmode", target5W},
		{"wireless." + targetSecName + ".disabled", "0"},
		{"wireless." + targetSecName + ".ssid", ssid},
		{"wireless." + targetSecName + ".encryption", enc},
		{"wireless." + targetSecName + ".network", netName},
		{"wireless." + targetSecName + ".ieee80211k", "1"},
		{"wireless." + srcName + ".ieee80211k", "1"},
	}
	if key := src.opt("key"); key != "" {
		ops = append(ops, uciOp{"wireless." + targetSecName + ".key", key})
	}
	changes := []OptimizationStep{
		{Target: r5.Device + " (5G)", Field: "射频配置", Before: fmt.Sprintf("%s / %s / %s", boolState(!r5.Disabled), r5.Channel, r5.HTMode), After: fmt.Sprintf("开启 / 信道 %d (非DFS) / %s", target5Ch, target5W), Reason: "启用 5G Wi-Fi 6 高速射频并锁定非 DFS 信道"},
		{Target: fmt.Sprintf("5G 热点 (%s)", targetSecName), Field: "双频合一", Before: fmt.Sprintf("%s (%s)", st.IfaceBySec[targetSecName].opt("ssid"), st.IfaceBySec[targetSecName].opt("network")), After: fmt.Sprintf("同名「%s」/ 同加密(%s) / 同网桥(%s) / 802.11k", ssid, enc, netName), Reason: "复用 2.4G 原密码与网桥，实现双频无缝漫游"},
	}
	return ops, changes, collectExpectedBridges(st, map[string]string{targetSecName: netName}, map[string]bool{r5.Device: true, src.opt("device"): true}), nil
}
func buildAutoOptimizeOps(ov *Overview, st *probeState, req ApplyRequest) ([]uciOp, []OptimizationStep, map[string][]string, error) {
	raw2Ops, changes, dev2G := collect2GAutoOpt(ov, req.Recommended2GCh)
	var ops []uciOp
	for _, pair := range raw2Ops {
		ops = append(ops, uciOp{pair[0], pair[1]})
	}
	ifaceNetOverride, enableRadios := make(map[string]string), make(map[string]bool)
	if dev2G != "" {
		enableRadios[dev2G] = true
	}
	if r5 := findRadioByBand(ov, "5g"); r5 != nil {
		if main2G := findPrimary2GMainSSID(ov); main2G != nil {
			mergeOps, mergeChanges, _, err := buildDualBandMergeOps(ov, st, ApplyRequest{Action: "dual_band_merge", SourceSection: main2G.Section, Recommended5GCh: req.Recommended5GCh, Preferred5GWidth: req.Preferred5GWidth})
			if err != nil {
				return nil, nil, nil, err
			}
			ops = append(ops, mergeOps...)
			changes = append(changes, mergeChanges...)
			enableRadios[r5.Device] = true
			if targetSec := pickPrimary5GIfaceSection(st, r5.Device); targetSec != "" {
				ifaceNetOverride[targetSec] = main2G.Network
			}
		} else if !r5.Disabled && (r5.DFSChannel || r5.Channel == "auto") {
			enableRadios[r5.Device] = true
			ch, w := pickTarget5GConfig(req.Recommended5GCh, req.Preferred5GWidth)
			ops = append(ops, uciOp{"wireless." + r5.Device + ".channel", strconv.Itoa(ch)}, uciOp{"wireless." + r5.Device + ".htmode", w})
			changes = append(changes, OptimizationStep{Target: r5.Device + " (5G)", Field: "channel/htmode", Before: fmt.Sprintf("%s (实测 %d) / %s", r5.Channel, r5.CurrentChannel, r5.HTMode), After: fmt.Sprintf("%d (非DFS) / %s", ch, w), Reason: "离开 DFS 雷达信道，保障全设备秒连与零闪断"})
		}
	}
	for _, ss := range ov.SSIDs {
		if !ss.Disabled && !ss.Isolate && !ss.IEEE80211k {
			ops = append(ops, uciOp{"wireless." + ss.Section + ".ieee80211k", "1"})
		}
	}
	return ops, changes, collectExpectedBridges(st, ifaceNetOverride, enableRadios), nil
}
func buildTuneRadioOps(ov *Overview, st *probeState, req ApplyRequest) ([]uciOp, []OptimizationStep, map[string][]string, error) {
	if len(req.Radios) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: 未指定需要调整的射频参数", ErrInvalidRequest)
	}
	radioByName := make(map[string]RadioInfo, len(ov.Radios))
	for _, r := range ov.Radios {
		radioByName[r.Device] = r
	}
	var ops []uciOp
	var changes []OptimizationStep
	enableRadios := make(map[string]bool)
	for _, patch := range req.Radios {
		devName := strings.TrimSpace(patch.Device)
		if !isValidUCISectionName(devName) {
			return nil, nil, nil, fmt.Errorf("%w: 非法射频名称 %q", ErrInvalidRequest, patch.Device)
		}
		cur, ok := radioByName[devName]
		if !ok {
			return nil, nil, nil, fmt.Errorf("%w: %q", ErrRadioNotFound, devName)
		}
		addStep := func(opt, val, field, from, to, desc string) {
			ops = append(ops, uciOp{"wireless." + devName + "." + opt, val})
			changes = append(changes, OptimizationStep{devName, field, from, to, desc})
		}
		bVal := func(b bool) string {
			if b {
				return "1"
			}
			return "0"
		}
		if patch.Disabled != nil {
			if !*patch.Disabled {
				enableRadios[devName] = true
			}
			addStep("disabled", bVal(*patch.Disabled), "disabled", boolState(!cur.Disabled), boolState(!*patch.Disabled), "手动调整射频开关")
		} else if !cur.Disabled {
			enableRadios[devName] = true
		}
		if ch := strings.TrimSpace(patch.Channel); ch != "" {
			if err := validateChannelForBand(cur.Band, ch); err != nil {
				return nil, nil, nil, err
			}
			addStep("channel", ch, "channel", cur.Channel, ch, "手动调整无线信道")
		}
		if hm := strings.TrimSpace(patch.HTMode); hm != "" {
			if err := validateHTModeForBand(cur.Band, hm); err != nil {
				return nil, nil, nil, err
			}
			addStep("htmode", hm, "htmode", cur.HTMode, hm, "手动调整无线频宽")
		}
		if patch.TxPowerPct != nil {
			p := *patch.TxPowerPct
			if p < 10 || p > 100 {
				return nil, nil, nil, fmt.Errorf("%w: 发射功率需在 10~100 之间", ErrInvalidRequest)
			}
			addStep("txpower", strconv.Itoa(p), "txpower", strconv.Itoa(cur.TxPowerPct)+"%", strconv.Itoa(p)+"%", "手动调整射频功率")
		}
		if patch.IEEE80211k != nil {
			val := bVal(*patch.IEEE80211k)
			for _, sec := range st.WirelessUCI.byType("wifi-iface") {
				if sec.opt("device") == devName && strings.ToLower(cmp.Or(sec.opt("mode"), "ap")) == "ap" {
					ops = append(ops, uciOp{"wireless." + sec.Name + ".ieee80211k", val})
				}
			}
			changes = append(changes, OptimizationStep{devName, "ieee80211k", "-", boolState(*patch.IEEE80211k), "调整 802.11k 漫游邻居报告"})
		}
	}
	return ops, changes, collectExpectedBridges(st, nil, enableRadios), nil
}
func validateChannelForBand(band, ch string) error {
	if hasShellMetaOrControl(ch) {
		return fmt.Errorf("%w: 信道包含非法字符", ErrInvalidRequest)
	}
	if ch == "auto" {
		return nil
	}
	n, err := strconv.Atoi(ch)
	if err != nil {
		return fmt.Errorf("%w: 非法信道 %q", ErrInvalidRequest, ch)
	}
	if band == "5g" && !valid5GChannels[n] {
		return fmt.Errorf("%w: 5G 不支持信道 %d", ErrInvalidRequest, n)
	}
	if band != "5g" && !valid2GChannels[n] {
		return fmt.Errorf("%w: 2.4G 不支持信道 %d", ErrInvalidRequest, n)
	}
	return nil
}
func validateHTModeForBand(band, hm string) error {
	if hasShellMetaOrControl(hm) {
		return fmt.Errorf("%w: 频宽包含非法字符", ErrInvalidRequest)
	}
	if band == "5g" && !validHTModes5G[hm] {
		return fmt.Errorf("%w: 5G 不支持频宽 %q", ErrInvalidRequest, hm)
	}
	if band != "5g" && !validHTModes2G[hm] {
		return fmt.Errorf("%w: 2.4G 不支持频宽 %q", ErrInvalidRequest, hm)
	}
	return nil
}
func collectExpectedBridges(st *probeState, ifaceNetOverride map[string]string, enabledRadios map[string]bool) map[string][]string {
	out := make(map[string][]string)
	for _, sec := range st.WirelessUCI.byType("wifi-iface") {
		if strings.ToLower(cmp.Or(sec.opt("mode"), "ap")) != "ap" {
			continue
		}
		devName, netName, willBeEnabled := sec.opt("device"), sec.opt("network"), sec.opt("disabled") != "1"
		if override, ok := ifaceNetOverride[sec.Name]; ok {
			netName, willBeEnabled = override, true
		}
		dev := st.RadioByDev[devName]
		if !willBeEnabled || (!enabledRadios[devName] && (dev == nil || dev.opt("disabled") == "1")) {
			continue
		}
		br := st.NetToBridge[netName]
		if base, _, ok := strings.Cut(br, "."); ok {
			br = base
		}
		if ifName := st.IfNameBySec[sec.Name]; br != "" && ifName != "" {
			out[br] = append(out[br], ifName)
		}
	}
	return out
}
func boolState(on bool) string {
	if on {
		return "开启"
	}
	return "关闭"
}
