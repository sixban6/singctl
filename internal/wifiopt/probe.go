// 文件职责：实现 OpenWrt 无线射频（兼容 MediaTek mtwifi 与通用 mac80211）、在线终端、网桥与错包率的毫秒级只读探测。
package wifiopt

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type iwinfoBlock struct {
	IfName, ESSID, Mode, FreqGHz, Encryption, DriverType, Hardware string
	Channel, TxPowerDBm                                            int
	BitRateMbps                                                    float64
}
type netDevStat struct{ RxPackets, RxErrors, RxDropped, TxPackets, TxErrors, TxDropped uint64 }
type dhcpLease struct{ IP, Hostname string }
type probeState struct {
	Driver                  string
	WirelessUCI, NetworkUCI *uciDoc
	Bridges                 map[string][]string
	NetToBridge             map[string]string
	Iwinfo                  map[string]iwinfoBlock
	DevStats                map[string]netDevStat
	Leases                  map[string]dhcpLease
	IfaceBySec, RadioByDev  map[string]*uciSection
	IfNameBySec             map[string]string
}

var (
	reESSID     = regexp.MustCompile(`ESSID:\s*"([^"]*)"`)
	reModeCh    = regexp.MustCompile(`Mode:\s*(\S+)\s+Channel:\s*(\d+|unknown)(?:\s+\(([0-9.]+)\s*GHz\))?`)
	reTxPower   = regexp.MustCompile(`Tx-Power:\s*(\d+)\s*dBm`)
	reBitRate   = regexp.MustCompile(`Bit Rate:\s*([0-9.]+)\s*MBit/s`)
	reHardware  = regexp.MustCompile(`Hardware:\s*[^\[]*\[([^\]]+)\]`)
	reAssocHead = regexp.MustCompile(`^([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(-?\d+)\s*dBm`)
	reRateLine  = regexp.MustCompile(`(RX|TX):\s*([0-9.]+)\s*MBit/s.*?(?:(\d+)MHz)?`)
)

// RetestStats 重置网卡实时统计基准并按需采样一个短窗口（默认 3 秒），立即返回重置后的实时丢包率与错包率。
func (s *Service) RetestStats(ctx context.Context) (*Overview, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.recordStatsBaseline("retest")
	if err := s.sleep(ctx, s.retestWindow()); err != nil {
		return nil, err
	}
	return s.Overview(ctx)
}
func (s *Service) recordStatsBaseline(scope string) {
	raw, err := s.readFile("/proc/net/dev")
	if err != nil {
		return
	}
	snap, now := parseProcNetDev(string(raw)), s.now()
	s.statsMu.Lock()
	s.statsBaseline, s.statsBaselineAt, s.statsScope = snap, now, scope
	s.statsMu.Unlock()
}
func diffCounterGroup(curPkt, curErr, curDrop, basePkt, baseErr, baseDrop uint64) (uint64, uint64, uint64) {
	if curPkt < basePkt {
		return curPkt, curErr, curDrop
	}
	return curPkt - basePkt, subCounter(curErr, baseErr), subCounter(curDrop, baseDrop)
}
func (s *Service) applyStatsDelta(raw map[string]netDevStat, now time.Time) (map[string]netDevStat, string, int64, int64) {
	s.statsMu.Lock()
	base, baseAt, scope := s.statsBaseline, s.statsBaselineAt, s.statsScope
	s.statsMu.Unlock()
	if scope == "" || base == nil {
		return raw, "boot", 0, 0
	}
	delta := make(map[string]netDevStat, len(raw))
	for iface, cur := range raw {
		b := base[iface]
		var d netDevStat
		d.RxPackets, d.RxErrors, d.RxDropped = diffCounterGroup(cur.RxPackets, cur.RxErrors, cur.RxDropped, b.RxPackets, b.RxErrors, b.RxDropped)
		d.TxPackets, d.TxErrors, d.TxDropped = diffCounterGroup(cur.TxPackets, cur.TxErrors, cur.TxDropped, b.TxPackets, b.TxErrors, b.TxDropped)
		delta[iface] = d
	}
	return delta, scope, baseAt.Unix(), max(0, int64(now.Sub(baseAt).Seconds()))
}
func subCounter(cur, base uint64) uint64 {
	if cur >= base {
		return cur - base
	}
	return cur
}

// Overview 毫秒级只读采集 Wi-Fi 射频、在线客户端、体检结论、自动优化计划与高并发底盘状态。
func (s *Service) Overview(ctx context.Context) (*Overview, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	chassis, now := s.InspectChassis(ctx), s.now()
	ov := &Overview{Radios: []RadioInfo{}, SSIDs: []SSIDInfo{}, Clients: []ClientInfo{}, Diagnostics: []DiagnosisItem{}, AutoOptimizePlan: []OptimizationStep{}, Chassis: chassis, SampledAt: now.Unix(), StatsScope: "boot"}
	st, supported, hint, err := s.probe(ctx)
	if err != nil {
		return nil, err
	}
	if !supported {
		ov.Supported, ov.UnsupportedHint, ov.HealthScore, ov.HealthLevel, ov.HealthSummary = false, hint, 100, "good", hint
		return ov, nil
	}
	ov.Supported, ov.Driver = true, st.Driver
	effStats, statsScope, baseAt, winSec := s.applyStatsDelta(st.DevStats, now)
	ov.StatsScope, ov.StatsBaselineAt, ov.StatsWindowSec = statsScope, baseAt, winSec
	ssidByBandName := make(map[string]map[string]bool)
	var apSections []*uciSection
	for _, sec := range st.WirelessUCI.byType("wifi-iface") {
		if strings.ToLower(cmp.Or(sec.opt("mode"), "ap")) != "ap" {
			continue
		}
		apSections = append(apSections, sec)
		if dev := st.RadioByDev[sec.opt("device")]; dev != nil {
			band := normalizeBand(dev.opt("band"), dev.opt("htmode"), parseInt(dev.opt("channel")))
			if sec.opt("disabled") != "1" && dev.opt("disabled") != "1" && sec.opt("ssid") != "" {
				if ssidByBandName[band] == nil {
					ssidByBandName[band] = make(map[string]bool)
				}
				ssidByBandName[band][sec.opt("ssid")] = true
			}
		}
	}
	has5GRadio := slices.ContainsFunc(st.WirelessUCI.byType("wifi-device"), func(dev *uciSection) bool {
		return normalizeBand(dev.opt("band"), dev.opt("htmode"), parseInt(dev.opt("channel"))) == "5g"
	})
	radioIfaceCount, radioClients := make(map[string]int), make(map[string]int)
	radioStats := make(map[string]netDevStat)
	radioIw := make(map[string]iwinfoBlock)
	for _, sec := range apSections {
		devName := sec.opt("device")
		dev, band, radioDisabled := st.RadioByDev[devName], "2g", false
		if dev != nil {
			band = normalizeBand(dev.opt("band"), dev.opt("htmode"), parseInt(dev.opt("channel")))
			radioDisabled = dev.opt("disabled") == "1"
		}
		ifName := st.IfNameBySec[sec.Name]
		iw, stat := st.Iwinfo[ifName], effStats[ifName]
		if _, ok := radioIw[devName]; !ok && (iw.Channel > 0 || iw.Hardware != "" || iw.BitRateMbps > 0) {
			radioIw[devName] = iw
		}
		var clients []ClientInfo
		if ifName != "" && sec.opt("disabled") != "1" && !radioDisabled {
			clients = s.readAssocClients(ctx, ifName, sec.opt("ssid"), band, st.Leases)
		}
		ov.Clients = append(ov.Clients, clients...)
		radioIfaceCount[devName]++
		radioClients[devName] += len(clients)
		rs := radioStats[devName]
		rs.RxPackets, rs.RxErrors, rs.RxDropped = rs.RxPackets+stat.RxPackets, rs.RxErrors+stat.RxErrors, rs.RxDropped+stat.RxDropped
		rs.TxPackets, rs.TxErrors, rs.TxDropped = rs.TxPackets+stat.TxPackets, rs.TxErrors+stat.TxErrors, rs.TxDropped+stat.TxDropped
		radioStats[devName] = rs
		ssidName := sec.opt("ssid")
		dualPaired := ssidName != "" && ((band == "2g" && ssidByBandName["5g"][ssidName]) || (band == "5g" && ssidByBandName["2g"][ssidName]))
		kEnabled := sec.opt("ieee80211k") == "1" && !(st.Driver == "mtwifi" && sec.opt("ieee80211k") == "")
		ov.SSIDs = append(ov.SSIDs, SSIDInfo{
			Section: sec.Name, Device: devName, Band: band, IfName: ifName, SSID: ssidName,
			Network: sec.opt("network"), Bridge: st.NetToBridge[sec.opt("network")],
			Encryption: cmp.Or(sec.opt("encryption"), iw.Encryption), PasswordConfigured: sec.opt("key") != "",
			Disabled: sec.opt("disabled") == "1" || radioDisabled, Isolate: sec.opt("isolate") == "1", IEEE80211k: kEnabled,
			ClientCount: len(clients), RxPackets: stat.RxPackets, RxErrors: stat.RxErrors, RxDropped: stat.RxDropped,
			TxPackets: stat.TxPackets, TxDropped: stat.TxDropped,
			RxErrorRatePct:     calcErrRate(stat.RxPackets, stat.RxErrors),
			PacketLossRatePct:  calcPacketLossRate(stat),
			DualBandPaired:     dualPaired,
			CanUpgradeDualBand: band == "2g" && has5GRadio && !dualPaired && sec.opt("disabled") != "1" && ssidName != "" && sec.opt("isolate") != "1",
		})
	}
	for _, dev := range st.WirelessUCI.byType("wifi-device") {
		iw := radioIw[dev.Name]
		if iw.IfName == "" && dev.opt("phy") != "" {
			iw = st.Iwinfo[dev.opt("phy")]
		}
		uciCh := cmp.Or(dev.opt("channel"), "auto")
		curCh := cmp.Or(iw.Channel, parseInt(uciCh))
		band, disabled := normalizeBand(dev.opt("band"), dev.opt("htmode"), curCh), dev.opt("disabled") == "1"
		txPct := cmp.Or(parseInt(dev.opt("txpower")), 100)
		modes, recChs := []string{"HE20", "HE40"}, []int{1, 6, 11}
		if band == "5g" {
			modes, recChs = []string{"HE20", "HE40", "HE80", "HE160"}, []int{36, 40, 44, 48, 149, 153, 157, 161}
		}
		rs := radioStats[dev.Name]
		ov.Radios = append(ov.Radios, RadioInfo{
			Device: dev.Name, Driver: cmp.Or(dev.opt("type"), st.Driver), Phy: dev.opt("phy"), Band: band, Hardware: iw.Hardware,
			Disabled: disabled, Up: !disabled && (iw.Channel > 0 || radioIfaceCount[dev.Name] > 0),
			Channel: uciCh, CurrentChannel: curCh, FrequencyGHz: iw.FreqGHz, HTMode: cmp.Or(dev.opt("htmode"), defaultHTMode(band)),
			Country: dev.opt("country"), TxPowerPct: txPct, TxPowerDBm: iw.TxPowerDBm, BitRateMbps: iw.BitRateMbps,
			MuBeamformer: dev.opt("mu_beamformer") == "1", WHNAT: dev.opt("whnat") == "1",
			OverlappingCh:  band == "2g" && curCh > 0 && !isNonOverlapping2GChannel(curCh),
			DFSChannel:     band == "5g" && curCh > 0 && isDFSChannel(curCh),
			SupportedModes: modes, RecommendChs: recChs, InterfaceCount: radioIfaceCount[dev.Name], ClientCount: radioClients[dev.Name],
			RxPackets: rs.RxPackets, RxErrors: rs.RxErrors, RxDropped: rs.RxDropped, TxPackets: rs.TxPackets, TxDropped: rs.TxDropped,
			RxErrorRatePct: calcErrRate(rs.RxPackets, rs.RxErrors), PacketLossRatePct: calcPacketLossRate(rs),
		})
	}
	runDiagnostics(ov, st)
	return ov, nil
}
func (s *Service) probe(ctx context.Context) (*probeState, bool, string, error) {
	if _, err := s.lookPath("uci"); err != nil {
		return nil, false, "当前设备未检测到 OpenWrt UCI 环境，Wi-Fi 调优仅适用于带无线射频的 OpenWrt 路由器。", nil
	}
	wRaw, err := s.runCmd(ctx, "uci", "show", "wireless")
	if err != nil || strings.TrimSpace(string(wRaw)) == "" {
		return nil, false, "当前设备未检测到 OpenWrt 无线射频配置（/etc/config/wireless 为空）。", nil
	}
	wDoc := parseUCIShow("wireless", string(wRaw))
	radios := wDoc.byType("wifi-device")
	if len(radios) == 0 {
		return nil, false, "未在 /etc/config/wireless 中发现可用无线射频设备。", nil
	}
	driver, radioByDev := "mac80211", make(map[string]*uciSection, len(radios))
	for _, r := range radios {
		radioByDev[r.Name] = r
		if strings.EqualFold(r.opt("type"), "mtwifi") {
			driver = "mtwifi"
		}
	}
	netRaw, _ := s.runCmd(ctx, "uci", "show", "network")
	netDoc, netToBridge := parseUCIShow("network", string(netRaw)), make(map[string]string)
	for _, sec := range netDoc.byType("interface") {
		if dev := cmp.Or(sec.opt("device"), sec.opt("ifname")); dev != "" {
			netToBridge[sec.Name] = dev
		}
	}
	iwRaw, _ := s.runCmd(ctx, "iwinfo")
	iwMap := parseIwinfoOutput(string(iwRaw))
	brRaw, _ := s.runCmd(ctx, "brctl", "show")
	devRaw, _ := s.readFile("/proc/net/dev")
	leaseRaw, _ := s.readFile("/tmp/dhcp.leases")
	ifaceBySec := make(map[string]*uciSection)
	for _, sec := range wDoc.byType("wifi-iface") {
		ifaceBySec[sec.Name] = sec
	}
	return &probeState{
		Driver: driver, WirelessUCI: wDoc, NetworkUCI: netDoc, Bridges: parseBrctlShow(string(brRaw)),
		NetToBridge: netToBridge, Iwinfo: iwMap, DevStats: parseProcNetDev(string(devRaw)),
		Leases: parseDHCPLeases(string(leaseRaw)), IfaceBySec: ifaceBySec, RadioByDev: radioByDev,
		IfNameBySec: mapIfaceNames(wDoc, radioByDev, iwMap, driver),
	}, true, "", nil
}
func mapIfaceNames(wDoc *uciDoc, radioByDev map[string]*uciSection, iwMap map[string]iwinfoBlock, driver string) map[string]string {
	out, perDevIdx, used := make(map[string]string), make(map[string]int), make(map[string]bool)
	for _, sec := range wDoc.byType("wifi-iface") {
		if strings.ToLower(cmp.Or(sec.opt("mode"), "ap")) != "ap" {
			continue
		}
		if explicit := sec.opt("ifname"); explicit != "" {
			out[sec.Name], used[explicit] = explicit, true
			continue
		}
		devName := sec.opt("device")
		dev := radioByDev[devName]
		if driver == "mtwifi" && dev != nil {
			idx := perDevIdx[devName]
			perDevIdx[devName] = idx + 1
			prefix := strings.TrimRight(dev.opt("phy"), "0123456789")
			if prefix == "" {
				prefix = "ra"
				if normalizeBand(dev.opt("band"), dev.opt("htmode"), 0) == "5g" {
					prefix = "rax"
				}
			}
			cand := fmt.Sprintf("%s%d", prefix, idx)
			out[sec.Name], used[cand] = cand, true
			continue
		}
		ssid, names := sec.opt("ssid"), make([]string, 0, len(iwMap))
		for k := range iwMap {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			if !used[k] && strings.EqualFold(iwMap[k].Mode, "Master") && ssid != "" && iwMap[k].ESSID == ssid {
				out[sec.Name], used[k] = k, true
				break
			}
		}
	}
	return out
}
func (s *Service) readAssocClients(ctx context.Context, ifName, ssid, band string, leases map[string]dhcpLease) []ClientInfo {
	raw, err := s.runCmd(ctx, "iwinfo", ifName, "assoclist")
	if err != nil || len(raw) == 0 {
		return nil
	}
	var clients []ClientInfo
	var cur *ClientInfo
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := reAssocHead.FindStringSubmatch(trimmed); len(m) == 3 {
			if cur != nil {
				clients = append(clients, *cur)
			}
			mac, sig := strings.ToLower(m[1]), parseInt(m[2])
			lease := leases[mac]
			cur = &ClientInfo{MAC: mac, Hostname: lease.Hostname, IP: lease.IP, IfName: ifName, SSID: ssid, Band: band, SignalDBm: sig, WeakSignal: sig != 0 && sig <= -82}
			continue
		}
		if cur != nil {
			if m := reRateLine.FindStringSubmatch(trimmed); len(m) >= 3 {
				rate, _ := strconv.ParseFloat(m[2], 64)
				if m[1] == "RX" {
					cur.RxMbps = rate
				} else {
					cur.TxMbps = rate
				}
				if len(m) >= 4 && m[3] != "" {
					cur.BandwidthMHz = max(cur.BandwidthMHz, parseInt(m[3]))
				}
				if cur.SignalDBm <= -76 && ((cur.TxMbps > 0 && cur.TxMbps < 30) || (cur.RxMbps > 0 && cur.RxMbps < 30)) {
					cur.WeakSignal = true
				}
			}
		}
	}
	if cur != nil {
		clients = append(clients, *cur)
	}
	return clients
}
func parseIwinfoOutput(raw string) map[string]iwinfoBlock {
	res := make(map[string]iwinfoBlock)
	var cur *iwinfoBlock
	flush := func() {
		if cur != nil && cur.IfName != "" {
			res[cur.IfName] = *cur
		}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			fields := strings.Fields(line)
			if len(fields) == 0 {
				cur = nil
				continue
			}
			cur = &iwinfoBlock{IfName: fields[0]}
			if m := reESSID.FindStringSubmatch(line); len(m) == 2 {
				cur.ESSID = m[1]
			}
			continue
		}
		if cur == nil {
			continue
		}
		if m := reModeCh.FindStringSubmatch(line); len(m) >= 3 {
			cur.Mode, cur.Channel = m[1], parseInt(m[2])
			if len(m) >= 4 {
				cur.FreqGHz = m[3]
			}
		}
		if m := reTxPower.FindStringSubmatch(line); len(m) == 2 {
			cur.TxPowerDBm = parseInt(m[1])
		}
		if m := reBitRate.FindStringSubmatch(line); len(m) == 2 {
			cur.BitRateMbps, _ = strconv.ParseFloat(m[1], 64)
		}
		if _, after, ok := strings.Cut(line, "Encryption:"); ok {
			cur.Encryption = strings.TrimSpace(after)
		}
		if m := reHardware.FindStringSubmatch(line); len(m) == 2 {
			cur.Hardware = strings.TrimSpace(m[1])
		}
	}
	flush()
	return res
}
func parseBrctlShow(raw string) map[string][]string {
	out, curBridge := make(map[string][]string), ""
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "bridge name") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			if fields := strings.Fields(line); len(fields) >= 3 {
				curBridge = fields[0]
				if len(fields) >= 4 {
					out[curBridge] = append(out[curBridge], fields[3])
				}
			}
		} else if curBridge != "" {
			if iface := strings.TrimSpace(line); iface != "" {
				out[curBridge] = append(out[curBridge], iface)
			}
		}
	}
	return out
}
func parseProcNetDev(raw string) map[string]netDevStat {
	out := make(map[string]netDevStat)
	for line := range strings.SplitSeq(raw, "\n") {
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 4 {
			continue
		}
		stat := netDevStat{RxPackets: parseUint(fields[1]), RxErrors: parseUint(fields[2]), RxDropped: parseUint(fields[3])}
		if len(fields) >= 12 {
			stat.TxPackets, stat.TxErrors, stat.TxDropped = parseUint(fields[9]), parseUint(fields[10]), parseUint(fields[11])
		}
		out[strings.TrimSpace(iface)] = stat
	}
	return out
}
func parseDHCPLeases(raw string) map[string]dhcpLease {
	out := make(map[string]dhcpLease)
	for line := range strings.SplitSeq(raw, "\n") {
		if fields := strings.Fields(line); len(fields) >= 4 {
			host := fields[3]
			if host == "*" {
				host = ""
			}
			out[strings.ToLower(fields[1])] = dhcpLease{IP: fields[2], Hostname: host}
		}
	}
	return out
}
func calcPctRate(part, base uint64) float64 {
	if total := base + part; total > 0 {
		return math.Round(float64(part)*10000/float64(total)) / 100
	}
	return 0
}
func calcErrRate(pkts, errs uint64) float64 { return calcPctRate(errs, pkts) }
func calcPacketLossRate(st netDevStat) float64 {
	return calcPctRate(st.RxDropped+st.TxDropped+st.TxErrors, st.RxPackets+st.TxPackets)
}
func parseInt(s string) int     { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }
func parseUint(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }
func defaultHTMode(b string) string {
	if b == "5g" {
		return "HE80"
	}
	return "HE20"
}
