// 文件职责：定义防火墙态势数据结构，解析内核 nftables 快照并执行实时黑白名单校验与增删。
package firewall

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
)

type QuickStatus struct {
	Supported               bool   `json:"supported"`
	Enabled                 bool   `json:"enabled"`
	KernelActive            bool   `json:"kernelActive"`
	AutostartEnabled        bool   `json:"autostartEnabled"`
	Drifted                 bool   `json:"drifted"`
	Mode                    string `json:"mode"`
	Backend                 string `json:"backend,omitempty"`
	NFTAvailable            bool   `json:"nftAvailable"`
	IsOpenWrt               bool   `json:"isOpenWrt"`
	RuleFilePath            string `json:"ruleFilePath,omitempty"`
	RuleFileExists          bool   `json:"ruleFileExists"`
	LegacyPathExists        bool   `json:"legacyPathExists,omitempty"`
	UnitState               string `json:"unitState,omitempty"`
	UnitFailed              bool   `json:"unitFailed,omitempty"`
	TemplateVersion         int    `json:"templateVersion,omitempty"`
	ExpectedTemplateVersion int    `json:"expectedTemplateVersion,omitempty"`
	TemplateDrifted         bool   `json:"templateDrifted,omitempty"`
	SSHRateLimitActive      bool   `json:"sshRateLimitActive"`
	SSHDailyLimitActive     bool   `json:"sshDailyLimitActive"`
}
type CounterStat struct {
	Packets int64 `json:"packets"`
	Bytes   int64 `json:"bytes"`
}
type SecurityStats struct {
	TotalBlockedPackets int64       `json:"totalBlockedPackets"`
	TotalBlockedBytes   int64       `json:"totalBlockedBytes"`
	ForeverBlocked      CounterStat `json:"foreverBlocked"`
	ForeverV6Blocked    CounterStat `json:"foreverV6Blocked"`
	DynamicV4Blocked    CounterStat `json:"dynamicV4Blocked"`
	DynamicV6Blocked    CounterStat `json:"dynamicV6Blocked"`
	SSHRateLimitedV4    CounterStat `json:"sshRateLimitedV4"`
	SSHRateLimitedV6    CounterStat `json:"sshRateLimitedV6"`
	SSHDailyLimitedV4   CounterStat `json:"sshDailyLimitedV4"`
	SSHDailyLimitedV6   CounterStat `json:"sshDailyLimitedV6"`
	HoneypotTCPV4       CounterStat `json:"honeypotTcpV4"`
	HoneypotUDPv4       CounterStat `json:"honeypotUdpV4"`
	HoneypotTCPV6       CounterStat `json:"honeypotTcpV6"`
	HoneypotUDPv6       CounterStat `json:"honeypotUdpV6"`
	DynamicV4Count      int         `json:"dynamicV4Count"`
	DynamicV6Count      int         `json:"dynamicV6Count"`
	ForeverCount        int         `json:"foreverCount"`
	ProtectedPortCount  int         `json:"protectedPortCount"`
	WhitelistCount      int         `json:"whitelistCount"`
	SSHRateV4Count      int         `json:"sshRateV4Count"`
	SSHRateV6Count      int         `json:"sshRateV6Count"`
	SSHDailyV4Count     int         `json:"sshDailyV4Count"`
	SSHDailyV6Count     int         `json:"sshDailyV6Count"`
}
type PreflightInfo struct {
	CallerIP           string   `json:"callerIp,omitempty"`
	DetectedSSHPorts   []int    `json:"detectedSSHPorts"`
	ProtectedTunnels   []string `json:"protectedTunnels"`
	ProtectedLANRanges []string `json:"protectedLanRanges"`
	ExemptServicePorts []int    `json:"exemptServicePorts"`
	CoexistingTables   []string `json:"coexistingTables,omitempty"`
}
type BanItem struct {
	Target     string `json:"target"`
	Scope      string `json:"scope"`
	ExpiresSec int64  `json:"expiresSec,omitempty"`
	Builtin    bool   `json:"builtin,omitempty"`
}
type PaginatedBans struct {
	Items    []BanItem `json:"items"`
	Total    int       `json:"total"`
	Page     int       `json:"page"`
	PageSize int       `json:"pageSize"`
}
type WhitelistView struct {
	Builtin   []string `json:"builtin"`
	Custom    []string `json:"custom"`
	LiveExtra []string `json:"liveExtra,omitempty"`
}
type EffectiveFirewallConfig struct {
	Mode            string   `json:"mode"`
	BanTimeoutDays  int      `json:"banTimeoutDays"`
	PingLimitPerSec int      `json:"pingLimitPerSec"`
	ProtectedPorts  []int    `json:"protectedPorts"`
	Whitelist       []string `json:"whitelist"`
	ExtraForeverBan []string `json:"extraForeverBan"`
}
type OverviewQuery struct {
	Scope, Search, SortBy string
	Page, PageSize        int
}
type OverviewResponse struct {
	Status             QuickStatus             `json:"status"`
	Stats              SecurityStats           `json:"stats"`
	Preflight          PreflightInfo           `json:"preflight"`
	Config             EffectiveFirewallConfig `json:"config"`
	Bans               PaginatedBans           `json:"bans"`
	Whitelist          WhitelistView           `json:"whitelist"`
	ProtectedPortsLive []int                   `json:"protectedPortsLive,omitempty"`
	PortCatalog        []PortCatalogEntry      `json:"portCatalog"`
	CompactRuleText    string                  `json:"compactRuleText,omitempty"`
}
type NFTLogEvent struct {
	Time     string `json:"time"`
	Category string `json:"category"`
	Prefix   string `json:"prefix"`
	Iface    string `json:"iface,omitempty"`
	SrcIP    string `json:"srcIp"`
	Proto    string `json:"proto,omitempty"`
	DstPort  int    `json:"dstPort,omitempty"`
}
type KernelSnapshot struct {
	Active                                         bool
	Mode                                           string
	BanTimeoutDays, PingLimitPerSec                int
	Stats                                          SecurityStats
	DynamicV4, DynamicV6                           []BanItem
	ForeverV4, ForeverV6, WhitelistV4, WhitelistV6 []string
	ProtectedPorts, SSHPorts                       []int
	SSHRateV4, SSHRateV6                           []string
	SSHDailyV4, SSHDailyV6                         []string
	SSHRateLimitActive                             bool
	SSHDailyLimitActive                            bool
}

var (
	reservedAntiLockPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
	protectedPublicDNSIPs = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "223.5.5.5", "223.6.6.6", "119.29.29.29", "1.12.12.12", "120.53.53.53", "2400:3200::1", "2400:3200:baba::1", "2001:4860:4860::8888", "2606:4700:4700::1111"}
)

const defaultNFTReadTimeout = 3 * time.Second

func InspectQuickStatus() QuickStatus {
	return InspectQuickStatusWith(context.Background(), nil)
}
func InspectQuickStatusWith(ctx context.Context, mgr servicemgr.Manager) QuickStatus {
	st := QuickStatus{Mode: "standard", IsOpenWrt: servicemgr.IsOpenWrt()}
	if runtime.GOOS != "linux" {
		return st
	}
	backend := DetectBackend()
	st.Backend, st.Supported, st.NFTAvailable = backend, true, backend == BackendNFTables
	if backend == BackendNFTables {
		st.ExpectedTemplateVersion = CurrentTemplateVersion
		newExists, legacyExists := fileExists(constant.FirewallNftablesFile), fileExists(constant.SingBoxNftablesFile)
		st.LegacyPathExists = legacyExists
		switch {
		case newExists:
			st.RuleFilePath, st.RuleFileExists = constant.FirewallNftablesFile, true
		case legacyExists:
			st.RuleFilePath, st.RuleFileExists = constant.SingBoxNftablesFile, true
		default:
			st.RuleFilePath = constant.FirewallNftablesFile
		}
	} else if backend == BackendIPTables {
		newExists, legacyExists := fileExists(DefaultIPTablesScriptPath), fileExists(LegacyIPTablesScriptPath)
		st.LegacyPathExists = legacyExists
		switch {
		case newExists:
			st.RuleFilePath, st.RuleFileExists = DefaultIPTablesScriptPath, true
		case legacyExists:
			st.RuleFilePath, st.RuleFileExists = LegacyIPTablesScriptPath, true
		default:
			st.RuleFilePath = DefaultIPTablesScriptPath
		}
	}
	if st.RuleFileExists {
		meta := ParseDiskTemplateMeta(st.RuleFilePath)
		st.TemplateVersion = meta.Version
		if backend == BackendNFTables && meta.Hash != "" {
			if raw, err := os.ReadFile(st.RuleFilePath); err == nil && meta.Hash != ComputeTemplateHash(string(raw)) {
				st.TemplateDrifted = true
			}
		}
	}
	st.AutostartEnabled = slices.ContainsFunc([]string{
		constant.FirewallNftablesFile, constant.SingBoxNftablesFile,
		DefaultIPTablesScriptPath, LegacyIPTablesScriptPath,
		constant.FirewallSystemdService, constant.FirewallInitdScript,
	}, fileExists)
	if !st.IsOpenWrt {
		if mgr == nil {
			mgr = servicemgr.NewSystemd(nil)
		}
		if insp, ok := mgr.(servicemgr.UnitInspector); ok {
			if props, err := insp.ShowProperties(ctx, 800*time.Millisecond, "singctl-firewall.service", "ActiveState", "SubState", "Result", "UnitFileState"); err == nil {
				st.UnitState = strings.TrimSpace(props["ActiveState"])
				st.UnitFailed = st.UnitState == "failed" || strings.TrimSpace(props["SubState"]) == "failed"
				if ufs := strings.TrimSpace(props["UnitFileState"]); ufs == "enabled" || ufs == "static" {
					st.AutostartEnabled = true
				}
			}
		}
	}
	if backend != BackendNone {
		if snap, err := readLiveSecurityTable(true); err == nil && snap != nil && snap.Active {
			st.KernelActive, st.Mode = true, cmp.Or(snap.Mode, st.Mode)
			st.SSHRateLimitActive = snap.SSHRateLimitActive || len(snap.SSHPorts) > 0
			st.SSHDailyLimitActive = snap.SSHDailyLimitActive
		}
	}
	st.Enabled = st.KernelActive || st.AutostartEnabled
	st.TemplateDrifted = st.TemplateDrifted || EvaluateDrift(st, nil)
	st.Drifted = st.TemplateDrifted || (st.AutostartEnabled != st.KernelActive)
	return st
}
func IsSecurityTableActive() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	switch DetectBackend() {
	case BackendNFTables:
		snap, err := readLiveSecurityTable(true)
		return err == nil && snap != nil && snap.Active
	case BackendIPTables:
		return defaultIPTablesBackend().IsSecurityTableActive()
	default:
		return false
	}
}
func InspectSecurityStats() (SecurityStats, error) {
	if snap, err := readLiveSecurityTable(false); err == nil && snap != nil {
		return snap.Stats, nil
	} else {
		return SecurityStats{}, err
	}
}
func runCmdWithTimeout(timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).Output()
}
func runNFT(args ...string) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("not linux")
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return nil, err
	}
	return runCmdWithTimeout(defaultNFTReadTimeout, nftBin, args...)
}
func readLiveSecurityTable(terse bool) (*KernelSnapshot, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("not linux")
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().InspectSnapshot()
	}
	args := []string{"-j", "list", "table", "inet", "security"}
	if terse {
		args = append([]string{"-t"}, args...)
	}
	out, err := runNFT(args...)
	if err != nil {
		return nil, err
	}
	return ParseSecurityTableJSON(out)
}
func readLiveSecurityText(snap *KernelSnapshot) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().CompactRuleText(snap)
	}
	if out, err := runNFT("list", "table", "inet", "security"); err == nil {
		return CollapseLargeSetsInNFTText(string(out), snap)
	}
	return ""
}
func listCoexistingTables() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	if DetectBackend() == BackendIPTables {
		return []string{"iptables filter (" + IPTablesSecurityChain + ")"}
	}
	out, err := runNFT("list", "tables")
	if err != nil {
		return nil
	}
	var tables []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			tables = append(tables, line)
		}
	}
	return tables
}
func unmarshalJSON[T any](raw []byte) (T, bool) {
	var v T
	return v, json.Unmarshal(raw, &v) == nil
}
func ParseSecurityTableJSON(raw []byte) (*KernelSnapshot, error) {
	var doc struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode nft json: %w", err)
	}
	snap, hasProtectedPortsSet := &KernelSnapshot{Mode: "minimal", BanTimeoutDays: 7, PingLimitPerSec: 10}, false
	for _, entry := range doc.NFTables {
		if tbl, ok := unmarshalJSON[struct {
			Name string `json:"name"`
		}](entry["table"]); ok && tbl.Name == "security" {
			snap.Active = true
		}
		if rawSet, ok := entry["set"]; ok && applyNFTSetEntry(snap, rawSet) {
			hasProtectedPortsSet = true
		}
		if rawRule, ok := entry["rule"]; ok {
			applyNFTRuleEntry(snap, rawRule)
		}
	}
	finalizeKernelSnapshot(snap, hasProtectedPortsSet)
	return snap, nil
}
func applyNFTSetEntry(snap *KernelSnapshot, raw json.RawMessage) bool {
	s, ok := unmarshalJSON[struct {
		Name    string            `json:"name"`
		Timeout int64             `json:"timeout"`
		Elem    []json.RawMessage `json:"elem"`
	}](raw)
	if !ok {
		return false
	}
	switch s.Name {
	case "blocklist_ip4_forever", "blocklist_ip6_forever", "whitelist_ip", "whitelist_ip6":
		dst := map[string]*[]string{
			"blocklist_ip4_forever": &snap.ForeverV4,
			"blocklist_ip6_forever": &snap.ForeverV6,
			"whitelist_ip":          &snap.WhitelistV4,
			"whitelist_ip6":         &snap.WhitelistV6,
		}[s.Name]
		for _, re := range s.Elem {
			if val, _ := parseNFTAddrElem(re); val != "" {
				*dst = append(*dst, val)
			}
		}
	case "ssh_rate_v4", "ssh_rate_v6":
		snap.SSHRateLimitActive = true
		dst := ternaryStr(s.Name == "ssh_rate_v6", "v6", "v4")
		for _, re := range s.Elem {
			if val, _ := parseNFTAddrElem(re); val != "" {
				if dst == "v6" {
					snap.SSHRateV6 = append(snap.SSHRateV6, val)
				} else {
					snap.SSHRateV4 = append(snap.SSHRateV4, val)
				}
			}
		}
	case "ssh_daily_v4", "ssh_daily_v6":
		snap.SSHDailyLimitActive = true
		for _, re := range s.Elem {
			if val, _ := parseNFTAddrElem(re); val != "" {
				if s.Name == "ssh_daily_v6" {
					snap.SSHDailyV6 = append(snap.SSHDailyV6, val)
				} else {
					snap.SSHDailyV4 = append(snap.SSHDailyV4, val)
				}
			}
		}
	case "ssh_ports":
		snap.SSHRateLimitActive = true
		for _, re := range s.Elem {
			snap.SSHPorts = append(snap.SSHPorts, parseNFTPortElem(re)...)
		}
	case "blocklist_ip4", "blocklist_ip6":
		if s.Timeout > 0 {
			snap.BanTimeoutDays = max(1, int(s.Timeout/86400))
		}
		scope, dst := "dynamic_v4", &snap.DynamicV4
		if s.Name == "blocklist_ip6" {
			scope, dst = "dynamic_v6", &snap.DynamicV6
		}
		for _, re := range s.Elem {
			if val, exp := parseNFTAddrElem(re); val != "" {
				*dst = append(*dst, BanItem{Target: val, Scope: scope, ExpiresSec: exp})
			}
		}
	case "protected_ports":
		for _, re := range s.Elem {
			snap.ProtectedPorts = append(snap.ProtectedPorts, parseNFTPortElem(re)...)
		}
		return true
	}
	return false
}
func applyNFTRuleEntry(snap *KernelSnapshot, raw json.RawMessage) {
	r, ok := unmarshalJSON[struct {
		Chain string            `json:"chain"`
		Expr  []json.RawMessage `json:"expr"`
	}](raw)
	if !ok || r.Chain != "input" {
		return
	}
	var prefix string
	var ctr CounterStat
	var hasDrop bool
	var icmpRate int
	for _, ex := range r.Expr {
		m, ok := unmarshalJSON[map[string]json.RawMessage](ex)
		if !ok {
			continue
		}
		if l, ok := unmarshalJSON[struct {
			Prefix string `json:"prefix"`
		}](m["log"]); ok {
			prefix = l.Prefix
		}
		if c, ok := unmarshalJSON[CounterStat](m["counter"]); ok {
			ctr = c
		}
		if _, ok := m["drop"]; ok {
			hasDrop = true
		}
		if lim, ok := unmarshalJSON[struct {
			Rate int    `json:"rate"`
			Per  string `json:"per"`
		}](m["limit"]); ok && lim.Per == "second" && lim.Rate > 0 {
			icmpRate = lim.Rate
		}
	}
	if icmpRate > 0 && prefix == "" && !hasDrop {
		snap.PingLimitPerSec = icmpRate
	}
	if !hasDrop {
		return
	}
	for _, m := range []struct {
		substr string
		target *CounterStat
	}{
		{"Ban Forever IPv4", &snap.Stats.ForeverBlocked}, {"Ban Forever IPv6", &snap.Stats.ForeverV6Blocked},
		{"SSH RateLimit IPv4", &snap.Stats.SSHRateLimitedV4}, {"SSH RateLimit IPv6", &snap.Stats.SSHRateLimitedV6},
		{"SSH DailyLimit IPv4", &snap.Stats.SSHDailyLimitedV4}, {"SSH DailyLimit IPv6", &snap.Stats.SSHDailyLimitedV6},
		{"Blocked IPv4 (listed)", &snap.Stats.DynamicV4Blocked},
		{"Blocked IPv6 (listed)", &snap.Stats.DynamicV6Blocked}, {"Blocked IPv4 TCP", &snap.Stats.HoneypotTCPV4},
		{"Blocked IPv4 UDP", &snap.Stats.HoneypotUDPv4}, {"Blocked IPv6 TCP", &snap.Stats.HoneypotTCPV6}, {"Blocked IPv6 UDP", &snap.Stats.HoneypotUDPv6},
	} {
		if strings.Contains(prefix, m.substr) {
			m.target.Packets += ctr.Packets
			m.target.Bytes += ctr.Bytes
			return
		}
	}
}
func finalizeKernelSnapshot(snap *KernelSnapshot, hasProtectedPortsSet bool) {
	if hasProtectedPortsSet || snap.Stats.HoneypotTCPV4.Packets > 0 || len(snap.ProtectedPorts) > 0 {
		snap.Mode = "standard"
	}
	sort.Ints(snap.ProtectedPorts)
	sort.Ints(snap.SSHPorts)
	snap.Stats.DynamicV4Count, snap.Stats.DynamicV6Count = len(snap.DynamicV4), len(snap.DynamicV6)
	snap.Stats.ForeverCount = len(snap.ForeverV4) + len(snap.ForeverV6)
	snap.Stats.ProtectedPortCount, snap.Stats.WhitelistCount = len(snap.ProtectedPorts), len(snap.WhitelistV4)+len(snap.WhitelistV6)
	snap.Stats.SSHRateV4Count, snap.Stats.SSHRateV6Count = len(snap.SSHRateV4), len(snap.SSHRateV6)
	snap.Stats.SSHDailyV4Count, snap.Stats.SSHDailyV6Count = len(snap.SSHDailyV4), len(snap.SSHDailyV6)
	for _, s := range []CounterStat{snap.Stats.ForeverBlocked, snap.Stats.ForeverV6Blocked, snap.Stats.DynamicV4Blocked, snap.Stats.DynamicV6Blocked, snap.Stats.SSHRateLimitedV4, snap.Stats.SSHRateLimitedV6, snap.Stats.SSHDailyLimitedV4, snap.Stats.SSHDailyLimitedV6, snap.Stats.HoneypotTCPV4, snap.Stats.HoneypotUDPv4, snap.Stats.HoneypotTCPV6, snap.Stats.HoneypotUDPv6} {
		snap.Stats.TotalBlockedPackets += s.Packets
		snap.Stats.TotalBlockedBytes += s.Bytes
	}
}
func parseNFTAddrElem(raw json.RawMessage) (string, int64) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", 0
	}
	if trimmed[0] == '"' {
		s, _ := unmarshalJSON[string](trimmed)
		return s, 0
	}
	obj, ok := unmarshalJSON[map[string]json.RawMessage](trimmed)
	if !ok {
		return "", 0
	}
	if inner, ok := unmarshalJSON[struct {
		Val     json.RawMessage `json:"val"`
		Expires int64           `json:"expires"`
	}](obj["elem"]); ok {
		val, _ := parseNFTAddrElem(inner.Val)
		return val, inner.Expires
	}
	if p, ok := unmarshalJSON[struct {
		Addr string `json:"addr"`
		Len  int    `json:"len"`
	}](obj["prefix"]); ok && p.Addr != "" {
		return fmt.Sprintf("%s/%d", p.Addr, p.Len), 0
	}
	if pair, ok := unmarshalJSON[[]string](obj["range"]); ok && len(pair) == 2 {
		return pair[0] + "-" + pair[1], 0
	}
	return "", 0
}
func parseNFTPortElem(raw json.RawMessage) []int {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if n, err := strconv.Atoi(string(trimmed)); err == nil && n > 0 && n <= 65535 {
		return []int{n}
	}
	if obj, ok := unmarshalJSON[struct {
		Range []int `json:"range"`
	}](trimmed); ok && len(obj.Range) == 2 {
		if lo, hi := obj.Range[0], obj.Range[1]; lo <= hi && lo >= 1 && hi <= 65535 && hi-lo <= 512 {
			out := make([]int, 0, hi-lo+1)
			for p := lo; p <= hi; p++ {
				out = append(out, p)
			}
			return out
		}
	}
	return nil
}
func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
func parseNormalizedPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		addr, bits := p.Addr().Unmap(), p.Bits()
		if p.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		return netip.PrefixFrom(addr, bits).Masked(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("无效的 IP 或 CIDR 格式: %q", s)
}
func formatNormalizedPrefix(p netip.Prefix) string {
	return ternaryStr(p.IsSingleIP(), p.Addr().String(), p.String())
}
func ValidateBanTarget(rawTarget, scope, callerIP string, cfg *config.Config) (normalized string, isV6 bool, err error) {
	s := strings.TrimSpace(rawTarget)
	if s == "" {
		return "", false, fmt.Errorf("封禁目标不能为空")
	}
	if strings.ContainsAny(s, " \t\r\n;|&$`\"'<>/*") && !strings.Contains(s, "/") {
		return "", false, fmt.Errorf("封禁目标包含非法字符: %q", rawTarget)
	}
	if strings.Contains(s, "*") {
		return "", false, fmt.Errorf("封禁目标不支持通配符")
	}
	prefix, err := parseNormalizedPrefix(s)
	if err != nil {
		return "", false, fmt.Errorf("无效的 IP 或 CIDR 格式: %q", rawTarget)
	}
	isV6 = prefix.Addr().Is6()
	if strings.EqualFold(scope, "dynamic") && !prefix.IsSingleIP() {
		return "", isV6, fmt.Errorf("7 天动态黑名单仅支持单个 IP；如需封禁网段请选择「永久威胁段」")
	}
	if !prefix.IsSingleIP() {
		if !isV6 && prefix.Bits() < 16 {
			return "", false, fmt.Errorf("安全拦截: IPv4 封禁网段掩码须在 /16~/32 之间 (%s)", prefix)
		}
		if isV6 && prefix.Bits() < 32 {
			return "", true, fmt.Errorf("安全拦截: IPv6 封禁网段掩码须在 /32~/128 之间 (%s)", prefix)
		}
	}
	for _, rp := range reservedAntiLockPrefixes {
		if prefix.Overlaps(rp) {
			return "", isV6, fmt.Errorf("安全拦截: 禁止封禁回环、局域网私网、Tailscale 或 FakeIP 保留地址 (%s)", prefix)
		}
	}
	for _, bIP := range protectedPublicDNSIPs {
		if addr, err := netip.ParseAddr(bIP); err == nil && prefix.Contains(addr.Unmap()) {
			return "", isV6, fmt.Errorf("安全拦截: 禁止封禁公共 DNS 基础设施地址 (%s)", bIP)
		}
	}
	checks := []struct{ host, msg string }{{netx.GetPrimaryLANIPv4(), "安全拦截: 禁止封禁网关自身地址 (%s)"}, {callerIP, "安全拦截: 目标命中您当前访问 WebUI 的源地址 (%s)，已阻止自锁"}}
	if cfg != nil {
		checks = append(checks, struct{ host, msg string }{cfg.Server.ServerIP, "安全拦截: 目标包含正在使用的自建节点 (%s)"})
		for _, sub := range cfg.Subs {
			if u, err := url.Parse(strings.TrimSpace(sub.URL)); err == nil && u.Hostname() != "" {
				checks = append(checks, struct{ host, msg string }{u.Hostname(), "安全拦截: 目标包含正在使用的订阅节点 (%s)"})
			}
		}
	}
	for _, c := range checks {
		if h := strings.TrimSpace(c.host); h != "" {
			if addr, err := netip.ParseAddr(h); err == nil && prefix.Contains(addr.Unmap()) {
				return "", isV6, fmt.Errorf(c.msg, h)
			}
		}
	}
	return formatNormalizedPrefix(prefix), isV6, nil
}
func ValidateWhitelistTarget(rawTarget string) (normalized string, isV6 bool, err error) {
	s := strings.TrimSpace(rawTarget)
	if s == "" {
		return "", false, fmt.Errorf("白名单目标不能为空")
	}
	if strings.Contains(s, "*") {
		return "", false, fmt.Errorf("白名单暂不支持通配符，请输入精确 IP 或 CIDR")
	}
	prefix, err := parseNormalizedPrefix(s)
	if err != nil {
		return "", false, fmt.Errorf("无效的 IP 或 CIDR 格式: %q", rawTarget)
	}
	return formatNormalizedPrefix(prefix), prefix.Addr().Is6(), nil
}
func IsBuiltinWhitelist(norm string) bool {
	return slices.Contains(defaultWhitelistV4, strings.TrimSpace(norm))
}
func banScopeCandidateSets(trimmed, scope string) []string {
	isV6 := false
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
		isV6 = true
	} else if p, err := netip.ParsePrefix(trimmed); err == nil && p.Addr().Is6() {
		isV6 = true
	} else if strings.Contains(trimmed, ":") {
		isV6 = true
	}
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "forever":
		return []string{ternaryStr(isV6, "blocklist_ip6_forever", "blocklist_ip4_forever")}
	case "dynamic_v6":
		return []string{"blocklist_ip6"}
	case "dynamic_v4":
		return []string{"blocklist_ip4"}
	default:
		if isV6 {
			if strings.Contains(trimmed, "/") || strings.Contains(trimmed, "-") {
				return []string{"blocklist_ip6_forever"}
			}
			return []string{"blocklist_ip6", "blocklist_ip6_forever"}
		}
		if strings.Contains(trimmed, "/") || strings.Contains(trimmed, "-") {
			return []string{"blocklist_ip4_forever"}
		}
		return []string{"blocklist_ip4", "blocklist_ip4_forever"}
	}
}
func dynamicFamilySets(family string) []string {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "ipv4", "v4":
		return []string{"blocklist_ip4"}
	case "ipv6", "v6":
		return []string{"blocklist_ip6"}
	default:
		return []string{"blocklist_ip4", "blocklist_ip6"}
	}
}
func withActiveNFTSecurity(fn func(*KernelSnapshot) error) error {
	snap, err := readLiveSecurityTable(false)
	if err != nil || snap == nil || !snap.Active {
		return nil
	}
	return fn(snap)
}
func AddBanLive(target, scope string, timeoutDays int, callerIP string, cfg *config.Config) (string, bool, error) {
	norm, isV6, err := ValidateBanTarget(target, scope, callerIP, cfg)
	if err != nil || runtime.GOOS != "linux" {
		return norm, isV6, err
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().AddLiveBan(target, scope, timeoutDays, callerIP, cfg)
	}
	if err = withActiveNFTSecurity(func(snap *KernelSnapshot) error {
		setName, elemExpr := ternaryStr(isV6, "blocklist_ip6_forever", "blocklist_ip4_forever"), norm
		if !strings.EqualFold(scope, "forever") {
			setName, elemExpr = ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4"), fmt.Sprintf("%s timeout %dd", norm, min(30, max(1, cmp.Or(timeoutDays, snap.BanTimeoutDays))))
		}
		return execNFTBatch(fmt.Sprintf("add element inet security %s { %s }\n", setName, elemExpr))
	}); err != nil {
		return "", isV6, err
	}
	return norm, isV6, nil
}
func RemoveBanLive(target, scope string) error {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return fmt.Errorf("解封目标不能为空")
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().RemoveLiveBan(target, scope)
	}
	return withActiveNFTSecurity(func(*KernelSnapshot) error {
		var lastErr error
		removed := false
		for _, setName := range banScopeCandidateSets(trimmed, scope) {
			if err := execNFTBatch(fmt.Sprintf("delete element inet security %s { %s }\n", setName, trimmed)); err == nil {
				removed = true
				break
			} else {
				lastErr = err
			}
		}
		// 同步清理 SSH 小时/每日速率计数桶，防止刚解封的合法 IP 下次连接即刻重触发封禁。
		if !strings.Contains(trimmed, "/") && !strings.Contains(trimmed, "-") {
			rateSet := ternaryStr(strings.Contains(trimmed, ":"), "ssh_rate_v6", "ssh_rate_v4")
			dailySet := ternaryStr(strings.Contains(trimmed, ":"), "ssh_daily_v6", "ssh_daily_v4")
			_ = execNFTBatch(fmt.Sprintf("delete element inet security %s { %s }\n", rateSet, trimmed))
			_ = execNFTBatch(fmt.Sprintf("delete element inet security %s { %s }\n", dailySet, trimmed))
		}
		if removed {
			return nil
		}
		if lastErr != nil && !strings.Contains(lastErr.Error(), "No such file or directory") {
			return lastErr
		}
		return nil
	})
}
func ClearDynamicBansLive(family string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().FlushDynamicBans(family)
	}
	return withActiveNFTSecurity(func(*KernelSnapshot) error {
		var sb strings.Builder
		for _, setName := range dynamicFamilySets(family) {
			fmt.Fprintf(&sb, "flush set inet security %s\n", setName)
		}
		return execNFTBatch(sb.String())
	})
}
func SyncWhitelistElementLive(norm string, isV6, add bool) (needReload bool, err error) {
	if runtime.GOOS != "linux" {
		return false, nil
	}
	if DetectBackend() == BackendIPTables {
		return defaultIPTablesBackend().SyncWhitelistElementLive(norm, isV6, add)
	}
	err = withActiveNFTSecurity(func(*KernelSnapshot) error {
		bErr := execNFTBatch(fmt.Sprintf("%s element inet security %s { %s }\n", ternaryStr(add, "add", "delete"), ternaryStr(isV6, "whitelist_ip6", "whitelist_ip"), norm))
		if bErr == nil {
			return nil
		}
		if msg := bErr.Error(); isV6 && (strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "Could not process rule")) {
			needReload = true
			return nil
		} else if !add && strings.Contains(msg, "No such file or directory") {
			return nil
		}
		return bErr
	})
	return needReload, err
}
func execNFTBatch(script string) error {
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("未检测到 nft 命令")
	}
	cmd := exec.Command(nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft 执行失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
