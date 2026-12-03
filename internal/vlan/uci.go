// 文件职责：封装 OpenWrt UCI 解析与执行器、/etc/board.json 解析、服务重载编排及 DHCP/无线/防火墙 UCI 编译与分段还原。
package vlan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
)

type UCISection struct {
	Package, Name, Type string
	Anonymous           bool
	Options             map[string]string
	Lists               map[string][]string
}
type UCIConfig struct {
	Package  string
	Sections []*UCISection
	byName   map[string]*UCISection
}

func newUCIConfig(pkg string) *UCIConfig {
	return &UCIConfig{Package: pkg, byName: make(map[string]*UCISection)}
}
func (c *UCIConfig) ensureSection(name string) *UCISection {
	if s, ok := c.byName[name]; ok {
		return s
	}
	s := &UCISection{Package: c.Package, Name: name, Anonymous: strings.HasPrefix(name, "@"), Options: make(map[string]string), Lists: make(map[string][]string)}
	c.Sections, c.byName[name] = append(c.Sections, s), s
	return s
}
func (c *UCIConfig) ByName(name string) *UCISection {
	if c == nil {
		return nil
	}
	return c.byName[name]
}
func (c *UCIConfig) ByType(typ string) []*UCISection {
	if c == nil {
		return nil
	}
	var out []*UCISection
	for _, s := range c.Sections {
		if s.Type == typ {
			out = append(out, s)
		}
	}
	return out
}
func (c *UCIConfig) FindByType(typ string, pred func(*UCISection) bool) *UCISection {
	for _, s := range c.ByType(typ) {
		if pred(s) {
			return s
		}
	}
	return nil
}
func (s *UCISection) Opt(key string) string {
	if s == nil {
		return ""
	}
	return s.Options[key]
}
func (s *UCISection) List(key string) []string {
	if s == nil {
		return nil
	}
	if vals, ok := s.Lists[key]; ok {
		return slices.Clone(vals)
	}
	if v := strings.TrimSpace(s.Options[key]); v != "" {
		return strings.Fields(v)
	}
	return nil
}
func isManagedStaticInterface(sec *UCISection) bool {
	return sec.Name != "loopback" && sec.Name != "wan" && sec.Name != "wan6" && sec.Name != "Wan6" && sec.Name != "tailscale" && sec.Opt("proto") == "static" && sec.Opt("ipaddr") != ""
}
func parseUCIShow(pkg, raw string) *UCIConfig {
	cfg, prefix := newUCIConfig(pkg), pkg+"."
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		lhs, rhs, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		secName, optName, hasOpt := strings.Cut(strings.TrimPrefix(lhs, prefix), ".")
		if secName == "" {
			continue
		}
		sec := cfg.ensureSection(secName)
		if !hasOpt {
			sec.Type = strings.TrimSpace(rhs)
			continue
		}
		tokens := parseUCIValueTokens(rhs)
		switch len(tokens) {
		case 0:
			sec.Options[optName] = ""
		case 1:
			sec.Options[optName], sec.Lists[optName] = tokens[0], tokens
		default:
			sec.Options[optName], sec.Lists[optName] = strings.Join(tokens, " "), tokens
		}
	}
	return cfg
}
func parseUCIValueTokens(rhs string) []string {
	s := strings.TrimSpace(rhs)
	if s == "" {
		return nil
	}
	var tokens []string
	var cur strings.Builder
	inQuote, hasToken := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !inQuote {
			switch ch {
			case '\'':
				inQuote, hasToken = true, true
			case ' ', '\t':
				if hasToken {
					tokens, hasToken = append(tokens, cur.String()), false
					cur.Reset()
				}
			default:
				cur.WriteByte(ch)
				hasToken = true
			}
			continue
		}
		if ch == '\'' {
			if i+3 < len(s) && s[i+1] == '\\' && s[i+2] == '\'' && s[i+3] == '\'' {
				cur.WriteByte('\'')
				i += 3
				continue
			}
			inQuote = false
		} else {
			cur.WriteByte(ch)
		}
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
const isolatedPrivateIPv6CIDR = "fc00::/7"

var (
	isolatedPrivateIPv4CIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	tailscaleCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
)

func quoteUCI(val string) string {
	return "'" + strings.ReplaceAll(strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(val), "'", `'\''`) + "'"
}
func uciSetCmds(pkg, ref, secType string, kvs ...string) []string {
	cmds := make([]string, 0, 1+len(kvs)/2)
	if secType != "" && !strings.HasPrefix(ref, "@") {
		cmds = append(cmds, fmt.Sprintf("set %s.%s=%s", pkg, ref, secType))
	}
	for i := 0; i+1 < len(kvs); i += 2 {
		cmds = append(cmds, fmt.Sprintf("set %s.%s.%s=%s", pkg, ref, kvs[i], quoteUCI(kvs[i+1])))
	}
	return cmds
}
func uciAddListCmds(pkg, ref, key string, vals []string) []string {
	cmds := make([]string, 0, len(vals))
	for _, v := range vals {
		cmds = append(cmds, fmt.Sprintf("add_list %s.%s.%s=%s", pkg, ref, key, quoteUCI(v)))
	}
	return cmds
}
func writeOwnedFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	return fsx.WriteAtomic0600(path, data)
}

type boardInfo struct {
	Model   struct{ ID, Name string }
	Network struct {
		LAN struct {
			Ports  []string
			Device string
		}
		WAN struct{ Device string }
	}
	Switch map[string]struct {
		Enable, Reset bool
		Ports         []struct {
			Num          int
			Role, Device string
		}
	}
}

func parseBoardJSON(raw []byte) *boardInfo {
	var b boardInfo
	if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return &b
}
func countDHCPLeasesByCIDR(raw []byte, segments []Segment) map[string]int {
	counts := make(map[string]int, len(segments))
	type segPrefix struct {
		id  string
		pfx netip.Prefix
	}
	var prefixes []segPrefix
	for _, seg := range segments {
		if pfx, err := netip.ParsePrefix(seg.CIDR); err == nil {
			prefixes = append(prefixes, segPrefix{seg.ID, pfx})
		}
	}
	if len(prefixes) == 0 || len(raw) == 0 {
		return counts
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 {
			if addr, err := netip.ParseAddr(fields[2]); err == nil {
				for _, sp := range prefixes {
					if sp.pfx.Contains(addr) {
						counts[sp.id]++
						break
					}
				}
			}
		}
	}
	return counts
}
func (s *Service) isOpenWrt() bool {
	if s.env.IsOpenWrt != nil {
		return s.env.IsOpenWrt()
	}
	if runtime.GOOS != "linux" {
		return false
	}
	_, relErr := os.Stat("/etc/openwrt_release")
	_, uciErr := exec.LookPath("uci")
	return relErr == nil && uciErr == nil
}
func (s *Service) runUCI(ctx context.Context, args ...string) (string, error) {
	if s.env.RunUCI != nil {
		return s.env.RunUCI(ctx, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "uci", args...).CombinedOutput()
	return string(out), err
}
func DirtyUCIPackages(commands []string) []string {
	seen := make(map[string]bool, 4)
	for _, line := range commands {
		if fields := strings.Fields(strings.TrimSpace(line)); len(fields) >= 2 {
			if pkg, _, ok := strings.Cut(fields[1], "."); ok {
				seen[pkg] = true
			}
		}
	}
	var out []string
	for _, pkg := range []string{"network", "dhcp", "wireless", "firewall"} {
		if seen[pkg] {
			out = append(out, pkg)
		}
	}
	return out
}
func (s *Service) batchUCI(ctx context.Context, commands []string) error {
	if len(commands) == 0 {
		return nil
	}
	if s.env.BatchUCI != nil {
		return s.env.BatchUCI(ctx, commands)
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "uci", "batch")
	cmd.Stdin = strings.NewReader(strings.Join(commands, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("uci batch failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, pkg := range DirtyUCIPackages(commands) {
		if cOut, cErr := exec.CommandContext(cctx, "uci", "commit", pkg).CombinedOutput(); cErr != nil {
			if pkg == "wireless" && strings.Contains(strings.ToLower(string(cOut)), "entry not found") {
				continue
			}
			return fmt.Errorf("uci commit %s failed: %w (%s)", pkg, cErr, strings.TrimSpace(string(cOut)))
		}
	}
	return nil
}
func ReloadOpenWrtServices(ctx context.Context, mgr servicemgr.Manager, netSettleDelay time.Duration) error {
	if mgr == nil || mgr.Kind() != servicemgr.InitProcd {
		return nil
	}
	ctx = cmp.Or(ctx, context.Background())
	var errs []error
	if err := mgr.Reload(ctx, "network"); err != nil {
		errs = append(errs, fmt.Errorf("reload network: %w", err))
	}
	if netSettleDelay > 0 {
		timer := time.NewTimer(netSettleDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if err := mgr.Reload(ctx, "firewall"); err != nil {
		errs = append(errs, fmt.Errorf("reload firewall: %w", err))
	}
	if err := mgr.Restart(ctx, "dnsmasq"); err != nil {
		errs = append(errs, fmt.Errorf("restart dnsmasq: %w", err))
	}
	return errors.Join(errs...)
}
func ReloadOpenWrtNetworkWithOptions(ctx context.Context, opts ReloadOptions, prepareDMA func()) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	cctx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 25*time.Second)
	defer cancel()
	var errs []error
	if err := ReloadOpenWrtServices(cctx, servicemgr.Detect(nil), 1200*time.Millisecond); err != nil {
		errs = append(errs, err)
	}
	out, err := exec.CommandContext(cctx, "uci", "-q", "get", "network.lan.device").Output()
	_ = SyncBridgeVLANL2Forward(cctx, err == nil && strings.TrimSpace(string(out)) == "br-lan.1", "", "", nil)
	if opts.WirelessChanged {
		if prepareDMA != nil {
			prepareDMA()
		} else {
			prepareWirelessDMAHeadroomOS()
		}
		if wifiPath, err := exec.LookPath("wifi"); err == nil {
			_ = exec.CommandContext(cctx, wifiPath, "reload").Run()
		}
	}
	if cidrs := ReadProxyBypassList(constant.VLANProxyBypassFile); len(cidrs) > 0 {
		applyRuntimeProxyBypass(cctx, cidrs)
	}
	if dnsRules := ReadDNSBypassRules(constant.VLANDNSBypassFile); len(dnsRules) > 0 {
		_ = SyncRuntimeDNSBypass(cctx, constant.VLANDNSBypassFile, dnsRules)
	}
	if sideSpec := ReadSideRouteSpec(constant.VLANSideRoutesFile); sideSpec.SideRouterIP != "" {
		if len(sideSpec.CIDRs) > 0 {
			_ = ApplySideRoutesWithRetry(cctx, sideSpec, 6, 500*time.Millisecond, func(c context.Context, s VLANSideRouteSpec) error { return ApplyRuntimeSideRoutes(c, s, nil) })
		} else {
			_ = ApplyRuntimeSideRoutes(cctx, sideSpec, nil)
		}
	}
	return errors.Join(errs...)
}
func ReloadOpenWrtNetwork(ctx context.Context) error {
	return ReloadOpenWrtNetworkWithOptions(ctx, ReloadOptions{WirelessChanged: true}, nil)
}
func (s *Service) ReloadWithOptions(ctx context.Context, opts ReloadOptions) error {
	if s.env.ReloadNetworkWithOpts != nil {
		if opts.WirelessChanged && s.env.PrepareDMAHeadroom != nil {
			s.env.PrepareDMAHeadroom()
		}
		return s.env.ReloadNetworkWithOpts(ctx, opts)
	}
	if s.env.ReloadNetwork != nil {
		return s.env.ReloadNetwork(ctx)
	}
	return ReloadOpenWrtNetworkWithOptions(ctx, opts, s.env.PrepareDMAHeadroom)
}
func (s *Service) readFile(path string) ([]byte, error) {
	if s.env.ReadFile != nil {
		return s.env.ReadFile(path)
	}
	return os.ReadFile(path)
}
func (s *Service) listNetDevs() []string {
	if s.env.ListNetDevs != nil {
		devs, _ := s.env.ListNetDevs()
		return devs
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
func (s *Service) readIPv4Addrs() map[string]string {
	if s.env.ReadIPv4Addrs != nil {
		if m, _ := s.env.ReadIPv4Addrs(); m != nil {
			return m
		}
	}
	out := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.To4() != nil {
				ones, _ := ipNet.Mask.Size()
				out[iface.Name] = fmt.Sprintf("%s/%d", ipNet.IP.To4().String(), ones)
				break
			}
		}
	}
	return out
}
func (s *Service) readSysTrimmed(path string) string {
	raw, _ := s.readFile(path)
	return strings.TrimSpace(string(raw))
}
func (s *Service) readPortLink(devName string) (bool, int) {
	carrier, oper := s.readSysTrimmed("/sys/class/net/"+devName+"/carrier"), strings.ToLower(s.readSysTrimmed("/sys/class/net/"+devName+"/operstate"))
	spd, _ := strconv.Atoi(s.readSysTrimmed("/sys/class/net/" + devName + "/speed"))
	return carrier == "1" || oper == "up", max(0, spd)
}
func (s *Service) proxyBypassFile() string {
	return cmp.Or(strings.TrimSpace(s.env.ProxyBypassFile), constant.VLANProxyBypassFile)
}
func (s *Service) dnsBypassFile() string {
	return cmp.Or(strings.TrimSpace(s.env.DNSBypassFile), siblingBypassFile(s.env.ProxyBypassFile, constant.VLANDNSBypassFile))
}
func (s *Service) sideRoutesFile() string {
	return cmp.Or(strings.TrimSpace(s.env.SideRoutesFile), siblingBypassFile(s.env.ProxyBypassFile, constant.VLANSideRoutesFile))
}
func siblingBypassFile(proxyPath, def string) string {
	if bp := strings.TrimSpace(proxyPath); bp != "" {
		return filepath.Join(filepath.Dir(bp), filepath.Base(def))
	}
	return def
}
func findDHCPSection(dUCI *UCIConfig, segID string) *UCISection {
	if dUCI == nil {
		return nil
	}
	return cmp.Or(dUCI.ByName(segID), dUCI.FindByType("dhcp", func(s *UCISection) bool { return s.Opt("interface") == segID }))
}
func buildDHCPCommands(dUCI *UCIConfig, req SaveSegmentRequest) []string {
	cmds := uciSetCmds("dhcp", req.ID, "dhcp", "interface", req.ID, "start", strconv.Itoa(req.DHCPStart), "limit", strconv.Itoa(req.DHCPLimit), "leasetime", req.LeaseTime, "dhcpv4", "server")
	curSec := findDHCPSection(dUCI, req.ID)
	keptOpts, customDNS := filterNonDNSDHCPOptions(curSec), effectiveCustomDNS(req.DHCPDNS, req.IPAddr)
	if (curSec != nil && len(curSec.List("dhcp_option")) > 0) || len(keptOpts) > 0 || len(customDNS) > 0 {
		cmds = append(cmds, fmt.Sprintf("delete dhcp.%s.dhcp_option", req.ID))
		for _, opt := range keptOpts {
			cmds = append(cmds, fmt.Sprintf("add_list dhcp.%s.dhcp_option=%s", req.ID, quoteUCI(opt)))
		}
		if len(customDNS) > 0 {
			cmds = append(cmds, fmt.Sprintf("add_list dhcp.%s.dhcp_option=%s", req.ID, quoteUCI("6,"+strings.Join(customDNS, ","))))
		}
	}
	switch req.IPv6Mode {
	case IPv6Relay:
		cmds = append(cmds, uciSetCmds("dhcp", req.ID, "", "ra", "relay", "dhcpv6", "relay", "ndp", "relay", "ra_dns", "0", "dns_service", "0")...)
	case IPv6Server:
		cmds = append(cmds, uciSetCmds("dhcp", req.ID, "", "ra", "server", "dhcpv6", "server", "ra_slaac", "1", "ra_dns", "0", "dns_service", "0")...)
	default:
		cmds = append(cmds, fmt.Sprintf("delete dhcp.%s.ra", req.ID), fmt.Sprintf("delete dhcp.%s.dhcpv6", req.ID), fmt.Sprintf("delete dhcp.%s.ndp", req.ID))
		if len(customDNS) > 0 {
			cmds = append(cmds, uciSetCmds("dhcp", req.ID, "", "ra_dns", "0", "dns_service", "0")...)
		}
	}
	return cmds
}
func buildWirelessCommands(wUCI *UCIConfig, radios []RadioInfo, req SaveSegmentRequest, existing *Segment) []string {
	if req.Wireless == nil || len(radios) == 0 {
		return nil
	}
	existingSec := ""
	if existing != nil && existing.Wireless != nil {
		existingSec = existing.Wireless.Section
	}
	secName := cmp.Or(req.Wireless.Section, existingSec, "singctl_vlan_"+req.ID)
	cur := wUCI.ByName(secName)
	if !req.Wireless.Enabled {
		if cur != nil && cur.Opt("disabled") != "1" {
			return []string{fmt.Sprintf("set wireless.%s.disabled='1'", secName)}
		}
		return nil
	}
	radio, wantIsolate := cmp.Or(req.Wireless.Radio, radios[0].Name), "0"
	if req.Wireless.Isolate {
		wantIsolate = "1"
	}
	if cur != nil && (req.Wireless.Password == "" || req.Wireless.Password == cur.Opt("key")) && cur.Opt("device") == radio && cmp.Or(cur.Opt("mode"), "ap") == "ap" &&
		cur.Opt("network") == req.ID && cur.Opt("ssid") == req.Wireless.SSID && cur.Opt("encryption") == req.Wireless.Encryption &&
		cmp.Or(cur.Opt("disabled"), "0") == "0" && cmp.Or(cur.Opt("isolate"), "0") == wantIsolate {
		return nil
	}
	cmds := uciSetCmds("wireless", secName, "wifi-iface", "device", radio, "mode", "ap", "network", req.ID, "ssid", req.Wireless.SSID, "encryption", req.Wireless.Encryption, "disabled", "0", "isolate", wantIsolate)
	if req.Wireless.Password != "" {
		cmds = append(cmds, fmt.Sprintf("set wireless.%s.key=%s", secName, quoteUCI(req.Wireless.Password)))
	}
	return cmds
}
func buildDeleteWirelessCommands(wUCI *UCIConfig, segID string) []string {
	var cmds []string
	for _, sec := range wUCI.ByType("wifi-iface") {
		if sec.Opt("network") != segID {
			continue
		}
		if strings.HasPrefix(sec.Name, "singctl_vlan_") {
			cmds = append(cmds, "delete wireless."+sec.Name)
		} else {
			cmds = append(cmds, uciSetCmds("wireless", sec.Name, "", "network", "lan", "disabled", "1")...)
		}
	}
	return cmds
}
func buildUpstreamIsolationCommands(fwUCI *UCIConfig, zoneName, segID string, enabled bool) []string {
	refV4, refV6 := "singctl_block_up_"+segID, "singctl_block_up6_"+segID
	var cmds []string
	for _, ref := range []string{refV4, refV6} {
		if fwUCI == nil {
			if !enabled {
				cmds = append(cmds, "delete firewall."+ref)
			}
			continue
		}
		if fwUCI.ByName(ref) != nil {
			cmds = append(cmds, "delete firewall."+ref)
		}
	}
	if !enabled {
		return cmds
	}
	cmds = append(cmds, uciSetCmds("firewall", refV4, "rule",
		"name", "SingCtl-Block-Upstream-"+segID, "src", zoneName, "dest", "wan",
		"family", "ipv4", "proto", "all", "target", "REJECT")...)
	cmds = append(cmds, uciAddListCmds("firewall", refV4, "dest_ip", isolatedPrivateIPv4CIDRs)...)
	cmds = append(cmds, uciSetCmds("firewall", refV6, "rule",
		"name", "SingCtl-Block-Upstream6-"+segID, "src", zoneName, "dest", "wan",
		"family", "ipv6", "dest_ip", isolatedPrivateIPv6CIDR, "proto", "all", "target", "REJECT")...)
	return cmds
}
func buildFirewallCommands(ov *Overview, fwUCI *UCIConfig, req SaveSegmentRequest) []string {
	zoneName, zoneRef := req.ID, "singctl_zone_"+req.ID
	if z := fwUCI.FindByType("zone", func(s *UCISection) bool {
		return s.Opt("name") == zoneName || slices.Contains(s.List("network"), req.ID)
	}); z != nil {
		zoneRef, zoneName = z.Name, cmp.Or(z.Opt("name"), zoneName)
	}
	cmds := uciSetCmds("firewall", zoneRef, "zone", "name", zoneName, "network", req.ID, "input", "ACCEPT", "output", "ACCEPT", "forward", "REJECT", "masq", "1")
	cmds = append(cmds, buildForwardingRuleCommands(fwUCI, "singctl_fwd_wan_"+req.ID, zoneName, "wan", req.Policy.AllowWAN)...)
	cmds = append(cmds, buildForwardingRuleCommands(fwUCI, "singctl_fwd_main_"+req.ID, "lan", zoneName, req.Policy.AllowFromMainLAN)...)
	for _, dst := range req.Policy.AllowForwardTo {
		if dstClean := strings.ToLower(strings.TrimSpace(dst)); validSegmentIDRe.MatchString(dstClean) && dstClean != req.ID {
			cmds = append(cmds, uciSetCmds("firewall", fmt.Sprintf("singctl_fwd_%s_%s", req.ID, dstClean), "forwarding", "src", zoneName, "dest", dstClean)...)
		}
	}
	toggleRule := func(on bool, ref string, kvs ...string) {
		if on {
			cmds = append(cmds, uciSetCmds("firewall", ref, "rule", kvs...)...)
		} else {
			cmds = append(cmds, "delete firewall."+ref)
		}
	}
	toggleRule(req.Policy.BlockRouterMgmt, "singctl_block_mgmt_"+req.ID, "name", "SingCtl-Block-Mgmt-"+req.ID, "src", zoneName, "proto", "tcp", "dest_port", "22 80 443 2222 8090", "target", "REJECT")
	dnsCmds, activeDNSRefs := buildCustomDNSFirewallRules(ov, fwUCI, zoneName, req.ID, req.IPAddr, req.DHCPDNS)
	if fwUCI != nil {
		for _, sec := range fwUCI.Sections {
			if strings.HasPrefix(sec.Name, "singctl_allow_dns_"+req.ID+"_") && !slices.Contains(activeDNSRefs, sec.Name) {
				cmds = append(cmds, "delete firewall."+sec.Name)
			}
		}
	}
	cmds = append(cmds, dnsCmds...)
	cmds = append(cmds, buildUpstreamIsolationCommands(fwUCI, zoneName, req.ID, req.Policy.BlockUpstreamLAN)...)
	for i, srcIP := range req.Policy.TrustedSourceIPs {
		if s := strings.TrimSpace(srcIP); s != "" {
			cmds = append(cmds, uciSetCmds("firewall", fmt.Sprintf("singctl_allow_trust_%s_%d", req.ID, i), "rule",
				"name", fmt.Sprintf("SingCtl-Allow-Trusted-%s-%d", req.ID, i), "src", "wan", "dest", zoneName, "src_ip", s, "proto", "all", "target", "ACCEPT")...)
		}
	}
	toggleRule(req.Policy.AllowMDNS, "singctl_allow_mdns_"+req.ID, "name", "SingCtl-Allow-mDNS-"+req.ID, "src", "wan", "proto", "udp", "dest_port", "5353", "target", "ACCEPT")
	return append(cmds, buildSideRouterFirewallCommands(fwUCI, zoneName, req.ID, req.ProxyMode == ProxyModeSideRouter && req.Policy.AllowWAN)...)
}
func buildForwardingRuleCommands(fwUCI *UCIConfig, managedRef, src, dest string, allow bool) []string {
	var existingOther []string
	for _, f := range fwUCI.ByType("forwarding") {
		if f.Opt("src") == src && f.Opt("dest") == dest && f.Name != managedRef {
			existingOther = append(existingOther, f.Name)
		}
	}
	hasManaged := fwUCI.ByName(managedRef) != nil
	if allow {
		if len(existingOther) == 0 {
			return uciSetCmds("firewall", managedRef, "forwarding", "src", src, "dest", dest)
		}
		if hasManaged {
			return []string{"delete firewall." + managedRef}
		}
		return nil
	}
	var cmds []string
	for _, ref := range existingOther {
		cmds = append(cmds, "delete firewall."+ref)
	}
	if hasManaged || len(cmds) == 0 {
		cmds = append([]string{"delete firewall." + managedRef}, cmds...)
	}
	return cmds
}
func buildDeleteFirewallCommands(fwUCI *UCIConfig, segID string) []string {
	if fwUCI == nil {
		return nil
	}
	prefixes := []string{
		"singctl_zone_" + segID, "singctl_fwd_wan_" + segID, "singctl_fwd_main_" + segID, "singctl_fwd_" + segID + "_",
		"singctl_block_mgmt_" + segID, "singctl_block_up_" + segID, "singctl_block_up6_" + segID, "singctl_allow_trust_" + segID + "_",
		"singctl_allow_dns_" + segID + "_", "singctl_allow_mdns_" + segID, "singctl_side_iso_" + segID, "singctl_side_fwd_" + segID,
	}
	var cmds []string
	for _, sec := range fwUCI.Sections {
		if slices.ContainsFunc(prefixes, func(p string) bool { return sec.Name == p || strings.HasPrefix(sec.Name, p) }) ||
			(sec.Type == "zone" && (sec.Opt("name") == segID || slices.Contains(sec.List("network"), segID))) ||
			(sec.Type == "forwarding" && (sec.Opt("src") == segID || sec.Opt("dest") == segID)) {
			cmds = append(cmds, "delete firewall."+sec.Name)
		}
	}
	return cmds
}
func parseWirelessTopology(wUCI *UCIConfig) ([]RadioInfo, []WirelessSSIDInfo) {
	if wUCI == nil {
		return []RadioInfo{}, []WirelessSSIDInfo{}
	}
	radios, bandByRadio := []RadioInfo{}, make(map[string]string)
	for _, sec := range wUCI.ByType("wifi-device") {
		band := cmp.Or(strings.ToLower(strings.TrimSpace(sec.Opt("band"))), "2g")
		bandByRadio[sec.Name] = band
		radios = append(radios, RadioInfo{Name: sec.Name, Band: band, BandLabel: cmp.Or(map[string]string{"5g": "5GHz", "6g": "6GHz"}[band], "2.4GHz"), Phy: sec.Opt("phy"), DriverType: sec.Opt("type")})
	}
	ssids := []WirelessSSIDInfo{}
	for _, sec := range wUCI.ByType("wifi-iface") {
		if sec.Opt("mode") == "" || sec.Opt("mode") == "ap" {
			ssids = append(ssids, WirelessSSIDInfo{
				Section: sec.Name, Device: sec.Opt("device"), Band: bandByRadio[sec.Opt("device")],
				SSID: sec.Opt("ssid"), Network: sec.Opt("network"), Encryption: sec.Opt("encryption"), Isolate: sec.Opt("isolate") == "1", Disabled: sec.Opt("disabled") == "1",
				ManagedBySingCtl: strings.HasPrefix(sec.Name, "singctl_vlan_"), PasswordConfigured: sec.Opt("key") != "",
			})
		}
	}
	return radios, ssids
}
func buildSegments(state *parsedState, segPorts map[string]map[string]string, segVLANs map[string]int, ssids []WirelessSSIDInfo, bypassSet, sideRouteSet map[string]bool, callerAddr netip.Addr, callerAddrOK bool) []Segment {
	ssidByNet := make(map[string]WirelessSSIDInfo)
	for _, s := range ssids {
		if _, exists := ssidByNet[s.Network]; !exists || !s.Disabled {
			ssidByNet[s.Network] = s
		}
	}
	segments := []Segment{}
	for _, sec := range state.NetUCI.ByType("interface") {
		if !isManagedStaticInterface(sec) {
			continue
		}
		netmask, cidrStr, isCallerMgmt := cmp.Or(sec.Opt("netmask"), "255.255.255.0"), "", false
		if cidrPfx, err := computeNetworkCIDR(sec.Opt("ipaddr"), netmask); err == nil {
			cidrStr, isCallerMgmt = cidrPfx.String(), callerAddrOK && cidrPfx.Contains(callerAddr)
		}
		dhcpStart, dhcpLimit, leaseTime, dhcpDNS, ipv6Mode := parseSegmentDHCP(state.DHCP, sec.Name)
		policy := parseSegmentFirewallPolicy(state.Firewall, sec.Name, state.WANSubnet)
		var wifiSpec *WirelessSpec
		if sw, ok := ssidByNet[sec.Name]; ok {
			wifiSpec = &WirelessSpec{Enabled: !sw.Disabled, Section: sw.Section, Radio: sw.Device, Band: sw.Band, SSID: sw.SSID, PasswordConfigured: sw.PasswordConfigured, Encryption: sw.Encryption, Isolate: sw.Isolate}
		}
		proxyMode := ProxyModeFollow
		if sideRouteSet[cidrStr] {
			proxyMode = ProxyModeSideRouter
		} else if bypassSet[cidrStr] {
			proxyMode = ProxyModeDirect
		}
		seg := Segment{
			ID: sec.Name, DisplayName: cmp.Or(map[string]string{"lan": "主管理网", "wifi": "主力无线网", "iot": "智能家居隔离网", "guest": "访客隔离网"}[strings.ToLower(sec.Name)], sec.Name),
			Preset: inferSegmentPreset(sec.Name, policy, wifiSpec), VLANID: segVLANs[sec.Name], Device: sec.Opt("device"),
			IPAddr: sec.Opt("ipaddr"), Netmask: netmask, CIDR: cidrStr, DHCPStart: dhcpStart, DHCPLimit: dhcpLimit,
			LeaseTime: leaseTime, DHCPDNS: dhcpDNS, IPv6Mode: ipv6Mode, ProxyMode: proxyMode, IsPrimaryLAN: sec.Name == "lan", IsCallerMgmt: isCallerMgmt,
			ManagedBySingCtl: (state.Firewall != nil && state.Firewall.ByName("singctl_zone_"+sec.Name) != nil) ||
				(state.NetUCI != nil && (state.NetUCI.ByName("singctl_bv_"+sec.Name) != nil || state.NetUCI.ByName("singctl_sv_"+sec.Name) != nil)),
			Ports: segPorts[sec.Name], Wireless: wifiSpec, Policy: policy,
		}
		seg.Relations = buildRelationBadges(seg)
		segments = append(segments, seg)
	}
	slices.SortFunc(segments, func(a, b Segment) int {
		if a.IsPrimaryLAN != b.IsPrimaryLAN {
			if a.IsPrimaryLAN {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.VLANID, b.VLANID), cmp.Compare(a.ID, b.ID))
	})
	return segments
}
func parseSegmentDHCP(dUCI *UCIConfig, segID string) (start, limit int, lease string, dhcpDNS []string, ipv6Mode string) {
	start, limit, lease, ipv6Mode = 100, 150, "12h", IPv6Off
	sec := findDHCPSection(dUCI, segID)
	if sec == nil {
		return
	}
	if v, err := strconv.Atoi(sec.Opt("start")); err == nil && v > 0 {
		start = v
	}
	if v, err := strconv.Atoi(sec.Opt("limit")); err == nil && v > 0 {
		limit = v
	}
	lease, dhcpDNS = cmp.Or(sec.Opt("leasetime"), lease), parseDHCPDNSOptions(sec)
	if ra := sec.Opt("ra"); ra == "relay" || ra == "server" {
		ipv6Mode = ra
	}
	return
}
func isPrivateOrTailscalePrefix(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if slices.Contains(isolatedPrivateIPv4CIDRs, s) || strings.EqualFold(s, isolatedPrivateIPv6CIDR) {
		return true
	}
	var addr netip.Addr
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr = pfx.Addr().Unmap()
	} else if a, err := netip.ParseAddr(s); err == nil {
		addr = a.Unmap()
	} else {
		return false
	}
	return addr.IsPrivate() || tailscaleCGNATPrefix.Contains(addr)
}
func isUpstreamIsolationRule(r *UCISection, segID, wanSubnet string) bool {
	if r == nil {
		return false
	}
	if r.Name == "singctl_block_up_"+segID || r.Name == "singctl_block_up6_"+segID {
		return true
	}
	destIPs := r.List("dest_ip")
	if len(destIPs) == 0 {
		return false
	}
	if wanSubnet != "" && slices.Contains(destIPs, wanSubnet) {
		return true
	}
	return slices.ContainsFunc(destIPs, isPrivateOrTailscalePrefix)
}
func parseSegmentFirewallPolicy(fwUCI *UCIConfig, segID, wanSubnet string) SecurityPolicy {
	pol := SecurityPolicy{AllowWAN: segID == "lan"}
	if fwUCI == nil {
		return pol
	}
	zoneName := firewallZoneForSegment(fwUCI, segID)
	for _, f := range fwUCI.ByType("forwarding") {
		switch src, dst := f.Opt("src"), f.Opt("dest"); {
		case src == zoneName && dst == "wan":
			pol.AllowWAN = true
		case src == "lan" && dst == zoneName:
			pol.AllowFromMainLAN = true
		case src == zoneName && dst != "" && dst != "wan" && dst != "tailscale" && !slices.Contains(pol.AllowForwardTo, dst):
			pol.AllowForwardTo = append(pol.AllowForwardTo, dst)
		}
	}
	for _, r := range fwUCI.ByType("rule") {
		src, dst, target, destPort := r.Opt("src"), r.Opt("dest"), strings.ToUpper(r.Opt("target")), r.Opt("dest_port")
		if src == zoneName && (target == "REJECT" || target == "DROP") {
			if dst == "" && (strings.Contains(destPort, "22") || strings.Contains(destPort, "80") || strings.Contains(destPort, "8090")) {
				pol.BlockRouterMgmt = true
			}
			if dst == "wan" && isUpstreamIsolationRule(r, segID, wanSubnet) {
				pol.BlockUpstreamLAN = true
			}
		}
		if src == "wan" && dst == zoneName && target == "ACCEPT" && r.Opt("src_ip") != "" && !slices.Contains(pol.TrustedSourceIPs, r.Opt("src_ip")) {
			pol.TrustedSourceIPs = append(pol.TrustedSourceIPs, r.Opt("src_ip"))
		}
		if src == "wan" && target == "ACCEPT" && strings.Contains(destPort, "5353") {
			pol.AllowMDNS = true
		}
	}
	return pol
}
func inferSegmentPreset(id string, pol SecurityPolicy, wifi *WirelessSpec) string {
	if p, ok := map[string]string{"iot": PresetIoT, "guest": PresetGuest, "wifi": PresetWiFi}[strings.ToLower(id)]; ok {
		return p
	}
	if pol.BlockRouterMgmt && pol.BlockUpstreamLAN {
		if wifi != nil && wifi.Enabled {
			if pol.AllowFromMainLAN {
				return PresetIoT
			}
			return PresetGuest
		}
		return PresetWired
	}
	return PresetWiFi
}
func buildRelationBadges(seg Segment) []RelationBadge {
	if seg.IsPrimaryLAN {
		return []RelationBadge{{Tone: "ok", Text: "默认管理主网"}}
	}
	var out []RelationBadge
	add := func(cond bool, tone, text string) {
		if cond {
			out = append(out, RelationBadge{Tone: tone, Text: text})
		}
	}
	add(seg.ProxyMode == ProxyModeSideRouter, "accent", "旁路由分流")
	add(seg.Policy.BlockUpstreamLAN, "danger", "已隔离私网与组网")
	add(seg.Policy.BlockRouterMgmt, "danger", "禁止访问路由后台")
	add(seg.Policy.AllowFromMainLAN || len(seg.Policy.TrustedSourceIPs) > 0, "ok", "主网可单向控制")
	for _, dst := range seg.Policy.AllowForwardTo {
		out = append(out, RelationBadge{Tone: "accent", Text: "可单向访问 " + dst})
	}
	add(seg.Policy.AllowMDNS, "neutral", "支持设备发现")
	return out
}
func extractHostIP(remoteAddr string) string {
	s := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return strings.Trim(s, "[]")
}
