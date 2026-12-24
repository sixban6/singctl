// 文件职责：实现主机安全防火墙 iptables+ip6tables+ipset 后端探测、规则脚本渲染、实时内核态势解析与热增删。
package firewall

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const (
	BackendNFTables, BackendIPTables, BackendNone        = "nftables", "iptables", "none"
	IPTablesSecurityChain                                = "SINGCTL_SECURITY"
	DefaultIPTablesScriptPath, LegacyIPTablesScriptPath = "/etc/singctl/security-iptables.sh", "/etc/sing-box/security-iptables.sh"
	DefaultFirewallUserPath                             = "/etc/firewall.user"
	SecurityFirewallUserBegin, SecurityFirewallUserEnd    = "# BEGIN SINGCTL_SECURITY_FW", "# END SINGCTL_SECURITY_FW"
	iptablesMaxMultiportEntries, iptablesCmdTimeout       = 15, 5 * time.Second
	logPrefixForeverV4, logPrefixForeverV6                = "[NFT] Ban Forever IPv4: ", "[NFT] Ban Forever IPv6: "
	logPrefixBlockedV4List, logPrefixBlockedV6List        = "[NFT] Blocked IPv4 (listed): ", "[NFT] Blocked IPv6 (listed): "
	logPrefixSSHRateV4, logPrefixSSHRateV6                = "[NFT] SSH RateLimit IPv4: ", "[NFT] SSH RateLimit IPv6: "
	logPrefixSSHDailyV4, logPrefixSSHDailyV6              = "[NFT] SSH DailyLimit IPv4: ", "[NFT] SSH DailyLimit IPv6: "
	logPrefixHoneypotTCPV4, logPrefixHoneypotUDPv4        = "[NFT] Blocked IPv4 TCP: ", "[NFT] Blocked IPv4 UDP: "
	logPrefixHoneypotTCPV6, logPrefixHoneypotUDPv6        = "[NFT] Blocked IPv6 TCP: ", "[NFT] Blocked IPv6 UDP: "
	commentForeverV4, commentForeverV6                    = "singctl-fw:forever_v4", "singctl-fw:forever_v6"
	commentDynamicV4, commentDynamicV6                    = "singctl-fw:dynamic_v4", "singctl-fw:dynamic_v6"
	commentSSHRateV4, commentSSHRateV6                    = "singctl-fw:ssh_rate_v4", "singctl-fw:ssh_rate_v6"
	commentSSHDailyV4, commentSSHDailyV6                  = "singctl-fw:ssh_daily_v4", "singctl-fw:ssh_daily_v6"
	commentHoneypotTCPV4, commentHoneypotUDPv4            = "singctl-fw:honeypot_tcp_v4", "singctl-fw:honeypot_udp_v4"
	commentHoneypotTCPV6, commentHoneypotUDPv6            = "singctl-fw:honeypot_tcp_v6", "singctl-fw:honeypot_udp_v6"
)

type CmdRunner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

func defaultFirewallCmdRunner(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, execx.WithXtablesWait(name, args)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

var detectBackendOnce = sync.OnceValue(func() string { return DetectBackendWith(runtime.GOOS, exec.LookPath) })

func DetectBackend() string { return detectBackendOnce() }
func DetectBackendWith(goos string, lookPath func(string) (string, error)) string {
	if goos != "linux" {
		return BackendNone
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("nft"); err == nil {
		return BackendNFTables
	}
	if _, err := lookPath("iptables"); err == nil {
		if _, setErr := lookPath("ipset"); setErr == nil {
			return BackendIPTables
		}
	}
	return BackendNone
}

type IPTablesBackend struct {
	Runner                       CmdRunner
	LookPath                     func(file string) (string, error)
	ScriptPath, FirewallUserPath string
	IsOpenWrt                    func() bool
	SetupSystemd                 func(ctx context.Context, scriptPath string) error
	TeardownSystemd              func(ctx context.Context) error
}

func defaultIPTablesBackend() *IPTablesBackend { return &IPTablesBackend{} }
func (b *IPTablesBackend) run(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	if b != nil && b.Runner != nil {
		return b.Runner(ctx, stdin, name, args...)
	}
	return defaultFirewallCmdRunner(ctx, stdin, name, args...)
}
func (b *IPTablesBackend) hasBinary(name string) bool {
	fn := exec.LookPath
	if b != nil && b.LookPath != nil {
		fn = b.LookPath
	}
	_, err := fn(name)
	return err == nil
}
func (b *IPTablesBackend) optPath(get func(*IPTablesBackend) string, def string) string {
	if b != nil {
		return cmp.Or(strings.TrimSpace(get(b)), def)
	}
	return def
}
func (b *IPTablesBackend) scriptPath() string {
	return b.optPath(func(x *IPTablesBackend) string { return x.ScriptPath }, DefaultIPTablesScriptPath)
}
func (b *IPTablesBackend) firewallUserPath() string {
	return b.optPath(func(x *IPTablesBackend) string { return x.FirewallUserPath }, DefaultFirewallUserPath)
}
func (b *IPTablesBackend) isOpenWrt() bool {
	if b != nil && b.IsOpenWrt != nil {
		return b.IsOpenWrt()
	}
	return servicemgr.IsOpenWrt()
}
func failCmd(action string, err error, out []byte) error {
	return fmt.Errorf("%s failed: %w (%s)", action, err, strings.TrimSpace(string(out)))
}
func prepareSecurityTemplateData(opts BuildOptions) nftSecurityTemplateData {
	whitelistV4, whitelistV6 := collectNormalizedWhitelists(opts)
	protectedPorts := collectProtectedPorts(opts)
	foreverV4, foreverV6 := collectForeverBlocklists(opts.ExtraForeverBan)
	sshPorts := make([]int, 0, len(opts.ActiveSSHPorts))
	for _, p := range opts.ActiveSSHPorts {
		sshPorts = appendUniquePort(sshPorts, p)
	}
	isMinimal := strings.EqualFold(strings.TrimSpace(opts.Mode), "minimal")
	sshRateEnabled := len(sshPorts) > 0 && ((opts.SSHRateLimit != nil && *opts.SSHRateLimit) || (opts.SSHRateLimit == nil && !isMinimal))
	sshDailyEnabled := len(sshPorts) > 0 && (opts.SSHDailyLimit > 0 || (opts.SSHDailyLimit == 0 && !isMinimal))
	dailyLimit, dailyBurst := 0, 0
	if sshDailyEnabled {
		dailyLimit = clampDefaultInt(opts.SSHDailyLimit, DefaultSSHDailyLimit, MinSSHDailyLimit, MaxSSHDailyLimit)
		dailyBurst = ComputeSSHDailyBurst(dailyLimit)
	}
	return nftSecurityTemplateData{
		ForeverV4: foreverV4, ForeverV6: foreverV6, BanTimeoutDays: clampDefaultInt(opts.BanTimeoutDays, 7, 1, 30),
		WhitelistV4: whitelistV4, WhitelistV6: whitelistV6, ProtectedPorts: protectedPorts, SSHPorts: sshPorts,
		PingLimitPerSec:     clampDefaultInt(opts.PingLimitPerSec, 10, 1, 100),
		SSHRatePerHour:      clampDefaultInt(opts.SSHRatePerHour, 20, 5, 600),
		SSHRateBurst:        clampDefaultInt(opts.SSHRateBurst, 15, 3, 100),
		SSHDailyLimit:       dailyLimit,
		SSHDailyBurst:       dailyBurst,
		EnableHoneypot:      !isMinimal && len(protectedPorts) > 0,
		EnableSSHRateLimit:  sshRateEnabled,
		EnableSSHDailyLimit: sshDailyEnabled,
	}
}
func chunkProtectedPorts(ports []int, chunkSize int) []string {
	chunkSize = cmp.Or(max(0, chunkSize), iptablesMaxMultiportEntries)
	var out []string
	for i := 0; i < len(ports); i += chunkSize {
		end := min(len(ports), i+chunkSize)
		parts := make([]string, 0, end-i)
		for _, p := range ports[i:end] {
			parts = append(parts, strconv.Itoa(p))
		}
		out = append(out, strings.Join(parts, ","))
	}
	return out
}

type iptRuleSpec struct {
	args       []string
	bestEffort bool
}

func buildIPTablesChainRules(isV6 bool, data nftSecurityTemplateData) []iptRuleSpec {
	var rules []iptRuleSpec
	add := func(bestEffort bool, args ...string) {
		rules = append(rules, iptRuleSpec{args: args, bestEffort: bestEffort})
	}
	add(false, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
	for _, iface := range []string{"lo", "tailscale0", "wg+", "tun+", "docker0"} {
		add(false, "-i", iface, "-j", "ACCEPT")
	}
	pingLimit, pingBurst := fmt.Sprintf("%d/sec", data.PingLimitPerSec), strconv.Itoa(min(200, max(5, data.PingLimitPerSec*2)))
	icmpProto, icmpOpt := ternaryStr(isV6, "ipv6-icmp", "icmp"), ternaryStr(isV6, "--icmpv6-type", "--icmp-type")
	add(false, "-p", icmpProto, icmpOpt, "echo-request", "-m", "limit", "--limit", pingLimit, "--limit-burst", pingBurst, "-j", "ACCEPT")
	add(false, "-m", "set", "--match-set", ternaryStr(isV6, "whitelist_ip6", "whitelist_ip"), "src", "-j", "ACCEPT")
	type rulePrefix struct{ setOrProto, prefix, comment string }
	drops := []rulePrefix{{"blocklist_ip4_forever", logPrefixForeverV4, commentForeverV4}, {"blocklist_ip4", logPrefixBlockedV4List, commentDynamicV4}}
	if isV6 {
		drops = []rulePrefix{{"blocklist_ip6_forever", logPrefixForeverV6, commentForeverV6}, {"blocklist_ip6", logPrefixBlockedV6List, commentDynamicV6}}
	}
	for _, d := range drops {
		bestEff := d.setOrProto == "blocklist_ip6_forever"
		add(true, "-m", "set", "--match-set", d.setOrProto, "src", "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", d.prefix)
		add(bestEff, "-m", "set", "--match-set", d.setOrProto, "src", "-m", "comment", "--comment", d.comment, "-j", "DROP")
	}
	if data.EnableSSHRateLimit && len(data.SSHPorts) > 0 {
		setName := ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4")
		pfx := ternaryStr(isV6, logPrefixSSHRateV6, logPrefixSSHRateV4)
		cmt := ternaryStr(isV6, commentSSHRateV6, commentSSHRateV4)
		limitName := ternaryStr(isV6, "singctl_ssh_v6", "singctl_ssh_v4")
		above := fmt.Sprintf("%d/hour", data.SSHRatePerHour)
		burst := strconv.Itoa(data.SSHRateBurst)
		for _, chunk := range chunkProtectedPorts(data.SSHPorts, iptablesMaxMultiportEntries) {
			// 仅在 SET 规则消费一次 hashlimit 桶，避免旧版在 LOG 规则复用同名桶导致二次计桶。
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "hashlimit", "--hashlimit-above", above, "--hashlimit-burst", burst, "--hashlimit-mode", "srcip", "--hashlimit-name", limitName, "--hashlimit-htable-expire", "7200000", "-j", "SET", "--add-set", setName, "src", "--exist")
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "set", "--match-set", setName, "src", "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", pfx)
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "set", "--match-set", setName, "src", "-m", "comment", "--comment", cmt, "-j", "DROP")
		}
	}
	if data.EnableSSHDailyLimit && len(data.SSHPorts) > 0 && data.SSHDailyLimit > 0 {
		setName := ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4")
		pfx := ternaryStr(isV6, logPrefixSSHDailyV6, logPrefixSSHDailyV4)
		cmt := ternaryStr(isV6, commentSSHDailyV6, commentSSHDailyV4)
		limitName := ternaryStr(isV6, "singctl_ssh_day_v6", "singctl_ssh_day_v4")
		above := fmt.Sprintf("%d/day", data.SSHDailyLimit)
		burst := strconv.Itoa(data.SSHDailyBurst)
		for _, chunk := range chunkProtectedPorts(data.SSHPorts, iptablesMaxMultiportEntries) {
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "hashlimit", "--hashlimit-above", above, "--hashlimit-burst", burst, "--hashlimit-mode", "srcip", "--hashlimit-name", limitName, "--hashlimit-htable-expire", "86400000", "-j", "SET", "--add-set", setName, "src", "--exist")
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "set", "--match-set", setName, "src", "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", pfx)
			add(true, "-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports", chunk, "-m", "set", "--match-set", setName, "src", "-m", "comment", "--comment", cmt, "-j", "DROP")
		}
	}
	if data.EnableHoneypot {
		setName := ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4")
		specs := []rulePrefix{{"tcp", logPrefixHoneypotTCPV4, commentHoneypotTCPV4}, {"udp", logPrefixHoneypotUDPv4, commentHoneypotUDPv4}}
		if isV6 {
			specs = []rulePrefix{{"tcp", logPrefixHoneypotTCPV6, commentHoneypotTCPV6}, {"udp", logPrefixHoneypotUDPv6, commentHoneypotUDPv6}}
		}
		for _, chunk := range chunkProtectedPorts(data.ProtectedPorts, iptablesMaxMultiportEntries) {
			for _, sp := range specs {
				add(true, "-p", sp.setOrProto, "-m", "multiport", "--dports", chunk, "-m", "limit", "--limit", "5/min", "-j", "LOG", "--log-prefix", sp.prefix)
				add(true, "-p", sp.setOrProto, "-m", "multiport", "--dports", chunk, "-m", "limit", "--limit", "5/min", "-j", "SET", "--add-set", setName, "src", "--exist")
				add(false, "-p", sp.setOrProto, "-m", "multiport", "--dports", chunk, "-m", "comment", "--comment", sp.comment, "-j", "DROP")
			}
		}
	}
	return rules
}

type ipsetCreateSpec struct {
	name     string
	args     []string
	required bool
}
type staticSetData struct {
	name     string
	entries  []string
	required bool
}

func ipsetCreateSpecs(timeoutStr string) []ipsetCreateSpec {
	return []ipsetCreateSpec{
		{"blocklist_ip4_forever", []string{"create", "blocklist_ip4_forever", "hash:net", "family", "inet", "maxelem", "65535", "-exist"}, true},
		{"blocklist_ip6_forever", []string{"create", "blocklist_ip6_forever", "hash:net", "family", "inet6", "maxelem", "65535", "-exist"}, false},
		{"blocklist_ip4", []string{"create", "blocklist_ip4", "hash:ip", "family", "inet", "timeout", timeoutStr, "-exist"}, true},
		{"blocklist_ip6", []string{"create", "blocklist_ip6", "hash:ip", "family", "inet6", "timeout", timeoutStr, "-exist"}, false},
		{"whitelist_ip", []string{"create", "whitelist_ip", "hash:net", "family", "inet", "-exist"}, true},
		{"whitelist_ip6", []string{"create", "whitelist_ip6", "hash:net", "family", "inet6", "-exist"}, false},
	}
}
func staticSetsFromData(data nftSecurityTemplateData) []staticSetData {
	return []staticSetData{
		{"blocklist_ip4_forever", data.ForeverV4, true},
		{"blocklist_ip6_forever", data.ForeverV6, false},
		{"whitelist_ip", data.WhitelistV4, true},
		{"whitelist_ip6", data.WhitelistV6, false},
	}
}
func (b *IPTablesBackend) RenderScript(opts BuildOptions) string {
	data := prepareSecurityTemplateData(opts)
	timeoutStr := strconv.Itoa(data.BanTimeoutDays * 86400)
	var sb strings.Builder
	sb.WriteString("#!/bin/sh\n# Managed by SingCtl Host Security Firewall (iptables+ipset) — DO NOT EDIT MANUALLY\nset -e\n\ncommand -v ipset >/dev/null 2>&1 || exit 0\ncommand -v iptables >/dev/null 2>&1 || exit 0\n\n")
	for _, spec := range ipsetCreateSpecs(timeoutStr) {
		fmt.Fprintf(&sb, "ipset %s%s\n", strings.Join(spec.args, " "), ternaryStr(spec.required, "", " 2>/dev/null || true"))
	}
	sb.WriteByte('\n')
	for _, s := range staticSetsFromData(data) {
		suffix := ternaryStr(s.required, "", " 2>/dev/null || true")
		fmt.Fprintf(&sb, "ipset flush %s%s\n", s.name, suffix)
		for _, entry := range s.entries {
			fmt.Fprintf(&sb, "ipset add %s %s -exist%s\n", s.name, entry, suffix)
		}
	}
	sb.WriteByte('\n')
	writeChain := func(bin string, isV6 bool, indent string) {
		fmt.Fprintf(&sb, "%s%s -N %s 2>/dev/null || true\n%s%s -F %s\n", indent, bin, IPTablesSecurityChain, indent, bin, IPTablesSecurityChain)
		for _, r := range buildIPTablesChainRules(isV6, data) {
			parts := make([]string, len(r.args))
			for i, a := range r.args {
				parts[i] = ternaryStr(strings.ContainsAny(a, " \t"), fmt.Sprintf("%q", a), a)
			}
			fmt.Fprintf(&sb, "%s%s -A %s %s%s\n", indent, bin, IPTablesSecurityChain, strings.Join(parts, " "), ternaryStr(r.bestEffort && (slices.Contains(r.args, "SET") || slices.Contains(r.args, "hashlimit") || slices.Contains(r.args, "blocklist_ip6_forever")), " 2>/dev/null || true", ""))
		}
		fmt.Fprintf(&sb, "%s%s -C INPUT -j %s 2>/dev/null || %s -I INPUT 1 -j %s\n", indent, bin, IPTablesSecurityChain, bin, IPTablesSecurityChain)
	}
	writeChain("iptables -w 5", false, "")
	sb.WriteString("\nif command -v ip6tables >/dev/null 2>&1; then\n")
	writeChain("ip6tables -w 5", true, "    ")
	sb.WriteString("fi\n")
	return sb.String()
}
func (b *IPTablesBackend) EnableWithOptions(opts BuildOptions, preserveDynamic bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	normalizeEnableOpts(&opts)
	var dynamicV4, dynamicV6 []BanItem
	if preserveDynamic {
		if snap, err := b.InspectSnapshot(); err == nil && snap != nil && snap.Active {
			dynamicV4, dynamicV6 = slices.Clone(snap.DynamicV4), slices.Clone(snap.DynamicV6)
		}
	}
	scriptPath := b.scriptPath()
	if err := fsx.WriteAtomic(scriptPath, []byte(b.RenderScript(opts)), 0700); err != nil {
		return fmt.Errorf("failed to write %s: %w", scriptPath, err)
	}
	data := prepareSecurityTemplateData(opts)
	for _, spec := range ipsetCreateSpecs(strconv.Itoa(data.BanTimeoutDays * 86400)) {
		if out, err := b.run(ctx, "", "ipset", spec.args...); err != nil && spec.required {
			return failCmd("ipset create "+spec.name, err, out)
		}
	}
	for _, s := range staticSetsFromData(data) {
		if err := b.repopulateStaticSet(ctx, s.name, s.entries); err != nil && s.required {
			return err
		}
	}
	if err := b.applyChainLive(ctx, "iptables", false, data); err != nil {
		return err
	}
	if b.hasBinary("ip6tables") {
		_ = b.applyChainLive(ctx, "ip6tables", true, data)
	}
	b.persistAutostart(ctx, scriptPath)
	if preserveDynamic {
		for _, pair := range []struct {
			setName string
			items   []BanItem
		}{{"blocklist_ip4", dynamicV4}, {"blocklist_ip6", dynamicV6}} {
			for _, it := range pair.items {
				if net.ParseIP(it.Target) != nil {
					_, _ = b.run(ctx, "", "ipset", "add", pair.setName, it.Target, "timeout", strconv.FormatInt(max(int64(60), it.ExpiresSec), 10), "-exist")
				}
			}
		}
	}
	if scriptPath == DefaultIPTablesScriptPath {
		_ = os.Remove(LegacyIPTablesScriptPath)
	}
	return nil
}
func (b *IPTablesBackend) repopulateStaticSet(ctx context.Context, setName string, entries []string) error {
	if out, err := b.run(ctx, "", "ipset", "flush", setName); err != nil {
		return failCmd("ipset flush "+setName, err, out)
	}
	for _, entry := range entries {
		if out, err := b.run(ctx, "", "ipset", "add", setName, entry, "-exist"); err != nil {
			return failCmd("ipset add "+setName+" "+entry, err, out)
		}
	}
	return nil
}
func (b *IPTablesBackend) applyChainLive(ctx context.Context, bin string, isV6 bool, data nftSecurityTemplateData) error {
	if out, err := b.run(ctx, "", bin, "-N", IPTablesSecurityChain); err != nil && !strings.Contains(strings.ToLower(string(out)), "already exists") {
		if _, fErr := b.run(ctx, "", bin, "-F", IPTablesSecurityChain); fErr != nil {
			return failCmd(bin+" -N "+IPTablesSecurityChain, err, out)
		}
	}
	if out, err := b.run(ctx, "", bin, "-F", IPTablesSecurityChain); err != nil {
		return failCmd(bin+" -F "+IPTablesSecurityChain, err, out)
	}
	for _, r := range buildIPTablesChainRules(isV6, data) {
		full := append([]string{"-A", IPTablesSecurityChain}, r.args...)
		if out, err := b.run(ctx, "", bin, full...); err != nil && !r.bestEffort {
			return failCmd(bin+" "+strings.Join(full, " "), err, out)
		}
	}
	if _, err := b.run(ctx, "", bin, "-C", "INPUT", "-j", IPTablesSecurityChain); err != nil {
		if out, iErr := b.run(ctx, "", bin, "-I", "INPUT", "1", "-j", IPTablesSecurityChain); iErr != nil {
			return failCmd(bin+" -I INPUT 1 -j "+IPTablesSecurityChain, iErr, out)
		}
	}
	return nil
}
func (b *IPTablesBackend) persistAutostart(ctx context.Context, scriptPath string) {
	if b.isOpenWrt() {
		block := fmt.Sprintf("%s\n# Managed by SingCtl Host Security Firewall — DO NOT EDIT MANUALLY\n[ -x %q ] && %q\n%s\n", SecurityFirewallUserBegin, scriptPath, scriptPath, SecurityFirewallUserEnd)
		if err := syncManagedFirewallUserFile(b.firewallUserPath(), SecurityFirewallUserBegin, SecurityFirewallUserEnd, block); err != nil {
			logger.Warn("Rules applied, but failed to persist %s: %v", b.firewallUserPath(), err)
		}
		return
	}
	err := setupFirewallSystemd(ctx, BuildIPTablesFirewallSystemdUnit(scriptPath))
	if b.SetupSystemd != nil {
		err = b.SetupSystemd(ctx, scriptPath)
	}
	if err != nil {
		logger.Warn("Rules applied, but failed to setup systemd persistence: %v", err)
	}
}

var managedIPSetNames = []string{"blocklist_ip4_forever", "blocklist_ip6_forever", "blocklist_ip4", "blocklist_ip6", "whitelist_ip", "whitelist_ip6"}

func (b *IPTablesBackend) Disable() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if b.isOpenWrt() {
		_ = syncManagedFirewallUserFile(b.firewallUserPath(), SecurityFirewallUserBegin, SecurityFirewallUserEnd, "")
	} else if b.TeardownSystemd != nil {
		_ = b.TeardownSystemd(ctx)
	} else {
		_ = servicemgr.NewSystemd(nil).RemoveUnit(context.Background(), servicemgr.UnitSpec{Name: "singctl-firewall.service", SystemdPath: constant.FirewallSystemdService})
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !b.hasBinary(bin) {
			continue
		}
		for range 8 {
			if _, err := b.run(ctx, "", bin, "-C", "INPUT", "-j", IPTablesSecurityChain); err != nil {
				break
			}
			_, _ = b.run(ctx, "", bin, "-D", "INPUT", "-j", IPTablesSecurityChain)
		}
		_, _ = b.run(ctx, "", bin, "-F", IPTablesSecurityChain)
		_, _ = b.run(ctx, "", bin, "-X", IPTablesSecurityChain)
	}
	for _, setName := range managedIPSetNames {
		_, _ = b.run(ctx, "", "ipset", "flush", setName)
		_, _ = b.run(ctx, "", "ipset", "destroy", setName)
	}
	_ = os.Remove(b.scriptPath())
	if b.scriptPath() == DefaultIPTablesScriptPath {
		_ = os.Remove(LegacyIPTablesScriptPath)
	}
	return nil
}
func syncManagedFirewallUserFile(targetPath, beginMarker, endMarker, newBlock string) error {
	cleanPath := strings.TrimSpace(targetPath)
	if cleanPath == "" {
		return nil
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		if !os.IsNotExist(err) || newBlock == "" {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if mkErr := os.MkdirAll(filepath.Dir(cleanPath), 0755); mkErr != nil {
			return mkErr
		}
		return fsx.WriteAtomic0600(cleanPath, []byte(newBlock))
	}
	var kept []string
	skipping := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		if t := strings.TrimSpace(line); t == beginMarker {
			skipping = true
			continue
		} else if skipping {
			skipping = t != endMarker
			continue
		}
		kept = append(kept, line)
	}
	base, updated := strings.TrimRight(strings.Join(kept, "\n"), "\n"), ""
	if newBlock == "" && base != "" {
		updated = base + "\n"
	} else if newBlock != "" {
		updated = strings.TrimRight(newBlock, "\n") + "\n"
		if base != "" {
			updated = base + "\n\n" + updated
		}
	}
	if updated == string(raw) {
		return nil
	}
	return fsx.WriteAtomic0600(cleanPath, []byte(updated))
}
func (b *IPTablesBackend) IsSecurityTableActive() bool {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesCmdTimeout)
	defer cancel()
	_, err := b.run(ctx, "", "iptables", "-L", IPTablesSecurityChain, "-n")
	return err == nil
}
func (b *IPTablesBackend) queryChainOutputs(ctx context.Context, args ...string) ([]byte, []byte, error) {
	v4Out, err := b.run(ctx, "", "iptables", args...)
	var v6Out []byte
	if b.hasBinary("ip6tables") {
		v6Out, _ = b.run(ctx, "", "ip6tables", args...)
	}
	return v4Out, v6Out, err
}
func (b *IPTablesBackend) InspectSnapshot() (*KernelSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesCmdTimeout)
	defer cancel()
	v4Out, v6Out, err := b.queryChainOutputs(ctx, "-L", IPTablesSecurityChain, "-vxn")
	if err != nil {
		return nil, err
	}
	ipsets := make(map[string]string, len(managedIPSetNames))
	for _, name := range managedIPSetNames {
		if out, sErr := b.run(ctx, "", "ipset", "list", name); sErr == nil {
			ipsets[name] = string(out)
		}
	}
	return ParseIPTablesSecuritySnapshot(string(v4Out), string(v6Out), ipsets), nil
}
func (b *IPTablesBackend) InspectSecurityStats() (SecurityStats, error) {
	if snap, err := b.InspectSnapshot(); err == nil && snap != nil {
		return snap.Stats, nil
	} else {
		return SecurityStats{}, err
	}
}
func ParseIPTablesSecuritySnapshot(v4ChainOut, v6ChainOut string, ipsetLists map[string]string) *KernelSnapshot {
	snap, hasHoneypot, portSet := &KernelSnapshot{Mode: "minimal", BanTimeoutDays: 7, PingLimitPerSec: 10}, false, make(map[int]struct{})
	matchers := []struct {
		v6       bool
		proto    string
		comment  string
		needle   string
		dst      *CounterStat
		honeypot bool
	}{
		{false, "", commentForeverV4, "blocklist_ip4_forever", &snap.Stats.ForeverBlocked, false},
		{true, "", commentForeverV6, "blocklist_ip6_forever", &snap.Stats.ForeverV6Blocked, false},
		{false, "", commentDynamicV4, "match-set blocklist_ip4 ", &snap.Stats.DynamicV4Blocked, false},
		{true, "", commentDynamicV6, "match-set blocklist_ip6 ", &snap.Stats.DynamicV6Blocked, false},
		{false, "tcp", commentSSHRateV4, "singctl_ssh_v4", &snap.Stats.SSHRateLimitedV4, false},
		{true, "tcp", commentSSHRateV6, "singctl_ssh_v6", &snap.Stats.SSHRateLimitedV6, false},
		{false, "tcp", commentSSHDailyV4, "singctl_ssh_day_v4", &snap.Stats.SSHDailyLimitedV4, false},
		{true, "tcp", commentSSHDailyV6, "singctl_ssh_day_v6", &snap.Stats.SSHDailyLimitedV6, false},
		{false, "tcp", commentHoneypotTCPV4, "multiport", &snap.Stats.HoneypotTCPV4, true},
		{false, "udp", commentHoneypotUDPv4, "multiport", &snap.Stats.HoneypotUDPv4, true},
		{true, "tcp", commentHoneypotTCPV6, "multiport", &snap.Stats.HoneypotTCPV6, true},
		{true, "udp", commentHoneypotUDPv6, "multiport", &snap.Stats.HoneypotUDPv6, true},
	}
	parseChain := func(raw string, isV6 bool) {
		if strings.Contains(raw, "Chain "+IPTablesSecurityChain) {
			snap.Active = true
		}
		for line := range strings.SplitSeq(raw, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "Chain ") || strings.HasPrefix(trimmed, "pkts ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			pkts, errP := strconv.ParseInt(fields[0], 10, 64)
			byteCnt, errB := strconv.ParseInt(fields[1], 10, 64)
			if errP != nil || errB != nil {
				continue
			}
			ctr := CounterStat{Packets: pkts, Bytes: byteCnt}
			if fields[2] == "ACCEPT" && (strings.Contains(trimmed, "icmptype 8") || strings.Contains(trimmed, "icmpv6")) {
				if rate := parseIPTablesLimitPerSec(trimmed); rate > 0 {
					snap.PingLimitPerSec = rate
				}
				continue
			}
			if fields[2] != "DROP" {
				continue
			}
			if ports := parseMultiportDports(trimmed); len(ports) > 0 {
				hasHoneypot = true
				for _, p := range ports {
					portSet[p] = struct{}{}
				}
			}
			matched := false
			for _, m := range matchers {
				if strings.Contains(trimmed, m.comment) {
					m.dst.Packets += ctr.Packets
					m.dst.Bytes += ctr.Bytes
					hasHoneypot = hasHoneypot || m.honeypot
					matched = true
					break
				}
			}
			if !matched {
				for _, m := range matchers {
					if isV6 == m.v6 && (m.proto == "" || fields[3] == m.proto) && strings.Contains(trimmed, m.needle) {
						m.dst.Packets += ctr.Packets
						m.dst.Bytes += ctr.Bytes
						hasHoneypot = hasHoneypot || m.honeypot
						break
					}
				}
			}
		}
	}
	parseChain(v4ChainOut, false)
	parseChain(v6ChainOut, true)
	for p := range portSet {
		snap.ProtectedPorts = append(snap.ProtectedPorts, p)
	}
	for _, s := range []struct {
		name, scope string
		dynDst      *[]BanItem
		strDst      *[]string
	}{
		{"blocklist_ip4_forever", "", nil, &snap.ForeverV4}, {"blocklist_ip6_forever", "", nil, &snap.ForeverV6},
		{"blocklist_ip4", "dynamic_v4", &snap.DynamicV4, nil}, {"blocklist_ip6", "dynamic_v6", &snap.DynamicV6, nil},
		{"whitelist_ip", "", nil, &snap.WhitelistV4}, {"whitelist_ip6", "", nil, &snap.WhitelistV6},
	} {
		if raw, ok := ipsetLists[s.name]; ok {
			entries, timeoutSec := parseIPSetListOutput(raw)
			if s.dynDst != nil && timeoutSec > 0 {
				snap.BanTimeoutDays = max(1, int(timeoutSec/86400))
			}
			for _, e := range entries {
				if s.dynDst != nil {
					*s.dynDst = append(*s.dynDst, BanItem{Target: e.target, Scope: s.scope, ExpiresSec: e.expiresSec})
				} else {
					*s.strDst = append(*s.strDst, e.target)
				}
			}
		}
	}
	sort.Strings(snap.ForeverV4)
	sort.Strings(snap.ForeverV6)
	sort.Strings(snap.WhitelistV4)
	sort.Strings(snap.WhitelistV6)
	finalizeKernelSnapshot(snap, hasHoneypot)
	return snap
}

type parsedIPSetEntry struct {
	target     string
	expiresSec int64
}

func parseTimeoutAttr(fields []string, start int) (int64, bool) {
	for i := start; i+1 < len(fields); i++ {
		if fields[i] == "timeout" {
			if v, err := strconv.ParseInt(fields[i+1], 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}
func parseIPSetListOutput(raw string) ([]parsedIPSetEntry, int64) {
	var entries []parsedIPSetEntry
	var defaultTimeout int64
	inMembers := false
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Header:") {
			if v, ok := parseTimeoutAttr(strings.Fields(trimmed), 0); ok && v > 0 {
				defaultTimeout = v
			}
			continue
		}
		if strings.EqualFold(trimmed, "Members:") {
			inMembers = true
			continue
		}
		if !inMembers {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) > 0 {
			exp, _ := parseTimeoutAttr(fields, 1)
			entries = append(entries, parsedIPSetEntry{target: fields[0], expiresSec: exp})
		}
	}
	return entries, defaultTimeout
}
func parseIPTablesLimitPerSec(line string) int {
	if _, after, ok := strings.Cut(line, "limit: avg "); ok {
		token, _, _ := strings.Cut(after, " ")
		if numStr, found := strings.CutSuffix(token, "/sec"); found {
			if v, err := strconv.Atoi(numStr); err == nil && v > 0 {
				return v
			}
		}
	}
	return 0
}
func parseMultiportDports(line string) []int {
	_, after, ok := strings.Cut(line, "multiport dports ")
	if !ok {
		return nil
	}
	token, _, _ := strings.Cut(after, " ")
	var ports []int
	for part := range strings.SplitSeq(token, ",") {
		if loStr, hiStr, isRange := strings.Cut(part, ":"); isRange {
			lo, err1 := strconv.Atoi(loStr)
			hi, err2 := strconv.Atoi(hiStr)
			if err1 == nil && err2 == nil && lo >= 1 && hi <= 65535 && lo <= hi && hi-lo <= 512 {
				for p := lo; p <= hi; p++ {
					ports = append(ports, p)
				}
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil && p >= 1 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	return ports
}
func (b *IPTablesBackend) withActiveIPTables(fn func(context.Context) error) error {
	if !b.IsSecurityTableActive() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), iptablesCmdTimeout)
	defer cancel()
	return fn(ctx)
}
func (b *IPTablesBackend) AddLiveBan(target, scope string, timeoutDays int, callerIP string, cfg *config.Config) (string, bool, error) {
	norm, isV6, err := ValidateBanTarget(target, scope, callerIP, cfg)
	if err != nil {
		return norm, isV6, err
	}
	err = b.withActiveIPTables(func(ctx context.Context) error {
		if strings.EqualFold(scope, "forever") {
			setName := ternaryStr(isV6, "blocklist_ip6_forever", "blocklist_ip4_forever")
			if out, err := b.run(ctx, "", "ipset", "add", setName, norm, "-exist"); err != nil {
				return failCmd("ipset add "+setName, err, out)
			}
			return nil
		}
		days := min(30, max(1, cmp.Or(timeoutDays, 7)))
		setName := ternaryStr(isV6, "blocklist_ip6", "blocklist_ip4")
		if out, err := b.run(ctx, "", "ipset", "add", setName, norm, "timeout", strconv.Itoa(days*86400), "-exist"); err != nil {
			return failCmd("ipset add "+setName, err, out)
		}
		return nil
	})
	if err != nil {
		return "", isV6, err
	}
	return norm, isV6, nil
}
func isIPSetMissingErr(out []byte) bool {
	msg := strings.ToLower(string(out))
	return strings.Contains(msg, "not in set") || strings.Contains(msg, "does not exist")
}
func (b *IPTablesBackend) RemoveLiveBan(target, scope string) error {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return fmt.Errorf("解封目标不能为空")
	}
	return b.withActiveIPTables(func(ctx context.Context) error {
		for _, setName := range banScopeCandidateSets(trimmed, scope) {
			if out, err := b.run(ctx, "", "ipset", "del", setName, trimmed, "-exist"); err != nil && !isIPSetMissingErr(out) {
				return failCmd("ipset del "+setName+" "+trimmed, err, out)
			}
		}
		return nil
	})
}
func (b *IPTablesBackend) FlushDynamicBans(family string) error {
	return b.withActiveIPTables(func(ctx context.Context) error {
		for _, setName := range dynamicFamilySets(family) {
			if out, err := b.run(ctx, "", "ipset", "flush", setName); err != nil && !(setName == "blocklist_ip6" && strings.Contains(strings.ToLower(string(out)), "does not exist")) {
				return failCmd("ipset flush "+setName, err, out)
			}
		}
		return nil
	})
}
func (b *IPTablesBackend) editWhitelist(target string, add bool) (string, bool, error) {
	norm, isV6, err := ValidateWhitelistTarget(target)
	if err != nil {
		return "", false, err
	}
	if !add && IsBuiltinWhitelist(norm) {
		return "", isV6, fmt.Errorf("安全拦截: 系统内置私网/Tailscale 防锁死白名单不可删除 (%s)", norm)
	}
	_, err = b.SyncWhitelistElementLive(norm, isV6, add)
	return norm, isV6, err
}
func (b *IPTablesBackend) AddWhitelist(target string) (string, bool, error) {
	return b.editWhitelist(target, true)
}
func (b *IPTablesBackend) RemoveWhitelist(target string) (string, bool, error) {
	return b.editWhitelist(target, false)
}
func (b *IPTablesBackend) SyncWhitelistElementLive(norm string, isV6, add bool) (needReload bool, err error) {
	err = b.withActiveIPTables(func(ctx context.Context) error {
		setName, op := ternaryStr(isV6, "whitelist_ip6", "whitelist_ip"), ternaryStr(add, "add", "del")
		out, runErr := b.run(ctx, "", "ipset", op, setName, norm, "-exist")
		if runErr == nil {
			return nil
		}
		noSet := strings.Contains(strings.ToLower(string(out)), "does not exist")
		if (!add && isIPSetMissingErr(out)) || (isV6 && noSet) {
			needReload = isV6 && noSet
			return nil
		}
		return failCmd("ipset "+op+" "+setName+" "+norm, runErr, out)
	})
	return needReload, err
}
func (b *IPTablesBackend) CompactRuleText(snap *KernelSnapshot) string {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesCmdTimeout)
	defer cancel()
	v4Out, v6Out, _ := b.queryChainOutputs(ctx, "-S", IPTablesSecurityChain)
	var sb strings.Builder
	sb.WriteString("# Backend: iptables + ip6tables + ipset\n")
	if snap != nil {
		fmt.Fprintf(&sb, "# Sets: blocklist_ip4_forever=%d, blocklist_ip4=%d, blocklist_ip6=%d, whitelist=%d\n\n", snap.Stats.ForeverCount, snap.Stats.DynamicV4Count, snap.Stats.DynamicV6Count, snap.Stats.WhitelistCount)
	}
	for _, sec := range []struct {
		hdr string
		out []byte
	}{{"# IPv4 (iptables -S SINGCTL_SECURITY)\n", v4Out}, {"\n# IPv6 (ip6tables -S SINGCTL_SECURITY)\n", v6Out}} {
		if len(sec.out) > 0 {
			sb.WriteString(sec.hdr)
			sb.Write(sec.out)
		}
	}
	return sb.String()
}
