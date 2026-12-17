// 文件职责：防火墙配置归一化、SSH 端口探测、nftables/脚本模板渲染、启停持久化及态势总览构建。
package firewall

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/fwtx"
	"singctl/internal/platform/servicemgr"
)

const DefaultConfigPath = "/etc/singctl/singctl.yaml"

type PortCatalogEntry struct {
	Port  int    `json:"port"`
	Label string `json:"label"`
}

var (
	defaultBaseProtectedPorts = []int{20, 21, 22, 23, 25, 110, 465, 587, 993, 995, 1433, 1434, 1521, 3306, 3389, 6379}
	defaultWhitelistV4        = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	defaultForeverBlocklistV4 = []string{
		"167.94.138.0/24", "167.94.145.0/24", "167.94.146.0/24", "198.235.24.0/24", "205.210.31.0/24",
		"64.62.197.0/24", "64.62.156.0/24", "80.82.77.0/24", "89.248.0.0/16", "193.163.125.0/24", "185.224.128.0/24", "154.213.184.0/24", "79.124.58.0/24", "79.124.60.0/24", "95.214.27.0/24",
		"94.156.66.0/24", "94.156.71.0/24", "90.151.171.0/24", "78.128.114.0/24", "122.14.229.0/24",
	}
	defaultPortCatalog = []PortCatalogEntry{
		{20, "FTP 数据"}, {21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"}, {110, "POP3"}, {143, "IMAP"},
		{465, "SMTPS"}, {587, "Mail Submission"}, {993, "IMAPS"}, {995, "POP3S"}, {1080, "SOCKS 代理"}, {1433, "MSSQL"}, {1434, "MSSQL Browser"}, {1521, "Oracle DB"}, {3306, "MySQL"},
		{3389, "RDP 远程桌面"}, {5432, "PostgreSQL"}, {6379, "Redis"}, {27017, "MongoDB"},
	}
	criticalServiceExemptPorts = []int{53, 80, 443, 3000, 5353, 7895, 8090, 41641}
	setCollapseBlockRe         = regexp.MustCompile(`(?s)(set\s+(?:blocklist_ip4|blocklist_ip6)\s*\{.*?elements\s*=\s*\{).*?(\})`)
	nftPrefixTimeRe            = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\s+\d{4})?|\[[^\]]+\]|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2})`)
	nftLogCategories           = []struct{ substr, label string }{
		{"Ban Forever IPv6", "IPv6 永久黑段拦截"}, {"Ban Forever", "永久黑段拦截"},
		{"SSH RateLimit IPv4", "IPv4 SSH 速率封禁"}, {"SSH RateLimit IPv6", "IPv6 SSH 速率封禁"},
		{"Blocked IPv4 (listed)", "IPv4 黑名单阻断"}, {"Blocked IPv6 (listed)", "IPv6 黑名单阻断"},
		{"Blocked IPv4 TCP", "IPv4 高危 TCP 诱捕"}, {"Blocked IPv4 UDP", "IPv4 高危 UDP 诱捕"},
		{"Blocked IPv6 TCP", "IPv6 高危 TCP 诱捕"}, {"Blocked IPv6 UDP", "IPv6 高危 UDP 诱捕"},
	}
)

func DefaultProtectedPorts() []int        { return slices.Clone(defaultBaseProtectedPorts) }
func DefaultWhitelistV4() []string        { return slices.Clone(defaultWhitelistV4) }
func DefaultForeverBlocklistV4() []string { return slices.Clone(defaultForeverBlocklistV4) }
func PortCatalog() []PortCatalogEntry     { return slices.Clone(defaultPortCatalog) }

type BuildOptions struct {
	SSHConnection, CallerIP, Mode    string
	ActiveSSHPorts                   []int
	BanTimeoutDays, PingLimitPerSec  int
	SSHRateLimit                     *bool
	SSHRatePerHour, SSHRateBurst     int
	CustomWhitelist, ExtraForeverBan []string
	CustomProtectedPorts             []int
}

func OptionsFromConfig(cfg *config.Config, callerIP string) BuildOptions {
	opts := BuildOptions{SSHConnection: os.Getenv("SSH_CONNECTION"), CallerIP: strings.TrimSpace(callerIP), ActiveSSHPorts: DetectEffectiveSSHPorts(context.Background(), cfg), Mode: "standard", BanTimeoutDays: 7, PingLimitPerSec: 10, SSHRatePerHour: 20, SSHRateBurst: 15}
	if cfg != nil {
		opts.Mode, opts.BanTimeoutDays, opts.PingLimitPerSec = cfg.Firewall.EffectiveMode(), cfg.Firewall.EffectiveBanTimeoutDays(), cfg.Firewall.EffectivePingLimitPerSec()
		opts.SSHRateLimit = cfg.Firewall.SSHRateLimit
		opts.SSHRatePerHour, opts.SSHRateBurst = cfg.Firewall.EffectiveSSHRatePerHour(), cfg.Firewall.EffectiveSSHRateBurst()
		opts.CustomWhitelist, opts.ExtraForeverBan, opts.CustomProtectedPorts = slices.Clone(cfg.Firewall.Whitelist), slices.Clone(cfg.Firewall.ExtraForeverBan), slices.Clone(cfg.Firewall.ProtectedPorts)
	}
	return opts
}
func defaultSSHDConfigRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("not linux")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	bin := name
	if resolved, err := exec.LookPath(name); err == nil {
		bin = resolved
	} else if name == "sshd" && fileExists("/usr/sbin/sshd") {
		bin = "/usr/sbin/sshd"
	}
	return exec.CommandContext(cctx, bin, args...).Output()
}
func DetectEffectiveSSHPorts(ctx context.Context, cfg *config.Config) []int {
	files := []string{"/etc/ssh/sshd_config"}
	if extra, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		files = append(files, extra...)
	}
	cfgPort := 0
	if cfg != nil {
		cfgPort = cfg.Server.WebTerminal.SSHPort
	}
	return DetectEffectiveSSHPortsWith(ctx, defaultSSHDConfigRunner, os.Getenv("SSH_CONNECTION"), files, "/etc/config/dropbear", cfgPort)
}
func DetectEffectiveSSHPortsWith(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), sshConn string, sshdFiles []string, dropbearFile string, configPort int) []int {
	if ctx == nil {
		ctx = context.Background()
	}
	var ports []int
	if runCmd != nil {
		if out, err := runCmd(ctx, "sshd", "-T"); err == nil && len(out) > 0 {
			for line := range strings.SplitSeq(string(out), "\n") {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 2 && strings.EqualFold(fields[0], "port") {
					if p, pErr := strconv.Atoi(fields[1]); pErr == nil {
						ports = appendUniquePort(ports, p)
					}
				}
			}
			if len(ports) > 0 {
				return ports
			}
		}
	}
	ports = DetectSSHPortsFrom(sshConn, sshdFiles, dropbearFile)
	if configPort > 0 && configPort <= 65535 {
		ports = appendUniquePort(ports, configPort)
	}
	return ports
}
func DetectSSHPortsFrom(sshConn string, sshdFiles []string, dropbearFile string) []int {
	var ports []int
	if fields := strings.Fields(sshConn); len(fields) == 4 {
		if p, err := strconv.Atoi(fields[3]); err == nil {
			ports = appendUniquePort(ports, p)
		}
	}
	foundExplicit := false
	scanFile := func(path string, isDropbear bool) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			parts, portStr := strings.Fields(t), ""
			if !isDropbear && len(parts) >= 2 && strings.EqualFold(parts[0], "Port") {
				portStr = parts[1]
			} else if isDropbear && len(parts) >= 3 && strings.EqualFold(parts[0], "option") && strings.EqualFold(parts[1], "Port") {
				portStr = strings.Trim(parts[2], `"'`)
			}
			if p, err := strconv.Atoi(portStr); portStr != "" && err == nil {
				ports, foundExplicit = appendUniquePort(ports, p), true
			}
		}
	}
	for _, f := range sshdFiles {
		scanFile(f, false)
	}
	if strings.TrimSpace(dropbearFile) != "" {
		scanFile(dropbearFile, true)
	}
	if !foundExplicit && len(ports) == 0 {
		return appendUniquePort(ports, 22)
	}
	return ports
}
func appendUniquePort(ports []int, p int) []int {
	if p <= 0 || p > 65535 || slices.Contains(ports, p) {
		return ports
	}
	return append(ports, p)
}
func BuildSecurityNFT(sshConnection string, activeSSHPorts []int) string {
	return BuildSecurityNFTWithOptions(BuildOptions{SSHConnection: sshConnection, ActiveSSHPorts: activeSSHPorts, Mode: "standard"})
}
func BuildSecurityNFTWithOptions(opts BuildOptions) string {
	data := prepareSecurityTemplateData(opts)
	raw := renderTemplateString(securityNFTTemplate, data)
	data.TemplateHash = ComputeTemplateHash(raw)
	return renderTemplateString(securityNFTTemplate, data)
}
func ComputeTemplateHash(rendered string) string {
	normalized := strings.ReplaceAll(rendered, "\r\n", "\n")
	var lines []string
	for line := range strings.SplitSeq(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# singctl-fw-template-hash:") {
			continue
		}
		lines = append(lines, line)
	}
	body := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])[:12]
}
func clampDefaultInt(val, def, lo, hi int) int { return min(hi, max(lo, cmp.Or(val, def))) }
func collectNormalizedWhitelists(opts BuildOptions) ([]string, []string) {
	v4 := slices.Clone(defaultWhitelistV4)
	var v6 []string
	if fields := strings.Fields(strings.TrimSpace(opts.SSHConnection)); len(fields) >= 1 {
		v4, v6 = appendWhitelistEntry(fields[0], false, v4, v6)
	}
	v4, v6 = appendWhitelistEntry(opts.CallerIP, false, v4, v6)
	for _, w := range opts.CustomWhitelist {
		v4, v6 = appendWhitelistEntry(w, true, v4, v6)
	}
	return v4, v6
}
func appendWhitelistEntry(raw string, allowPrivate bool, v4, v6 []string) ([]string, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return v4, v6
	}
	var isV6 bool
	var s string
	if p, err := netip.ParsePrefix(trimmed); err == nil {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		s, isV6 = formatNormalizedPrefix(p), p.Addr().Is6()
	} else if addr, err := netip.ParseAddr(trimmed); err == nil && (allowPrivate || (!addr.Unmap().IsLoopback() && !addr.Unmap().IsPrivate() && !addr.Unmap().IsLinkLocalUnicast())) {
		addr = addr.Unmap()
		s, isV6 = addr.String(), addr.Is6()
	} else {
		return v4, v6
	}
	if isV6 {
		return v4, appendUniqueString(v6, s)
	}
	return appendUniqueString(v4, s), v6
}
func appendUniqueString(list []string, val string) []string {
	if slices.Contains(list, val) {
		return list
	}
	return append(list, val)
}
func collectForeverBlocklists(extra []string) (v4 []string, v6 []string) {
	v4 = slices.Clone(defaultForeverBlocklistV4)
	for _, raw := range extra {
		if norm, isV6, err := ValidateBanTarget(raw, "forever", "", nil); err == nil {
			if isV6 {
				v6 = appendUniqueString(v6, norm)
			} else {
				v4 = appendUniqueString(v4, norm)
			}
		}
	}
	return v4, v6
}
func collectProtectedPorts(opts BuildOptions) []int {
	basePorts, hasCustom := defaultBaseProtectedPorts, len(opts.CustomProtectedPorts) > 0
	if hasCustom {
		basePorts = opts.CustomProtectedPorts
	}
	var ports []int
	for _, p := range basePorts {
		if p > 0 && p <= 65535 && !slices.Contains(ports, p) && !slices.Contains(opts.ActiveSSHPorts, p) && !slices.Contains(criticalServiceExemptPorts, p) {
			ports = append(ports, p)
		}
	}
	if hasCustom {
		sort.Ints(ports)
	}
	return ports
}
func requireLinuxRoot() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("firewall commands are only supported on Linux")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("this command requires root privileges (run with sudo)")
	}
	return nil
}
func normalizeEnableOpts(opts *BuildOptions) {
	if len(opts.ActiveSSHPorts) == 0 {
		opts.ActiveSSHPorts = DetectEffectiveSSHPorts(context.Background(), nil)
	}
	opts.SSHConnection = cmp.Or(opts.SSHConnection, os.Getenv("SSH_CONNECTION"))
}
func EnableWithOptions(opts BuildOptions, preserveDynamic bool) error {
	if err := requireLinuxRoot(); err != nil {
		return err
	}
	backend := DetectBackend()
	if backend == BackendNone {
		return fmt.Errorf("neither nft nor iptables+ipset found, please install nftables or iptables+ipset")
	}
	normalizeEnableOpts(&opts)
	if backend == BackendIPTables {
		logger.Info("Loading iptables+ipset security firewall rules...")
		if err := os.MkdirAll(filepath.Dir(DefaultIPTablesScriptPath), 0755); err != nil {
			return fmt.Errorf("failed to create config directory %s: %v", filepath.Dir(DefaultIPTablesScriptPath), err)
		}
		if err := defaultIPTablesBackend().EnableWithOptions(opts, preserveDynamic); err != nil {
			return err
		}
		logger.Success("Security block rules applied successfully (iptables+ipset)")
		return nil
	}
	scriptPath := constant.FirewallNftablesFile
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		return fmt.Errorf("failed to create config directory %s: %v", filepath.Dir(scriptPath), err)
	}
	var dynamicV4, dynamicV6 []BanItem
	if preserveDynamic {
		if snap, err := readLiveSecurityTable(false); err == nil && snap != nil {
			dynamicV4, dynamicV6 = slices.Clone(snap.DynamicV4), slices.Clone(snap.DynamicV6)
		}
	}
	atomicScript, err := fwtx.WrapAtomicNFTTable("inet", "security", BuildSecurityNFTWithOptions(opts))
	if err != nil {
		return fmt.Errorf("failed to build atomic firewall ruleset: %v", err)
	}
	if err := fsx.WriteAtomic0600(scriptPath, []byte(atomicScript)); err != nil {
		return fmt.Errorf("failed to write %s: %v", scriptPath, err)
	}
	for _, bin := range []string{"modprobe", "/sbin/modprobe", "/usr/sbin/modprobe"} {
		if _, err := exec.LookPath(bin); err == nil {
			_ = exec.Command(bin, "nf_tables").Run()
			break
		}
	}
	logger.Info("Loading atomic nftables rules from %s...", scriptPath)
	if err := fwtx.ApplyAtomicNFT(context.Background(), nil, atomicScript, true); err != nil {
		return fmt.Errorf("failed to apply atomic nftables rules: %v", err)
	}
	// 先持久化并激活自启单元（防止启动 unit 时 flush table 冲掉动态黑名单），再恢复动态封禁集合。
	persistAutostartService(scriptPath)
	if preserveDynamic && (len(dynamicV4) > 0 || len(dynamicV6) > 0) {
		restoreDynamicBanElements(dynamicV4, dynamicV6, execNFTBatch)
	}
	if legacy := strings.TrimSpace(constant.SingBoxNftablesFile); legacy != "" && legacy != scriptPath {
		_ = os.Remove(legacy)
	}
	logger.Success("Security block rules applied successfully")
	return nil
}
func restoreDynamicBanElements(dynamicV4, dynamicV6 []BanItem, execBatch func(string) error) {
	if execBatch == nil {
		execBatch = execNFTBatch
	}
	for _, pair := range []struct {
		name  string
		items []BanItem
	}{{"blocklist_ip4", dynamicV4}, {"blocklist_ip6", dynamicV6}} {
		for i := 0; i < len(pair.items); i += 400 {
			var elems []string
			for _, it := range pair.items[i:min(len(pair.items), i+400)] {
				if net.ParseIP(it.Target) != nil {
					elems = append(elems, fmt.Sprintf("%s timeout %ds", it.Target, max(int64(60), it.ExpiresSec)))
				}
			}
			if len(elems) > 0 {
				if err := execBatch(fmt.Sprintf("add element inet security %s { %s }\n", pair.name, strings.Join(elems, ", "))); err != nil {
					logger.Warn("Dynamic ban snapshot restore partial/failed: %v", fmt.Errorf("%s restore error: %v", pair.name, err))
					break
				}
			}
		}
	}
}
func persistAutostartService(scriptPath string) {
	var err error
	if servicemgr.IsOpenWrt() {
		logger.Info("Detected OpenWrt system, setting up init.d service...")
		initPath := constant.FirewallInitdScript
		if err = os.WriteFile(initPath, []byte(renderTemplateString(firewallOpenWrtInitTemplate, struct{ ScriptPath string }{scriptPath})), 0755); err == nil {
			err = servicemgr.NewProcd(nil, filepath.Dir(initPath)).Enable(context.Background(), filepath.Base(initPath))
		}
	} else {
		logger.Info("Setting up systemd service...")
		err = setupFirewallSystemdWithMgr(context.Background(), servicemgr.NewSystemd(nil), constant.FirewallSystemdService, BuildFirewallSystemdUnit(scriptPath))
	}
	if err != nil {
		logger.Warn("Rules applied, but failed to setup auto-start service: %v", err)
		return
	}
	logger.Success("Auto-start persistence configured successfully")
}
func Disable() error {
	if err := requireLinuxRoot(); err != nil {
		return err
	}
	if DetectBackend() == BackendIPTables || fileExists(DefaultIPTablesScriptPath) || fileExists(LegacyIPTablesScriptPath) {
		_ = defaultIPTablesBackend().Disable()
	}
	if servicemgr.IsOpenWrt() {
		if scriptPath := constant.FirewallInitdScript; fileExists(scriptPath) {
			_ = servicemgr.NewProcd(nil, filepath.Dir(scriptPath)).RemoveUnit(context.Background(), servicemgr.UnitSpec{Name: filepath.Base(scriptPath), ProcdPath: scriptPath})
		}
	} else {
		_ = servicemgr.NewSystemd(nil).RemoveUnit(context.Background(), servicemgr.UnitSpec{Name: "singctl-firewall.service", SystemdPath: constant.FirewallSystemdService})
	}
	_ = fwtx.DeleteNFTTableIdempotent(context.Background(), nil, "inet", "security")
	_ = os.Remove(constant.FirewallNftablesFile)
	_ = os.Remove(constant.SingBoxNftablesFile)
	logger.Success("Security block rules disabled and removed")
	return nil
}
func setupFirewallSystemd(ctx context.Context, unitContent string) error {
	return setupFirewallSystemdWithMgr(ctx, servicemgr.NewSystemd(nil), constant.FirewallSystemdService, unitContent)
}
func setupFirewallSystemdWithMgr(ctx context.Context, mgr servicemgr.Manager, unitPath, unitContent string) error {
	if err := os.MkdirAll(filepath.Dir(unitPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath, []byte(unitContent), 0644); err != nil {
		return err
	}
	if mgr == nil {
		mgr = servicemgr.NewSystemd(nil)
	}
	_ = mgr.DaemonReload(ctx)
	if err := mgr.Enable(ctx, "singctl-firewall.service"); err != nil {
		return err
	}
	if insp, ok := mgr.(servicemgr.UnitInspector); ok {
		_ = insp.ResetFailed(ctx, "singctl-firewall.service")
	}
	return mgr.Start(ctx, "singctl-firewall.service")
}
func fileExists(path string) bool {
	_, err := os.Stat(strings.TrimSpace(path))
	return strings.TrimSpace(path) != "" && err == nil
}
func BuildOverview(_ context.Context, cfg *config.Config, callerIP string, q OverviewQuery) *OverviewResponse {
	st, opts := InspectQuickStatus(), OptionsFromConfig(cfg, callerIP)
	normalizeEnableOpts(&opts)
	effPorts := slices.Clone(defaultBaseProtectedPorts)
	if cfg != nil && len(cfg.Firewall.ProtectedPorts) > 0 {
		effPorts = slices.Clone(cfg.Firewall.ProtectedPorts)
	}
	sort.Ints(effPorts)
	resp := &OverviewResponse{
		Status: st, PortCatalog: PortCatalog(),
		Preflight: PreflightInfo{CallerIP: strings.TrimSpace(callerIP), DetectedSSHPorts: opts.ActiveSSHPorts, ProtectedTunnels: []string{"lo", "tailscale0", "wg*", "tun*", "100.64.0.0/10"}, ProtectedLANRanges: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, ExemptServicePorts: slices.Clone(criticalServiceExemptPorts), CoexistingTables: listCoexistingTables()},
		Config:    EffectiveFirewallConfig{Mode: opts.Mode, BanTimeoutDays: opts.BanTimeoutDays, PingLimitPerSec: opts.PingLimitPerSec, ProtectedPorts: effPorts, Whitelist: slices.Clone(opts.CustomWhitelist), ExtraForeverBan: slices.Clone(opts.ExtraForeverBan)},
	}
	if cfg != nil {
		sort.Strings(resp.Config.Whitelist)
	}
	resp.Whitelist.Builtin, resp.Whitelist.Custom = slices.Clone(defaultWhitelistV4), slices.Clone(resp.Config.Whitelist)
	var allBans []BanItem
	if st.KernelActive {
		if snap, err := readLiveSecurityTable(false); err == nil && snap != nil && snap.Active {
			resp.Stats, resp.ProtectedPortsLive, resp.Status.Mode = snap.Stats, slices.Clone(snap.ProtectedPorts), cmp.Or(snap.Mode, resp.Status.Mode)
			allBans = append(append(allBans, snap.DynamicV4...), snap.DynamicV6...)
			for _, f := range snap.ForeverV4 {
				allBans = append(allBans, BanItem{Target: f, Scope: "forever", Builtin: f == "167.94.145.0-167.94.146.255" || slices.Contains(defaultForeverBlocklistV4, f)})
			}
			for _, f := range snap.ForeverV6 {
				allBans = append(allBans, BanItem{Target: f, Scope: "forever", Builtin: false})
			}
			customSet := make(map[string]struct{}, len(resp.Whitelist.Custom))
			for _, cw := range resp.Whitelist.Custom {
				if norm, _, vErr := ValidateWhitelistTarget(cw); vErr == nil {
					customSet[norm] = struct{}{}
				}
			}
			for _, liveW := range slices.Concat(snap.WhitelistV4, snap.WhitelistV6) {
				if _, inCfg := customSet[liveW]; !IsBuiltinWhitelist(liveW) && !inCfg {
					resp.Whitelist.LiveExtra = append(resp.Whitelist.LiveExtra, liveW)
				}
			}
			resp.CompactRuleText = readLiveSecurityText(snap)
		}
	}
	resp.Bans = filterAndPaginateBans(allBans, q)
	return resp
}
func filterAndPaginateBans(all []BanItem, q OverviewQuery) PaginatedBans {
	scope, search := strings.ToLower(strings.TrimSpace(q.Scope)), strings.ToLower(strings.TrimSpace(q.Search))
	filtered := make([]BanItem, 0, len(all))
	for _, it := range all {
		if (scope == "" || scope == "all" || it.Scope == scope) && (search == "" || strings.Contains(strings.ToLower(it.Target), search)) {
			filtered = append(filtered, it)
		}
	}
	slices.SortFunc(filtered, func(a, b BanItem) int {
		switch strings.ToLower(strings.TrimSpace(q.SortBy)) {
		case "target":
			return cmp.Compare(a.Target, b.Target)
		case "scope":
			return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(b.ExpiresSec, a.ExpiresSec))
		default:
			if aDyn, bDyn := a.Scope != "forever", b.Scope != "forever"; aDyn != bDyn {
				return ternaryInt(aDyn, -1, 1)
			}
			return cmp.Or(cmp.Compare(b.ExpiresSec, a.ExpiresSec), cmp.Compare(a.Target, b.Target))
		}
	})
	pageSize := 25
	if q.PageSize >= 0 {
		pageSize = max(1, min(100, cmp.Or(q.PageSize, 25)))
	}
	total, page := len(filtered), max(1, q.Page)
	if total == 0 {
		return PaginatedBans{Items: []BanItem{}, Total: 0, Page: 1, PageSize: pageSize}
	}
	page = min(page, (total+pageSize-1)/pageSize)
	start := (page - 1) * pageSize
	return PaginatedBans{Items: filtered[start:min(total, start+pageSize)], Total: total, Page: page, PageSize: pageSize}
}
func ternaryInt(cond bool, a, b int) int {
	if cond {
		return a
	}
	return b
}
func CollapseLargeSetsInNFTText(raw string, snap *KernelSnapshot) string {
	v4Count, v6Count := 0, 0
	if snap != nil {
		v4Count, v6Count = len(snap.DynamicV4), len(snap.DynamicV6)
	}
	return setCollapseBlockRe.ReplaceAllStringFunc(raw, func(block string) string {
		count := ternaryInt(strings.Contains(block, "set blocklist_ip6"), v6Count, v4Count)
		if count <= 12 {
			return block
		}
		if idx := strings.Index(block, "elements = {"); idx >= 0 {
			return fmt.Sprintf("%s /* 共 %d 条动态封禁 IP，请在「封禁名单」标签分页检索与解封 */ }", block[:idx+len("elements = {")], count)
		}
		return block
	})
}
func ReadRecentNFTLogs(limit int) []NFTLogEvent {
	limit = cmp.Or(max(0, limit), 50)
	if runtime.GOOS != "linux" {
		return []NFTLogEvent{}
	}
	for _, probe := range []struct {
		bin  string
		args [][]string
	}{{"logread", [][]string{nil}}, {"dmesg", [][]string{{"-T"}, nil}}, {"journalctl", [][]string{{"-k", "-n", "300", "--no-pager"}}}} {
		if bin, err := exec.LookPath(probe.bin); err == nil {
			for _, args := range probe.args {
				if out, err := runCmdWithTimeout(defaultNFTReadTimeout, bin, args...); err == nil && len(out) > 0 {
					return ParseNFTLogLines(string(out), limit)
				}
			}
		}
	}
	return []NFTLogEvent{}
}
func ParseNFTLogLines(raw string, limit int) []NFTLogEvent {
	limit = cmp.Or(max(0, limit), 50)
	var events []NFTLogEvent
	for line := range strings.SplitSeq(raw, "\n") {
		_, after, ok := strings.Cut(line, "[NFT]")
		if !ok {
			continue
		}
		ev := NFTLogEvent{Category: "拦截", Prefix: "[NFT]"}
		if m := nftPrefixTimeRe.FindString(strings.TrimSpace(line)); m != "" {
			ev.Time = strings.Trim(m, "[] ")
		}
		rest := after
		if prefixPart, body, hasColon := strings.Cut(after, ":"); hasColon {
			ev.Prefix, rest = strings.TrimSpace("[NFT]"+prefixPart+":"), body
		}
		for _, c := range nftLogCategories {
			if strings.Contains(ev.Prefix, c.substr) {
				ev.Category = c.label
				break
			}
		}
		for _, tok := range strings.Fields(rest) {
			if k, v, ok := strings.Cut(tok, "="); ok {
				for _, m := range []struct {
					key string
					dst *string
				}{{"IN", &ev.Iface}, {"SRC", &ev.SrcIP}, {"PROTO", &ev.Proto}} {
					if k == m.key {
						*m.dst = v
					}
				}
				if k == "DPT" {
					if p, err := strconv.Atoi(v); err == nil {
						ev.DstPort = p
					}
				}
			}
		}
		if ev.SrcIP != "" {
			events = append(events, ev)
		}
	}
	if len(events) == 0 {
		return []NFTLogEvent{}
	}
	slices.Reverse(events)
	return events[:min(len(events), limit)]
}

type nftSecurityTemplateData struct {
	TemplateHash                            string
	ForeverV4, ForeverV6                    []string
	WhitelistV4, WhitelistV6                []string
	ProtectedPorts, SSHPorts                []int
	BanTimeoutDays, PingLimitPerSec         int
	SSHRatePerHour, SSHRateBurst            int
	EnableHoneypot, EnableSSHRateLimit      bool
	MinimalBoot                             bool
}

var (
	nftTemplateFuncs = template.FuncMap{
		"joinStr":     strings.Join,
		"joinForever": func(items []string) string { return strings.Join(items, ",\n          ") },
		"joinPorts": func(ports []int) string {
			strs := make([]string, len(ports))
			for i, p := range ports {
				strs[i] = strconv.Itoa(p)
			}
			return strings.Join(strs, ",\n            ")
		},
		"joinPortsInline": func(ports []int) string {
			strs := make([]string, len(ports))
			for i, p := range ports {
				strs[i] = strconv.Itoa(p)
			}
			return strings.Join(strs, ", ")
		},
	}
	securityNFTTemplate = template.Must(template.New("security_nft").Funcs(nftTemplateFuncs).Parse(`{{if not .MinimalBoot}}#!/usr/sbin/nft -f
{{end}}add table inet security
flush table inet security
# singctl-fw-template-version: 2
# singctl-fw-template-hash: {{.TemplateHash}}
table inet security {

    set blocklist_ip4_forever {
        type ipv4_addr
        flags interval
        auto-merge
        size 65535{{if .ForeverV4}}
        elements = {
          {{joinForever .ForeverV4}}
        }{{end}}
    }

    set blocklist_ip6_forever {
        type ipv6_addr
        flags interval
        auto-merge
        size 65535{{if .ForeverV6}}
        elements = {
          {{joinForever .ForeverV6}}
        }{{end}}
    }

    set blocklist_ip4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout {{.BanTimeoutDays}}d
    }

    set blocklist_ip6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout {{.BanTimeoutDays}}d
    }

    set whitelist_ip {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { {{joinStr .WhitelistV4 ", "}} }
    }

    set whitelist_ip6 {
        type ipv6_addr
        flags interval
        auto-merge{{if .WhitelistV6}}
        elements = { {{joinStr .WhitelistV6 ", "}} }{{end}}
    }
{{if and .EnableSSHRateLimit .SSHPorts}}
    set ssh_ports {
        type inet_service
        elements = { {{joinPortsInline .SSHPorts}} }
    }

    set ssh_rate_v4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout 2h
    }

    set ssh_rate_v6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout 2h
    }
{{end}}{{if .EnableHoneypot}}
    set protected_ports {
        type inet_service
        flags interval
        elements = {
            {{joinPorts .ProtectedPorts}}
        }
    }
{{end}}
    chain input {
        type filter hook input priority 0; policy accept;

        ct state established,related counter accept
        iifname "lo" counter accept
        iifname "tailscale0" counter accept
        iifname "wg*" counter accept
        iifname "tun*" counter accept{{if not .MinimalBoot}}
        iifname "docker0" counter accept

        ip protocol icmp icmp type echo-request limit rate {{.PingLimitPerSec}}/second counter accept
        ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate {{.PingLimitPerSec}}/second counter accept{{end}}

        ip saddr @whitelist_ip counter accept
        ip6 saddr @whitelist_ip6 counter accept

        ip saddr @blocklist_ip4_forever log prefix "[NFT] Ban Forever IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6_forever log prefix "[NFT] Ban Forever IPv6: " counter drop
        ip saddr @blocklist_ip4 log prefix "[NFT] Blocked IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6 log prefix "[NFT] Blocked IPv6 (listed): " counter drop{{if and .EnableSSHRateLimit .SSHPorts}}

        meta nfproto ipv4 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_rate_v4 { ip saddr limit rate over {{.SSHRatePerHour}}/hour burst {{.SSHRateBurst}} packets } log prefix "[NFT] SSH RateLimit IPv4: " add @blocklist_ip4 { ip saddr } counter drop
        meta nfproto ipv6 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_rate_v6 { ip6 saddr limit rate over {{.SSHRatePerHour}}/hour burst {{.SSHRateBurst}} packets } log prefix "[NFT] SSH RateLimit IPv6: " add @blocklist_ip6 { ip6 saddr } counter drop{{end}}{{if .EnableHoneypot}}

        meta nfproto ipv4 meta l4proto tcp tcp dport @protected_ports log prefix "[NFT] Blocked IPv4 TCP: " add @blocklist_ip4 { ip saddr limit rate 5/minute } counter drop
        meta nfproto ipv4 meta l4proto udp udp dport @protected_ports log prefix "[NFT] Blocked IPv4 UDP: " add @blocklist_ip4 { ip saddr limit rate 5/minute } counter drop
        meta nfproto ipv6 meta l4proto tcp tcp dport @protected_ports log prefix "[NFT] Blocked IPv6 TCP: " add @blocklist_ip6 { ip6 saddr limit rate 5/minute } counter drop
        meta nfproto ipv6 meta l4proto udp udp dport @protected_ports log prefix "[NFT] Blocked IPv6 UDP: " add @blocklist_ip6 { ip6 saddr limit rate 5/minute } counter drop{{end}}
    }

}
`))
	firewallSystemdUnitTemplate = template.Must(template.New("firewall_systemd_unit").Parse(`[Unit]
Description=Singctl Security NFTables Rules
After=network.target systemd-modules-load.service nftables.service firewalld.service ufw.service

[Service]
Type=oneshot
ExecStartPre=-/bin/sh -c 'modprobe nf_tables 2>/dev/null || /sbin/modprobe nf_tables 2>/dev/null || true'
ExecStart=/bin/sh -c 'i=0; while [ "$i" -lt 5 ]; do /usr/sbin/nft -f "{{.ScriptPath}}" && exit 0; modprobe nf_tables 2>/dev/null || /sbin/modprobe nf_tables 2>/dev/null || true; sleep 1; i=$((i + 1)); done; exec /usr/sbin/nft -f "{{.ScriptPath}}"'
ExecStop=-/usr/sbin/nft delete table inet security
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
`))
	firewallIPTablesSystemdUnitTemplate = template.Must(template.New("firewall_iptables_systemd_unit").Parse(`[Unit]
Description=Singctl Security IPTables+IPSet Rules
After=network.target

[Service]
Type=oneshot
ExecStart={{.ScriptPath}}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
`))
	firewallOpenWrtInitTemplate = template.Must(template.New("firewall_openwrt_init").Parse(`#!/bin/sh /etc/rc.common

START=99
STOP=10

start() {
	echo "Loading singctl security firewall rules..."
	modprobe nf_tables 2>/dev/null || true
	/usr/sbin/nft -f {{.ScriptPath}}
}

stop() {
	echo "Removing singctl security firewall rules..."
	/usr/sbin/nft delete table inet security 2>/dev/null || true
}
`))
)

func renderTemplateString(tmpl *template.Template, data any) string {
	var buf bytes.Buffer
	if tmpl.Execute(&buf, data) != nil {
		return ""
	}
	return buf.String()
}
func BuildMinimalBlocklistNFT() string {
	return renderTemplateString(securityNFTTemplate, nftSecurityTemplateData{WhitelistV4: defaultWhitelistV4, BanTimeoutDays: 7, PingLimitPerSec: 10, MinimalBoot: true})
}
func BuildFirewallSystemdUnit(scriptPath string) string {
	return renderTemplateString(firewallSystemdUnitTemplate, struct{ ScriptPath string }{scriptPath})
}
func BuildIPTablesFirewallSystemdUnit(scriptPath string) string {
	return renderTemplateString(firewallIPTablesSystemdUnitTemplate, struct{ ScriptPath string }{scriptPath})
}
