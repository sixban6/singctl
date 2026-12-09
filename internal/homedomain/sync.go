// 文件职责：负责设备重写差量同步、OpenWrt dnsmasq 精准豁免对账、sing-box 配置热补丁及四项连通性自检。
package homedomain

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/tailscale"
	"slices"
	"strconv"
	"strings"
	"time"
)

func normalizeRewriteDomain(raw string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
}
func rewriteKey(r config.DNSRewriteRule) string {
	return normalizeRewriteDomain(r.Domain) + "|" + strings.TrimSpace(r.Answer)
}
func toKeySet(rules []config.DNSRewriteRule) map[string]struct{} {
	s := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		s[rewriteKey(r)] = struct{}{}
	}
	return s
}
func toDomainSet(rules []config.DNSRewriteRule) map[string]struct{} {
	s := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if d := normalizeRewriteDomain(r.Domain); d != "" {
			s[d] = struct{}{}
		}
	}
	return s
}
func MergeManagedRewrites(homeRewrites, lanHTTPSRewrites []config.DNSRewriteRule) []config.DNSRewriteRule {
	if len(homeRewrites) == 0 && len(lanHTTPSRewrites) == 0 {
		return nil
	}
	byDomain := make(map[string]config.DNSRewriteRule, len(homeRewrites)+len(lanHTTPSRewrites))
	for _, r := range homeRewrites {
		dom, ans := normalizeRewriteDomain(r.Domain), strings.TrimSpace(r.Answer)
		if dom != "" && ans != "" {
			byDomain[dom] = config.DNSRewriteRule{Domain: dom, Answer: ans}
		}
	}
	for _, r := range lanHTTPSRewrites {
		dom, ans := normalizeRewriteDomain(r.Domain), strings.TrimSpace(r.Answer)
		if dom != "" && ans != "" {
			byDomain[dom] = config.DNSRewriteRule{Domain: dom, Answer: ans}
		}
	}
	out := make([]config.DNSRewriteRule, 0, len(byDomain))
	for _, r := range byDomain {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b config.DNSRewriteRule) int {
		if c := cmp.Compare(a.Domain, b.Domain); c != 0 {
			return c
		}
		return cmp.Compare(a.Answer, b.Answer)
	})
	return out
}
func BuildCombinedManagedRewrites(cfg *config.Config, webuiUpstream, targetIP string) []config.DNSRewriteRule {
	if cfg == nil {
		return nil
	}
	return MergeManagedRewrites(cfg.HomeDomain.BuildManagedRewrites(), lanhttps.BuildManagedDNSRewrites(cfg, webuiUpstream, targetIP))
}
func hasManagedDomainForSuffix(rules []config.DNSRewriteRule, suffix string) bool {
	norm := strings.ToLower(strings.Trim(strings.TrimSpace(suffix), "."))
	if norm == "" {
		return false
	}
	for _, r := range rules {
		dom := normalizeRewriteDomain(r.Domain)
		if dom == norm || strings.HasSuffix(dom, "."+norm) {
			return true
		}
	}
	return false
}
func ComputeRewriteDiff(existing, prevManaged, nextManaged []config.DNSRewriteRule) (merged, toAdd, toDelete []config.DNSRewriteRule) {
	prevSet, nextSet, nextDomains := toKeySet(prevManaged), toKeySet(nextManaged), toDomainSet(nextManaged)
	manualKept, existingKeys := make([]config.DNSRewriteRule, 0, len(existing)), make(map[string]struct{}, len(existing))
	for _, r := range existing {
		k := rewriteKey(r)
		existingKeys[k] = struct{}{}
		if _, was := prevSet[k]; was {
			if _, still := nextSet[k]; !still {
				toDelete = append(toDelete, r)
			}
			continue
		}
		if _, now := nextSet[k]; now {
			continue
		}
		if _, domManaged := nextDomains[normalizeRewriteDomain(r.Domain)]; domManaged {
			toDelete = append(toDelete, r)
			continue
		}
		manualKept = append(manualKept, r)
	}
	for _, r := range nextManaged {
		if _, exists := existingKeys[rewriteKey(r)]; !exists {
			toAdd = append(toAdd, r)
		}
	}
	return append(append(make([]config.DNSRewriteRule, 0, len(manualKept)+len(nextManaged)), manualKept...), nextManaged...), toAdd, toDelete
}

type SyncAllDeps struct {
	Engine             localdns.Engine
	SingBoxConfigPath  string
	SkipSingBoxPatch   bool
	DnsmasqDeps        DnsmasqDeps
	ApplySingBoxConfig func(ctx context.Context, sbPath, updatedJSON string) error
	ReloadSingBox      func(ctx context.Context) error
	LANIP              string
	WebUIUpstream      string
	PrevExtraDomains   []string
}
type SyncResult struct {
	AddedRewrites   int
	DeletedRewrites int
	SingBoxPatched  bool
	DnsmasqChanged  bool
	Warnings        []string
}

func SyncAllReconcile(ctx context.Context, cfg *config.Config, prevManaged []config.DNSRewriteRule, prevSuffix string, deps SyncAllDeps) SyncResult {
	var res SyncResult
	if cfg == nil {
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lanIP := strings.TrimSpace(deps.LANIP)
	if lanIP == "" && cfg.LANHTTPS.Enabled {
		lanIP = strings.TrimSpace(netx.GetPrimaryLANIPv4())
	}
	nextManaged := BuildCombinedManagedRewrites(cfg, deps.WebUIUpstream, lanIP)
	merged, toAdd, toDelete := ComputeRewriteDiff(cfg.DNS.Rewrites, prevManaged, nextManaged)
	cfg.DNS.Rewrites, res.AddedRewrites, res.DeletedRewrites = merged, len(toAdd), len(toDelete)
	if deps.Engine != nil && deps.Engine.IsInstalled() {
		for _, r := range toDelete {
			if err := deps.Engine.DeleteRewrite(ctx, r.Domain, r.Answer); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("清理旧重写 %s 失败: %v", r.Domain, err))
			}
		}
		for _, r := range toAdd {
			if err := deps.Engine.AddRewrite(ctx, r.Domain, r.Answer); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("同步重写 %s -> %s 失败: %v", r.Domain, r.Answer, err))
			}
		}
	}
	suffix := cfg.HomeDomain.EffectiveSuffix()
	hasActiveHomeSuffix := hasManagedDomainForSuffix(nextManaged, suffix)
	activeSuffix := ""
	if hasActiveHomeSuffix {
		activeSuffix = suffix
	}
	if !deps.SkipSingBoxPatch {
		sbPath := cmp.Or(strings.TrimSpace(deps.SingBoxConfigPath), constant.SingBoxConfigFile)
		if raw, err := os.ReadFile(sbPath); sbPath != "" && err == nil && len(raw) > 0 {
			if patched, changed, pErr := singbox.PatchHomeDomainDNSJSON(string(raw), activeSuffix, prevSuffix); pErr != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("修补 sing-box 本地域名规则失败: %v", pErr))
			} else if changed {
				if deps.ApplySingBoxConfig != nil {
					if err := deps.ApplySingBoxConfig(ctx, sbPath, patched); err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("安全校验并应用 sing-box 配置失败: %v", err))
					} else {
						res.SingBoxPatched = true
					}
				} else if err := fsx.WriteAtomic(sbPath, []byte(patched), 0600); err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("写入 sing-box 配置失败: %v", err))
				} else {
					res.SingBoxPatched = true
					if deps.ReloadSingBox != nil {
						if err := deps.ReloadSingBox(ctx); err != nil {
							res.Warnings = append(res.Warnings, fmt.Sprintf("热重载 sing-box 失败: %v", err))
						}
					}
				}
			}
		}
	}
	extraDomains := lanhttps.ManagedExtraDNSDomains(cfg)
	dmChanged, dmErr := ReconcileOpenWrtDnsmasq(ctx, DnsmasqDesired{
		Enabled: hasActiveHomeSuffix, Suffix: suffix, PrevSuffix: prevSuffix,
		ExtraDomains: extraDomains, PrevExtraDomains: deps.PrevExtraDomains,
		LocalDNSPort:     cfg.DNS.GetDNSPort(),
		ExcludeTailscale: (hasActiveHomeSuffix || len(extraDomains) > 0) && cfg.HomeDomain.IsTailscaleDNSEnabled(),
	}, deps.DnsmasqDeps)
	res.DnsmasqChanged = dmChanged
	if dmErr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("同步 OpenWrt dnsmasq 配置失败: %v", dmErr))
	}
	return res
}

type DnsmasqDesired struct {
	Enabled, ExcludeTailscale      bool
	Suffix, PrevSuffix             string
	ExtraDomains, PrevExtraDomains []string
	LocalDNSPort                   int
}
type DnsmasqDeps struct {
	IsOpenWrt     func() bool
	RunUCI        func(ctx context.Context, args ...string) (string, error)
	ReloadDnsmasq func(ctx context.Context) error
}

func (d DnsmasqDeps) isOpenWrt() bool {
	if d.IsOpenWrt != nil {
		return d.IsOpenWrt()
	}
	if runtime.GOOS != "linux" || !sysinfo.IsOpenWrt() {
		return false
	}
	_, err := exec.LookPath("uci")
	return err == nil
}
func (d DnsmasqDeps) runUCI(ctx context.Context, args ...string) (string, error) {
	if d.RunUCI != nil {
		return d.RunUCI(ctx, args...)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "uci", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
func (d DnsmasqDeps) reloadDnsmasq(ctx context.Context) error {
	if d.ReloadDnsmasq != nil {
		return d.ReloadDnsmasq(ctx)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if mgr := servicemgr.Detect(nil); mgr.Kind() == servicemgr.InitProcd {
		return mgr.Reload(ctx, "dnsmasq")
	}
	return nil
}
func parseUCIListValues(raw string) []string {
	var out []string
	for field := range strings.FieldsSeq(raw) {
		if val := strings.Trim(strings.TrimSpace(field), "'\""); val != "" {
			out = append(out, val)
		}
	}
	return out
}
func ReconcileOpenWrtDnsmasq(ctx context.Context, desired DnsmasqDesired, deps DnsmasqDeps) (bool, error) {
	if !deps.isOpenWrt() {
		return false, nil
	}
	suffix, err := config.NormalizeHomeDomainSuffix(desired.Suffix)
	if err != nil {
		return false, err
	}
	dnsPort := desired.LocalDNSPort
	if dnsPort <= 0 || dnsPort > 65535 {
		dnsPort = 5353
	}
	getList := func(key string) []string {
		raw, _ := deps.runUCI(ctx, "-q", "get", key)
		return parseUCIListValues(raw)
	}
	rebindList, serverList, notIfaceList := getList("dhcp.@dnsmasq[0].rebind_domain"), getList("dhcp.@dnsmasq[0].server"), getList("dhcp.@dnsmasq[0].notinterface")
	changed := false
	delList := func(key, val string) {
		if _, err := deps.runUCI(ctx, "del_list", key+"="+val); err == nil {
			changed = true
		}
	}
	addList := func(key, val, label string) error {
		if _, err := deps.runUCI(ctx, "add_list", key+"="+val); err != nil {
			return fmt.Errorf("uci add_list %s: %w", label, err)
		}
		changed = true
		return nil
	}
	if prev := strings.ToLower(strings.Trim(strings.TrimSpace(desired.PrevSuffix), ".")); prev != "" && prev != suffix {
		if slices.Contains(rebindList, prev) {
			delList("dhcp.@dnsmasq[0].rebind_domain", prev)
		}
		for _, srv := range serverList {
			if strings.HasPrefix(srv, "/"+prev+"/127.0.0.1#") {
				delList("dhcp.@dnsmasq[0].server", srv)
			}
		}
	}
	reconcileDomain := func(dom string, active bool) error {
		dWantServer, dPrefix := "/"+dom+"/127.0.0.1#"+strconv.Itoa(dnsPort), "/"+dom+"/127.0.0.1#"
		if active {
			if !slices.Contains(rebindList, dom) {
				if err := addList("dhcp.@dnsmasq[0].rebind_domain", dom, "rebind_domain"); err != nil {
					return err
				}
				rebindList = append(rebindList, dom)
			}
			hasWant := false
			for _, srv := range serverList {
				if srv == dWantServer {
					hasWant = true
				} else if strings.HasPrefix(srv, dPrefix) {
					delList("dhcp.@dnsmasq[0].server", srv)
				}
			}
			if !hasWant {
				if err := addList("dhcp.@dnsmasq[0].server", dWantServer, "server"); err != nil {
					return err
				}
				serverList = append(serverList, dWantServer)
			}
			return nil
		}
		if slices.Contains(rebindList, dom) {
			delList("dhcp.@dnsmasq[0].rebind_domain", dom)
			rebindList = slices.DeleteFunc(rebindList, func(x string) bool { return x == dom })
		}
		for _, srv := range serverList {
			if strings.HasPrefix(srv, dPrefix) {
				delList("dhcp.@dnsmasq[0].server", srv)
			}
		}
		return nil
	}
	if err := reconcileDomain(suffix, desired.Enabled); err != nil {
		return false, err
	}
	wantExtraSet := make(map[string]struct{}, len(desired.ExtraDomains))
	for _, rawDom := range desired.ExtraDomains {
		if d, err := lanhttps.ValidateRouteHost(strings.TrimPrefix(strings.TrimSpace(rawDom), "*.")); err == nil && d != "" && d != suffix {
			wantExtraSet[d] = struct{}{}
			if err := reconcileDomain(d, true); err != nil {
				return false, err
			}
		}
	}
	for _, rawPrev := range desired.PrevExtraDomains {
		if d, err := lanhttps.ValidateRouteHost(strings.TrimPrefix(strings.TrimSpace(rawPrev), "*.")); err == nil && d != "" && d != suffix {
			if _, stillWanted := wantExtraSet[d]; !stillWanted {
				_ = reconcileDomain(d, false)
			}
		}
	}
	wantExcludeTS, hasExcludeTS := (desired.Enabled || len(wantExtraSet) > 0) && desired.ExcludeTailscale, slices.Contains(notIfaceList, "tailscale0")
	if wantExcludeTS && !hasExcludeTS {
		if err := addList("dhcp.@dnsmasq[0].notinterface", "tailscale0", "notinterface=tailscale0"); err != nil {
			return false, err
		}
	} else if !wantExcludeTS && hasExcludeTS {
		delList("dhcp.@dnsmasq[0].notinterface", "tailscale0")
	}
	if !changed {
		return false, nil
	}
	if _, err := deps.runUCI(ctx, "commit", "dhcp"); err != nil {
		return false, fmt.Errorf("uci commit dhcp: %w", err)
	}
	if err := deps.reloadDnsmasq(ctx); err != nil {
		return true, fmt.Errorf("reload dnsmasq: %w", err)
	}
	return true, nil
}

type VerifyCheck struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	RTTMs   int64  `json:"rttMs,omitempty"`
	FixHint string `json:"fixHint,omitempty"`
}
type VerifyReport struct {
	SampleDomain string        `json:"sampleDomain,omitempty"`
	ExpectedIP   string        `json:"expectedIp,omitempty"`
	OverallOK    bool          `json:"overallOk"`
	Checks       []VerifyCheck `json:"checks"`
}
type VerifyDeps struct {
	LocalDNSAddr, LanDNSAddr, TailscaleDNSAddr string
	LANIP, TailscaleIP                         string
	AdvertisedSubnets                          []string
	TailscalePeers                             []DiscoveredTailscalePeer
	ProbeFunc                                  func(ctx context.Context, addr, domain string, timeout time.Duration) ([]string, time.Duration, error)
}

func Verify(ctx context.Context, cfg *config.Config, deps VerifyDeps) VerifyReport {
	var rep VerifyReport
	if cfg == nil {
		return rep
	}
	suffix := cfg.HomeDomain.EffectiveSuffix()
	lanIP := strings.TrimSpace(deps.LANIP)
	if len(cfg.HomeDomain.Devices) == 0 {
		lanRules := lanhttps.BuildManagedDNSRewrites(cfg, "", lanIP)
		if len(lanRules) == 0 {
			rep.Checks = []VerifyCheck{{ID: "devices", Title: "命名设备检查", Status: "warn", Detail: "当前尚未添加任何本地域名设备，请先为至少一台设备（如本机路由）设置短域名"}}
			return rep
		}
		rep.SampleDomain, rep.ExpectedIP = lanRules[0].Domain, lanRules[0].Answer
	} else {
		sampleDev := cfg.HomeDomain.Devices[0]
		rep.SampleDomain = strings.ToLower(strings.TrimSpace(sampleDev.Alias)) + "." + suffix
		rep.ExpectedIP = strings.TrimSpace(sampleDev.IP)
		for _, r := range lanhttps.BuildManagedDNSRewrites(cfg, "", lanIP) {
			if strings.EqualFold(r.Domain, rep.SampleDomain) {
				rep.ExpectedIP = r.Answer
				break
			}
		}
	}
	sampleFQDN := rep.SampleDomain
	probe := deps.ProbeFunc
	if probe == nil {
		probe = ProbeDNSRecord
	}
	localAddr := cmp.Or(deps.LocalDNSAddr, net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.DNS.GetDNSPort())))
	runProbe := func(id, title, addr, failStatus, passDetail, failHint string, acceptIPs []string, formatFail func([]string, error) string) {
		ips, rtt, err := probe(ctx, addr, sampleFQDN, 2*time.Second)
		matched := err == nil && slices.ContainsFunc(acceptIPs, func(want string) bool { return want != "" && slices.Contains(ips, want) })
		if matched {
			rep.Checks = append(rep.Checks, VerifyCheck{ID: id, Title: title, Status: "pass", Detail: passDetail, RTTMs: rtt.Milliseconds()})
			return
		}
		rep.Checks = append(rep.Checks, VerifyCheck{ID: id, Title: title, Status: failStatus, Detail: formatFail(ips, err), FixHint: failHint})
	}
	runProbe("local_dns", "本地防劫持 DNS 解析", localAddr, "fail",
		fmt.Sprintf("%s 返回 %s -> %s", localAddr, sampleFQDN, rep.ExpectedIP),
		"请确认 AdGuard Home 或 SmartDNS 正在运行并重新保存一次本地域名设置",
		[]string{rep.ExpectedIP},
		func(ips []string, err error) string {
			if err != nil {
				return fmt.Sprintf("查询 %s 失败: %v", localAddr, err)
			}
			return fmt.Sprintf("%s 返回 %v，期望 %s", localAddr, ips, rep.ExpectedIP)
		})
	if lanAddr := strings.TrimSpace(deps.LanDNSAddr); lanAddr != "" {
		runProbe("lan_dnsmasq", "局域网网关 DNS (含 Rebind 放行)", lanAddr, "warn",
			fmt.Sprintf("%s 正常返回 %s", lanAddr, rep.ExpectedIP),
			"若 OpenWrt dnsmasq 拦截了私网回包，请保存设置触发 rebind_domain 自动同步",
			[]string{rep.ExpectedIP},
			func(ips []string, err error) string {
				return fmt.Sprintf("%s 查询未返回预期私网 IP (%v / %v)", lanAddr, ips, err)
			})
	}
	tsAddr := strings.TrimSpace(deps.TailscaleDNSAddr)
	tsAccept := []string{rep.ExpectedIP}
	if tsIP := strings.TrimSpace(deps.TailscaleIP); tsIP != "" && cfg.LANHTTPS.Enabled {
		tsAccept = append(tsAccept, tsIP)
	}
	switch {
	case !cfg.HomeDomain.IsTailscaleDNSEnabled():
		rep.Checks = append(rep.Checks, VerifyCheck{ID: "tailscale_split_dns", Title: "Tailscale Split-DNS 应答器", Status: "warn", Detail: "已在设置中关闭内置 Tailscale Split-DNS 应答器（仅限局域网内解析）"})
	case tsAddr == "":
		rep.Checks = append(rep.Checks, VerifyCheck{ID: "tailscale_split_dns", Title: "Tailscale Split-DNS 应答器", Status: "warn", Detail: "未检测到本机 Tailscale 虚拟 IP，请先在「Tailscale 组网」启动并登录节点", FixHint: "启动 Tailscale 后守护进程会自动在 <Tailscale_IP>:53 拉起专属应答器"})
	default:
		runProbe("tailscale_split_dns", "Tailscale Split-DNS 应答器", tsAddr, "fail",
			fmt.Sprintf("%s 毫秒级应答 %s（仅放行 Tailscale 隧道来源）", tsAddr, sampleFQDN),
			"请确认 singctl 守护进程正在运行，且 OpenWrt dnsmasq 已放开 tailscale0 接口端口 53",
			tsAccept,
			func(ips []string, err error) string {
				return fmt.Sprintf("%s 探测失败: %v（返回 %v）", tsAddr, err, ips)
			})
	}
	advPrefixes := ParseAdvertisedPrefixes(deps.AdvertisedSubnets)
	var lanOnly []string
	for _, d := range cfg.HomeDomain.Devices {
		if EvaluateReachability(d, advPrefixes, deps.TailscalePeers).Status == "lan_only" {
			lanOnly = append(lanOnly, d.Alias+"."+suffix)
		}
	}
	if len(lanOnly) == 0 {
		rep.Checks = append(rep.Checks, VerifyCheck{ID: "remote_reachability", Title: "外出跨网可达性检查", Status: "pass", Detail: fmt.Sprintf("全部 %d 台命名设备均已通过 Tailscale IP 或已广播子网覆盖，外出可直接访问", len(cfg.HomeDomain.Devices))})
	} else {
		rep.Checks = append(rep.Checks, VerifyCheck{ID: "remote_reachability", Title: "外出跨网可达性检查", Status: "warn", Detail: fmt.Sprintf("以下设备当前仅局域网可达: %s", strings.Join(lanOnly, ", ")), FixHint: "可在设备卡片上一键改用 Tailscale IP，或在 Tailscale 组网中补充对应网段广播"})
	}
	rep.OverallOK = !slices.ContainsFunc(rep.Checks, func(c VerifyCheck) bool {
		return c.Status == "fail"
	})
	return rep
}

type SelfRouterInfo struct {
	Hostname          string   `json:"hostname"`
	SuggestedAlias    string   `json:"suggestedAlias"`
	LANIP             string   `json:"lanIp,omitempty"`
	TailscaleIP       string   `json:"tailscaleIp,omitempty"`
	TailscaleOnline   bool     `json:"tailscaleOnline"`
	AdvertisedSubnets []string `json:"advertisedSubnets,omitempty"`
}
type DiscoveredLANDevice struct {
	IP             string `json:"ip"`
	MAC            string `json:"mac,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	SuggestedAlias string `json:"suggestedAlias,omitempty"`
	Online         bool   `json:"online"`
	Interface      string `json:"interface,omitempty"`
}
type DiscoveredTailscalePeer struct {
	Hostname       string   `json:"hostname"`
	DNSName        string   `json:"dnsName,omitempty"`
	SuggestedAlias string   `json:"suggestedAlias,omitempty"`
	TailscaleIP    string   `json:"tailscaleIp"`
	Online         bool     `json:"online"`
	OS             string   `json:"os,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
}
type DiscoverySnapshot struct {
	Self           SelfRouterInfo            `json:"self"`
	LANDevices     []DiscoveredLANDevice     `json:"lanDevices"`
	TailscalePeers []DiscoveredTailscalePeer `json:"tailscalePeers"`
}
type ReachabilityInfo struct {
	Status               string `json:"status"`
	Label                string `json:"label"`
	Hint                 string `json:"hint,omitempty"`
	SuggestedTailscaleIP string `json:"suggestedTailscaleIp,omitempty"`
}
type DiscoveryDeps struct {
	LeaseFiles      []string
	ARPFile         string
	HostnameFunc    func() (string, error)
	PrimaryLANIP    func() string
	TailscaleStatus func(ctx context.Context) ([]byte, error)
}

func firstIPv4(ips []string) string {
	var fallback string
	for _, raw := range ips {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			if u := addr.Unmap(); u.Is4() {
				return u.String()
			} else {
				fallback = cmp.Or(fallback, u.String())
			}
		}
	}
	return fallback
}
func cmpBoolDesc(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return -1
	}
	return 1
}
func DiscoverDevices(ctx context.Context, deps DiscoveryDeps) DiscoverySnapshot {
	ctx = cmp.Or(ctx, context.Background())
	var snap DiscoverySnapshot
	hostFn, lanFn, tsFn := deps.HostnameFunc, deps.PrimaryLANIP, deps.TailscaleStatus
	if hostFn == nil {
		hostFn = os.Hostname
	}
	if h, err := hostFn(); err == nil {
		snap.Self.Hostname = strings.TrimSpace(h)
	}
	if lanFn == nil {
		lanFn = netx.GetPrimaryLANIPv4
	}
	snap.Self.LANIP = strings.TrimSpace(lanFn())
	if tsFn == nil {
		tsFn = func(c context.Context) ([]byte, error) {
			bin, err := exec.LookPath("tailscale")
			if err != nil {
				return nil, err
			}
			qCtx, cancel := context.WithTimeout(c, 2500*time.Millisecond)
			defer cancel()
			return exec.CommandContext(qCtx, bin, "status", "--json").Output()
		}
	}
	if rawTS, err := tsFn(ctx); err == nil && len(rawTS) > 0 {
		parseTailscaleSnapshot(rawTS, &snap)
	}
	snap.Self.SuggestedAlias = cmp.Or(config.SanitizeSuggestedAlias(snap.Self.Hostname), "router")
	leaseFiles := deps.LeaseFiles
	if len(leaseFiles) == 0 {
		leaseFiles = []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/lib/dhcp/dhcpd.leases"}
	}
	byIP := make(map[string]*DiscoveredLANDevice)
	upsert := func(ipStr, mac, host, iface string, online bool) {
		cur, ok := byIP[ipStr]
		if !ok {
			cur = &DiscoveredLANDevice{IP: ipStr}
			byIP[ipStr] = cur
		}
		cur.MAC, cur.Hostname, cur.Interface = cmp.Or(cur.MAC, mac), cmp.Or(cur.Hostname, host), cmp.Or(cur.Interface, iface)
		cur.Online = cur.Online || online
	}
	for _, lf := range leaseFiles {
		raw, err := os.ReadFile(lf)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			addr, pErr := netip.ParseAddr(fields[2])
			if pErr != nil || !addr.Unmap().Is4() {
				continue
			}
			host := strings.TrimSpace(fields[3])
			if host == "*" {
				host = ""
			}
			upsert(addr.Unmap().String(), config.NormalizeMAC(fields[1]), host, "", false)
		}
	}
	if rawARP, err := os.ReadFile(cmp.Or(strings.TrimSpace(deps.ARPFile), "/proc/net/arp")); err == nil {
		for line := range strings.SplitSeq(string(rawARP), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			addr, pErr := netip.ParseAddr(fields[0])
			mac, iface := config.NormalizeMAC(fields[3]), strings.TrimSpace(fields[5])
			if pErr != nil || !addr.Unmap().Is4() || mac == "" || strings.HasPrefix(iface, "pppoe") || strings.HasPrefix(iface, "wan") || iface == "lo" {
				continue
			}
			upsert(addr.Unmap().String(), mac, "", iface, strings.ToLower(strings.TrimSpace(fields[2])) != "0x0")
		}
	}
	for _, dev := range byIP {
		if dev.IP != snap.Self.LANIP {
			dev.SuggestedAlias = config.SanitizeSuggestedAlias(dev.Hostname)
			snap.LANDevices = append(snap.LANDevices, *dev)
		}
	}
	slices.SortFunc(snap.LANDevices, func(a, b DiscoveredLANDevice) int {
		if c := cmpBoolDesc(a.Online, b.Online); c != 0 {
			return c
		}
		return cmp.Compare(a.IP, b.IP)
	})
	return snap
}
func parseTailscaleSnapshot(rawTS []byte, snap *DiscoverySnapshot) {
	var st struct {
		BackendState string `json:"BackendState"`
		Self         struct {
			HostName         string   `json:"HostName"`
			TailscaleIPs     []string `json:"TailscaleIPs"`
			AdvertisedRoutes []string `json:"AdvertisedRoutes"`
		} `json:"Self"`
		Peer map[string]struct {
			HostName      string   `json:"HostName"`
			DNSName       string   `json:"DNSName"`
			TailscaleIPs  []string `json:"TailscaleIPs"`
			Online        bool     `json:"Online"`
			OS            string   `json:"OS"`
			PrimaryRoutes []string `json:"PrimaryRoutes"`
		} `json:"Peer"`
	}
	if json.Unmarshal(rawTS, &st) != nil {
		return
	}
	if st.Self.HostName != "" && (snap.Self.Hostname == "" || strings.EqualFold(snap.Self.Hostname, "openwrt")) {
		snap.Self.Hostname = strings.TrimSpace(st.Self.HostName)
	}
	snap.Self.TailscaleIP = firstIPv4(st.Self.TailscaleIPs)
	snap.Self.TailscaleOnline = st.BackendState == "Running" && snap.Self.TailscaleIP != ""
	for _, r := range st.Self.AdvertisedRoutes {
		if r = strings.TrimSpace(r); r != "" && r != "0.0.0.0/0" && r != "::/0" {
			if pfx, err := netip.ParsePrefix(r); err == nil {
				snap.Self.AdvertisedSubnets = append(snap.Self.AdvertisedSubnets, pfx.Masked().String())
			}
		}
	}
	slices.Sort(snap.Self.AdvertisedSubnets)
	snap.Self.AdvertisedSubnets = slices.Compact(snap.Self.AdvertisedSubnets)
	for _, p := range st.Peer {
		tsIP := firstIPv4(p.TailscaleIPs)
		if tsIP == "" {
			continue
		}
		dnsName := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
		var subs []string
		for _, r := range p.PrimaryRoutes {
			if r = strings.TrimSpace(r); r != "" && r != "0.0.0.0/0" && r != "::/0" {
				subs = append(subs, r)
			}
		}
		name := cmp.Or(strings.TrimSpace(p.HostName), dnsName)
		snap.TailscalePeers = append(snap.TailscalePeers, DiscoveredTailscalePeer{
			Hostname: name, DNSName: dnsName, SuggestedAlias: config.SanitizeSuggestedAlias(name),
			TailscaleIP: tsIP, Online: p.Online, OS: strings.TrimSpace(p.OS), Subnets: subs,
		})
	}
	slices.SortFunc(snap.TailscalePeers, func(a, b DiscoveredTailscalePeer) int {
		if c := cmpBoolDesc(a.Online, b.Online); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname))
	})
}
func ParseAdvertisedPrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			out = append(out, p)
		}
	}
	return out
}
func EvaluateReachability(dev config.HomeDomainDevice, advertisedSubnets []netip.Prefix, tsPeers []DiscoveredTailscalePeer) ReachabilityInfo {
	addr, err := netip.ParseAddr(strings.TrimSpace(dev.IP))
	if err != nil {
		return ReachabilityInfo{Status: "lan_only", Label: "地址无效"}
	}
	addr = addr.Unmap()
	if tailscale.IsTailscaleAddr(addr.String()) {
		return ReachabilityInfo{Status: "tailscale", Label: "外网直达 (Tailscale)"}
	}
	for _, pfx := range advertisedSubnets {
		if pfx.Contains(addr) {
			return ReachabilityInfo{Status: "subnet", Label: "外网可达 (已广播子网)"}
		}
	}
	info := ReachabilityInfo{Status: "lan_only", Label: "仅内网可达", Hint: "该设备 IP 未包含在本机 Tailscale 广播子网中，外出连接时可能无法直达"}
	aliasLower := strings.ToLower(strings.TrimSpace(dev.Alias))
	for _, p := range tsPeers {
		if p.TailscaleIP != "" && aliasLower != "" && (strings.EqualFold(p.SuggestedAlias, aliasLower) || strings.EqualFold(p.Hostname, aliasLower)) {
			info.SuggestedTailscaleIP = p.TailscaleIP
			info.Hint = "检测到同名 Tailscale 节点，建议一键改用 Tailscale IP 以实现全网直达"
			break
		}
	}
	return info
}
func ReconcileDHCPAddresses(cfg *config.Config, lanDevices []DiscoveredLANDevice) (bool, []string) {
	if cfg == nil || !cfg.HomeDomain.IsEnabled() || !cfg.HomeDomain.IsFollowDHCPEnabled() || len(cfg.HomeDomain.Devices) == 0 || len(lanDevices) == 0 {
		return false, nil
	}
	ipByMAC := make(map[string]string, len(lanDevices))
	for _, d := range lanDevices {
		if mac, ip := config.NormalizeMAC(d.MAC), strings.TrimSpace(d.IP); mac != "" && ip != "" {
			if _, exists := ipByMAC[mac]; !exists || d.Online {
				ipByMAC[mac] = ip
			}
		}
	}
	changed := false
	var updates []string
	for i := range cfg.HomeDomain.Devices {
		dev := &cfg.HomeDomain.Devices[i]
		if tailscale.IsTailscaleAddr(dev.IP) {
			continue
		}
		if mac := config.NormalizeMAC(dev.MAC); mac != "" {
			if newIP := ipByMAC[mac]; newIP != "" && newIP != dev.IP {
				updates = append(updates, dev.Alias+": "+dev.IP+" -> "+newIP)
				dev.IP, changed = newIP, true
			}
		}
	}
	return changed, updates
}
