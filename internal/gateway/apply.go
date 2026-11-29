// 文件职责：负责旁路由模式（Side Router）内核转发、默认路由自愈、跨子网回程路由/dnsmasq、DNS 上游防环收敛与 fw4/fw3/firewalld 防火墙规则编排。
package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/platform/rtnl"
	"singctl/internal/platform/servicemgr"
)

const (
	defaultStateDir, defaultFW4IncludeRoot, DefaultFW3IncludePath = "/tmp/singctl-side-state", "/usr/share/nftables.d", "/etc/singctl/singctl-side.fw3.sh"
	fw3SideUCISection, FW4IncludeFileName, ruleCommentTag         = "singctl_side", "singctl-side.nft", "singctl-side"
	legacySideChainFwd, legacySideChainNat                        = "SINGCTL_SIDE_FWD", "SINGCTL_SIDE_NAT"
	proxyRouteTable, proxyLocalRouteTable, sideReturnRouteMetric  = "100", "101", "200"
	sideReturnRoutePriority                                       = uint32(200)
)

var (
	defaultThrowCIDRs       = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"}
	defaultReturnRouteCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
)

type Controller struct {
	StateDir, FW4IncludeRoot, FW3IncludePath, ResolvGuardPath, IPv6BackupPath string
	Prober                                                                    func() TopologyInfo
	IsOpenWrt, HasProprietaryMTKWifi                                          func() bool
	HasCommand                                                                func(string) bool
	Exec                                                                      func(name string, args ...string) ([]byte, error)
	RTNL                                                                      rtnl.Client
	ServiceMgr                                                                servicemgr.Manager
	IPv6IfaceProbe                                                            func(lanIface string) (wanHasGUA bool, lanGUA string, lanPrefixes []string)
	IPv6KernelProbe                                                           func() (enabled bool, forwarding bool)
}

func NewController() *Controller {
	return &Controller{StateDir: defaultStateDir, FW4IncludeRoot: defaultFW4IncludeRoot, Prober: ProbeTopology}
}
func (c *Controller) stateDir() string { return cmp.Or(strings.TrimSpace(c.StateDir), defaultStateDir) }
func (c *Controller) probeTopology() TopologyInfo {
	if c.Prober != nil {
		return c.Prober()
	}
	return ProbeTopology()
}
func (c *Controller) runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c.Exec != nil {
		return c.Exec(name, args...)
	}
	if (name == "iptables" || name == "ip6tables") && !slices.Contains(args, "-w") {
		_ = os.MkdirAll("/var/run", 0755)
		args = append([]string{"-w", "2"}, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
func (c *Controller) rtnlClient() rtnl.Client {
	if c.RTNL != nil {
		return c.RTNL
	}
	if c.Exec == nil && runtime.GOOS == "linux" {
		return rtnl.Default()
	}
	return nil
}
func (c *Controller) hasCommand(name string) bool {
	if c.HasCommand != nil {
		return c.HasCommand(name)
	}
	if c.Exec != nil {
		return true
	}
	_, err := exec.LookPath(name)
	return err == nil
}
func (c *Controller) serviceMgr() servicemgr.Manager {
	if c.ServiceMgr != nil {
		return c.ServiceMgr
	}
	if c.Exec == nil && runtime.GOOS == "linux" {
		return servicemgr.Detect(nil)
	}
	return servicemgr.NewNoop()
}
func readJSONFile[T any](path string) (T, bool) {
	var zero T
	raw, err := os.ReadFile(path)
	return zero, err == nil && len(raw) > 0 && json.Unmarshal(raw, &zero) == nil
}
func saveSnapIfMissing(path string, v any) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if b, mErr := json.Marshal(v); mErr == nil {
			_ = os.WriteFile(path, b, 0600)
		}
	}
}
func (c *Controller) Apply(ctx context.Context, cfg config.GatewayConfig) error {
	if !cfg.IsSideRouter() {
		if err := c.Teardown(ctx); err != nil {
			return err
		}
		if cfg.EffectiveIPv6Mode() != config.GatewayIPv6Off && (runtime.GOOS == "linux" || c.Exec != nil) {
			_, err := c.SyncIPv6Host(ctx, cfg)
			return err
		}
		return nil
	}
	if runtime.GOOS != "linux" && c.Exec == nil {
		return nil
	}
	plan, err := ResolveAndValidate(cfg, c.probeTopology())
	if err != nil {
		return err
	}
	if plan.LANIface == "" {
		return fmt.Errorf("未能识别旁路由局域网网卡，请在 singctl.yaml 的 gateway.lan_iface 中显式指定")
	}
	if err := os.MkdirAll(c.stateDir(), 0700); err != nil {
		return fmt.Errorf("创建旁路由状态目录失败: %w", err)
	}
	gwReplaced := false
	if rc := c.rtnlClient(); rc != nil {
		if gwAddr, pErr := netip.ParseAddr(plan.MainRouterIP); pErr == nil {
			gwReplaced = rc.ReplaceDefaultRoute(4, gwAddr, plan.LANIface) == nil || rc.ReplaceDefaultRoute(4, gwAddr, "") == nil
		}
	}
	if !gwReplaced {
		if _, rErr := c.runCmd(ctx, "ip", "-4", "route", "replace", "default", "via", plan.MainRouterIP, "dev", plan.LANIface); rErr != nil {
			if out, fbErr := c.runCmd(ctx, "ip", "-4", "route", "replace", "default", "via", plan.MainRouterIP); fbErr != nil {
				return fmt.Errorf("设置旁路由上级默认网关 %s 失败: %w (%s)", plan.MainRouterIP, fbErr, strings.TrimSpace(string(out)))
			}
		}
	}
	if err := c.applySysctls(ctx, plan.LANIface); err != nil {
		logger.Warn("旁路由部分 sysctl 参数设置受限(容器只读项已跳过): %v", err)
	}
	c.ensureSideRouterResolvUpstream(ctx, plan.LANIP)
	c.applySideRouterReturnRoutes(ctx, plan)
	c.applySideRouterDnsmasqCrossSubnet(ctx)
	hasNFT := c.hasCommand("nft")
	c.cleanupFirewallOnly(ctx, !hasNFT)
	if hasNFT {
		nftPath := filepath.Join(c.stateDir(), "singctl-side.nft")
		if err := writeTextFile0600(nftPath, BuildSideRouterNFT(plan)); err != nil {
			return fmt.Errorf("写入旁路由 nft 规则文件失败: %w", err)
		}
		for _, step := range []struct {
			label string
			args  []string
		}{{"旁路由 nftables 语法预检", []string{"-c", "-f", nftPath}}, {"加载旁路由 nftables 规则", []string{"-f", nftPath}}} {
			if err := cmdErr(step.label, func() ([]byte, error) { return c.runCmd(ctx, "nft", step.args...) }); err != nil {
				return err
			}
		}
		c.applyFW4PassThrough(ctx, plan.LANIface)
		if out, err := c.runCmd(ctx, "nft", "list", "table", "inet", "firewalld"); err == nil {
			text := string(out)
			if hasIn, hasFwd := strings.Contains(text, "chain filter_INPUT"), strings.Contains(text, "chain filter_FORWARD") && strings.TrimSpace(plan.LANIface) != ""; hasIn || hasFwd {
				c.insertNFTPassThroughRules(ctx, "firewalld", "filter_INPUT", "filter_FORWARD", plan.LANIface, hasIn, hasFwd)
			}
		}
	} else if c.hasCommand("iptables") {
		_ = c.applyLegacyIptablesSideRules(ctx, plan)
	}
	if c.hasCommand("iptables") {
		c.applyIptablesFilterPassThrough(ctx, plan.LANIface)
		if !hasNFT && (c.isOpenWrt() || strings.TrimSpace(c.FW3IncludePath) != "") {
			target := cmp.Or(strings.TrimSpace(c.FW3IncludePath), DefaultFW3IncludePath)
			if err := writeTextFile0600(target, BuildSideRouterFW3Script(plan)); err != nil {
				logger.Warn("写入 fw3 持久化脚本 %s 失败: %v", target, err)
			} else if c.hasCommand("uci") {
				sec := "firewall." + fw3SideUCISection
				_ = runUCISetAndCommit(ctx, c.runCmd, "firewall", sec+"=include", sec+".type=script", sec+".path="+target, sec+".reload=1")
			}
		}
	}
	c.ensureFamilyProxyTableThrowRoutes(ctx, 4, defaultThrowCIDRs, []string{plan.LANCIDR})
	logger.Success("已启用旁路由模式 (本机单臂口: %s %s -> 上级主路由: %s)", plan.LANIface, plan.LANIP, plan.MainRouterIP)
	return nil
}
func (c *Controller) Teardown(ctx context.Context) error {
	if runtime.GOOS != "linux" && c.Exec == nil {
		return nil
	}
	c.cleanupFirewallOnly(ctx, true)
	if snap, ok := readJSONFile[returnRouteSnapshot](filepath.Join(c.stateDir(), "return_routes.json")); ok && snap.GatewayIP != "" && snap.LANIface != "" {
		for _, cidr := range snap.CIDRs {
			c.deleteUnicastReturnRoute(ctx, cidr, snap.GatewayIP, snap.LANIface, snap.Metric)
		}
	}
	if snap, ok := readJSONFile[dnsmasqOrigSnapshot](filepath.Join(c.stateDir(), "dnsmasq.orig.json")); ok {
		if snap.HadOption && snap.OrigValue != "" {
			_, _ = c.runCmd(ctx, "uci", "set", "dhcp.@dnsmasq[0].localservice="+snap.OrigValue)
		} else {
			_, _ = c.runCmd(ctx, "uci", "delete", "dhcp.@dnsmasq[0].localservice")
		}
		_, _ = c.runCmd(ctx, "uci", "commit", "dhcp")
		c.restartDnsmasqIfManaged(ctx)
	}
	c.restoreSideRouterResolvUpstream(ctx)
	if origMap, ok := readJSONFile[map[string]string](filepath.Join(c.stateDir(), "sysctl.orig.json")); ok {
		for k, v := range origMap {
			_, _ = c.runCmd(ctx, "sysctl", "-w", k+"="+v)
		}
	}
	_ = os.RemoveAll(c.stateDir())
	return nil
}

type resolvOrigSnapshot struct {
	Path, Content string
	Existed       bool
}
type returnRouteSnapshot struct {
	GatewayIP, LANIface, Metric string
	CIDRs                       []string
}
type dnsmasqOrigSnapshot struct {
	HadOption bool   `json:"hadOption"`
	OrigValue string `json:"origValue"`
}

func isOpenWrtSystem() bool {
	return slices.ContainsFunc([]string{"/etc/openwrt_release", "/etc/openwrt_version"}, func(p string) bool { _, err := os.Stat(p); return err == nil })
}
func isRFC1918Private(addr netip.Addr) bool {
	b := addr.As4()
	return addr.Is4() && (b[0] == 10 || (b[0] == 172 && b[1]&0xF0 == 16) || (b[0] == 192 && b[1] == 168))
}
func (c *Controller) ensureSideRouterResolvUpstream(ctx context.Context, lanIP string) {
	targetPath := strings.TrimSpace(c.ResolvGuardPath)
	isDnsmasq := strings.HasSuffix(targetPath, "resolv.conf.auto")
	if targetPath == "" {
		if c.Exec != nil {
			return
		}
		if isOpenWrtSystem() {
			isDnsmasq, targetPath = true, cmp.Or(c.readUCIKey(ctx, "dhcp.@dnsmasq[0].resolvfile"), "/tmp/resolv.conf.d/resolv.conf.auto")
		} else {
			targetPath = "/etc/resolv.conf"
		}
	}
	raw, readErr := os.ReadFile(targetPath)
	existed, content := readErr == nil, string(raw)
	for line := range strings.SplitSeq(content, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if fields := strings.Fields(trimmed); len(fields) >= 2 && fields[0] == "nameserver" {
				if addr, err := netip.ParseAddr(fields[1]); err == nil && !addr.IsUnspecified() && (lanIP == "" || addr.String() != lanIP) &&
					!isRFC1918Private(addr) && !addr.IsLinkLocalUnicast() && (!isDnsmasq || !addr.IsLoopback()) {
					return
				}
			}
		}
	}
	saveSnapIfMissing(filepath.Join(c.stateDir(), "resolv.orig.json"), resolvOrigSnapshot{Path: targetPath, Existed: existed, Content: content})
	if os.MkdirAll(filepath.Dir(targetPath), 0755) != nil {
		return
	}
	if err := os.WriteFile(targetPath, []byte("# Managed by singctl side-router guard\nnameserver 223.5.5.5\nnameserver 119.29.29.29\n"), 0644); err != nil {
		logger.Warn("写入旁路由上游 DNS 引导文件 %s 失败: %v", targetPath, err)
		return
	}
	if isDnsmasq {
		_, _ = c.runCmd(ctx, "killall", "-HUP", "dnsmasq")
	}
}
func (c *Controller) restoreSideRouterResolvUpstream(ctx context.Context) {
	snapPath := filepath.Join(c.stateDir(), "resolv.orig.json")
	snap, ok := readJSONFile[resolvOrigSnapshot](snapPath)
	if !ok || snap.Path == "" {
		return
	}
	if snap.Existed {
		_ = os.WriteFile(snap.Path, []byte(snap.Content), 0644)
	} else {
		_ = os.Remove(snap.Path)
	}
	_ = os.Remove(snapPath)
	if strings.HasSuffix(snap.Path, "resolv.conf.auto") || isOpenWrtSystem() {
		_, _ = c.runCmd(ctx, "killall", "-HUP", "dnsmasq")
	}
}
func (c *Controller) applySysctls(ctx context.Context, lanIface string) error {
	origPath := filepath.Join(c.stateDir(), "sysctl.orig.json")
	_, hasBridge := os.Stat("/proc/sys/net/bridge/bridge-nf-call-iptables")
	desired := BuildSideRouterSysctls(lanIface, hasBridge == nil)
	if _, err := os.Stat(origPath); os.IsNotExist(err) {
		origMap := make(map[string]string, len(desired))
		for _, kv := range desired {
			if out, rErr := c.runCmd(ctx, "sysctl", "-n", kv.Key); rErr == nil {
				if val := strings.TrimSpace(string(out)); val != "" {
					origMap[kv.Key] = val
				}
			}
		}
		saveSnapIfMissing(origPath, origMap)
	}
	var firstErr error
	for _, kv := range desired {
		if _, err := c.runCmd(ctx, "sysctl", "-w", kv.Key+"="+kv.Value); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
func (c *Controller) replaceUnicastReturnRoute(ctx context.Context, cidr, gwIP, lanIface string) bool {
	if rc := c.rtnlClient(); rc != nil {
		if dstPfx, dErr := netip.ParsePrefix(cidr); dErr == nil {
			if gwAddr, gErr := netip.ParseAddr(gwIP); gErr == nil {
				spec := rtnl.UnicastRouteSpec{Dst: dstPfx.Masked(), Gateway: gwAddr.Unmap(), IfName: lanIface, Priority: sideReturnRoutePriority}
				if rc.ReplaceUnicastRoute(spec) == nil || rc.ReplaceUnicastRoute(rtnl.UnicastRouteSpec{Dst: spec.Dst, Gateway: spec.Gateway, Priority: spec.Priority}) == nil {
					return true
				}
			}
		}
	}
	if out, err := c.runCmd(ctx, "ip", "-4", "route", "replace", cidr, "via", gwIP, "dev", lanIface, "metric", sideReturnRouteMetric); err != nil {
		logger.Warn("添加旁路由跨子网回程路由 %s via %s dev %s 失败: %v (%s)", cidr, gwIP, lanIface, err, strings.TrimSpace(string(out)))
		return false
	}
	return true
}
func (c *Controller) deleteUnicastReturnRoute(ctx context.Context, cidr, gwIP, lanIface, metric string) {
	if rc := c.rtnlClient(); rc != nil {
		if dstPfx, dErr := netip.ParsePrefix(cidr); dErr == nil {
			if gwAddr, gErr := netip.ParseAddr(gwIP); gErr == nil {
				if rc.DeleteUnicastRoute(rtnl.UnicastRouteSpec{Dst: dstPfx.Masked(), Gateway: gwAddr.Unmap(), IfName: lanIface, Priority: sideReturnRoutePriority}) == nil {
					return
				}
			}
		}
	}
	_, _ = c.runCmd(ctx, "ip", "-4", "route", "del", cidr, "via", gwIP, "dev", lanIface, "metric", cmp.Or(metric, sideReturnRouteMetric))
}
func (c *Controller) applySideRouterReturnRoutes(ctx context.Context, plan ResolvedPlan) {
	if plan.MainRouterIP == "" || plan.LANIface == "" {
		return
	}
	snapPath := filepath.Join(c.stateDir(), "return_routes.json")
	if prev, ok := readJSONFile[returnRouteSnapshot](snapPath); ok && prev.GatewayIP != "" && prev.LANIface != "" &&
		(prev.GatewayIP != plan.MainRouterIP || prev.LANIface != plan.LANIface) {
		for _, cidr := range prev.CIDRs {
			c.deleteUnicastReturnRoute(ctx, cidr, prev.GatewayIP, prev.LANIface, prev.Metric)
		}
	}
	installed := make([]string, 0, len(defaultReturnRouteCIDRs))
	for _, cidr := range defaultReturnRouteCIDRs {
		if c.replaceUnicastReturnRoute(ctx, cidr, plan.MainRouterIP, plan.LANIface) {
			installed = append(installed, cidr)
		}
	}
	if len(installed) > 0 {
		_ = writeJSON0600(snapPath, returnRouteSnapshot{GatewayIP: plan.MainRouterIP, LANIface: plan.LANIface, Metric: sideReturnRouteMetric, CIDRs: installed})
	}
}
func (c *Controller) restartDnsmasqIfManaged(ctx context.Context) {
	if mgr := c.serviceMgr(); mgr != nil && mgr.Kind() != servicemgr.InitUnknown {
		if relErr := mgr.Restart(ctx, "dnsmasq"); relErr != nil {
			logger.Warn("重启 dnsmasq 服务失败: %v", relErr)
		}
	}
}
func (c *Controller) applySideRouterDnsmasqCrossSubnet(ctx context.Context) {
	if !c.isOpenWrt() {
		return
	}
	cur, hasOpt := uciGetTrimmed(ctx, c.runCmd, "dhcp.@dnsmasq[0].localservice")
	if cur == "0" {
		return
	}
	if !hasOpt && cur == "" {
		if _, secErr := c.runCmd(ctx, "uci", "-q", "get", "dhcp.@dnsmasq[0]"); secErr != nil {
			return
		}
	}
	saveSnapIfMissing(filepath.Join(c.stateDir(), "dnsmasq.orig.json"), dnsmasqOrigSnapshot{HadOption: hasOpt && cur != "", OrigValue: cur})
	if err := runUCISetAndCommit(ctx, c.runCmd, "dhcp", "dhcp.@dnsmasq[0].localservice=0"); err != nil {
		logger.Warn("配置 dnsmasq 跨子网响应 localservice=0 失败: %v", err)
		return
	}
	c.restartDnsmasqIfManaged(ctx)
}
func (c *Controller) applyIptablesFilterPassThrough(ctx context.Context, lanIface string) {
	rules := [][]string{
		{"-I", "INPUT", "1", "-m", "mark", "--mark", "0x1", "-m", "comment", "--comment", ruleCommentTag, "-j", "ACCEPT"},
		{"-I", "INPUT", "1", "-m", "mark", "--mark", "0x2", "-m", "comment", "--comment", ruleCommentTag, "-j", "ACCEPT"},
	}
	if strings.TrimSpace(lanIface) != "" {
		for _, spec := range [][2]string{{"INPUT", "-i"}, {"FORWARD", "-i"}, {"FORWARD", "-o"}} {
			rules = append(rules, []string{"-I", spec[0], "1", spec[1], lanIface, "-m", "comment", "--comment", ruleCommentTag, "-j", "ACCEPT"})
		}
	}
	for _, r := range rules {
		if _, err := c.runCmd(ctx, "iptables", append([]string{"-C", r[1]}, r[3:]...)...); err != nil {
			_, _ = c.runCmd(ctx, "iptables", r...)
		}
	}
}
func (c *Controller) insertNFTPassThroughRules(ctx context.Context, table, inChain, fwdChain, lanIface string, allowIn, allowFwd bool) {
	if allowIn {
		for _, mark := range []string{"0x1", "0x2"} {
			_, _ = c.runCmd(ctx, "nft", "insert", "rule", "inet", table, inChain, "meta", "mark", mark, "accept", "comment", ruleCommentTag)
		}
		if strings.TrimSpace(lanIface) != "" || table == "fw4" {
			_, _ = c.runCmd(ctx, "nft", "insert", "rule", "inet", table, inChain, "iifname", lanIface, "accept", "comment", ruleCommentTag)
		}
	}
	if allowFwd && (strings.TrimSpace(lanIface) != "" || table == "fw4") {
		for _, dir := range []string{"iifname", "oifname"} {
			_, _ = c.runCmd(ctx, "nft", "insert", "rule", "inet", table, fwdChain, dir, lanIface, "accept", "comment", ruleCommentTag)
		}
	}
}
func (c *Controller) applyFW4PassThrough(ctx context.Context, lanIface string) {
	fw4Root := cmp.Or(strings.TrimSpace(c.FW4IncludeRoot), defaultFW4IncludeRoot)
	if st, err := os.Stat(fw4Root); err == nil && st.IsDir() {
		for _, inc := range []struct{ chain, content string }{
			{"input", fmt.Sprintf("meta mark 0x1 accept comment %q\nmeta mark 0x2 accept comment %q\niifname %q accept comment %q\n", ruleCommentTag, ruleCommentTag, lanIface, ruleCommentTag)},
			{"forward", fmt.Sprintf("iifname %q accept comment %q\noifname %q accept comment %q\n", lanIface, ruleCommentTag, lanIface, ruleCommentTag)},
		} {
			dir := filepath.Join(fw4Root, "chain-pre", inc.chain)
			if mkErr := os.MkdirAll(dir, 0755); mkErr != nil {
				logger.Warn("创建 fw4 include 目录 %s 失败: %v", dir, mkErr)
			} else if wErr := os.WriteFile(filepath.Join(dir, FW4IncludeFileName), []byte(inc.content), 0600); wErr != nil {
				logger.Warn("写入 fw4 持久化规则 %s 失败: %v", filepath.Join(dir, FW4IncludeFileName), wErr)
			}
		}
	}
	if _, err := c.runCmd(ctx, "nft", "list", "table", "inet", "fw4"); err == nil {
		c.insertNFTPassThroughRules(ctx, "fw4", "input", "forward", lanIface, true, true)
	}
}
func (c *Controller) ensureFamilyProxyTableThrowRoutes(ctx context.Context, family int, defaultCIDRs, extraCIDRs []string) {
	if rc := c.rtnlClient(); rc != nil {
		if has100, err := rc.HasRouteTableLocal(family, 100); err == nil {
			if !has100 {
				return
			}
			prefixes := rtnl.DefaultThrowV4Prefixes()
			if family == 6 {
				prefixes = rtnl.DefaultThrowV6Prefixes()
			}
			for _, raw := range extraCIDRs {
				if pfx, pErr := netip.ParsePrefix(strings.TrimSpace(raw)); pErr == nil {
					prefixes = append(prefixes, pfx.Masked())
				}
			}
			_ = rc.EnsureThrowRoutes(family, 100, prefixes)
			if has101, err101 := rc.HasRouteTableLocal(4, 101); family == 4 && err101 == nil && !has101 {
				_ = rc.ReconcileTProxyRoutes(rtnl.TProxyRouteSpec{ForwardFwMark: 0x1, ForwardTable: 100, LocalFwMark: 0x2, LocalTable: 101, ThrowV4Prefixes: prefixes})
			}
			return
		}
	}
	if family == 6 && !c.hasCommand("ip") {
		return
	}
	famFlag := fmt.Sprintf("-%d", family)
	out, err := c.runCmd(ctx, "ip", famFlag, "route", "show", "table", proxyRouteTable)
	if err != nil || !strings.Contains(string(out), "local ") {
		return
	}
	for _, raw := range append(slices.Clone(defaultCIDRs), extraCIDRs...) {
		if cidr := strings.TrimSpace(raw); cidr != "" {
			_, _ = c.runCmd(ctx, "ip", famFlag, "route", "replace", "throw", cidr, "table", proxyRouteTable)
		}
	}
	if family == 4 {
		_, _ = c.runCmd(ctx, "ip", "-4", "route", "replace", "local", "default", "dev", "lo", "table", proxyLocalRouteTable)
	}
}
func (c *Controller) applyLegacyIptablesSideRules(ctx context.Context, plan ResolvedPlan) error {
	if plan.InterceptLocalDNS && plan.LANIP != "" {
		for _, proto := range []string{"udp", "tcp"} {
			_, _ = c.runCmd(ctx, "iptables", "-t", "mangle", "-I", "PREROUTING", "1", "!", "-i", "lo", "-d", plan.LANIP, "-p", proto, "--dport", "53", "-m", "comment", "--comment", ruleCommentTag, "-j", "TPROXY", "--on-port", "7895", "--tproxy-mark", "0x1")
		}
	}
	for _, args := range [][]string{
		{"-t", "mangle", "-N", legacySideChainFwd}, {"-t", "mangle", "-F", legacySideChainFwd},
		{"-t", "mangle", "-A", legacySideChainFwd, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		{"-t", "mangle", "-I", "FORWARD", "1", "-j", legacySideChainFwd}, {"-t", "nat", "-N", legacySideChainNat}, {"-t", "nat", "-F", legacySideChainNat},
	} {
		_, _ = c.runCmd(ctx, "iptables", args...)
	}
	cidrs := sidePrivateCIDRs(plan.LANCIDR)
	for _, cidr := range cidrs {
		_, _ = c.runCmd(ctx, "iptables", "-t", "nat", "-A", legacySideChainNat, "-d", cidr, "-j", "RETURN")
	}
	for _, cidr := range cidrs {
		_, _ = c.runCmd(ctx, "iptables", "-t", "nat", "-A", legacySideChainNat, "-o", plan.LANIface, "-s", cidr, "-j", "MASQUERADE")
	}
	_, _ = c.runCmd(ctx, "iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", legacySideChainNat)
	return nil
}
func (c *Controller) cleanupFirewallOnly(ctx context.Context, deleteSideNFT bool) {
	root := cmp.Or(strings.TrimSpace(c.FW4IncludeRoot), defaultFW4IncludeRoot)
	for _, chain := range []string{"input", "forward"} {
		_ = os.Remove(filepath.Join(root, "chain-pre", chain, FW4IncludeFileName))
	}
	if c.isOpenWrt() || strings.TrimSpace(c.FW3IncludePath) != "" {
		_ = os.Remove(cmp.Or(strings.TrimSpace(c.FW3IncludePath), DefaultFW3IncludePath))
		if sec := "firewall." + fw3SideUCISection; c.hasCommand("uci") {
			if _, err := c.runCmd(ctx, "uci", "-q", "get", sec); err == nil {
				_, _ = c.runCmd(ctx, "uci", "delete", sec)
				_, _ = c.runCmd(ctx, "uci", "commit", "firewall")
			}
		}
	}
	if c.hasCommand("nft") {
		if deleteSideNFT {
			_, _ = c.runCmd(ctx, "nft", "delete", "table", "inet", "singctl-side")
		}
		for _, tc := range []struct {
			table  string
			chains []string
		}{{"fw4", []string{"input", "forward"}}, {"firewalld", []string{"filter_INPUT", "filter_FORWARD"}}} {
			for _, chain := range tc.chains {
				if out, err := c.runCmd(ctx, "nft", "-a", "list", "chain", "inet", tc.table, chain); err == nil {
					for _, h := range parseCommentedNFTHandles(string(out), ruleCommentTag) {
						_, _ = c.runCmd(ctx, "nft", "delete", "rule", "inet", tc.table, chain, "handle", h)
					}
				}
			}
		}
	}
	if c.hasCommand("iptables") {
		for _, target := range []struct{ tbl, ch string }{{"", "INPUT"}, {"", "FORWARD"}, {"mangle", "PREROUTING"}} {
			args := []string{"-S", target.ch}
			if target.tbl != "" {
				args = append([]string{"-t", target.tbl}, args...)
			}
			if out, err := c.runCmd(ctx, "iptables", args...); err == nil {
				for line := range strings.SplitSeq(string(out), "\n") {
					if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "-A ") && strings.Contains(trimmed, ruleCommentTag) {
						fields := strings.Fields("-D " + strings.TrimPrefix(trimmed, "-A "))
						for i := range fields {
							fields[i] = strings.Trim(fields[i], `"`)
						}
						_, _ = c.runCmd(ctx, "iptables", append([]string{"-t", cmp.Or(target.tbl, "filter")}, fields...)...)
					}
				}
			}
		}
		for _, ch := range []struct{ tbl, parent, name string }{{"mangle", "FORWARD", legacySideChainFwd}, {"nat", "POSTROUTING", legacySideChainNat}} {
			for _, op := range [][]string{{"-D", ch.parent, "-j", ch.name}, {"-F", ch.name}, {"-X", ch.name}} {
				_, _ = c.runCmd(ctx, "iptables", append([]string{"-t", ch.tbl}, op...)...)
			}
		}
	}
}
func parseCommentedNFTHandles(dump, comment string) []string {
	var out []string
	for line := range strings.SplitSeq(dump, "\n") {
		if strings.Contains(line, comment) {
			if _, after, ok := strings.Cut(line, "# handle "); ok {
				if h := strings.Fields(after); len(h) > 0 {
					out = append(out, h[0])
				}
			}
		}
	}
	return out
}
func BuildSideRouterFW3Script(plan ResolvedPlan) string {
	var b strings.Builder
	b.WriteString("# Managed by singctl side-router guard (OpenWrt fw3 include)\nsingctl_side_clean() {\n  tbl=\"$1\"; ch=\"$2\"\n")
	b.WriteString("  iptables -w 2 -t \"$tbl\" -S \"$ch\" 2>/dev/null | while IFS= read -r line; do\n    case \"$line\" in\n      \"-A $ch \"*" + ruleCommentTag + "*)\n        spec=\"${line#-A $ch }\"\n        eval \"set -- $spec\"\n        iptables -w 2 -t \"$tbl\" -D \"$ch\" \"$@\" 2>/dev/null || true\n        ;;\n    esac\n  done\n}\n\nsingctl_side_clean filter INPUT\nsingctl_side_clean filter FORWARD\nsingctl_side_clean mangle PREROUTING\n\n")
	if plan.InterceptLocalDNS && plan.LANIP != "" {
		for _, proto := range []string{"udp", "tcp"} {
			fmt.Fprintf(&b, "iptables -w 2 -t mangle -I PREROUTING 1 ! -i lo -d %s -p %s --dport 53 -m comment --comment %s -j TPROXY --on-port 7895 --tproxy-mark 0x1 2>/dev/null || true\n", plan.LANIP, proto, ruleCommentTag)
		}
	}
	fmt.Fprintf(&b, "iptables -w 2 -t mangle -D FORWARD -j %s 2>/dev/null || true\niptables -w 2 -t mangle -N %s 2>/dev/null || true\niptables -w 2 -t mangle -F %s\niptables -w 2 -t mangle -A %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\niptables -w 2 -t mangle -I FORWARD 1 -j %s\n\n", legacySideChainFwd, legacySideChainFwd, legacySideChainFwd, legacySideChainFwd, legacySideChainFwd)
	fmt.Fprintf(&b, "iptables -w 2 -t nat -D POSTROUTING -j %s 2>/dev/null || true\niptables -w 2 -t nat -N %s 2>/dev/null || true\niptables -w 2 -t nat -F %s\n", legacySideChainNat, legacySideChainNat, legacySideChainNat)
	cidrs := sidePrivateCIDRs(plan.LANCIDR)
	for _, cidr := range cidrs {
		fmt.Fprintf(&b, "iptables -w 2 -t nat -A %s -d %s -j RETURN\n", legacySideChainNat, cidr)
	}
	for _, cidr := range cidrs {
		fmt.Fprintf(&b, "iptables -w 2 -t nat -A %s -o %s -s %s -j MASQUERADE\n", legacySideChainNat, plan.LANIface, cidr)
	}
	fmt.Fprintf(&b, "iptables -w 2 -t nat -I POSTROUTING 1 -j %s\n\niptables -w 2 -I INPUT 1 -m mark --mark 0x1 -m comment --comment %s -j ACCEPT\niptables -w 2 -I INPUT 1 -m mark --mark 0x2 -m comment --comment %s -j ACCEPT\n", legacySideChainNat, ruleCommentTag, ruleCommentTag)
	if plan.LANIface != "" {
		fmt.Fprintf(&b, "iptables -w 2 -I INPUT 1 -i %s -m comment --comment %s -j ACCEPT\niptables -w 2 -I FORWARD 1 -i %s -m comment --comment %s -j ACCEPT\niptables -w 2 -I FORWARD 1 -o %s -m comment --comment %s -j ACCEPT\n",
			plan.LANIface, ruleCommentTag, plan.LANIface, ruleCommentTag, plan.LANIface, ruleCommentTag)
	}
	return b.String()
}
