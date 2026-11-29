// 文件职责：提供 Tailscale 内核 TUN 诊断修复、5260/5265 策略路由防锁死护盾与 NetMap PacketFilter ACL 评估。
package tailscale

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const (
	LANShieldLocalSubnetPref, LANShieldSymmetricSrcPref, maxACLMatchedHints = 5260, 5265, 6
	ACLStatusAllowed, ACLStatusPartial, ACLStatusBlocked                    = "allowed", "partial", "blocked"
)

type TunDiagnostics struct {
	TunAvailable      bool   `json:"tunAvailable"`
	UserspaceMode     bool   `json:"userspaceMode"`
	TunInterfaceUp    bool   `json:"tunInterfaceUp"`
	CanSwitchToKernel bool   `json:"canSwitchToKernel"`
	Reason            string `json:"tunReason,omitempty"`
}
type TunProbeDeps struct {
	StatPath, HasInterface func(string) bool
	ReadFile               func(path string) ([]byte, error)
	Runner                 CmdRunner
	LookPath               func(file string) (string, error)
	IsOpenWrt              func() bool
	InitScriptPath         string
	SystemdUnitPath        string
	TotalRAMBytes          func() uint64
	ConfigureFW            func()
	ApplyLanShieldFn       func(ctx context.Context) error
	WaitPollAttempts       int
}

func (d TunProbeDeps) statPath(p string) bool {
	if d.StatPath != nil {
		return d.StatPath(p)
	}
	_, err := os.Stat(p)
	return err == nil
}
func (d TunProbeDeps) hasInterface(name string) bool {
	if d.HasInterface != nil {
		return d.HasInterface(name)
	}
	_, err := net.InterfaceByName(name)
	return err == nil
}
func (d TunProbeDeps) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runCmd(d.Runner, ctx, "", name, args...)
}
func (d TunProbeDeps) isOpenWrt() bool {
	if d.IsOpenWrt != nil {
		return d.IsOpenWrt()
	}
	return d.statPath("/etc/openwrt_release")
}
func probeTunKernelAvailable(ctx context.Context, deps TunProbeDeps) bool {
	if deps.statPath("/dev/net/tun") || deps.statPath("/sys/class/misc/tun") {
		return true
	}
	_, err := deps.run(ctx, "modprobe", "tun")
	return err == nil
}
func scriptConfiguredUserspace(deps TunProbeDeps) bool {
	readFn := os.ReadFile
	if deps.ReadFile != nil {
		readFn = deps.ReadFile
	}
	return slices.ContainsFunc([]string{cmp.Or(strings.TrimSpace(deps.InitScriptPath), constant.TailscaleInitdScript), cmp.Or(strings.TrimSpace(deps.SystemdUnitPath), constant.TailscaleSystemdService)}, func(p string) bool {
		raw, err := readFn(p)
		return err == nil && strings.Contains(string(raw), "--tun=userspace-networking")
	})
}
func InspectTunDiagnostics(ctx context.Context, running bool, deps TunProbeDeps) TunDiagnostics {
	tunAvail, ifaceUp := probeTunKernelAvailable(ctx, deps), deps.hasInterface("tailscale0")
	userspace := !tunAvail || scriptConfiguredUserspace(deps) || (running && !ifaceUp)
	diag := TunDiagnostics{TunAvailable: tunAvail, UserspaceMode: userspace, TunInterfaceUp: ifaceUp, CanSwitchToKernel: tunAvail && userspace}
	if userspace {
		diag.Reason = "当前系统缺少内核 TUN 驱动（/dev/net/tun 不存在，未安装 kmod-tun），Tailscale 已降级为纯用户态模式，局域网设备无法透明访问远端内网子网。"
		if tunAvail {
			diag.Reason = "内核 TUN 驱动已就绪，但 Tailscale 当前仍运行在纯用户态模式（缺少 tailscale0 网卡），局域网设备无法透明访问远端内网，点击一键修复即可切换至内核模式。"
		}
	}
	return diag
}
func RepairTunMode(ctx context.Context, deps TunProbeDeps) (TunDiagnostics, error) {
	initial := InspectTunDiagnostics(ctx, true, deps)
	if initial.TunAvailable && !initial.UserspaceMode && initial.TunInterfaceUp {
		logger.Success("Tailscale 已处于内核 TUN 模式（tailscale0 正常），无需修复")
		return initial, nil
	}
	mkTun := func() {
		_, _ = deps.run(ctx, "sh", "-c", "mkdir -p /dev/net && mknod /dev/net/tun c 10 200 && chmod 0666 /dev/net/tun")
	}
	tunReady, installErrDetail := initial.TunAvailable, ""
	if !tunReady {
		logger.Info("检测到系统缺少内核 TUN 驱动 (/dev/net/tun)，尝试自动安装 kmod-tun...")
		installErrDetail = "未检测到可用的 apk 或 opkg 包管理器"
		for _, pm := range []struct{ bin, installArg string }{{"apk", "add"}, {"opkg", "install"}} {
			if !hasBinary(deps.LookPath, pm.bin) {
				continue
			}
			_, _ = deps.run(ctx, pm.bin, "update")
			if out, err := deps.run(ctx, pm.bin, pm.installArg, "kmod-tun"); err == nil {
				_, _ = deps.run(ctx, "modprobe", "tun")
				installErrDetail = ""
			} else {
				installErrDetail = strings.TrimSpace(string(out))
			}
			break
		}
		if !deps.statPath("/dev/net/tun") && deps.statPath("/sys/class/misc/tun") {
			mkTun()
		}
		tunReady = probeTunKernelAvailable(ctx, deps)
	}
	if !tunReady {
		detail := "无法自动安装内核 TUN 驱动 (kmod-tun)，已安全中止切换并保持现有网络不受影响。"
		if vm := detectKernelVermagic(ctx, deps); vm != "" {
			detail += "\n当前固件内核版本: " + vm
		}
		if installErrDetail != "" {
			detail += "\n包管理器返回: " + installErrDetail
		}
		detail += "\n建议方案：\n1. 从当前定制固件作者/构建仓库下载与上述内核版本完全一致的 kmod-tun_*.ipk 安装后，再点击一键修复；\n2. 或刷入自带 kmod-tun 的标准 OpenWrt/ImmortalWrt 固件，亦或将 Tailscale 透明子网网关运行在具备内核 TUN 驱动的上级主路由上。"
		return InspectTunDiagnostics(ctx, true, deps), fmt.Errorf("%s", detail)
	}
	if !deps.statPath("/dev/net/tun") {
		_, _ = deps.run(ctx, "modprobe", "tun")
		if !deps.statPath("/dev/net/tun") {
			mkTun()
		}
	}
	logger.Info("内核 TUN 驱动已就绪，正在重写 Tailscale 为内核模式启动脚本...")
	ram := sysinfo.TotalRAMBytes()
	if deps.TotalRAMBytes != nil {
		ram = deps.TotalRAMBytes()
	}
	if deps.isOpenWrt() {
		initPath := cmp.Or(strings.TrimSpace(deps.InitScriptPath), constant.TailscaleInitdScript)
		if err := os.WriteFile(initPath, []byte(RenderInitScriptWithMem(true, ram)), 0755); err != nil {
			return InspectTunDiagnostics(ctx, true, deps), fmt.Errorf("写入 %s 失败: %w", initPath, err)
		}
		if deps.ConfigureFW != nil {
			deps.ConfigureFW()
		} else if runtime.GOOS == "linux" {
			configureOpenWrtTailscaleFirewall()
		}
		if out, err := deps.run(ctx, initPath, "restart"); err != nil {
			return InspectTunDiagnostics(ctx, true, deps), fmt.Errorf("重启 Tailscale 服务失败: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	} else {
		unitPath := cmp.Or(strings.TrimSpace(deps.SystemdUnitPath), constant.TailscaleSystemdService)
		if err := os.WriteFile(unitPath, []byte(RenderSystemdScriptWithMem(true, ram)), 0644); err != nil {
			return InspectTunDiagnostics(ctx, true, deps), fmt.Errorf("写入 %s 失败: %w", unitPath, err)
		}
		var smRunner servicemgr.CmdRunner
		if deps.Runner != nil {
			smRunner = tunServiceRunner{fn: deps.Runner}
		}
		if err := servicemgr.Detect(smRunner).Restart(ctx, "tailscaled"); err != nil {
			return InspectTunDiagnostics(ctx, true, deps), fmt.Errorf("重启 tailscaled 失败: %w", err)
		}
	}
	for range cmp.Or(deps.WaitPollAttempts, 16) {
		if deps.hasInterface("tailscale0") {
			break
		}
		select {
		case <-ctx.Done():
			return InspectTunDiagnostics(ctx, true, deps), ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if deps.ApplyLanShieldFn != nil {
		_ = deps.ApplyLanShieldFn(ctx)
	} else if runtime.GOOS == "linux" {
		_ = SyncLANCoexistenceShield(ctx, LANShieldOptions{IsOpenWrt: deps.isOpenWrt(), EnsureNetfilterOff: true})
	}
	final := InspectTunDiagnostics(ctx, true, deps)
	if !final.TunInterfaceUp {
		return final, fmt.Errorf("已切换内核模式并重启 tailscaled，但暂未检测到 tailscale0 网卡，请检查 logread / journalctl 日志")
	}
	logger.Success("Tailscale 已成功切换至内核 TUN 模式（tailscale0 已上线），局域网设备现可透明访问远端内网")
	return final, nil
}
func detectKernelVermagic(ctx context.Context, deps TunProbeDeps) string {
	if hasBinary(deps.LookPath, "opkg") {
		if out, err := deps.run(ctx, "opkg", "info", "kernel"); err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), "Version:"); ok {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	if out, err := deps.run(ctx, "uname", "-r"); err == nil {
		return strings.TrimSpace(string(out))
	}
	return ""
}

type tunServiceRunner struct{ fn CmdRunner }

func (r tunServiceRunner) Run(ctx context.Context, _ time.Duration, name string, args ...string) error {
	_, err := r.fn(ctx, "", name, args...)
	return err
}
func (r tunServiceRunner) CombinedOutput(ctx context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	return r.fn(ctx, "", name, args...)
}

type LANShieldOptions struct {
	Runner                       CmdRunner
	BinPath, LocalLANIP          string
	LocalCIDRs                   []string
	AdvertiseLocalLAN, IsOpenWrt bool
	EnsureNetfilterOff           bool
}

func SyncLANCoexistenceShield(ctx context.Context, opts LANShieldOptions) error {
	if opts.IsOpenWrt && opts.EnsureNetfilterOff {
		_, _ = runCmd(opts.Runner, ctx, "", cmp.Or(strings.TrimSpace(opts.BinPath), FindInstalledTailscaleBin(), "tailscale"), "set", "--netfilter-mode=off")
	}
	var desiredCIDRs []string
	for _, item := range opts.LocalCIDRs {
		for part := range strings.SplitSeq(item, ",") {
			if c, ok := normalizePrivateCIDR(part, true); ok && !slices.Contains(desiredCIDRs, c) {
				desiredCIDRs = append(desiredCIDRs, c)
			}
		}
	}
	wantSrcIP := ""
	if !opts.AdvertiseLocalLAN {
		if addr, err := netip.ParseAddr(strings.TrimSpace(opts.LocalLANIP)); err == nil && isRFC1918V4(addr.Unmap()) {
			wantSrcIP = addr.Unmap().String()
		}
	}
	ruleLines := readIPv4RuleLines(ctx, opts.Runner)
	if !ruleSetMatches5260(ruleLines[LANShieldLocalSubnetPref], desiredCIDRs) {
		delIPv4PrefRules(ctx, opts.Runner, LANShieldLocalSubnetPref, len(ruleLines[LANShieldLocalSubnetPref]))
		for _, cidr := range desiredCIDRs {
			if out, err := runCmd(opts.Runner, ctx, "", "ip", "-4", "rule", "add", "to", cidr, "lookup", "main", "pref", strconv.Itoa(LANShieldLocalSubnetPref)); err != nil {
				return fmt.Errorf("添加本机网段防劫持规则 (pref %d, %s) 失败: %w (%s)", LANShieldLocalSubnetPref, cidr, err, strings.TrimSpace(string(out)))
			}
		}
	}
	cur5265 := ruleLines[LANShieldSymmetricSrcPref]
	var s5265, d5265, t5265 string
	if len(cur5265) == 1 {
		s5265, d5265, t5265 = parseIPRuleFields(cur5265[0])
	}
	if wantSrcIP == "" || !(len(cur5265) == 1 && s5265 == wantSrcIP && d5265 == "100.64.0.0/10" && t5265 == "main") {
		delIPv4PrefRules(ctx, opts.Runner, LANShieldSymmetricSrcPref, len(cur5265))
		if wantSrcIP != "" {
			if out, err := runCmd(opts.Runner, ctx, "", "ip", "-4", "rule", "add", "from", wantSrcIP, "to", "100.64.0.0/10", "lookup", "main", "pref", strconv.Itoa(LANShieldSymmetricSrcPref)); err != nil {
				return fmt.Errorf("添加旁路由对称回程规则 (pref %d, %s) 失败: %w (%s)", LANShieldSymmetricSrcPref, wantSrcIP, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}
func RemoveLANCoexistenceShield(ctx context.Context, runner CmdRunner) error {
	ruleLines := readIPv4RuleLines(ctx, runner)
	for _, pref := range []int{LANShieldLocalSubnetPref, LANShieldSymmetricSrcPref} {
		delIPv4PrefRules(ctx, runner, pref, len(ruleLines[pref]))
	}
	return nil
}
func delIPv4PrefRules(ctx context.Context, r CmdRunner, pref, count int) {
	pStr := strconv.Itoa(pref)
	for range count {
		_, _ = runCmd(r, ctx, "", "ip", "-4", "rule", "del", "pref", pStr)
	}
}
func readIPv4RuleLines(ctx context.Context, r CmdRunner) map[int][]string {
	out, err := runCmd(r, ctx, "", "ip", "-4", "rule", "show")
	if err != nil {
		return nil
	}
	grouped := make(map[int][]string)
	for line := range strings.SplitSeq(string(out), "\n") {
		if prefStr, rest, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			if pref, convErr := strconv.Atoi(strings.TrimSpace(prefStr)); convErr == nil {
				grouped[pref] = append(grouped[pref], strings.TrimSpace(rest))
			}
		}
	}
	return grouped
}
func parseIPRuleFields(line string) (from, to, table string) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "from":
			from = fields[i+1]
		case "to":
			to = fields[i+1]
		case "lookup", "table":
			table = fields[i+1]
		}
	}
	return
}
func ruleSetMatches5260(existing, desiredCIDRs []string) bool {
	if len(existing) != len(desiredCIDRs) {
		return false
	}
	if len(desiredCIDRs) == 0 {
		return true
	}
	got := make([]string, 0, len(existing))
	for _, line := range existing {
		_, dst, tbl := parseIPRuleFields(line)
		if tbl != "main" || dst == "" {
			return false
		}
		got = append(got, dst)
	}
	want := slices.Clone(desiredCIDRs)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

type PacketFilterDst struct {
	Prefix              netip.Prefix
	PortFirst, PortLast uint16
}
type PacketFilterRule struct {
	SrcCount int
	Dsts     []PacketFilterDst
}
type PacketFilterSnapshot struct {
	Loaded bool
	Rules  []PacketFilterRule
}
type SubnetACLResult struct {
	Status        string
	MatchedRanges []string
}
type CloudACLSummary struct {
	Checked        bool     `json:"checked"`
	BlockedSubnets []string `json:"blockedSubnets,omitempty"`
	PartialSubnets []string `json:"partialSubnets,omitempty"`
}

func parseFilterPrefixes(raw string) []netip.Prefix {
	switch s := strings.TrimSpace(raw); s {
	case "":
		return nil
	case "*":
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	default:
		if pfx, err := netip.ParsePrefix(s); err == nil {
			addr, bits := pfx.Addr(), pfx.Bits()
			if addr.Is4In6() && bits >= 96 {
				addr, bits = addr.Unmap(), bits-96
			}
			return []netip.Prefix{netip.PrefixFrom(addr, bits).Masked()}
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			u := addr.Unmap()
			return []netip.Prefix{netip.PrefixFrom(u, u.BitLen())}
		}
		return nil
	}
}
func ParseNetmapPacketFilter(raw []byte) *PacketFilterSnapshot {
	if len(bytes.TrimSpace(raw)) == 0 {
		return &PacketFilterSnapshot{}
	}
	var top struct{ PacketFilter, PacketFilterRules json.RawMessage }
	if json.Unmarshal(raw, &top) != nil {
		return &PacketFilterSnapshot{}
	}
	isNonNull := func(m json.RawMessage) bool {
		t := bytes.TrimSpace(m)
		return len(t) > 0 && !bytes.Equal(t, []byte("null"))
	}
	payload := top.PacketFilter
	if !isNonNull(payload) {
		payload = top.PacketFilterRules
	}
	var rawRules []struct {
		Srcs, SrcIPs   []string
		Dsts, DstPorts []struct {
			Net, IP string
			Ports   struct{ First, Last uint16 }
		}
	}
	if !isNonNull(payload) || json.Unmarshal(payload, &rawRules) != nil {
		return &PacketFilterSnapshot{}
	}
	rules := make([]PacketFilterRule, 0, len(rawRules))
	for _, rr := range rawRules {
		rule := PacketFilterRule{SrcCount: cmp.Or(len(rr.Srcs), len(rr.SrcIPs))}
		for _, d := range append(rr.Dsts, rr.DstPorts...) {
			for _, pfx := range parseFilterPrefixes(d.Net + d.IP) {
				rule.Dsts = append(rule.Dsts, PacketFilterDst{Prefix: pfx, PortFirst: d.Ports.First, PortLast: d.Ports.Last})
			}
		}
		rules = append(rules, rule)
	}
	return &PacketFilterSnapshot{Loaded: true, Rules: rules}
}
func formatPortRange(first, last uint16) string {
	if first == last {
		return strconv.Itoa(int(first))
	}
	return fmt.Sprintf("%d-%d", first, last)
}
func EvaluateSubnetACL(snap *PacketFilterSnapshot, cidr string) SubnetACLResult {
	if snap == nil || !snap.Loaded {
		return SubnetACLResult{}
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return SubnetACLResult{}
	}
	target, seen, matched := netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked(), make(map[string]struct{}), []string(nil)
	addHint := func(h string) {
		if _, dup := seen[h]; len(matched) < maxACLMatchedHints && !dup {
			seen[h], matched = struct{}{}, append(matched, h)
		}
	}
	for _, rule := range snap.Rules {
		if rule.SrcCount <= 0 {
			continue
		}
		for _, dst := range rule.Dsts {
			if !dst.Prefix.IsValid() || dst.Prefix.Addr().Is4() != target.Addr().Is4() {
				continue
			}
			isAllPorts := dst.PortFirst == 0 && (dst.PortLast == 65535 || dst.PortLast == 0)
			if dst.Prefix.Bits() <= target.Bits() && dst.Prefix.Contains(target.Addr()) {
				if isAllPorts {
					return SubnetACLResult{Status: ACLStatusAllowed}
				}
				addHint(target.String() + ":" + formatPortRange(dst.PortFirst, dst.PortLast))
			} else if dst.Prefix.Bits() > target.Bits() && target.Contains(dst.Prefix.Addr()) {
				h := dst.Prefix.String()
				if !isAllPorts {
					h += ":" + formatPortRange(dst.PortFirst, dst.PortLast)
				}
				addHint(h)
			}
		}
	}
	if len(matched) > 0 {
		return SubnetACLResult{Status: ACLStatusPartial, MatchedRanges: matched}
	}
	return SubnetACLResult{Status: ACLStatusBlocked}
}
func AnnotateLocalNetworksACL(nets []LocalNetwork, snap *PacketFilterSnapshot) {
	if snap == nil || !snap.Loaded {
		return
	}
	for i := range nets {
		res := EvaluateSubnetACL(snap, nets[i].CIDR)
		nets[i].ACLStatus, nets[i].ACLMatchedRanges = res.Status, res.MatchedRanges
	}
}
func SummarizeCloudACL(nets []LocalNetwork, snap *PacketFilterSnapshot) CloudACLSummary {
	if snap == nil || !snap.Loaded {
		return CloudACLSummary{}
	}
	sum := CloudACLSummary{Checked: true}
	for _, n := range nets {
		if !n.Selected || !n.Approved {
			continue
		}
		switch n.ACLStatus {
		case ACLStatusBlocked:
			sum.BlockedSubnets = append(sum.BlockedSubnets, n.CIDR)
		case ACLStatusPartial:
			sum.PartialSubnets = append(sum.PartialSubnets, n.CIDR)
		}
	}
	return sum
}
