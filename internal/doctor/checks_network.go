// 文件职责：实现网络与内核维度的深度体检算子。
package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"singctl/internal/config"
	"singctl/internal/gateway"
	"singctl/internal/safecommit"
	"singctl/internal/tailscale"
	"slices"
	"strings"
	"sync"
)

const (
	ProbeURLDomestic     = "https://www.baidu.com"
	ProbeURLOverseas     = "https://www.gstatic.com/generate_204"
	ProbeURLDomesticIPv6 = "https://ipv6.baidu.com"
	ProbeURLOverseasIPv6 = "https://www.gstatic.com/generate_204"
)

type firewallBackendChecker struct{}

func (firewallBackendChecker) ID() string { return "firewall_backend" }
func (firewallBackendChecker) Run(ctx context.Context, env *Env) CheckResult {
	hasNFT, hasIPT, hasIP6T, hasIPSet := env.lookPathOK("nft"), env.lookPathOK("iptables"), env.lookPathOK("ip6tables"), env.lookPathOK("ipset")
	ipv6Mode := env.effectiveIPv6Mode()
	if !hasNFT && !hasIPT {
		return CheckResult{ID: "firewall_backend", Category: "network", Title: "防火墙后端与隔离链",
			Status: StatusFail, Summary: "未检测到 nft 或 iptables 防火墙工具", Advice: "请安装 nftables 或 iptables + ipset 以启用透明代理"}
	}
	if hasNFT {
		if out, err := env.RunCmd(ctx, "nft", "list", "tables"); err == nil && strings.Contains(string(out), "inet sing-box") {
			return evaluateNFTables(ctx, env, string(out))
		}
	}
	if hasIPT {
		return evaluateIPTables(ctx, env, hasIP6T, hasIPSet, ipv6Mode)
	}
	return CheckResult{ID: "firewall_backend", Category: "network", Title: "防火墙后端与隔离链",
		Status: StatusFail, Summary: "nftables 透明代理表 inet sing-box 未挂载", Detail: "后端: nftables | inet sing-box: 未加载",
		Advice: "请执行 'singctl sb start' 重新应用透明代理防火墙规则"}
}
func evaluateNFTables(ctx context.Context, env *Env, tablesText string) CheckResult {
	acc := newCheckAcc("firewall_backend", "network", "防火墙后端与隔离链")
	acc.note("后端: nftables")
	if tblOut, err := env.RunCmd(ctx, "nft", "list", "table", "inet", "sing-box"); err == nil {
		txt := string(tblOut)
		if strings.Contains(txt, "prerouting") && strings.Contains(txt, "output") {
			acc.note("inet sing-box(prerouting+output): 已挂载")
		} else {
			acc.issue(StatusWarn, "inet sing-box 链不完整", "建议重载 sing-box 透明代理规则以补齐 prerouting/output 链")
		}
	} else {
		acc.note("inet sing-box: 已挂载")
	}
	p2pActive := false
	if out, err := env.RunCmd(ctx, "nft", "list", "chain", "inet", "fw4", "singctl_ts_jit_guard"); err == nil && strings.Contains(string(out), "singctl_ts_jit_guard") {
		p2pActive = true
	}
	throttleActive := strings.Contains(tablesText, "singctl_audit_throttle")
	acc.note(fmt.Sprintf("Tailscale-P2P: %s", activeLabel(p2pActive)))
	acc.note(fmt.Sprintf("Audit-Throttle: %s", activeLabel(throttleActive)))
	if env.Config != nil && env.Config.Tailscale.P2PAssist.Enabled {
		if !p2pActive {
			acc.issue(StatusWarn, "", "已开启 Tailscale P2P 防护但未检测到 singctl_ts_jit_guard 链，建议重新同步防护规则")
		}
		if env.Config.Tailscale.P2PAssist.EffectiveDownstreamAssist() && safecommit.InspectTailscaledOOM(env.ProcRoot).Found {
			dnat4Active := false
			if p2pActive {
				if dOut, dErr := env.RunCmd(ctx, "nft", "list", "chain", "inet", "fw4", "singctl_ts_lan_dnat4"); dErr == nil && strings.Contains(string(dOut), "singctl_ts_lan_dnat4") {
					dnat4Active = true
				}
			}
			if !dnat4Active {
				if reason, warn := tailscale.EvaluateDownstreamV4Conflict(env.Config.Tailscale.P2PAssist, true); reason != "" {
					acc.issue(StatusWarn, fmt.Sprintf("Tailscale-P2P 下游 IPv4 协助: 已降级 (本机 tailscaled 占用 UDP %d)", env.Config.Tailscale.P2PAssist.EffectiveListenPort()), warn)
				}
			}
		}
	}
	if env.Config != nil && len(env.Config.Audit.Throttles) > 0 && !throttleActive {
		acc.issue(StatusWarn, "", "已配置设备限速策略但未检测到 singctl_audit_throttle 表，建议同步刷新限速表")
	}
	return acc.finish("nftables 透明代理表 inet sing-box 与扩展隔离链运行正常", "nftables 透明代理主表在线，但部分扩展隔离链存在告警", "")
}
func evaluateIPTables(ctx context.Context, env *Env, hasIP6T, hasIPSet bool, ipv6Mode string) CheckResult {
	v4Out, v4Err := env.RunCmd(ctx, "iptables", "-t", "mangle", "-S")
	v4Text := string(v4Out)
	if v4Err != nil || !strings.Contains(v4Text, "SING_BOX") || !strings.Contains(v4Text, "SING_BOX_OUTPUT") {
		return CheckResult{ID: "firewall_backend", Category: "network", Title: "防火墙后端与隔离链", Status: StatusFail,
			Summary: "未检测到 iptables 透明代理隔离链 SING_BOX / SING_BOX_OUTPUT", Detail: fmt.Sprintf("后端: iptables (ipset=%v)", hasIPSet),
			Advice: "请执行 'singctl sb start' 重新应用透明代理防火墙规则"}
	}
	acc := newCheckAcc("firewall_backend", "network", "防火墙后端与隔离链")
	backendLabel := "iptables+ipset"
	if !hasIPSet {
		backendLabel = "iptables(无 ipset)"
		acc.issue(StatusWarn, "", "未检测到 ipset，建议安装以提升局域网网段放行效率")
	}
	v6OK := false
	if hasIP6T {
		if v6Out, err := env.RunCmd(ctx, "ip6tables", "-t", "mangle", "-S"); err == nil {
			v6Text := string(v6Out)
			v6OK = strings.Contains(v6Text, "SING_BOX") && strings.Contains(v6Text, "SING_BOX_OUTPUT")
		}
	}
	if ipv6Mode != config.GatewayIPv6Off && !v6OK {
		acc.issue(StatusWarn, "", fmt.Sprintf("当前 gateway.ipv6_mode=%s 但 ip6tables SING_BOX 隔离链未挂载", ipv6Mode))
	}
	filterOut, _ := env.RunCmd(ctx, "iptables", "-S")
	filterText := string(filterOut)
	acc.details = append(acc.details,
		"后端: "+backendLabel, "IPv4 SING_BOX/SING_BOX_OUTPUT: 已挂载",
		fmt.Sprintf("IPv6 SING_BOX: %s", activeLabel(v6OK)),
		fmt.Sprintf("Tailscale-P2P: %s", activeLabel(strings.Contains(filterText, "SINGCTL_TS_JIT"))),
		fmt.Sprintf("Audit-Throttle: %s", activeLabel(strings.Contains(filterText, "SINGCTL_AUDIT_THROTTLE"))),
	)
	return acc.finish("iptables+ipset 透明代理隔离链及扩展防护链完整在线", "iptables 透明代理主链在线，但存在 IPv6 或 ipset 警告", "")
}

type policyRoutingChecker struct{}

func (policyRoutingChecker) ID() string { return "policy_routing" }

var requiredThrowCIDRs = []string{"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

func (policyRoutingChecker) Run(ctx context.Context, env *Env) CheckResult {
	fail := func(summary, detail, advice string) CheckResult {
		return CheckResult{ID: "policy_routing", Category: "network", Title: "策略路由与私网逃生表 (100/101)", Status: StatusFail, Summary: summary, Detail: detail, Advice: advice}
	}
	if !env.lookPathOK("ip") {
		return fail("未找到 iproute2 (ip) 命令，无法核验策略路由", "", "")
	}
	ruleOut, err := env.RunCmd(ctx, "ip", "rule", "show")
	if err != nil {
		return fail("执行 ip rule show 失败", err.Error(), "")
	}
	ruleText := string(ruleOut)
	if !hasPolicyRule(ruleText, "100") {
		return fail("缺少 TProxy 策略路由规则 (fwmark 0x1 -> table 100)", "ip rule show 未匹配 lookup 100", "请执行 'singctl sb start' 重建策略路由表 100/101")
	}
	t100Out, t100Err := env.RunCmd(ctx, "ip", "route", "show", "table", "100")
	t100Text := string(t100Out)
	if t100Err != nil || !hasLocalDefaultLo(t100Text) {
		return fail("策略路由表 100 缺少 local default dev lo", strings.TrimSpace(t100Text), "请重启 sing-box 恢复表 100 透明代理路由")
	}
	acc := newCheckAcc("policy_routing", "network", "策略路由与私网逃生表 (100/101)")
	acc.note("table 100: local default dev lo 就绪")
	var missingThrows []string
	for _, cidr := range requiredThrowCIDRs {
		if !hasThrowRoute(t100Text, cidr) {
			missingThrows = append(missingThrows, cidr)
		}
	}
	if len(missingThrows) > 0 {
		acc.issue(StatusWarn, "缺少 throw 逃生路由: "+strings.Join(missingThrows, ", "), "表 100 缺少私网 throw 逃生路由，启用 src_valid_mark=1（如 Tailscale）时可能导致局域网丢包")
	} else {
		acc.note("私网 throw 逃生路由完整")
	}
	t101Out, t101Err := env.RunCmd(ctx, "ip", "route", "show", "table", "101")
	t101Text := string(t101Out)
	switch {
	case !hasPolicyRule(ruleText, "101") || t101Err != nil || !hasLocalDefaultLo(t101Text):
		acc.issue(StatusWarn, "table 101 本机出站重路由未就绪", "缺少 table 101 策略路由，可能导致本机直连上游光猫 53 端口的 DNS 未被接管")
	case strings.Contains(t101Text, "throw "):
		acc.issue(StatusWarn, "table 101 意外包含 throw 路由", "table 101 应保持纯净 local default dev lo 以防本机私网 DNS 逃逸")
	default:
		acc.note("table 101: 纯净 local default dev lo 就绪")
	}
	if env.effectiveIPv6Mode() != config.GatewayIPv6Off {
		v6RuleOut, v6RuleErr := env.RunCmd(ctx, "ip", "-6", "rule", "show")
		v6T100Out, v6T100Err := env.RunCmd(ctx, "ip", "-6", "route", "show", "table", "100")
		if v6RuleErr != nil || !hasPolicyRule(string(v6RuleOut), "100") || v6T100Err != nil || !hasLocalDefaultLo(string(v6T100Out)) {
			acc.issue(StatusWarn, "IPv6 table 100 策略路由未就绪", "已开启 IPv6 双栈分流但 IPv6 策略路由表 100 未生效")
		} else {
			acc.note("IPv6 table 100 就绪")
		}
	}
	return acc.finish("策略路由表 100/101 与私网 throw 逃生路由全部完整", "策略路由主干在线，但存在逃生路由或表 101 告警", "")
}
func doctorFlowOffloadDeps(env *Env) gateway.FlowOffloadDeps {
	deps := gateway.FlowOffloadDeps{IsOpenWrt: env.IsOpenWrt, HasCommand: env.lookPathOK, RunCmd: env.RunCmd, ReadFile: env.ReadFile, WriteFile: env.WriteFile, ServiceMgr: env.ServiceManager}
	if env.ProcRoot != "" {
		deps.ProcModulesPath = filepath.Join(env.ProcRoot, "modules")
		deps.TurboACCConfigPath = filepath.Join(env.ProcRoot, "etc/config/turboacc")
		deps.HNATHookTogglePath = filepath.Join(env.ProcRoot, "sys/kernel/debug/hnat/hook_toggle")
		deps.HNATSettingPath = filepath.Join(env.ProcRoot, "sys/kernel/debug/hnat/hnat_setting")
		deps.FastClassifierPath = filepath.Join(env.ProcRoot, "sys/fast_classifier/skip_to_bridge_ingress")
		deps.BackupPath = filepath.Join(env.ProcRoot, "etc/singctl/flow-offload-backup.json")
	}
	return deps
}

type hwOffloadConflictChecker struct{}

func (hwOffloadConflictChecker) ID() string { return "hw_offload_conflict" }
func (hwOffloadConflictChecker) Run(ctx context.Context, env *Env) CheckResult {
	res := CheckResult{ID: "hw_offload_conflict", Category: "network", Title: "软硬件流量卸载冲突检测", Status: StatusPass}
	sbRunning, _ := inspectSingBoxProcess(ctx, env)
	delegatedMainRouter := env.Config != nil && env.Config.Gateway.EffectiveMode() == gateway.ModeMain && strings.TrimSpace(env.Config.Gateway.SideRouterIP) != ""
	st := gateway.ProbeFlowOffloadStatus(ctx, doctorFlowOffloadDeps(env))
	var details []string
	if st.UCISoftware {
		details = append(details, "uci flow_offloading=1 (软件流量卸载)")
	}
	if st.UCIHardware {
		details = append(details, "uci flow_offloading_hw=1 (硬件流量卸载)")
	}
	if st.TurboACCPresent && st.TurboACCFastpath != "" && st.TurboACCFastpath != "none" && st.TurboACCFastpath != "0" {
		details = append(details, "TurboACC fastpath="+st.TurboACCFastpath)
	}
	if st.HNATActive {
		if st.HNATSupported {
			details = append(details, "MediaTek mtkhnat 硬件加速已开启 (hook_toggle=enabled)")
		} else {
			details = append(details, "内核模块 mtkhnat 已加载")
		}
	}
	if st.SFEActive {
		details = append(details, "SFE 快捷转发模块已加载")
	}
	if st.KernelFlowActive {
		details = append(details, "内核 flow offload 规则正在转发")
	}
	if !st.Enabled || len(details) == 0 {
		res.Summary = "未检测到软硬件流量卸载冲突，TProxy 流量路径纯净"
		return res
	}
	res.Detail = strings.Join(details, " | ")
	hasUCIOffload := st.UCISoftware || st.UCIHardware
	if !sbRunning && !delegatedMainRouter {
		res.Summary = "检测到流量卸载配置/模块，但 sing-box 当前未运行（暂未产生冲突）"
		return res
	}
	res.Status = StatusWarn
	if sbRunning {
		res.Summary = "检测到软/硬件流量卸载与运行中的 sing-box TProxy 存在绕行冲突"
	} else {
		res.Summary = "检测到主路由开启软/硬件流量卸载，与旁路由托管/跨网段分流存在绕行风险"
	}
	var advices []string
	if hasUCIOffload {
		advices = append(advices, "请在 OpenWrt 防火墙中关闭软件/硬件流量卸载（uci set firewall.@defaults[0].flow_offloading='0' && uci set firewall.@defaults[0].flow_offloading_hw='0' && uci commit firewall）并重载防火墙")
	}
	if st.HNATActive {
		advices = append(advices, "请在路由固件加速设置或网关模式页面中禁用 MediaTek mtkhnat 硬件加速模块")
	}
	if (st.SFEActive || st.KernelFlowActive) && !hasUCIOffload && !st.TurboACCPresent {
		advices = append(advices, "请检查并关闭启用 xt_FLOWOFFLOAD / SFE 的防火墙或加速插件（如 TurboACC）")
	}
	if hasUCIOffload || st.TurboACCPresent || st.HNATSupported {
		res.FixAction, res.FixLabel = "disable-flow-offload", "一键关闭 UCI 流量卸载"
		if st.TurboACCPresent || st.HNATSupported {
			res.FixLabel = "一键关闭流量卸载"
		}
	}
	res.Advice = strings.Join(advices, "；")
	return res
}

type dualStackConnectivityChecker struct{}

func (dualStackConnectivityChecker) ID() string { return "dual_stack_connectivity" }

type probeOutcome struct {
	code      int
	latencyMs int64
	err       error
}

func (p probeOutcome) ok() bool { return p.err == nil && p.code >= 200 && p.code < 400 }
func (p probeOutcome) errDesc() string {
	if p.err != nil {
		return p.err.Error()
	}
	return fmt.Sprintf("HTTP %d", p.code)
}
func (dualStackConnectivityChecker) Run(ctx context.Context, env *Env) CheckResult {
	res := CheckResult{ID: "dual_stack_connectivity", Category: "network", Title: "双栈分流连通性探针", Status: StatusPass}
	ipv6Mode := env.effectiveIPv6Mode()
	needDomV6 := ipv6Mode == config.GatewayIPv6CNOnly || ipv6Mode == config.GatewayIPv6Full
	needOvsV6 := ipv6Mode == config.GatewayIPv6Full
	var domV4, ovsV4, domV6, ovsV6 probeOutcome
	runProbe := func(dst *probeOutcome, fn func(context.Context, string) (int, int64, error), url string) {
		c, ms, err := fn(ctx, url)
		*dst = probeOutcome{code: c, latencyMs: ms, err: err}
	}
	var wg sync.WaitGroup
	wg.Go(func() { runProbe(&domV4, env.HTTPProbe, ProbeURLDomestic) })
	wg.Go(func() { runProbe(&ovsV4, env.HTTPProbe, ProbeURLOverseas) })
	if needDomV6 {
		wg.Go(func() { runProbe(&domV6, env.HTTPProbeIPv6, ProbeURLDomesticIPv6) })
	}
	if needOvsV6 {
		wg.Go(func() { runProbe(&ovsV6, env.HTTPProbeIPv6, ProbeURLOverseasIPv6) })
	}
	wg.Wait()
	domOK, ovsOK, domV6OK, ovsV6OK := domV4.ok(), ovsV4.ok(), domV6.ok(), ovsV6.ok()
	fmtV4 := func(label string, p probeOutcome) string {
		if p.ok() {
			return fmt.Sprintf("%s: HTTP %d (%dms)", label, p.code, p.latencyMs)
		}
		return fmt.Sprintf("%s失败: %v", label, p.errDesc())
	}
	details := []string{fmtV4("国内直连", domV4), fmtV4("海外代理", ovsV4)}
	switch ipv6Mode {
	case config.GatewayIPv6Off:
		details = append(details, "IPv6: 纯 IPv4 模式 (off)")
	case config.GatewayIPv6CNOnly:
		if domV6OK {
			details = append(details, fmt.Sprintf("国内 IPv6(cn_only): HTTP %d (%dms)", domV6.code, domV6.latencyMs))
		} else {
			details = append(details, fmt.Sprintf("国内 IPv6(cn_only) 不可达: %v", domV6.errDesc()))
		}
	case config.GatewayIPv6Full:
		if domV6OK && ovsV6OK {
			details = append(details, fmt.Sprintf("双栈 IPv6(full): 国内 %dms / 海外 %dms", domV6.latencyMs, ovsV6.latencyMs))
		} else {
			details = append(details, fmt.Sprintf("双栈 IPv6(full): 国内=%v 海外=%v", domV6OK, ovsV6OK))
		}
	}
	res.Detail = strings.Join(details, " | ")
	switch {
	case !domOK && !ovsOK:
		res.Status, res.Summary, res.Advice = StatusFail, "国内直连与海外代理均不可达，网络链路可能中断", "请优先检查 WAN 口连接、本地 DNS 及透明代理防火墙规则"
	case !domOK:
		res.Status, res.Summary, res.Advice = StatusFail, "国内直连探测异常，海外代理正常", "请检查本地防劫持 DNS 与直连分流规则"
	case !ovsOK:
		res.Status, res.Summary, res.Advice = StatusFail, "国内直连正常，但海外代理链路不可达", "请检查代理节点可用性、订阅更新与 sing-box 运行日志"
	case needDomV6 && !domV6OK:
		res.Status, res.Summary, res.Advice = StatusWarn, fmt.Sprintf("国内/海外 IPv4 正常，但 %s 模式下国内 IPv6 不可达", ipv6Mode), "请确认光猫/WAN 口已获取公网 IPv6 前缀且 SmartDNS 未残留 force-AAAA-SOA yes"
	case needOvsV6 && !ovsV6OK:
		res.Status, res.Summary, res.Advice = StatusWarn, "国内/海外 IPv4 正常，但 full 模式下海外 IPv6 不可达", "若代理节点不支持 IPv6 出站，建议将 gateway.ipv6_mode 切为 cn_only"
	default:
		res.Status, res.Summary = StatusPass, fmt.Sprintf("国内直连 %dms | 海外代理 %dms | IPv6(%s) 正常", domV4.latencyMs, ovsV4.latencyMs, ipv6Mode)
	}
	return res
}
func activeLabel(active bool) string {
	if active {
		return "已激活"
	}
	return "未激活"
}
func hasPolicyRule(ruleText, table string) bool {
	for line := range strings.SplitSeq(ruleText, "\n") {
		fields := strings.Fields(line)
		if (slices.Contains(fields, "lookup") || slices.Contains(fields, "table")) && slices.Contains(fields, table) {
			return true
		}
	}
	return false
}
func hasLocalDefaultLo(routeText string) bool {
	for line := range strings.SplitSeq(routeText, "\n") {
		if strings.Contains(line, "local") && strings.Contains(line, "dev lo") &&
			(strings.Contains(line, "default") || strings.Contains(line, "0.0.0.0/0") || strings.Contains(line, "::/0")) {
			return true
		}
	}
	return false
}
func hasThrowRoute(routeText, cidr string) bool {
	for line := range strings.SplitSeq(routeText, "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "throw" && fields[1] == cidr {
			return true
		}
	}
	return false
}
