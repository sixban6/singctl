//go:build !lite

// 文件职责：实现服务端模式下的声明式体检算子集合。
package doctor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/firewall"
	"singctl/internal/subhub"
	"slices"
	"strings"
	"time"
)

func defaultClientChecks() []Check {
	return []Check{
		{ID: "client.system", Scope: ScopeClient, Run: checkSystemItems},
		{ID: "client.bbr", Scope: ScopeClient, Run: checkClientBBRItems},
		{ID: "client.subs", Scope: ScopeClient, Run: checkClientSubsItems},
		{ID: "client.singbox", Scope: ScopeClient, Run: checkClientSingBoxItems},
		{ID: "client.local_ports", Scope: ScopeClient, Run: checkClientLocalPortsItems},
		{ID: "client.wan_https", Scope: ScopeClient, Run: checkClientWANHTTPSItems},
	}
}
func docItem(name, cat, status, summary, detail string) []DoctorItem {
	return []DoctorItem{{Name: name, Category: cat, Status: status, Summary: summary, Detail: detail}}
}
func checkClientBBRItems(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	if deps.GOOS != "linux" {
		return nil
	}
	return checkBBRItems(ctx, cfg, deps)
}
func checkClientSubsItems(_ context.Context, cfg *config.Config, _ Deps) []DoctorItem {
	if cfg != nil && slices.ContainsFunc(cfg.Subs, func(s config.Subscription) bool { return strings.TrimSpace(s.URL) != "" }) {
		return docItem("客户端订阅配置", "system", "ok", fmt.Sprintf("已配置 %d 个订阅源", len(cfg.Subs)), "")
	}
	return docItem("客户端订阅配置", "system", "warn", "尚未配置有效订阅链接 (subs.url)", "若作为客户端使用，请编辑 singctl.yaml 填入订阅地址；若为服务端请运行 'singctl sr doctor'")
}
func checkClientSingBoxItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	if !deps.FileExists(constant.SingBoxConfigFile) {
		return docItem("sing-box 客户端核心", "services", "warn", "未检测到客户端配置 ("+constant.SingBoxConfigFile+")", "可执行 'singctl sb install && singctl sb start' 初始化客户端")
	}
	if deps.IsServiceActive("sing-box") {
		return docItem("sing-box 客户端核心", "services", "ok", "配置文件就绪且 sing-box 正在运行", "")
	}
	return docItem("sing-box 客户端核心", "services", "warn", "配置文件已生成，但 sing-box 当前未运行", "可执行 'singctl sb start' 启动客户端代理")
}
func checkClientLocalPortsItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	var active []int
	for _, p := range []int{9090, 8090} {
		if deps.DialTCP(fmt.Sprintf("127.0.0.1:%d", p), 300*time.Millisecond) == nil {
			active = append(active, p)
		}
	}
	if len(active) == 0 {
		return nil
	}
	return docItem("本地控制面板监听", "network", "ok", fmt.Sprintf("已检测到本地控制端口 (%s) 在线", joinInts(active)), "")
}
func checkClientWANHTTPSItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	_, latency, err := deps.HTTPGetStatus("https://cp.cloudflare.com/generate_204", 3*time.Second)
	if err == nil {
		return docItem("外网 HTTPS 连通性", "network", "ok", fmt.Sprintf("Cloudflare 连通探测正常 (延迟: %d ms)", latency.Milliseconds()), "")
	}
	return docItem("外网 HTTPS 连通性", "network", "warn", "无法直连 cp.cloudflare.com", err.Error())
}
func defaultServerChecks() []Check {
	return []Check{
		{ID: "server.system", Scope: ScopeServer, Run: checkSystemItems},
		{ID: "server.bbr", Scope: ScopeServer, Run: checkBBRItems},
		{ID: "server.ports", Scope: ScopeServer, Run: checkServerPortsItems},
		{ID: "server.services", Scope: ScopeServer, Run: checkServerServicesItems},
		{ID: "server.tls_cert", Scope: ScopeServer, Run: checkTLSCertItems},
		{ID: "server.reality_sni", Scope: ScopeServer, Run: checkRealitySNIItems},
		{ID: "server.subhub", Scope: ScopeServer, Run: checkSubhubItems},
		{ID: "server.warp_unlock", Scope: ScopeServer, Run: checkWARPAndUnlockItems},
		{ID: "server.web_terminal", Scope: ScopeServer, Run: checkWebTerminalItems},
		{ID: "server.firewall", Scope: ScopeServer, Run: checkServerFirewallItems},
		{ID: "server.ssh_fail2ban", Scope: ScopeServer, Run: checkServerSSHFail2banItems},
	}
}

func CheckServerFirewallItemsForTest(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	return checkServerFirewallItems(ctx, cfg, deps)
}

func CheckServerSSHFail2banItemsForTest(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	return checkServerSSHFail2banItems(ctx, cfg, deps)
}

func checkServerFirewallItems(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	if deps.GOOS != "linux" {
		return nil
	}
	st := deps.InspectFirewall(ctx)
	if !st.Supported || !st.Enabled {
		return docItem("主机安全防火墙", "security", "ok", "防火墙未启用（或由外部规则管理）", "")
	}
	if st.UnitFailed || !st.RuleFileExists || !st.KernelActive {
		return docItem("主机安全防火墙", "security", "fail",
			fmt.Sprintf("安全防火墙失效 (unitFailed=%v, fileExists=%v, kernelActive=%v)", st.UnitFailed, st.RuleFileExists, st.KernelActive),
			"请运行 'singctl fw reconcile' 或 'singctl sr heal' 自动重建 sec_block.nft 并恢复 singctl-firewall.service")
	}
	if firewall.EvaluateDrift(st, cfg) {
		return docItem("主机安全防火墙", "security", "warn",
			fmt.Sprintf("安全防火墙模板存在漂移 (当前 v%d / 期望 v%d, legacy=%v, sshRate=%v, sshDaily=%v)", st.TemplateVersion, st.ExpectedTemplateVersion, st.LegacyPathExists, st.SSHRateLimitActive, st.SSHDailyLimitActive),
			"请运行 'singctl fw reconcile' 升级至 Template v3 并开启 SSH 小时/每日上限封禁")
	}
	return docItem("主机安全防火墙", "security", "ok",
		fmt.Sprintf("安全防火墙 v%d 运行正常 (%s · SSH 小时限速=%v · 每日上限=%v)", max(st.TemplateVersion, firewall.CurrentTemplateVersion), cmp.Or(st.Backend, "nftables"), st.SSHRateLimitActive, st.SSHDailyLimitActive), "")
}

func checkServerSSHFail2banItems(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	if deps.GOOS != "linux" {
		return nil
	}
	ports := deps.DetectSSHPorts(ctx, cfg)
	f2b := deps.InspectFail2ban(ctx)
	if !f2b.Supported || !f2b.Installed {
		return docItem("SSH Fail2ban 防护", "security", "ok", fmt.Sprintf("未安装 fail2ban（活跃 SSH 端口 %v 由 nftables 速率/每日上限规则兜底）", ports), "")
	}
	if !f2b.ServiceActive || !f2b.JailActive || !f2b.KernelVerified || f2b.Drifted {
		return docItem("SSH Fail2ban 防护", "security", "fail",
			fmt.Sprintf("Fail2ban sshd 监狱异常: %s (configured=%q, sshd=%v, kernel=%v)", cmp.Or(f2b.DriftReason, "未激活"), f2b.ConfiguredPort, f2b.EffectivePorts, f2b.KernelVerified),
			"请运行 'singctl fw sync-f2b' 同步 sshd 端口并校验内核封禁链")
	}
	weak, issues := firewall.EvaluateFail2banPolicyStrength(f2b)
	if f2b.WeakPolicy || weak {
		reason := strings.Join(issues, "；")
		return docItem("SSH Fail2ban 防护", "security", "warn",
			fmt.Sprintf("Fail2ban 运行中但策略偏弱 (mode=%s, findtime=%s, maxretry=%d, bantime=%s, recidive=%v, dbpurgeage=%s): %s",
				cmp.Or(f2b.Mode, "normal"), cmp.Or(f2b.FindTime, "默认"), f2b.MaxRetry, cmp.Or(f2b.BanTime, "默认"), f2b.RecidiveActive, cmp.Or(f2b.DBPurgeAge, "默认"), cmp.Or(reason, "未达加固基线")),
			"请运行 'singctl fw sync-f2b' 升级至 aggressive + 6h/5/24h + recidive + dbpurgeage=35d 基线")
	}
	return docItem("SSH Fail2ban 防护", "security", "ok",
		fmt.Sprintf("Fail2ban (%s) 已同步 SSH 端口 %v (mode=%s, findtime=%s, maxretry=%d, bantime=%s, recidive=%v, dbpurgeage=%s)",
			cmp.Or(f2b.Backend, "nftables"), f2b.EffectivePorts, f2b.Mode, f2b.FindTime, f2b.MaxRetry, f2b.BanTime, f2b.RecidiveActive, f2b.DBPurgeAge), "")
}
func checkSystemItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	osName := deps.GOOS
	if data, err := deps.ReadFile("/etc/os-release"); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if after, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				osName = strings.Trim(after, `"`)
				break
			}
		}
	}
	return docItem("基础运行环境", "system", "ok", fmt.Sprintf("%s (%s), CPU: %d 核", osName, deps.GOARCH, deps.NumCPU), "")
}
func checkBBRItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	data, err := deps.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return docItem("TCP 拥塞控制算法", "network", "ok", "容器共享宿主机内核网络栈 (TCP 拥塞控制由宿主机托管)", "")
	}
	if err == nil && strings.Contains(strings.TrimSpace(string(data)), "bbr") {
		return docItem("TCP 拥塞控制算法", "network", "ok", "Google BBR 加速 [已激活启用]", "")
	}
	return docItem("TCP 拥塞控制算法", "network", "warn", "BBR 未启用 (当前为标准 Reno/Cubic)", "建议通过控制台或 'sysctl' 启用 BBR 以大幅提升弱网与长距离链路吞吐量")
}
func checkServerPortsItems(_ context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	ports := []int{80, 443}
	if cfg != nil && cfg.Server.GetVlessPort() != 443 {
		ports = append(ports, cfg.Server.GetVlessPort())
	}
	if cfg != nil && cfg.Server.GetWebAdminPort() > 0 {
		ports = append(ports, cfg.Server.GetWebAdminPort())
	}
	var closed []int
	for _, p := range ports {
		if deps.DialTCP(fmt.Sprintf("127.0.0.1:%d", p), 500*time.Millisecond) != nil {
			closed = append(closed, p)
		}
	}
	if len(closed) == 0 {
		return docItem("网关与管理端口监听", "network", "ok", fmt.Sprintf("核心端口 (%s) 均正常监听运行", joinInts(ports)), "")
	}
	return docItem("网关与管理端口监听", "network", "warn", fmt.Sprintf("端口 %v 未检测到本地监听", closed), "若 Caddy 或服务端尚未启动，此状态属正常现象")
}
func checkServerServicesItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	services := []struct{ id, name, fixGuide string }{{"caddy", "Caddy 网关", "singctl sr restart"}, {"sing-box", "sing-box 核心", "singctl sr restart"}, {"singctl-sub", "SubHub 订阅引擎", "singctl sr sub restart"}, {"wireproxy", "WARP (wireproxy)", "singctl sr warp restart"}}
	items := make([]DoctorItem, 0, len(services))
	for _, s := range services {
		if deps.IsServiceActive(s.id) {
			items = append(items, DoctorItem{Name: s.name, Category: "services", Status: "ok", Summary: "服务处于活跃运行状态 (active)"})
		} else {
			items = append(items, DoctorItem{Name: s.name, Category: "services", Status: "warn", Summary: "服务未运行或未启动 (inactive)", Detail: "可尝试在控制台或终端运行: " + s.fixGuide})
		}
	}
	return items
}
func checkTLSCertItems(_ context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	if cfg == nil {
		return nil
	}
	domain := cmp.Or(cfg.Server.GetNodeDomain(), cfg.Server.SubstoreDomain)
	if domain == "" {
		return nil
	}
	vlessPort := cfg.Server.GetVlessPort()
	peer, err := deps.ProbeServerTLS(domain, vlessPort)
	if err != nil {
		return []DoctorItem{{Name: "HTTPS 证书与网关", Category: "security", Status: "warn", Summary: fmt.Sprintf("无法建立与 %s:%d 的 TLS 握手", domain, vlessPort), Detail: err.Error()}}
	}
	var items []DoctorItem
	if !peer.NotAfter.IsZero() {
		days := int(peer.NotAfter.Sub(deps.Now()).Hours() / 24)
		switch {
		case days > 15:
			items = append(items, DoctorItem{Name: "HTTPS 证书状态", Category: "security", Status: "ok", Summary: fmt.Sprintf("Let's Encrypt / ZeroSSL 证书正常 (剩余有效期 %d 天)", days)})
		case days > 0:
			items = append(items, DoctorItem{Name: "HTTPS 证书状态", Category: "security", Status: "warn", Summary: fmt.Sprintf("证书即将到期 (剩余 %d 天)", days), Detail: "Caddy 会在到期前自动续签，请保持 80/443 端口畅通"})
		default:
			items = append(items, DoctorItem{Name: "HTTPS 证书状态", Category: "security", Status: "fail", Summary: "证书已过期！", Detail: "请检查 Caddy 证书续期日志"})
		}
	}
	if rawCfg, err := deps.ReadFile(constant.SingBoxConfigFile); err == nil {
		s := string(rawCfg)
		if strings.Contains(s, `"hysteria2"`) {
			if strings.Contains(s, "/certificates/local/") {
				items = append(items, DoctorItem{Name: "Hysteria2 QUIC 证书", Category: "security", Status: "fail", Summary: "Hysteria2 证书误指向 Caddy local 内部自签证书", Detail: "客户端将拒绝自签证书握手，请执行安全自愈或重新同步证书路径"})
			} else if validCrt, _ := deps.LookupValidCaddyCert(domain); validCrt != "" && !strings.Contains(s, validCrt) {
				items = append(items, DoctorItem{Name: "Hysteria2 QUIC 证书", Category: "security", Status: "warn", Summary: "Hysteria2 证书路径与最新 ACME 证书不一致", Detail: "可执行安全自愈自动同步至最新 ACME 证书并重载 sing-box"})
			} else {
				items = append(items, DoctorItem{Name: "Hysteria2 QUIC 证书", Category: "security", Status: "ok", Summary: "UDP 443 (QUIC/H3) 证书链与 TCP 443 保持一致且有效"})
			}
		}
	}
	return items
}
func checkRealitySNIItems(_ context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	sni := "swdist.apple.com"
	if cfg != nil && cfg.Server.Sni != "" {
		sni = cfg.Server.Sni
	}
	latency, tlsVer, err := deps.ProbeRealitySNI(sni)
	if err != nil {
		return docItem("Reality 伪装目标探测", "security", "warn", fmt.Sprintf("无法握手伪装域名 %s: %v", sni, err), "建议更换为响应更快的 Apple/Microsoft 官方域名以保障抗封锁效果")
	}
	return docItem("Reality 伪装目标探测", "security", "ok", fmt.Sprintf("目标 SNI [%s] 握手正常 (延迟: %d ms, TLS %s)", sni, latency.Milliseconds(), cmp.Or(tlsVer, "未知")), "")
}
func checkSubhubItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	code, _, err := deps.HTTPGetStatus("http://"+subhub.DefaultListenAddr+"/healthz", 2*time.Second)
	if err != nil || code != http.StatusOK {
		code, _, err = deps.HTTPGetStatus("http://"+subhub.DefaultListenAddr+"/", 2*time.Second)
	}
	if err == nil && code == http.StatusOK {
		return docItem("SubHub 订阅聚合", "services", "ok", "本地 3001 端口原生引擎响应正常 (HTTP 200)", "")
	}
	return docItem("SubHub 订阅聚合", "services", "warn", "本地 3001 端口未响应", "可执行 'singctl sr sub restart' 检查 SubHub 订阅聚合服务状态")
}
func checkWARPAndUnlockItems(_ context.Context, _ *config.Config, deps Deps) []DoctorItem {
	unlock := deps.CheckMediaUnlock()
	if unlock == nil {
		return nil
	}
	items := docItem("VPS 原生出口画像", "network", "ok", FormatProfileSummary(&unlock.Direct), fmt.Sprintf("出口公网 IP: %s (%s)", unlock.Direct.ExitIP, unlock.Direct.ExitLoc))
	if unlock.WARP.Available {
		return append(items, docItem("WARP 分流出口画像", "network", "ok", FormatProfileSummary(&unlock.WARP), fmt.Sprintf("出口公网 IP: %s (%s)", unlock.WARP.ExitIP, unlock.WARP.ExitLoc))...)
	}
	return append(items, docItem("WARP 分流出口画像", "network", "warn", "WARP 服务未运行或 40000 端口未就绪", "若需要海外流媒体/AI 解锁增强，可运行 'singctl sr install warp'")...)
}
func FormatProfileSummary(p *ExitProfile) string {
	list := make([]string, 0, 4)
	if p.OpenAI.Status == "unlocked" {
		list = append(list, fmt.Sprintf("OpenAI [%s]", cmp.Or(p.OpenAI.Region, "OK")))
	} else {
		list = append(list, "OpenAI [受阻]")
	}
	list = append(list, cmp.Or(map[string]string{"unlocked": "Netflix [完整解锁]", "partially_unlocked": "Netflix [仅自制剧]"}[p.Netflix.Status], "Netflix [未解锁]"))
	if p.YouTube.Status == "unlocked" {
		list = append(list, "YouTube [原生]")
	}
	if p.Google.Status == "unlocked" {
		list = append(list, "Google [无验证码]")
	}
	return strings.Join(list, " | ")
}
func checkWebTerminalItems(_ context.Context, cfg *config.Config, deps Deps) []DoctorItem {
	if cfg == nil || !cfg.Server.WebTerminal.Enabled {
		return nil
	}
	rawCA := strings.TrimSpace(cfg.Server.WebTerminal.MtlsCA)
	caPath := deploy.NormalizeMtlsCAPath(rawCA)
	caOK, legacyCfg := deps.FileNonEmpty(caPath), rawCA != "" && deploy.IsLegacyCaddyMtlsCAPath(rawCA)
	var items []DoctorItem
	switch {
	case caOK && !legacyCfg:
		items = docItem("Web 终端 mTLS 证书", "security", "ok", fmt.Sprintf("CA 信任池正常 (%s)", caPath), "")
	case caOK && legacyCfg:
		items = docItem("Web 终端 mTLS 证书", "security", "warn", fmt.Sprintf("CA 证书已在 %s 就绪，但配置仍指向旧路径 %s", caPath, rawCA), "运行 'singctl sr sync' 可自动收敛配置并清理废弃的 /etc/caddy/mtls 目录")
	default:
		items = docItem("Web 终端 mTLS 证书", "security", "fail", fmt.Sprintf("Web 终端已启用，但 mTLS CA 证书缺失 (%s)", caPath), "请运行 'singctl sr term install' 重新生成 mTLS 证书并恢复 Caddy 网关")
	}
	gottyActive, wstunnelActive := deps.IsServiceActive("gotty"), deps.IsServiceActive("wstunnel")
	if gottyActive && wstunnelActive {
		return append(items, docItem("Web 终端后台服务 (gotty/wstunnel)", "services", "ok", "gotty 与 wstunnel 均运行中", "")...)
	}
	return append(items, docItem("Web 终端后台服务 (gotty/wstunnel)", "services", "warn", fmt.Sprintf("gotty=%v, wstunnel=%v", gottyActive, wstunnelActive), "运行 'singctl sr term status' 或 'singctl sr term install' 检查/启动 Web 终端服务")...)
}
