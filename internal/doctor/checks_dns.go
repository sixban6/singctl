// 文件职责：实现 DNS 防劫持深度体检算子。
package doctor

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"strconv"
	"strings"
)

type dnsAntiHijackChecker struct{}

func (dnsAntiHijackChecker) ID() string { return "dns_anti_hijack" }

type dnsLocalInspection struct {
	found, isUnsafeUDP53, isSafePublicUDP53, isLoopback, isEncryptedDoX bool
	loopbackPort                                                        int
	desc                                                                string
}

func (dnsAntiHijackChecker) Run(ctx context.Context, env *Env) CheckResult {
	acc := newCheckAcc("dns_anti_hijack", "dns", "DNS 防劫持与 IPv6 策略一致性")
	dnsPort, dnsEngine, dnsEnabled := 5353, "auto", true
	if env.Config != nil {
		dnsPort, dnsEngine, dnsEnabled = env.Config.DNS.GetDNSPort(), env.Config.DNS.GetEngine(), env.Config.DNS.IsEnabled()
	}
	ipv6Mode := env.effectiveIPv6Mode()
	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	localListening := dnsEnabled && env.DialTCP(ctx, localAddr) == nil
	if localListening {
		acc.note(fmt.Sprintf("本地防劫持 DNS (%s/%s): 监听正常", dnsEngine, localAddr))
	} else if dnsEnabled {
		acc.note(fmt.Sprintf("本地防劫持 DNS (%s): 未监听", localAddr))
	} else {
		acc.note("本地外部 DNS: 已禁用")
	}
	if rawSB, err := env.ReadFile(env.SingBoxConfigPath); err == nil {
		insp := inspectSingBoxDNSLocal(rawSB)
		if !insp.found {
			acc.issue(StatusWarn, "sing-box 未找到 dns_local 解析器", "建议重新同步 sing-box 本地 DNS 配置")
			acc.fix("sync-dns-local", "一键同步 dns_local")
		} else {
			acc.note("dns_local: " + insp.desc)
			switch {
			case insp.isUnsafeUDP53:
				acc.issue(StatusFail, "", "检测到 dns_local 使用本地/私网明文 DNS，存在自环死锁与劫持风险，请切换本地防劫持引擎或安全公网兜底")
				acc.fix("sync-dns-local", "一键修复 dns_local 防劫持配置")
			case insp.isLoopback && !localListening:
				acc.issue(StatusFail, "", fmt.Sprintf("dns_local 指向 %s 但该本地 DNS 端口未监听，将导致国内域名解析中断", localAddr))
				acc.fix("sync-dns-local", "一键切换安全公网 DNS 兜底")
			case insp.isLoopback && insp.loopbackPort != dnsPort:
				acc.issue(StatusWarn, "", fmt.Sprintf("dns_local 端口 (%d) 与配置的 dns_port (%d) 不一致", insp.loopbackPort, dnsPort))
				acc.fix("sync-dns-local", "一键同步 dns_local 端口")
			case (insp.isEncryptedDoX || insp.isSafePublicUDP53) && localListening:
				acc.issue(StatusWarn, "", "本地防劫持 DNS 已在线，但 sing-box 仍处于应急兜底状态，建议同步接管")
				acc.fix("sync-dns-local", "一键接管本地防劫持 DNS")
			}
		}
	} else {
		acc.issue(StatusWarn, "未能读取 sing-box 配置以校验 dns_local", "")
	}
	if dnsEngine == "smartdns" || dnsEngine == "auto" {
		adguardRunning, smartdnsRunning := detectActiveLocalDNSProcesses(env.ProcRoot)
		if dnsEngine == "auto" && adguardRunning && !smartdnsRunning {
			acc.note("当前活跃引擎: AdGuardHome")
		} else if rawSD, err := env.ReadFile(env.SmartDNSConfPath); err == nil {
			forceAAAA := parseSmartDNSForceAAAASOA(string(rawSD))
			wantBlockAAAA := ipv6Mode == config.GatewayIPv6Off
			if wantBlockAAAA != forceAAAA {
				if wantBlockAAAA {
					acc.issue(StatusWarn, "SmartDNS 缺少 force-AAAA-SOA yes (与 ipv6_mode=off 不一致)", "纯 IPv4 模式下 SmartDNS 应开启 force-AAAA-SOA yes 以屏蔽多余 AAAA 解析")
				} else {
					acc.issue(StatusWarn, fmt.Sprintf("SmartDNS 残留 force-AAAA-SOA yes (与 ipv6_mode=%s 冲突)", ipv6Mode), "智能/全局双栈模式下需移除 force-AAAA-SOA yes，否则将阻断国内 IPv6")
				}
				acc.fix("sync-smartdns-ipv6", "一键同步 SmartDNS IPv6 策略")
			} else {
				acc.note(fmt.Sprintf("SmartDNS IPv6 策略一致 (ipv6_mode=%s, force-AAAA-SOA=%v)", ipv6Mode, forceAAAA))
			}
		}
	}
	return acc.finish("本地防劫持 DNS、dns_local 与 IPv6 策略全部健康一致", "DNS 链路存在策略漂移（SmartDNS IPv6 策略或 dns_local 未同步）", "DNS 防劫持链路存在严重隐患（明文 UDP 53 或目标本地端口未监听）")
}
func classifyUDPTarget(host string, port int, descPrefix string) dnsLocalInspection {
	if port <= 0 {
		port = 53
	}
	desc := cmp.Or(strings.TrimSpace(descPrefix), fmt.Sprintf("udp://%s:%d", host, port))
	if isLoopbackHost(host) && port != 53 {
		return dnsLocalInspection{found: true, isLoopback: true, loopbackPort: port, desc: desc}
	}
	if port == 53 && netx.IsPublicISPUnicastIPv4(net.ParseIP(strings.TrimSpace(host)), nil) {
		return dnsLocalInspection{found: true, isSafePublicUDP53: true, desc: desc + " (安全公网 DNS 兜底)"}
	}
	return dnsLocalInspection{found: true, isUnsafeUDP53: true, desc: desc + " (私网/回环自环风险)"}
}
func inspectSingBoxDNSLocal(rawJSON []byte) dnsLocalInspection {
	var doc struct {
		DNS *struct {
			Servers []struct {
				Tag, Type, Server, Address string
				ServerPort                 int `json:"server_port"`
			} `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(rawJSON, &doc); err != nil || doc.DNS == nil {
		return dnsLocalInspection{}
	}
	for _, srv := range doc.DNS.Servers {
		if srv.Tag != "dns_local" {
			continue
		}
		typ, host := strings.ToLower(strings.TrimSpace(srv.Type)), strings.TrimSpace(srv.Server)
		if typ != "" {
			switch typ {
			case "https", "tls", "quic", "h3":
				return dnsLocalInspection{found: true, isEncryptedDoX: true, desc: fmt.Sprintf("%s://%s", typ, host)}
			case "udp":
				return classifyUDPTarget(host, srv.ServerPort, "")
			case "local":
				return dnsLocalInspection{found: true, isUnsafeUDP53: true, desc: "local (明文系统 DNS)"}
			default:
				return dnsLocalInspection{found: true, desc: fmt.Sprintf("%s://%s", typ, host)}
			}
		}
		addr := strings.TrimSpace(srv.Address)
		lowerAddr := strings.ToLower(addr)
		switch {
		case strings.HasPrefix(lowerAddr, "https://"), strings.HasPrefix(lowerAddr, "tls://"),
			strings.HasPrefix(lowerAddr, "quic://"), strings.HasPrefix(lowerAddr, "h3://"):
			return dnsLocalInspection{found: true, isEncryptedDoX: true, desc: addr}
		case lowerAddr == "local" || lowerAddr == "rcode://success":
			return dnsLocalInspection{found: true, isUnsafeUDP53: lowerAddr == "local", desc: addr}
		case strings.HasPrefix(lowerAddr, "udp://"):
			if u, err := url.Parse(addr); err == nil {
				p := 53
				if v, convErr := strconv.Atoi(u.Port()); convErr == nil {
					p = v
				}
				return classifyUDPTarget(u.Hostname(), p, addr)
			}
			return dnsLocalInspection{found: true, isUnsafeUDP53: true, desc: addr + " (私网/回环自环风险)"}
		default:
			if h, pStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
				p, _ := strconv.Atoi(pStr)
				return classifyUDPTarget(h, p, addr)
			}
			return classifyUDPTarget(addr, 53, addr)
		}
	}
	return dnsLocalInspection{}
}
func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
func detectActiveLocalDNSProcesses(procRoot string) (adguardRunning, smartdnsRunning bool) {
	procs, ok := scanProcesses(procRoot)
	if !ok {
		return false, false
	}
	for _, p := range procs {
		if strings.ToLower(p.comm) == "adguardhome" || strings.Contains(strings.ToLower(p.cmdline), "adguardhome") {
			adguardRunning = true
		}
		if strings.ToLower(p.comm) == "smartdns" {
			smartdnsRunning = true
		}
	}
	return adguardRunning, smartdnsRunning
}
func parseSmartDNSForceAAAASOA(raw string) bool {
	enabled := false
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) >= 2 && strings.EqualFold(fields[0], "force-AAAA-SOA") {
			enabled = strings.EqualFold(fields[1], "yes") || fields[1] == "1" || strings.EqualFold(fields[1], "true")
		}
	}
	return enabled
}
