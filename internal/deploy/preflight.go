package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"singctl/internal/common/socktune"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/ntp"
	"strings"
	"time"
)

type PreflightReport struct {
	PublicIPv4, PublicIPv6 string
	DNSMatches             bool
	DNSErrors              []string
	IsCFProxy, TokenValid  bool
	TokenMsg               string
	BusyPorts              []int
	BBREnabled             bool
	ClockChecked           bool
	ClockOffsetMs          float64
	ClockWarning           string
}

func EvaluateClockSkew(offsetMs float64) (level, message string) {
	absMs := math.Abs(offsetMs)
	switch {
	case absMs > 30000:
		return "fail", fmt.Sprintf("系统时钟偏差过大 (%.1fs > 30s)，ACME TLS 证书与 Reality/SS-2022 握手可能失败，请先校准时间", absMs/1000.0)
	case absMs > 5000:
		return "warn", fmt.Sprintf("系统时钟存在偏差 (%.1fs > 5s)，建议启用 Chrony 或同步时间", absMs/1000.0)
	default:
		return "ok", fmt.Sprintf("系统时钟精准 (SNTP 偏移 %+.1f ms)", offsetMs)
	}
}

func RunPreflight(cfg *config.Config, fixBBR bool) (*PreflightReport, error) {
	logger.Info("🔍 开始执行服务端部署前环境与网络预检...")
	report := &PreflightReport{}
	report.PublicIPv4, report.PublicIPv6 = detectServerPublicIP()
	if report.PublicIPv4 != "" {
		logger.Success("  ✓ 检测到公网 IPv4: %s", report.PublicIPv4)
	} else {
		logger.Warn("  ⚠ 未检测到公网 IPv4 (可能处于纯 IPv6 或 NAT 环境)")
	}
	if report.PublicIPv6 != "" {
		logger.Info("  ➜ 检测到公网 IPv6: %s", report.PublicIPv6)
	}
	if domain := cfg.Server.GetNodeDomain(); domain != "" {
		if ips, err := net.LookupIP(domain); err != nil {
			msg := fmt.Sprintf("域名 %s 暂未解析成功: %v", domain, err)
			report.DNSErrors = append(report.DNSErrors, msg)
			logger.Warn("    ⚠ %s", msg)
		} else {
			var ipStrs []string
			for _, ip := range ips {
				s := ip.String()
				ipStrs = append(ipStrs, s)
				if s == report.PublicIPv4 || (report.PublicIPv6 != "" && s == report.PublicIPv6) {
					report.DNSMatches = true
				}
				if IsCloudflareIP(ip) {
					report.IsCFProxy = true
				}
			}
			joined := strings.Join(ipStrs, ", ")
			switch {
			case report.IsCFProxy:
				msg := fmt.Sprintf("域名 %s 当前解析到 Cloudflare CDN 代理节点 (已开启小黄云)", domain)
				report.DNSErrors = append(report.DNSErrors, msg)
				logger.Error("    🚨 严重警告: 检测到域名 [%s] 解析为 Cloudflare CDN 节点 IP (%s)！", domain, joined)
			case report.DNSMatches:
				logger.Success("  ✓ 域名 %s 解析与当前服务器公网 IP 匹配 (%s) [灰云直连]", domain, joined)
			default:
				msg := fmt.Sprintf("域名 %s 解析为 [%s], 与当前公网 IP [%s] 不一致", domain, joined, report.PublicIPv4)
				report.DNSErrors = append(report.DNSErrors, msg)
				logger.Warn("    ⚠ %s", msg)
			}
		}
	}
	if cfg.Server.CFDNSKey != "" {
		report.TokenValid, report.TokenMsg = verifyCloudflareToken(cfg.Server.CFDNSKey)
		if report.TokenValid {
			logger.Success("  ✓ Cloudflare API Token 校验通过: %s", report.TokenMsg)
		} else {
			logger.Warn("  ⚠ Cloudflare API Token 校验异常: %s", report.TokenMsg)
		}
	}
	report.BusyPorts = checkBusyPorts(80, 443)
	if len(report.BusyPorts) == 0 {
		logger.Success("  ✓ 核心端口 80, 443 空闲可用")
	} else {
		for _, p := range report.BusyPorts {
			logger.Warn("  ⚠ 端口 %d 已被占用 (可能已被现有 caddy/nginx/apache 占用)", p)
		}
	}
	if fixBBR {
		if res, err := socktune.Apply(context.Background(), socktune.ProfileServer, socktune.ApplyRequest{}, socktune.Env{}); err != nil {
			logger.Warn("  ⚠ QUIC/UDP Socket 缓冲自动优化未完全生效 (非致命): %v", err)
			if !isBBREnabled() {
				_ = enableBBR()
			}
		} else {
			logger.Success("  ✓ %s", res.Status.Summary)
		}
	}
	if report.BBREnabled = isBBREnabled(); report.BBREnabled {
		logger.Success("  ✓ Linux 内核 TCP BBR 加速已启用")
	}
	clockCtx, clockCancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	if probe, pErr := ntp.ProbeDefaultClockOffset(clockCtx); pErr == nil {
		report.ClockChecked, report.ClockOffsetMs = true, probe.OffsetMs
		lvl, msg := EvaluateClockSkew(probe.OffsetMs)
		switch lvl {
		case "ok":
			logger.Success("  ✓ %s (%s)", msg, probe.Server)
		case "warn":
			report.ClockWarning = msg
			logger.Warn("  ⚠ %s", msg)
		default:
			report.ClockWarning = msg
			logger.Error("  🚨 %s", msg)
		}
	}
	clockCancel()
	logger.Success("预检完成。\n")
	return report, nil
}
func DetectServerPublicIP() (string, string) { return detectServerPublicIP() }
func fetchIPString(client *http.Client, url string, wantV6 bool) string {
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	ipStr := strings.TrimSpace(string(b))
	ip := net.ParseIP(ipStr)
	if ip == nil || (wantV6 && ip.To4() != nil) {
		return ""
	}
	return ipStr
}
func detectServerPublicIP() (string, string) {
	client := &http.Client{Timeout: 3 * time.Second}
	ipv4 := fetchIPString(client, "https://api.ipify.org", false)
	if ipv4 == "" {
		ipv4 = fetchIPString(client, "https://ip.sb", false)
	}
	return ipv4, fetchIPString(client, "https://api64.ipify.org", true)
}
func verifyCloudflareToken(token string) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/user/tokens/verify", nil)
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, "网络请求失败: " + err.Error()
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, err.Error()
	}
	var res struct {
		Success bool `json:"success"`
		Result  struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &res) != nil {
		return false, "解析 Cloudflare 响应失败"
	}
	if res.Success && res.Result.Status == "active" {
		return true, "Token 有效且处于活跃状态 (Status: active)"
	}
	return false, fmt.Sprintf("Token 无效或权限不足 (HTTP %d；请确认使用的是 Edit zone DNS 模板创建的 API Token，勿填 Global API Key)", resp.StatusCode)
}
func checkBusyPorts(ports ...int) []int {
	var busy []int
	for _, p := range ports {
		if ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p)); err != nil {
			busy = append(busy, p)
		} else {
			_ = ln.Close()
		}
	}
	return busy
}
func isBBREnabled() bool {
	data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	return err == nil && strings.Contains(strings.TrimSpace(string(data)), "bbr")
}
func EnableBBR() error { return enableBBR() }
func enableBBR() error {
	_ = exec.Command("modprobe", "tcp_bbr").Run()
	content := "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n"
	if err := os.WriteFile("/etc/sysctl.d/99-singctl-bbr.conf", []byte(content), 0644); err != nil {
		f, err := os.OpenFile("/etc/sysctl.conf", os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, _ = f.WriteString("\n" + content)
	}
	_ = exec.Command("sysctl", "--system").Run()
	_ = exec.Command("sysctl", "-p").Run()
	return nil
}

var cfCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

func IsCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range cfCIDRs {
		if _, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet.Contains(ip) {
			return true
		}
	}
	return false
}
