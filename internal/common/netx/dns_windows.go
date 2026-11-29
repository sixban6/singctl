//go:build windows

// 文件职责：在 Windows 平台上通过 ipconfig / PowerShell / 注册表解析系统上游 IPv4 DNS。
package netx

import (
	"context"
	"net"
	"regexp"
	"strings"
	"time"

	"singctl/internal/common/execx"
)

var (
	winIPv4Re     = regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
	winDNSSplitRe = regexp.MustCompile(`[,\s]+`)
)

func systemDNS() ([]string, error) {
	for _, fn := range []func() ([]string, error){getDNSFromIPConfig, getDNSFromPowerShell, getDNSFromRegistry} {
		if servers, err := fn(); err == nil && len(servers) > 0 {
			return servers, nil
		}
	}
	return []string{"223.5.5.5", "119.29.29.29"}, nil
}

func getDNSFromIPConfig() ([]string, error) {
	out, err := execx.Output(context.Background(), 3*time.Second, "ipconfig", "/all")
	if err != nil {
		return nil, err
	}
	var servers []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if lower := strings.ToLower(strings.TrimSpace(line)); strings.Contains(lower, "dns server") || strings.Contains(lower, "dns 服务器") {
			servers = append(servers, winIPv4Re.FindAllString(line, -1)...)
		}
	}
	return filterWinLocalAddresses(servers), nil
}

func getDNSFromPowerShell() ([]string, error) {
	out, err := execx.Output(context.Background(), 4*time.Second, "powershell", "-Command",
		"Get-DnsClientServerAddress | Where-Object {$_.AddressFamily -eq 'IPv4'} | Select-Object -ExpandProperty ServerAddresses")
	if err != nil {
		return nil, err
	}
	var servers []string
	for line := range strings.SplitSeq(string(out), "\n") {
		servers = append(servers, strings.TrimSpace(line))
	}
	return filterWinLocalAddresses(servers), nil
}

func getDNSFromRegistry() ([]string, error) {
	out, err := execx.Output(context.Background(), 3*time.Second, "reg", "query",
		`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, "/s", "/f", "NameServer", "/t", "REG_SZ")
	if err != nil {
		return nil, err
	}
	var servers []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.Contains(strings.ToUpper(line), "NAMESERVER") {
			if _, rhs, ok := strings.Cut(line, "REG_SZ"); ok {
				for _, dns := range winDNSSplitRe.Split(strings.TrimSpace(rhs), -1) {
					servers = append(servers, strings.TrimSpace(dns))
				}
			}
		}
	}
	return filterWinLocalAddresses(servers), nil
}

func filterWinLocalAddresses(servers []string) []string {
	var out []string
	for _, s := range servers {
		if ip := net.ParseIP(s); ip != nil && !ip.IsLoopback() {
			if ip4 := ip.To4(); ip4 != nil && !isReservedLocalIPv4(ip4) {
				out = append(out, ip4.String())
			}
		}
	}
	return out
}

func ParseUbusInterfaceDNS([]byte) []string             { return nil }
func ParseSystemdResolvedConf(string) ([]string, error) { return nil, nil }
