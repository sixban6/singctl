//go:build !windows

// 文件职责：在 Unix（OpenWrt ubus/uci、systemd-resolved、NetworkManager、macOS scutil）上解析真实上游 IPv4 DNS。
package netx

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/sysinfo"
)

func systemDNS() ([]string, error) {
	var privateFallback []string
	for _, method := range []func() []string{
		getDNSFromOpenWrtUbus, getDNSFromOpenWrtUCI, getDNSFromRouterDHCP,
		getDNSFromSystemdResolved, getDNSFromNetworkManager, getDNSFromMacOSScutil,
		func() []string { return firstNonEmptyResolv("/etc/resolv.conf") },
	} {
		servers := method()
		if len(servers) == 0 {
			continue
		}
		var pub []string
		for _, s := range servers {
			if !IsPrivateIP(s) {
				pub = append(pub, s)
			} else {
				privateFallback = append(privateFallback, s)
			}
		}
		if len(pub) > 0 {
			return deduplicateStrings(pub), nil
		}
	}
	if !sysinfo.IsOpenWrt() && len(privateFallback) > 0 {
		lanV4, _, _ := localIPs()
		var usable []string
		for _, s := range deduplicateStrings(privateFallback) {
			if s != lanV4 {
				usable = append(usable, s)
			}
		}
		if len(usable) > 0 {
			return usable, nil
		}
	}
	return []string{"223.5.5.5", "119.29.29.29"}, nil
}

func runLookPathOutput(timeout time.Duration, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	return execx.Output(context.Background(), timeout, name, args...)
}

func firstNonEmptyResolv(paths ...string) []string {
	for _, p := range paths {
		if s := filterLocalAddresses(parseResolvConf(p)); len(s) > 0 {
			return s
		}
	}
	return nil
}

func getDNSFromOpenWrtUbus() []string {
	out, err := runLookPathOutput(2*time.Second, "ubus", "call", "network.interface", "dump")
	if err != nil || len(out) == 0 {
		return nil
	}
	return ParseUbusInterfaceDNS(out)
}

func ParseUbusInterfaceDNS(raw []byte) []string {
	var dump struct {
		Interface []struct {
			Interface string   `json:"interface"`
			Up        bool     `json:"up"`
			DNSServer []string `json:"dns-server"`
		} `json:"interface"`
	}
	if json.Unmarshal(raw, &dump) != nil {
		return nil
	}
	var wan, other []string
	for _, iface := range dump.Interface {
		if !iface.Up || len(iface.DNSServer) == 0 {
			continue
		}
		name := strings.ToLower(iface.Interface)
		if name == "loopback" || name == "lan" {
			continue
		}
		if strings.HasPrefix(name, "wan") || strings.Contains(name, "pppoe") || strings.Contains(name, "modem") {
			wan = append(wan, iface.DNSServer...)
		} else {
			other = append(other, iface.DNSServer...)
		}
	}
	return filterLocalAddresses(append(wan, other...))
}

func getDNSFromOpenWrtUCI() []string {
	out, err := runLookPathOutput(1500*time.Millisecond, "uci", "-q", "get", "dhcp.@dnsmasq[0].resolvfile")
	if err != nil {
		return nil
	}
	if path := strings.TrimSpace(string(out)); path != "" {
		return filterLocalAddresses(parseResolvConf(path))
	}
	return nil
}

func getDNSFromRouterDHCP() []string {
	paths := []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/var/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto", "/var/resolv.conf.auto", "/tmp/resolv.conf.d/base"}
	for _, pat := range []string{"/tmp/resolv.conf.d/*", "/var/resolv.conf.d/*", "/tmp/resolv.conf*"} {
		if matches, err := filepath.Glob(pat); err == nil {
			for _, m := range matches {
				if filepath.Base(m) != "resolv.conf" {
					paths = append(paths, m)
				}
			}
		}
	}
	var collected []string
	for _, p := range deduplicateStrings(paths) {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			collected = append(collected, filterLocalAddresses(parseResolvConf(p))...)
		}
	}
	return deduplicateStrings(collected)
}

func parseResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var servers []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if line := strings.TrimSpace(sc.Text()); strings.HasPrefix(line, "nameserver") {
			if fields := strings.Fields(line); len(fields) >= 2 && net.ParseIP(fields[1]) != nil {
				servers = append(servers, fields[1])
			}
		}
	}
	return servers
}

func parseColonIPs(raw []byte, prefix string) []string {
	var servers []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if prefix != "" && !strings.HasPrefix(strings.TrimSpace(line), prefix) {
			continue
		}
		if _, rhs, ok := strings.Cut(line, ":"); ok {
			for field := range strings.FieldsSeq(rhs) {
				if net.ParseIP(field) != nil {
					servers = append(servers, field)
				}
			}
		}
	}
	return filterLocalAddresses(servers)
}

func getDNSFromSystemdResolved() []string {
	if s := firstNonEmptyResolv("/run/systemd/resolve/resolv.conf"); len(s) > 0 {
		return s
	}
	if servers, err := ParseSystemdResolvedConf("/etc/systemd/resolved.conf"); err == nil {
		if filtered := filterLocalAddresses(servers); len(filtered) > 0 {
			return filtered
		}
	}
	if out, err := runLookPathOutput(1500*time.Millisecond, "resolvectl", "dns"); err == nil && len(out) > 0 {
		return parseColonIPs(out, "")
	}
	return nil
}

func ParseSystemdResolvedConf(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var servers []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key = strings.TrimSpace(key); key != "DNS" && key != "FallbackDNS" {
			continue
		}
		for token := range strings.FieldsSeq(rhs) {
			if addr, _, hasHash := strings.Cut(token, "#"); hasHash && addr != "" {
				token = addr
			}
			if net.ParseIP(token) != nil {
				servers = append(servers, token)
			}
		}
	}
	return servers, nil
}

func getDNSFromNetworkManager() []string {
	if s := firstNonEmptyResolv("/run/NetworkManager/no-stub-resolv.conf", "/run/NetworkManager/resolv.conf", "/var/run/NetworkManager/no-stub-resolv.conf", "/var/run/NetworkManager/resolv.conf"); len(s) > 0 {
		return s
	}
	if out, err := runLookPathOutput(1500*time.Millisecond, "nmcli", "-t", "-f", "IP4.DNS", "dev", "show"); err == nil && len(out) > 0 {
		return parseColonIPs(out, "")
	}
	return nil
}

func getDNSFromMacOSScutil() []string {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if out, err := runLookPathOutput(1500*time.Millisecond, "scutil", "--dns"); err == nil && len(out) > 0 {
		return parseColonIPs(out, "nameserver[")
	}
	return nil
}

func filterLocalAddresses(servers []string) []string {
	var realServers []string
	for _, s := range servers {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() && !ip4.IsMulticast() && !isReservedLocalIPv4(ip4) {
				realServers = append(realServers, ip4.String())
			}
		}
	}
	return deduplicateStrings(realServers)
}

func deduplicateStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen, out := make(map[string]struct{}, len(in)), make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
