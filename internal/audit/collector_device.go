// 文件职责：负责局域网 DHCP/ARP/IPv6 邻居表设备目录解析、旁路由反向 PTR 解析、本机网口 IP 识别与 POSIX 时区对齐。
package audit

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/platform/rtnl"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	ptrPositiveTTL      = 10 * time.Minute
	ptrNegativeTTL      = 2 * time.Minute
	ptrLookupBudgetWait = 150 * time.Millisecond
	ptrMaxLookupsPerRun = 8
	ptrMaxCacheEntries  = 512
)

type ptrCacheEntry struct {
	name      string
	expiresAt time.Time
}
type lanDeviceInfo struct{ Name, MAC string }

func FormatFriendlyDeviceName(cfg *config.Config, ipStr, macStr, fallback string) string {
	if cfg == nil {
		return fallback
	}
	display, fqdn, ok := cfg.HomeDomain.LookupFriendlyName(ipStr, macStr)
	if !ok || fqdn == "" {
		return fallback
	}
	aliasPrefix := fqdn
	if dot := strings.IndexByte(fqdn, '.'); dot > 0 {
		aliasPrefix = fqdn[:dot]
	}
	if display == "" || strings.EqualFold(display, aliasPrefix) || strings.EqualFold(display, fqdn) {
		return fqdn
	}
	return display + " (" + fqdn + ")"
}
func auditFileFingerprint(path string) string {
	fp, _ := auditFileFingerprintWithSize(path)
	return fp
}
func auditFileFingerprintWithSize(path string) (string, int) {
	if strings.TrimSpace(path) == "" {
		return "", 0
	}
	info, err := os.Stat(path)
	if err != nil {
		return path + "|missing", 0
	}
	sz := info.Size()
	return fmt.Sprintf("%s|%d|%d", path, info.ModTime().UnixNano(), sz), int(sz)
}
func ParseIPv6Neighbors(raw string) map[string]string {
	out := make(map[string]string)
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		if addr, err := netip.ParseAddr(fields[0]); err == nil && addr.Unmap().Is6() {
			if llIdx := slices.Index(fields, "lladdr"); llIdx >= 0 && llIdx+1 < len(fields) {
				if mac := strings.ToLower(strings.TrimSpace(fields[llIdx+1])); mac != "" && mac != "00:00:00:00:00:00" && strings.Contains(mac, ":") {
					out[addr.Unmap().String()] = mac
				}
			}
		}
	}
	return out
}
func scanFieldsFile(path string, fn func(f []string)) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			fn(strings.Fields(line))
		}
	}
}
func (c *Collector) resolveLANDevicesLocked() map[string]lanDeviceInfo {
	now := c.currentTimeLocked()
	if c.deviceRefreshInterval > 0 && c.cachedMergedLANDevs != nil && !c.lanDevsFetchedAt.IsZero() &&
		now.Sub(c.lanDevsFetchedAt) >= 0 && now.Sub(c.lanDevsFetchedAt) < c.deviceRefreshInterval {
		return c.cachedMergedLANDevs
	}
	var fpBuilder strings.Builder
	for _, p := range []string{c.hostsFile, c.odhcpdHostsFile} {
		if p != "" {
			fpBuilder.WriteByte(';')
			fpBuilder.WriteString(auditFileFingerprint(p))
		}
	}
	for _, p := range c.leaseFiles {
		if p != "" {
			fpBuilder.WriteByte(';')
			fpBuilder.WriteString(auditFileFingerprint(p))
		}
	}
	leaseFp := fpBuilder.String()
	arpFp := auditFileFingerprint(c.arpFile)
	ipv6TTL := cmp.Or(c.ipv6RefreshInterval, 15*time.Second)
	needIPv6Refresh := (c.ipv6NeighCmdFunc != nil || c.rtnlClient != nil || (!c.customEndpoints && runtime.GOOS == "linux")) &&
		(c.ipv6NeighCache == nil || c.ipv6NeighFetchedAt.IsZero() || now.Sub(c.ipv6NeighFetchedAt) < 0 || now.Sub(c.ipv6NeighFetchedAt) >= ipv6TTL)
	if !needIPv6Refresh && c.cachedMergedLANDevs != nil && c.cachedLeaseFp == leaseFp && c.cachedArpFp == arpFp && c.cachedIPv6Stamp.Equal(c.ipv6NeighFetchedAt) {
		return c.cachedMergedLANDevs
	}
	var base map[string]lanDeviceInfo
	if c.cachedLeaseDevs != nil && c.cachedLeaseFp == leaseFp {
		base = maps.Clone(c.cachedLeaseDevs)
	} else {
		base = make(map[string]lanDeviceInfo)
		for _, hostPath := range []string{
			c.hostsFile, c.odhcpdHostsFile} {
			scanFieldsFile(hostPath, func(f []string) {
				if len(f) >= 2 && f[1] != "localhost" && !strings.HasPrefix(f[1], "ip6-") {
					if addr, err := netip.ParseAddr(f[0]); err == nil {
						prev := base[addr.Unmap().String()]
						prev.Name = cmp.Or(f[1], prev.Name)
						base[addr.Unmap().String()] = prev
					}
				}
			})
		}
		for _, path := range c.leaseFiles {
			scanFieldsFile(path, func(f []string) {
				if len(f) >= 4 && net.ParseIP(f[2]) != nil {
					host := f[3]
					if host == "*" {
						host = ""
					}
					prev := base[f[2]]
					base[f[2]] = lanDeviceInfo{Name: cmp.Or(host, prev.Name), MAC: cmp.Or(strings.ToLower(strings.TrimSpace(f[1])), prev.MAC)}
				}
			})
		}
		c.cachedLeaseDevs, c.cachedLeaseFp = maps.Clone(base), leaseFp
	}
	scanFieldsFile(c.arpFile, func(f []string) {
		if len(f) >= 4 && net.ParseIP(f[0]) != nil && strings.Contains(f[3], ":") {
			if mac := strings.ToLower(strings.TrimSpace(f[3])); mac != "00:00:00:00:00:00" {
				prev := base[f[0]]
				prev.MAC = cmp.Or(prev.MAC, mac)
				base[f[0]] = prev
			}
		}
	})
	if needIPv6Refresh {
		if c.ipv6NeighCmdFunc != nil {
			if out, err := c.ipv6NeighCmdFunc(); err == nil {
				c.ipv6NeighCache, c.ipv6NeighFetchedAt = ParseIPv6Neighbors(string(out)), now
			}
		} else {
			nlClient := c.rtnlClient
			if nlClient == nil {
				nlClient = rtnl.Default()
			}
			if entries, err := nlClient.ListNeighbors(6); err == nil {
				next := make(map[string]string, len(entries))
				for _, e := range entries {
					if e.IP.Is6() && e.MAC != "" {
						next[e.IP.String()] = strings.ToLower(e.MAC)
					}
				}
				c.ipv6NeighCache, c.ipv6NeighFetchedAt = next, now
			} else if ipBin, lpErr := exec.LookPath("ip"); lpErr == nil {
				if out, cmdErr := exec.Command(ipBin, "-6", "neigh", "show").Output(); cmdErr == nil {
					c.ipv6NeighCache, c.ipv6NeighFetchedAt = ParseIPv6Neighbors(string(out)), now
				}
			}
		}
	}
	for ip6, mac := range c.ipv6NeighCache {
		prev := base[ip6]
		prev.MAC = cmp.Or(prev.MAC, mac)
		base[ip6] = prev
	}
	if len(base) > 0 {
		macNames := make(map[string]string, len(base))
		nameMACs := make(map[string]string, len(base))
		dupName := make(map[string]bool)
		for ip, info := range base {
			mac := strings.ToLower(strings.TrimSpace(info.MAC))
			if mac != "" && info.Name != "" && info.Name != ip {
				if existing, exists := macNames[mac]; !exists || (isIPv4Literal(ip) && existing != info.Name) {
					macNames[mac] = info.Name
				}
				lowerName := strings.ToLower(strings.TrimSpace(info.Name))
				if prevMAC, exists := nameMACs[lowerName]; !exists {
					nameMACs[lowerName] = mac
				} else if prevMAC != mac {
					dupName[lowerName] = true
				}
			}
		}
		for ip, info := range base {
			mac := strings.ToLower(strings.TrimSpace(info.MAC))
			if mac != "" && info.Name == "" && macNames[mac] != "" {
				info.Name = macNames[mac]
				base[ip] = info
			} else if mac == "" && info.Name != "" && info.Name != ip {
				lowerName := strings.ToLower(strings.TrimSpace(info.Name))
				if !dupName[lowerName] && nameMACs[lowerName] != "" {
					info.MAC = nameMACs[lowerName]
					base[ip] = info
				}
			}
		}
	}
	c.cachedMergedLANDevs, c.lanDevsFetchedAt = base, now
	c.cachedArpFp, c.cachedIPv6Stamp = arpFp, c.ipv6NeighFetchedAt
	return base
}
func collectLocalInterfaceIPs() map[string]bool {
	out := map[string]bool{"127.0.0.1": true, "::1": true}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if v.IP != nil {
					out[v.IP.String()] = true
				}
			case *net.IPAddr:
				if v.IP != nil {
					out[v.IP.String()] = true
				}
			}
		}
	}
	return out
}
func normalizeSourceDeviceIP(rawIP string, selfIPs map[string]bool, devDir map[string]lanDeviceInfo) string {
	ipStr := strings.TrimSpace(rawIP)
	if ipStr == "" || selfIPs[ipStr] {
		return "127.0.0.1"
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return ipStr
	}
	if ip.IsLoopback() {
		return "127.0.0.1"
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return ipStr
		}
		return "127.0.0.1"
	}
	if addr, err := netip.ParseAddr(ipStr); err == nil {
		canon := addr.Unmap().String()
		if _, knownLAN := devDir[canon]; !selfIPs[canon] && knownLAN {
			return canon
		}
	}
	return "127.0.0.1"
}
func InitProcessLocalTimezone() { sysinfo.InitLocalTimezone() }
func ResolveLocalLocationFromFiles(tzFile, uciFile string) *time.Location {
	return sysinfo.ResolveLocalLocationFromFiles(tzFile, uciFile)
}
func ParsePOSIXTZLocation(spec string) *time.Location {
	return sysinfo.ParsePOSIXTZLocation(spec)
}
func NormalizePTRHostname(raw string) string {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if s == "" || s == "*" || strings.ContainsAny(s, " \t\r\n;|&$`\"'<>\\/") {
		return ""
	}
	for _, suffix := range []string{".lan", ".home", ".local", ".arpa"} {
		if len(s) > len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix) {
			s = strings.TrimSpace(s[:len(s)-len(suffix)])
			break
		}
	}
	if s == "" || s == "*" || strings.EqualFold(s, "localhost") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}
func (c *Collector) enrichSideRouterPTRDevicesLocked(ctx context.Context, devDir map[string]lanDeviceInfo, selfIPs map[string]bool, candidateIPs []string) {
	if c.cfg == nil || !c.cfg.Gateway.IsSideRouter() || len(candidateIPs) == 0 {
		return
	}
	mainIP := strings.TrimSpace(c.cfg.Gateway.MainRouterIP)
	addr, err := netip.ParseAddr(mainIP)
	if mainIP == "" || err != nil || !addr.Is4() || (c.ptrLookupFunc == nil && c.customEndpoints) {
		return
	}
	mainIP = addr.String()
	ctx, now := cmp.Or(ctx, context.Background()), c.currentTimeLocked()
	if c.ptrCache == nil {
		c.ptrCache = make(map[string]ptrCacheEntry)
	}
	var needLookup []string
	seen := make(map[string]struct{}, len(candidateIPs))
	mutatedDir := false
	for _, rawIP := range candidateIPs {
		ipStr := normalizeSourceDeviceIP(rawIP, selfIPs, devDir)
		if ipStr == "" || ipStr == "127.0.0.1" || ipStr == "::1" || selfIPs[ipStr] {
			continue
		}
		if _, dup := seen[ipStr]; dup {
			continue
		}
		seen[ipStr] = struct{}{}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		if addr = addr.Unmap(); !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
			continue
		}
		canonIP := addr.String()
		if localInfo, inLease := c.cachedLeaseDevs[canonIP]; inLease && localInfo.Name != "" && localInfo.Name != canonIP {
			continue
		}
		if cached, ok := c.ptrCache[canonIP]; ok && now.Before(cached.expiresAt) {
			if cached.name != "" {
				info := devDir[canonIP]
				if info.Name == "" || info.Name == canonIP {
					info.Name = cached.name
					devDir[canonIP] = info
					mutatedDir = true
				}
			}
			continue
		}
		if len(needLookup) < ptrMaxLookupsPerRun {
			needLookup = append(needLookup, canonIP)
		}
	}
	if len(needLookup) == 0 {
		if mutatedDir {
			c.cachedMergedLANDevs = maps.Clone(devDir)
			c.profileSeq++
		}
		return
	}
	lookupFn := c.ptrLookupFunc
	if lookupFn == nil {
		targetDNS := net.JoinHostPort(mainIP, "53")
		dialer := &net.Dialer{
			Timeout: ptrLookupBudgetWait, Control: ptrBypassDialControl}
		resolver := &net.Resolver{
			PreferGo: true, Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(dctx, network, targetDNS)
			}}
		lookupFn = func(lctx context.Context, ip string) (string, error) {
			names, err := resolver.LookupAddr(lctx, ip)
			if err != nil || len(names) == 0 {
				return "", err
			}
			return names[0], nil
		}
	}
	lctx, cancel := context.WithTimeout(ctx, ptrLookupBudgetWait)
	defer cancel()
	type ptrResult struct{ ip, name string }
	results := make([]ptrResult, len(needLookup))
	var wg sync.WaitGroup
	for i, ip := range needLookup {
		wg.Go(func() {
			if rawName, err := lookupFn(lctx, ip); err == nil {
				results[i] = ptrResult{ip, NormalizePTRHostname(rawName)}
			} else {
				results[i] = ptrResult{ip: ip}
			}
		})
	}
	wg.Wait()
	if len(c.ptrCache)+len(results) > ptrMaxCacheEntries {
		maps.DeleteFunc(c.ptrCache, func(_ string, e ptrCacheEntry) bool {
			return !now.Before(e.expiresAt)
		})
		if len(c.ptrCache)+len(results) > ptrMaxCacheEntries {
			clear(c.ptrCache)
		}
	}
	for _, res := range results {
		ttl := ptrNegativeTTL
		if res.name != "" {
			ttl = ptrPositiveTTL
			info := devDir[res.ip]
			info.Name = cmp.Or(res.name, info.Name)
			devDir[res.ip] = info
		}
		c.ptrCache[res.ip] = ptrCacheEntry{name: res.name, expiresAt: now.Add(ttl)}
	}
	c.cachedMergedLANDevs = maps.Clone(devDir)
}
