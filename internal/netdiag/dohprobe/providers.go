// 文件职责：维护公共 DoH/DoT 提供商域名/IP 指纹库、DNS 归属族系归一化及连接特征匹配纯函数。
package dohprobe

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

var (
	tsCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	tsULA6Prefix  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

const packedDoHHosts = "Cloudflare DoH=cloudflare-dns.com,one.one.one.one,chrome.cloudflare-dns.com|Cloudflare DoH (Firefox)=mozilla.cloudflare-dns.com|" +
	"Cloudflare DoH (Security)=security.cloudflare-dns.com|Cloudflare DoH (Family)=family.cloudflare-dns.com|Cloudflare ODoH=odoh.cloudflare-dns.com|" +
	"Google Public DoH=dns.google,dns.google.com|Google Public DoH64=dns64.dns.google|Quad9 DoH=dns.quad9.net,dns9.quad9.net,dns10.quad9.net,dns11.quad9.net|" +
	"阿里公共 DNS (AliDNS DoH)=dns.alidns.com|腾讯 DNSPod DoH=doh.pub,sm2.doh.pub,dns.pub|腾讯 DNSPod DoT=dot.pub|" +
	"360 安全 DNS (DoH)=doh.360.cn|360 安全 DNS (DoT)=dot.360.cn|360 安全 DNS=dns.360.cn|NextDNS DoH=dns.nextdns.io,doh.dns.nextdns.io|" +
	"AdGuard Public DoH=dns.adguard-dns.com,dns.adguard.com,unfiltered.adguard-dns.com,family.adguard-dns.com|" +
	"OpenDNS DoH=doh.opendns.com,dns.opendns.com|Cisco Umbrella / OpenDNS DoH=doh.umbrella.com|DNS.SB DoH=doh.dns.sb,dns.sb|" +
	"CleanBrowsing DoH=doh.cleanbrowsing.org|Mullvad DoH=dns.mullvad.net,doh.mullvad.net|Apple Encrypted DNS=doh.dns.apple.com|" +
	"Apple iCloud Private Relay=mask.icloud.com,mask-h2.icloud.com|Control D DoH=dns.controld.com,freedns.controld.com"

const packedDoHIPs = "Cloudflare DoH=1.1.1.1,1.0.0.1,1.1.1.2,1.0.0.2,1.1.1.3,1.0.0.3,2606:4700:4700::1111,2606:4700:4700::1001|" +
	"Google Public DoH=8.8.8.8,8.8.4.4,2001:4860:4860::8888,2001:4860:4860::8844|Quad9 DoH=9.9.9.9,149.112.112.112,2620:fe::fe,2620:fe::9|" +
	"阿里公共 DNS (AliDNS DoH)=223.5.5.5,223.6.6.6,2400:3200::1,2400:3200:baba::1|腾讯 DNSPod DoH=119.29.29.29,1.12.12.12,120.53.53.53,2402:4e00::|" +
	"AdGuard Public DoH=94.140.14.14,94.140.15.15,2a10:50c0::ad1:ff,2a10:50c0::ad2:ff|OpenDNS DoH=208.67.222.222,208.67.220.220"

func unpackProviderMap(packed string) map[string]string {
	m := make(map[string]string, 40)
	for rec := range strings.SplitSeq(packed, "|") {
		if prov, keys, ok := strings.Cut(rec, "="); ok {
			for k := range strings.SplitSeq(keys, ",") {
				m[k] = prov
			}
		}
	}
	return m
}

var getDoHMaps = sync.OnceValues(func() (map[string]string, map[string]string) {
	return unpackProviderMap(packedDoHHosts), unpackProviderMap(packedDoHIPs)
})

func NormalizeIPString(raw string) string {
	s := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "["), "]")
	if z := strings.LastIndexByte(s, '%'); z > 0 {
		s = s[:z]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func IsPrivateLANAddr(rawIP string) bool {
	addr, err := netip.ParseAddr(NormalizeIPString(rawIP))
	return err == nil && !addr.Unmap().IsLoopback() && !tsCGNATPrefix.Contains(addr.Unmap()) &&
		!tsULA6Prefix.Contains(addr.Unmap()) && (addr.Unmap().IsPrivate() || addr.Unmap().IsLinkLocalUnicast())
}

func matchDoHHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	hostMap, _ := getDoHMaps()
	if p, ok := hostMap[h]; ok {
		return p
	}
	for dom, p := range hostMap {
		if strings.HasSuffix(h, "."+dom) {
			return p
		}
	}
	return ""
}

const packedDNSFamilies = "google:google|8.8.,2001:4860:|;cloudflare:cloudflare|1.1.1.,1.0.0.,172.68.,172.69.,172.70.,172.71.,2400:cb00:,2606:4700:|;" +
	"quad9:quad9,woodynet||9.9.9.9,149.112.112.112;alibaba:alibaba,alicloud,alidns,aliyun,阿里|223.5.,223.6.|;" +
	"tencent:tencent,dnspod,腾讯||119.29.29.29,1.12.12.12,120.53.53.53;adguard:adguard||94.140.14.14,94.140.15.15;" +
	"nextdns:nextdns||;opendns:opendns,cisco||208.67.222.222,208.67.220.220;baidu:baidu,百度||180.76.76.76;" +
	"360:360||;114dns:114,nanjing xinfeng||;chinanet:chinanet,chinatelecom,电信||;unicom:unicom,联通||;cmcc:cmcc,china mobile,移动||"

func NormalizeDNSOrgFamily(isp, rawIP string) string {
	lower, normIP := strings.ToLower(strings.TrimSpace(isp)), NormalizeIPString(rawIP)
	for rec := range strings.SplitSeq(packedDNSFamilies, ";") {
		fam, spec, _ := strings.Cut(rec, ":")
		parts := strings.Split(spec, "|")
		for _, k := range strings.Split(parts[0], ",") {
			if k != "" && strings.Contains(lower, k) {
				return fam
			}
		}
		for _, p := range strings.Split(parts[1], ",") {
			if p != "" && strings.HasPrefix(normIP, p) {
				return fam
			}
		}
		for _, ip := range strings.Split(parts[2], ",") {
			if ip != "" && normIP == ip {
				return fam
			}
		}
	}
	return lower
}

func dedupBrowserSamples(samples []EDNSSample) []EDNSSample {
	seen, out := make(map[string]struct{}, len(samples)), make([]EDNSSample, 0, len(samples))
	for _, item := range samples {
		ip := NormalizeIPString(item.DNSIP)
		if _, dup := seen[ip]; ip == "" || dup {
			continue
		}
		seen[ip] = struct{}{}
		item.DNSIP, item.CountryCode, item.Country, item.ISP = ip, strings.ToUpper(strings.TrimSpace(item.CountryCode)), strings.TrimSpace(item.Country), strings.TrimSpace(item.ISP)
		out = append(out, item)
	}
	return out
}

type matchedPublicDoHConn struct {
	Endpoint   EndpointMatch
	Key        string
	IsRejected bool
}

func matchPublicDoHConn(c ClashConn, clientIPSet map[string]struct{}) (matchedPublicDoHConn, bool) {
	src := NormalizeIPString(c.SourceIP)
	if _, mine := clientIPSet[src]; src == "" || !mine {
		return matchedPublicDoHConn{}, false
	}
	port := strings.TrimSpace(c.DestPort)
	if port != "443" && port != "853" {
		return matchedPublicDoHConn{}, false
	}
	destIP := NormalizeIPString(c.DestIP)
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cmp.Or(c.Host, c.SniffHost)), "."))
	provider := cmp.Or(matchDoHHost(c.Host), matchDoHHost(c.SniffHost))
	if provider == "" && (host == "" || host == destIP) {
		_, ipMap := getDoHMaps()
		provider = ipMap[destIP]
	}
	if provider == "" {
		return matchedPublicDoHConn{}, false
	}
	isRejected := strings.EqualFold(strings.TrimSpace(c.Rule), "REJECT") ||
		slices.ContainsFunc(c.Chains, func(ch string) bool {
			l := strings.ToLower(strings.TrimSpace(ch))
			return l == "reject" || l == "block"
		})
	return matchedPublicDoHConn{
		Endpoint:   EndpointMatch{Provider: provider, Host: host, DestIP: destIP, DestPort: port, SourceIP: src, Network: c.Network, Rule: c.Rule},
		Key:        cmp.Or(strings.TrimSpace(c.ID), fmt.Sprintf("%s|%s|%s|%s", src, destIP, port, host)),
		IsRejected: isRejected,
	}, true
}
