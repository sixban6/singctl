// 文件职责：提供底层 UDP/DNS 探测报文编解码原语、网关 DNS 回退查询与目标 IP ISP 归属探测。
package netdiag

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func probeDNSEgressResolver(ctx context.Context, primaryDNS string) (resolverIP, ecsCIDR, viaAddr string, err error) {
	var lastErr error
	for _, srv := range candidateGatewayDNSServers(primaryDNS) {
		for _, probeHost := range []string{"o-o.myaddr.l.google.com", "whoami.ds.akahelp.net"} {
			if ans, qErr := queryDNSUDP(ctx, srv, probeHost, DNSTypeTXT); qErr == nil {
				if ip, ecs := parseResolverTXT(ans.TXTs); ip != "" {
					return ip, ecs, srv, nil
				}
			} else if lastErr == nil {
				lastErr = qErr
			}
		}
	}
	return "", "", "", cmp.Or(lastErr, errors.New("未收到有效的 DNS TXT 溯源响应"))
}
func normalizePrefixOrAddr(cand string) string {
	if pfx, err := netip.ParsePrefix(cand); err == nil {
		return pfx.String()
	}
	if addr, err := netip.ParseAddr(cand); err == nil {
		u := addr.Unmap()
		return netip.PrefixFrom(u, u.BitLen()).String()
	}
	return ""
}
func parseResolverTXT(txts []string) (resolverIP, ecsCIDR string) {
	for _, raw := range txts {
		s := strings.Trim(strings.TrimSpace(raw), `"`)
		if s == "" {
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			resolverIP = cmp.Or(resolverIP, addr.Unmap().String())
			continue
		}
		if rest, ok := strings.CutPrefix(strings.ToLower(s), "edns0-client-subnet "); ok {
			if norm := normalizePrefixOrAddr(strings.TrimSpace(rest)); norm != "" {
				ecsCIDR = norm
			}
			continue
		}
		if fields := strings.Fields(s); len(fields) == 2 {
			switch strings.ToLower(fields[0]) {
			case "ns", "ip":
				if resolverIP == "" {
					if addr, err := netip.ParseAddr(fields[1]); err == nil {
						resolverIP = addr.Unmap().String()
					}
				}
			case "ecs":
				if ecsCIDR == "" {
					ecsCIDR = normalizePrefixOrAddr(fields[1])
				}
			}
		}
	}
	return resolverIP, ecsCIDR
}
func formatResolverProfileLine(p *DNSResolverProfile) string {
	if p == nil {
		return ""
	}
	parts := []string{"解析器=" + cmp.Or(p.IP, "unknown")}
	if p.CountryCode != "" {
		parts = append(parts, "归属="+p.CountryCode)
	}
	if p.ISP != "" {
		parts = append(parts, "ISP="+p.ISP)
	}
	if p.ECS != "" {
		ecsStr := "ECS=" + p.ECS
		if p.ECSCountryCode != "" {
			ecsStr += " (" + p.ECSCountryCode + ")"
		}
		parts = append(parts, ecsStr)
	}
	return strings.Join(parts, " · ")
}
func candidateGatewayDNSServers(primaryDNS string) []string {
	if trimmed := strings.TrimSpace(primaryDNS); trimmed != "" {
		return []string{ensureDNSPort(trimmed)}
	}
	return []string{"127.0.0.1:53", "8.8.8.8:53"}
}
func ensureDNSPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), "53")
}
func queryGatewayDNS(ctx context.Context, primaryDNS, domain string, qType uint16) (dnsAnswerSet, error) {
	return queryDNSWithFallback(ctx, candidateGatewayDNSServers(primaryDNS), domain, qType)
}
func queryDNSWithFallback(ctx context.Context, servers []string, domain string, qType uint16) (dnsAnswerSet, error) {
	var lastErr error
	for _, srv := range servers {
		ans, err := queryDNSUDP(ctx, srv, domain, qType)
		if err == nil {
			return ans, nil
		}
		lastErr = err
	}
	return dnsAnswerSet{}, lastErr
}
func queryDNSUDP(ctx context.Context, serverAddr, domain string, qType uint16) (dnsAnswerSet, error) {
	pkt, txid, err := buildDNSLeakQueryPacket(domain, qType)
	if err != nil {
		return dnsAnswerSet{}, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "udp", ensureDNSPort(serverAddr))
	if err != nil {
		return dnsAnswerSet{}, err
	}
	defer conn.Close()
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(pkt); err != nil {
		return dnsAnswerSet{}, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return dnsAnswerSet{}, err
	}
	return parseDNSAnswerPacket(resp[:n], txid)
}
func buildDNSLeakQueryPacket(domain string, qType uint16) ([]byte, [2]byte, error) {
	var txid [2]byte
	_, _ = rand.Read(txid[:])
	clean := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if clean == "" {
		return nil, txid, errors.New("DNS 探测域名不能为空")
	}
	var buf bytes.Buffer
	buf.Write(txid[:])
	buf.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for label := range strings.SplitSeq(clean, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, txid, fmt.Errorf("invalid domain label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qType)
	binary.BigEndian.PutUint16(qt[2:4], 1)
	buf.Write(qt[:])
	return buf.Bytes(), txid, nil
}
func parseDNSAnswerPacket(msg []byte, expectedTxID [2]byte) (dnsAnswerSet, error) {
	var out dnsAnswerSet
	if len(msg) < 12 {
		return out, errors.New("DNS 响应报文过短")
	}
	if msg[0] != expectedTxID[0] || msg[1] != expectedTxID[1] {
		return out, errors.New("DNS 事务 ID 不匹配")
	}
	out.RCode = msg[3] & 0x0F
	if out.RCode != 0 {
		return out, fmt.Errorf("DNS RCODE=%d", out.RCode)
	}
	qdCount, anCount := int(binary.BigEndian.Uint16(msg[4:6])), int(binary.BigEndian.Uint16(msg[6:8]))
	offset := 12
	for range qdCount {
		next, err := skipDNSLeakName(msg, offset)
		if err != nil {
			return out, err
		}
		if next+4 > len(msg) {
			return out, errors.New("DNS Question 截断")
		}
		offset = next + 4
	}
	for range anCount {
		next, err := skipDNSLeakName(msg, offset)
		if err != nil {
			return out, err
		}
		if next+10 > len(msg) {
			return out, errors.New("DNS Answer 头部截断")
		}
		rrType, rdLen := binary.BigEndian.Uint16(msg[next:next+2]), int(binary.BigEndian.Uint16(msg[next+8:next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(msg) {
			return out, errors.New("DNS Answer 数据截断")
		}
		rdata := msg[rdataStart : rdataStart+rdLen]
		switch rrType {
		case DNSTypeA:
			if rdLen == 4 {
				if ip := netip.AddrFrom4([4]byte(rdata)).String(); !slices.Contains(out.As, ip) {
					out.As = append(out.As, ip)
				}
			}
		case DNSTypeAAAA:
			if rdLen == 16 {
				if ip := netip.AddrFrom16([16]byte(rdata)).Unmap().String(); !slices.Contains(out.AAAAs, ip) {
					out.AAAAs = append(out.AAAAs, ip)
				}
			}
		case DNSTypeTXT:
			var b strings.Builder
			for pos := 0; pos < len(rdata); {
				segLen := int(rdata[pos])
				pos++
				if pos+segLen > len(rdata) {
					break
				}
				b.Write(rdata[pos : pos+segLen])
				pos += segLen
			}
			if txtVal := strings.TrimSpace(b.String()); txtVal != "" {
				out.TXTs = append(out.TXTs, txtVal)
			}
		case DNSTypeHTTPS:
			out.HTTPSCount++
		}
		offset = rdataStart + rdLen
	}
	return out, nil
}
func skipDNSLeakName(msg []byte, offset int) (int, error) {
	cur := offset
	for range 128 {
		if cur >= len(msg) {
			return 0, errors.New("DNS 域名越界")
		}
		b := msg[cur]
		if b == 0 {
			return cur + 1, nil
		}
		if b&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return 0, errors.New("DNS 压缩指针截断")
			}
			return cur + 2, nil
		}
		cur += 1 + int(b)
	}
	return 0, errors.New("DNS 域名层级过深")
}
func lookupTargetISPWithFallback(ctx context.Context, ip string) (*ISPInfo, error) {
	if info, err := GetTargetISP(ctx, ip); err == nil && info != nil {
		return info, nil
	}
	return fetchIPSBWithClient(ctx, &http.Client{Timeout: 3 * time.Second}, ip)
}
