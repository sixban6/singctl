// 文件职责：验证 5 维 DNS 泄漏实测、运营商骨干网评分、UDP QoS 差分、购机建议与 Hysteria2 带宽 0600 写回。
package netdiag_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/gateway"
	"singctl/internal/netdiag"
	"singctl/internal/testkit"
)

func startMockUDPServer(t *testing.T, handler func(qname string, qtype uint16) ([]net.IP, []string)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 17 {
				continue
			}
			pkt := buf[:n]
			qname, qend := decodeMockQName(pkt, 12)
			if qend+4 > len(pkt) {
				continue
			}
			qtype := binary.BigEndian.Uint16(pkt[qend : qend+2])
			ips, txts := handler(qname, qtype)
			resp := append([]byte{pkt[0], pkt[1], 0x81, 0x80, 0x00, 0x01}, 0, 0, 0, 0, 0, 0)
			binary.BigEndian.PutUint16(resp[6:8], uint16(len(ips)+len(txts)))
			resp = append(resp, pkt[12:qend+4]...)
			for _, ip := range ips {
				resp = append(resp, 0xC0, 0x0C)
				if qtype == netdiag.DNSTypeAAAA && ip.To16() != nil && ip.To4() == nil {
					resp = binary.BigEndian.AppendUint16(resp, netdiag.DNSTypeAAAA)
					resp = binary.BigEndian.AppendUint16(resp, 1)
					resp = binary.BigEndian.AppendUint32(resp, 60)
					resp = binary.BigEndian.AppendUint16(resp, 16)
					resp = append(resp, ip.To16()...)
				} else if ip4 := ip.To4(); ip4 != nil {
					resp = binary.BigEndian.AppendUint16(resp, netdiag.DNSTypeA)
					resp = binary.BigEndian.AppendUint16(resp, 1)
					resp = binary.BigEndian.AppendUint32(resp, 60)
					resp = binary.BigEndian.AppendUint16(resp, 4)
					resp = append(resp, ip4...)
				}
			}
			for _, txt := range txts {
				resp = append(resp, 0xC0, 0x0C)
				if qtype == netdiag.DNSTypeHTTPS {
					resp = binary.BigEndian.AppendUint16(resp, netdiag.DNSTypeHTTPS)
					resp = binary.BigEndian.AppendUint16(resp, 1)
					resp = binary.BigEndian.AppendUint32(resp, 60)
					resp = binary.BigEndian.AppendUint16(resp, 3)
					resp = append(resp, 0x00, 0x01, 0x00)
					continue
				}
				resp = binary.BigEndian.AppendUint16(resp, netdiag.DNSTypeTXT)
				resp = binary.BigEndian.AppendUint16(resp, 1)
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, uint16(1+len(txt)))
				resp = append(resp, byte(len(txt)))
				resp = append(resp, []byte(txt)...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func decodeMockQName(msg []byte, offset int) (string, int) {
	var parts []string
	cur := offset
	for cur < len(msg) {
		l := int(msg[cur])
		cur++
		if l == 0 || cur+l > len(msg) {
			break
		}
		parts = append(parts, string(msg[cur:cur+l]))
		cur += l
	}
	return strings.Join(parts, "."), cur
}

func TestGenerateAdvice_CarrierMatrixAndHy2Tuning(t *testing.T) {
	adv1 := netdiag.GenerateAdvice(&netdiag.ISPInfo{Type: netdiag.ISPTelecom}, &netdiag.PingResult{Port: 443, Jitter: 5 * time.Millisecond, QualityLevel: "极佳"}, &netdiag.TraceResult{RouteType: "CN2_GIA"}, true)
	if adv1.RecommendedProtocol != netdiag.ProtocolVLESSReality || adv1.CarrierMatchScore != 98 {
		t.Fatalf("CN2_GIA low-loss: %+v", adv1)
	}

	adv2 := netdiag.GenerateAdvice(&netdiag.ISPInfo{Type: netdiag.ISPTelecom}, &netdiag.PingResult{
		Port: 443, LossRate: 18.5, Jitter: 90 * time.Millisecond,
		TCP: &netdiag.PingResult{RTTs: []time.Duration{180 * time.Millisecond}, LossRate: 2.0},
		UDP: &netdiag.PingResult{Received: 0, LossRate: 100.0},
	}, &netdiag.TraceResult{RouteType: "163"}, false)
	if adv2.RecommendedProtocol != netdiag.ProtocolHysteria2 || adv2.SuggestedHy2Down != 80 || adv2.CarrierMatchScore != 45 || !strings.Contains(adv2.ProtocolReason, "未响应 QUIC 握手") {
		t.Fatalf("163 heavy-loss: %+v", adv2)
	}

	qosPing := &netdiag.PingResult{Port: 443, LossRate: 6.0, Jitter: 40 * time.Millisecond, TCP: &netdiag.PingResult{RTTs: []time.Duration{150 * time.Millisecond}, LossRate: 1.0}, UDP: &netdiag.PingResult{Received: 5, LossRate: 28.0}}
	for _, tc := range []struct {
		isp   netdiag.ISPType
		route string
	}{
		{netdiag.ISPTelecom, "CN2_GT"}, {netdiag.ISPTelecom, "CU9929"}, {netdiag.ISPTelecom, "CMIN2"},
		{netdiag.ISPUnicom, "CU9929"}, {netdiag.ISPUnicom, "CU4837"}, {netdiag.ISPUnicom, "CN2_GIA"},
		{netdiag.ISPMobile, "CMIN2"}, {netdiag.ISPMobile, "CMI"}, {netdiag.ISPMobile, "UNKNOWN"}, {netdiag.ISPOverseas, "UNKNOWN"},
	} {
		if adv := netdiag.GenerateAdvice(&netdiag.ISPInfo{Type: tc.isp}, qosPing, &netdiag.TraceResult{RouteType: tc.route}, true); adv.SuggestedHy2Down != 120 || !strings.Contains(adv.ProtocolReason, "UDP QoS") {
			t.Fatalf("QoS (%s,%s): %+v", tc.isp, tc.route, adv)
		}
	}

	for _, isp := range []*netdiag.ISPInfo{
		nil,
		{Type: netdiag.ISPTelecom, Country: "CN", Region: "SH", City: "Shanghai", IP: "198.51.100.1"},
		{Type: netdiag.ISPUnicom, Country: "CN", Region: "BJ", City: "Beijing", IP: "198.51.100.2"},
		{Type: netdiag.ISPMobile, Country: "CN", Region: "GD", City: "Shenzhen", IP: "198.51.100.3"},
		{Type: netdiag.ISPOverseas, Country: "US", IP: "203.0.113.5"},
	} {
		if strings.TrimSpace(netdiag.GetTailoredCarrierAdvice(isp)) == "" {
			t.Fatalf("empty carrier guide for %+v", isp)
		}
	}

	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	testkit.WriteFile0600(t, cfgPath, []byte("hy2:\n  up: 10\n  down: 50\n"))
	if err := netdiag.ApplyHy2Config(cfgPath, 30, 200); err != nil {
		t.Fatalf("ApplyHy2Config: %v", err)
	}
	if raw, _ := os.ReadFile(cfgPath); !strings.Contains(string(raw), "up: 30") || !strings.Contains(string(raw), "down: 200") {
		t.Fatalf("ApplyHy2Config:\n%s", string(raw))
	}
}

func TestDNSLeakPipelineAndHelpers(t *testing.T) {
	if c, cc, isp := netdiag.ParseEDNSGeo("United States - Google LLC"); c != "United States" || cc != "US" || isp != "Google LLC" {
		t.Fatalf("ParseEDNSGeo US: %q %q %q", c, cc, isp)
	}
	if _, cc, isp := netdiag.ParseEDNSGeo("China - China Telecom"); cc != "CN" || isp != "China Telecom" {
		t.Fatalf("ParseEDNSGeo CN: %q %q", cc, isp)
	}
	if !netdiag.SameIPv6Prefix48("2001:db8:abcd:1::10", "2001:db8:abcd:ff::99") || netdiag.SameIPv6Prefix48("2001:db8:abcd:1::10", "2001:db8:9999:1::10") {
		t.Fatal("SameIPv6Prefix48 failed")
	}

	safeDNS := startMockUDPServer(t, func(qname string, qtype uint16) ([]net.IP, []string) {
		switch {
		case qtype == netdiag.DNSTypeTXT && qname == "o-o.myaddr.l.google.com":
			return nil, []string{"203.0.113.53", "edns0-client-subnet 198.51.100.0/24"}
		case qtype == netdiag.DNSTypeA && (qname == "www.google.com" || qname == "github.com"):
			return []net.IP{net.ParseIP("203.0.113.80")}, nil
		case qtype == netdiag.DNSTypeAAAA && qname == "www.bilibili.com":
			return []net.IP{netip.MustParseAddr("2001:db8:1::10").AsSlice()}, nil
		default:
			return nil, nil
		}
	})
	leakedDNS := startMockUDPServer(t, func(qname string, qtype uint16) ([]net.IP, []string) {
		switch {
		case qtype == netdiag.DNSTypeTXT && qname == "o-o.myaddr.l.google.com":
			return nil, []string{"192.0.2.99", "edns0-client-subnet 192.0.2.0/24"}
		case qtype == netdiag.DNSTypeA:
			return []net.IP{net.ParseIP("203.0.113.80")}, nil
		case qtype == netdiag.DNSTypeAAAA && qname == "www.google.com":
			return []net.IP{netip.MustParseAddr("2001:db8:2::44").AsSlice()}, nil
		default:
			return nil, nil
		}
	})
	httpsLeakDNS := startMockUDPServer(t, func(qname string, qtype uint16) ([]net.IP, []string) {
		switch {
		case qtype == netdiag.DNSTypeTXT && qname == "o-o.myaddr.l.google.com":
			return nil, []string{"203.0.113.53", "edns0-client-subnet 198.51.100.0/24"}
		case qtype == netdiag.DNSTypeA && (qname == "www.google.com" || qname == "github.com"):
			return []net.IP{net.ParseIP("203.0.113.80")}, nil
		case qtype == netdiag.DNSTypeAAAA && qname == "www.bilibili.com":
			return []net.IP{netip.MustParseAddr("2001:db8:1::10").AsSlice()}, nil
		case qtype == netdiag.DNSTypeHTTPS && qname == "www.google.com":
			return nil, []string{"https-rr"}
		default:
			return nil, nil
		}
	})

	lookupOverseas := func(_ context.Context, ip string) (*netdiag.ISPInfo, error) {
		if ip == "192.0.2.99" || ip == "192.0.2.55" {
			return &netdiag.ISPInfo{IP: ip, Country: "China", CountryCode: "CN", ISP: "China Telecom"}, nil
		}
		return &netdiag.ISPInfo{IP: ip, Country: "United States", CountryCode: "US", ISP: "Google LLC"}, nil
	}
	lookupHome := func(context.Context) (*netdiag.ISPInfo, error) {
		return &netdiag.ISPInfo{IP: "192.0.2.88", Country: "China", CountryCode: "CN", ISP: "China Telecom"}, nil
	}
	baseOpts := func(dns string) netdiag.DNSLeakTestOptions {
		return netdiag.DNSLeakTestOptions{
			IPv6Mode: "cn_only", GatewayMode: "main", SingBoxRunning: true, AdGuardHealthy: true,
			PrimaryDNS: dns, PlaintextProbeDNS: dns, SkipTCP6Dial: true, LookupISP: lookupOverseas, LookupHomeISP: lookupHome,
		}
	}

	oSafe := baseOpts(safeDNS)
	oSafe.IPv6Status = gateway.IPv6StatusInfo{IsOpenWrt: true, DnsmasqFilterAAAA: "0", DnsmasqForwardMax: "1024", LANPrefixes: []string{"2001:db8:1::/64"}}
	if rep := netdiag.RunDNSLeakTest(t.Context(), oSafe); rep.Verdict != "safe" || rep.OverseasResolver == nil || rep.OverseasResolver.IP != "203.0.113.53" || rep.OverseasResolver.CountryCode != "US" {
		t.Fatalf("safe cn_only: %+v", rep)
	}
	if rep := netdiag.RunDNSLeakTest(t.Context(), baseOpts(leakedDNS)); rep.Verdict != "leaked" {
		t.Fatalf("leaked setup: %+v", rep)
	}
	oHTTPS := baseOpts(httpsLeakDNS)
	oHTTPS.SkipMultiProbe = true
	if rep := netdiag.RunDNSLeakTest(t.Context(), oHTTPS); rep.Verdict != "leaked" {
		t.Fatalf("https type 65 leak: %+v", rep)
	}

	for _, tc := range []struct {
		name string
		st   gateway.IPv6StatusInfo
	}{
		{"ra_dns", gateway.IPv6StatusInfo{IsOpenWrt: true, DnsmasqFilterAAAA: "0", DnsmasqForwardMax: "1024", LANPrefixes: []string{"2001:db8:1::/64"}, RADNSAnnounce: true}},
		{"fwd_missing", gateway.IPv6StatusInfo{IsOpenWrt: true, DnsmasqFilterAAAA: "0", LANPrefixes: []string{"2001:db8:1::/64"}}},
		{"fwd_150", gateway.IPv6StatusInfo{IsOpenWrt: true, DnsmasqFilterAAAA: "0", DnsmasqForwardMax: "150", LANPrefixes: []string{"2001:db8:1::/64"}}},
	} {
		oWarn := baseOpts(safeDNS)
		oWarn.SkipMultiProbe = true
		oWarn.IPv6Status = tc.st
		if rep := netdiag.RunDNSLeakTest(t.Context(), oWarn); rep.Verdict != "warning" {
			t.Fatalf("%s expected warning, got %q", tc.name, rep.Verdict)
		}
	}

	// Multi-round aggregation, mixed CN leak, and /48 IPv6 leak.
	oMulti := baseOpts(safeDNS)
	oMulti.GatewayRounds = 4
	oMulti.EgressProber = func(context.Context) *netdiag.EgressMatrix {
		return &netdiag.EgressMatrix{
			DomesticIPv4: &netdiag.EgressEndpoint{IP: "192.0.2.88", Country: "中国", CountryCode: "CN", ISP: "电信", Reachable: true},
			DomesticIPv6: &netdiag.EgressEndpoint{IP: "2001:db8:1111:1::2", CountryCode: "CN", Reachable: true},
			OverseasIPv4: &netdiag.EgressEndpoint{IP: "198.51.100.44", CountryCode: "US", Reachable: true},
			OverseasIPv6: &netdiag.EgressEndpoint{Reachable: false, Error: "AAAA blocked"},
		}
	}
	oMulti.MultiProbeFetcher = func(_ context.Context, round int) (*netdiag.EDNSProbeResult, error) {
		if round%2 == 0 {
			return &netdiag.EDNSProbeResult{DNSIP: "203.0.113.53", DNSGeo: "United States - Google LLC", EDNSIP: "198.51.100.0"}, nil
		}
		return &netdiag.EDNSProbeResult{DNSIP: "203.0.113.54", DNSGeo: "Japan - Cloudflare, Inc."}, nil
	}
	mRep := netdiag.RunDNSLeakTest(t.Context(), oMulti)
	if mRep.Verdict != "safe" || mRep.GatewayRounds != 4 || len(mRep.DNSServers) != 2 || mRep.DNSServers[0].Hits != 3 || mRep.DNSServers[1].CountryCode != "JP" || mRep.DNSServers[1].Hits != 2 {
		t.Fatalf("multi-round safe: %+v", mRep)
	}

	oMixed := oMulti
	oMixed.EgressProber = func(context.Context) *netdiag.EgressMatrix {
		return &netdiag.EgressMatrix{DomesticIPv4: &netdiag.EgressEndpoint{IP: "192.0.2.88", CountryCode: "CN", Reachable: true}, OverseasIPv6: &netdiag.EgressEndpoint{Reachable: false}}
	}
	oMixed.MultiProbeFetcher = func(_ context.Context, round int) (*netdiag.EDNSProbeResult, error) {
		if round == 2 {
			return &netdiag.EDNSProbeResult{DNSIP: "192.0.2.55", DNSGeo: "China - China Telecom"}, nil
		}
		return &netdiag.EDNSProbeResult{DNSIP: "203.0.113.53", DNSGeo: "United States - Google LLC"}, nil
	}
	if mixRep := netdiag.RunDNSLeakTest(t.Context(), oMixed); mixRep.Verdict != "leaked" || len(mixRep.DNSServers) == 0 || !mixRep.DNSServers[0].Leaked || mixRep.DNSServers[0].IP != "192.0.2.55" {
		t.Fatalf("mixed leak: %+v", mixRep)
	}

	oV6 := baseOpts(safeDNS)
	oV6.SkipMultiProbe = true
	oV6.EgressProber = func(context.Context) *netdiag.EgressMatrix {
		return &netdiag.EgressMatrix{
			DomesticIPv4: &netdiag.EgressEndpoint{IP: "192.0.2.88", CountryCode: "CN", Reachable: true},
			DomesticIPv6: &netdiag.EgressEndpoint{IP: "2001:db8:abcd:1::2", CountryCode: "CN", Reachable: true},
			OverseasIPv6: &netdiag.EgressEndpoint{IP: "2001:db8:abcd:2::99", CountryCode: "CN", Reachable: true},
		}
	}
	if v6Rep := netdiag.RunDNSLeakTest(t.Context(), oV6); v6Rep.Verdict != "leaked" {
		t.Fatalf("/48 IPv6 egress leak: %+v", v6Rep)
	}
}
