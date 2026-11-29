// 文件职责：验证 netx 本机私网筛选、ECS 子网映射、DNS 解析、带宽折算与可注入公网 IP / GeoTag 探针。
package netx_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"singctl/internal/common/netx"
)

func TestNetx_IPSubnetDNSProberAndBandwidth(t *testing.T) {
	cands := []netx.InterfaceCandidate{{Name: "pppoe-wan", Up: true, IPv4Addrs: []string{"203.0.113.5"}}, {Name: "tun0", Up: true, IPv4Addrs: []string{"10.8.0.1"}}, {Name: "br-lan", Up: true, IPv4Addrs: []string{"192.168.1.1"}}}
	resolvedConf := filepath.Join(t.TempDir(), "resolved.conf")
	_ = os.WriteFile(resolvedConf, []byte("[Resolve]\nDNS=223.5.5.5#dns.alidns.com\n"), 0600)
	dns, err := netx.ParseSystemdResolvedConf(resolvedConf)
	r, c, i := netx.ParseIPIPNetOutput("当前 IP：198.51.100.2  来自于：中国 浙江 杭州  电信")
	if !netx.IsPrivateIP("192.168.1.1") || !netx.IsPrivateIP("10.0.0.1") || !netx.IsPrivateIP("172.16.5.4") || netx.IsPrivateIP("198.51.100.10") ||
		netx.ToIPv4Subnet24("202.101.172.35") != "202.101.172.0/24" || !netx.IsPublicAnycastDNS("223.5.5.5") || netx.IsPublicAnycastDNS("202.101.172.35") ||
		netx.ResolveClientSubnet(t.Context(), "202.101.172.35") != "202.101.172.0/24" || netx.LookupRegionalISPSubnet("浙江", "杭州", "电信") != "202.101.172.0/24" ||
		r != "浙江" || c != "杭州" || i != "电信" || netx.SelectPrimaryLANIPv4(cands, "pppoe-wan") != "192.168.1.1" ||
		netx.ParseUbusLANStatusIP([]byte(`{"ipv4-address":[{"address":"192.168.8.1"}]}`)) != "192.168.8.1" ||
		!slices.Equal(netx.ParseUbusInterfaceDNS([]byte(`{"interface":[{"interface":"wan","up":true,"dns-server":["127.0.0.1","202.101.172.35"]}]}`)), []string{"202.101.172.35"}) ||
		err != nil || !slices.Equal(dns, []string{"223.5.5.5"}) {
		t.Fatal("netx subnet/dns mismatch")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/echo-ip":
			_, _ = w.Write([]byte("203.0.113.42\n"))
		case "/geo/203.0.113.42":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "country": "Japan", "countryCode": "JP", "city": "Tokyo"})
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	prober := &netx.Prober{HTTPClient: srv.Client(), PublicIPEndpoints: []string{srv.URL + "/echo-ip"}, IPAPIBaseURL: srv.URL + "/geo/"}
	ip := prober.DiscoverPublicIP(t.Context())
	t.Cleanup(func() { netx.ResetDiscoveredPublicIPForTest(); netx.ResetDiscoveredLocationTagForTest() })
	netx.ResetDiscoveredLocationTagForTest()
	emptyTag := netx.CachedLocationTag()
	netx.SetDiscoveredPublicIPForTest("198.51.100.9")
	netx.SetDiscoveredLocationTagForTest("sea")
	origSpeed := netx.SpeedTestFn
	t.Cleanup(func() { netx.SpeedTestFn = origSpeed })
	netx.SpeedTestFn = func() (float64, float64, time.Duration, string, error) {
		return 50.0, 200.0, 10 * time.Millisecond, "Mock", nil
	}
	up, down, err := netx.MeasureHy2Bandwidth()
	if ip != "203.0.113.42" || prober.DiscoverLocationTag(t.Context(), ip) != "jp" || prober.DiscoverLocationTag(t.Context(), "192.168.1.1") != "" ||
		netx.CityCountryToTag("Los Angeles", "US") != "los" || netx.CityCountryToTag("Singapore", "SG") != "sg" || netx.SanitizeTag("  US-West_01!! ") != "us-west_01" ||
		emptyTag != "" || netx.CachedLocationTag() != "sea" || netx.DiscoverPublicIP() != "198.51.100.9" || netx.DiscoverLocationTag("") != "sea" || err != nil || up != 40 || down != 180 {
		t.Fatal("prober/bandwidth failed")
	}
}

func TestLocalLANIPv4_And_Cached(t *testing.T) {
	t.Parallel()
	v4, v6, err := netx.LocalIPsCached()
	if err != nil && v4 == "" && v6 == "" {
		t.Skipf("no usable LAN interface: %v", err)
	}
	if got := netx.LocalLANIPv4(); got != v4 {
		t.Fatalf("LocalLANIPv4()=%q != %q", got, v4)
	}
}

func BenchmarkLocalLANIPv4(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = netx.LocalLANIPv4()
	}
}
