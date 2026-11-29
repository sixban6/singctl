package test

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	netinfo "singctl/internal/common/netx"
	"singctl/internal/testkit"
	"testing"
	"time"
)

func TestNetinfo_LiveProbeAndBenchmark(t *testing.T) {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		res, err := netinfo.Get()
		if err != nil {
			if testing.Short() {
				t.Skipf("offline in short mode: %v", err)
			}
			t.Fatalf("netinfo.Get() failed: %v", err)
		}
		chk(t, res.LANIPv4 != "" && net.ParseIP(res.LANIPv4) != nil && len(res.DNSServers) > 0 && net.ParseIP(res.DNSServers[0]) != nil &&
			(res.LANIPv6 == "" || (net.ParseIP(res.LANIPv6) != nil && net.ParseIP(res.LANIPv6).To4() == nil)), "Get()=%+v", res)
	}
	if testing.Short() {
		t.Skip("Skipping live timeout/public-IP/speedtest checks in short mode")
	}
	_, _ = netinfo.GetWithTimeout(100 * time.Millisecond)
	res, err := netinfo.GetWithTimeout(10 * time.Second)
	chk(t, err == nil && res != nil && res.PublicIP != "", "GetWithTimeout(10s)=%+v %v", res, err)
	ok(t, netinfo.RunSpeedTest())
}

func BenchmarkNetinfoGet(b *testing.B) {
	if testing.Short() {
		b.Skip("Skipping benchmark in short mode")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := netinfo.Get(); err != nil {
			b.Fatalf("netinfo.Get() failed: %v", err)
		}
	}
}

func TestNetinfo_SubnetsAnycastAndParsers(t *testing.T) {
	for _, tc := range [][4]string{
		{"浙江", "杭州", "电信", "202.101.172.0/24"}, {"Zhejiang", "Hangzhou", "China Telecom", "202.101.172.0/24"},
		{"广东", "深圳", "电信", "202.96.134.0/24"}, {"广东", "广州", "电信", "202.96.128.0/24"},
		{"江苏", "南京", "电信", "218.2.135.0/24"}, {"江苏", "苏州", "电信", "61.177.7.0/24"},
		{"北京", "北京", "联通", "202.106.0.0/24"}, {"上海", "上海", "移动", "211.136.112.0/24"},
	} {
		chk(t, netinfo.LookupRegionalISPSubnet(tc[0], tc[1], tc[2]) == tc[3], "Lookup(%s,%s,%s)", tc[0], tc[1], tc[2])
	}
	r, c, i := netinfo.ParseIPIPNetOutput("当前 IP：115.192.0.1  来自于：中国 浙江 杭州  电信")
	ubus := netinfo.ParseUbusInterfaceDNS([]byte(`{"interface":[{"interface":"loopback","up":true,"dns-server":["127.0.0.1"]},{"interface":"lan","up":true,"dns-server":["192.168.10.3"]},{"interface":"wan","up":true,"dns-server":["202.101.172.35","202.101.172.46","240e:5a::1"]}]}`))
	rcPath := filepath.Join(t.TempDir(), "resolved.conf")
	testkit.WriteFile0600(t, rcPath, []byte("[Resolve]\n# comment\nDNS=202.101.172.35#dns.telecom.cn 223.5.5.5\nFallbackDNS=119.29.29.29\n"))
	rcGot, err := netinfo.ParseSystemdResolvedConf(rcPath)
	chk(t, r == "浙江" && c == "杭州" && i == "电信" && netinfo.LookupRegionalISPSubnet(r, c, i) == "202.101.172.0/24" &&
		reflect.DeepEqual(ubus, []string{"202.101.172.35", "202.101.172.46"}) && err == nil && reflect.DeepEqual(rcGot, []string{"202.101.172.35", "223.5.5.5", "119.29.29.29"}), "parsers")
}
