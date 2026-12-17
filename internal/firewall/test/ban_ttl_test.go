// 文件职责：覆盖连接管理 TTL 封禁解析（1h/24h/7d/30d/permanent）与 AntiLockoutCheck 服务端自锁拦截测试。
package firewall_test

import (
	"testing"

	"singctl/internal/config"
	"singctl/internal/firewall"
)

func TestParseBanTTL(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in        string
		wantSec   int
		wantPerm  bool
		wantError bool
	}{
		{"1h", 3600, false, false},
		{"24h", 86400, false, false},
		{"7d", 604800, false, false},
		{"30d", 2592000, false, false},
		{"permanent", 0, true, false},
		{"forever", 0, true, false},
		{"", 0, false, true},
		{"99d", 0, false, true},
		{"1h; rm -rf /", 0, false, true},
	} {
		sec, perm, err := firewall.ParseBanTTL(tc.in)
		if (err != nil) != tc.wantError {
			t.Fatalf("ParseBanTTL(%q) err=%v wantError=%v", tc.in, err, tc.wantError)
		}
		if err == nil && (sec != tc.wantSec || perm != tc.wantPerm) {
			t.Fatalf("ParseBanTTL(%q) = (%d,%v), want (%d,%v)", tc.in, sec, perm, tc.wantSec, tc.wantPerm)
		}
	}
}

func TestAntiLockoutCheck_Matrix(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Server: config.ServerConfig{ServerIP: "198.51.100.200"},
		Firewall: config.FirewallConfig{
			Whitelist: []string{"203.0.113.50", "2001:db8:abcd::/48"},
		},
	}
	guardCtx := firewall.AntiLockoutContext{
		AdminIP:   "192.0.2.99",
		MasterIPs: []string{"198.51.100.10"},
		FleetIPs:  []string{"203.0.113.11", "203.0.113.12"},
		Config:    cfg,
	}

	blocked := []string{
		"192.0.2.99",      // AdminIP
		"198.51.100.10",   // MasterIP
		"203.0.113.11",    // Fleet peer
		"198.51.100.200",  // Local ServerIP
		"203.0.113.50",    // Whitelist
		"2001:db8:abcd::5", // Whitelisted IPv6 CIDR
		"127.0.0.1",       // Loopback
		"10.0.0.5",        // RFC1918
		"100.64.1.2",      // Tailscale CGNAT
		"198.18.0.5",      // FakeIP / RFC2544
		"8.8.8.8",         // Public DNS
		"203.0.0.0/8",     // Oversized v4 CIDR
		"2001:db8::/16",   // Oversized v6 CIDR
	}
	for _, target := range blocked {
		if err := firewall.AntiLockoutCheck(target, false, guardCtx); err == nil {
			t.Fatalf("expected AntiLockoutCheck(%q) to reject", target)
		}
	}

	if err := firewall.AntiLockoutCheck("203.0.113.250", false, guardCtx); err != nil {
		t.Fatalf("expected valid external IP 203.0.113.250 to pass, got %v", err)
	}
	if err := firewall.AntiLockoutCheck("2001:db8:1234::1", true, guardCtx); err != nil {
		t.Fatalf("expected valid external IPv6 forever to pass, got %v", err)
	}
}
