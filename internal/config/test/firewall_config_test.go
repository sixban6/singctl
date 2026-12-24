// 文件职责：覆盖 FirewallConfig SSH 速率封禁字段默认值、边界钳制、深拷贝、YAML 无损保存与 knownYAMLKeys 校验。
package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/config"
)

func TestFirewallConfig_SSHRateLimitDefaultsBoundsCloneAndYAML(t *testing.T) {
	t.Parallel()

	var zero config.FirewallConfig
	if !zero.IsEmpty() {
		t.Fatal("zero FirewallConfig should be empty")
	}
	if !zero.IsSSHRateLimitEnabled("") || !zero.IsSSHRateLimitEnabled("standard") {
		t.Fatal("SSHRateLimit should default to true in standard mode")
	}
	if zero.IsSSHRateLimitEnabled("minimal") {
		t.Fatal("SSHRateLimit should default to false in minimal mode")
	}
	if zero.EffectiveSSHRatePerHour() != 20 {
		t.Fatalf("EffectiveSSHRatePerHour() = %d, want 20", zero.EffectiveSSHRatePerHour())
	}
	if zero.EffectiveSSHRateBurst() != 15 {
		t.Fatalf("EffectiveSSHRateBurst() = %d, want 15", zero.EffectiveSSHRateBurst())
	}

	falseVal := false
	trueVal := true
	disabledMinimal := config.FirewallConfig{Mode: "minimal", SSHRateLimit: &trueVal}
	if !disabledMinimal.IsSSHRateLimitEnabled("minimal") {
		t.Fatal("explicit SSHRateLimit=true should override minimal default")
	}
	disabledStd := config.FirewallConfig{SSHRateLimit: &falseVal}
	if disabledStd.IsSSHRateLimitEnabled("standard") || disabledStd.IsEmpty() {
		t.Fatal("explicit SSHRateLimit=false should override standard default and not be empty")
	}

	for _, tc := range []struct {
		name      string
		inRate    int
		inBurst   int
		wantRate  int
		wantBurst int
	}{
		{"negative", -5, -1, 20, 15},
		{"below_min", 1, 1, 5, 3},
		{"above_max", 9999, 999, 600, 100},
		{"valid_custom", 30, 10, 30, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := config.FirewallConfig{SSHRatePerHour: tc.inRate, SSHRateBurst: tc.inBurst}
			if got := fc.EffectiveSSHRatePerHour(); got != tc.wantRate {
				t.Fatalf("rate = %d, want %d", got, tc.wantRate)
			}
			if got := fc.EffectiveSSHRateBurst(); got != tc.wantBurst {
				t.Fatalf("burst = %d, want %d", got, tc.wantBurst)
			}
		})
	}

	orig := config.Config{
		Firewall: config.FirewallConfig{
			Mode:           "standard",
			SSHRateLimit:   &falseVal,
			SSHRatePerHour: 25,
			SSHRateBurst:   12,
			Whitelist:      []string{"192.0.2.10"},
		},
	}
	cloned := orig.Clone()
	*cloned.Firewall.SSHRateLimit = true
	cloned.Firewall.Whitelist[0] = "198.51.100.1"
	if *orig.Firewall.SSHRateLimit || orig.Firewall.Whitelist[0] != "192.0.2.10" {
		t.Fatal("Clone() did not isolate Firewall.SSHRateLimit or Whitelist")
	}

	compactPath := filepath.Join(t.TempDir(), "compact.yaml")
	compactYAML := "subs:\n  - name: s1\n    url: https://example.com/sub\nfirewall:\n  ssh_rate_limit:true\n  ssh_rate_per_hour:25\n  ssh_rate_burst:12\n"
	if err := os.WriteFile(compactPath, []byte(compactYAML), 0600); err != nil {
		t.Fatalf("write compact yaml: %v", err)
	}
	parsed, err := config.Load(compactPath)
	if err != nil {
		t.Fatalf("config.Load compact firewall YAML failed: %v", err)
	}
	if parsed.Firewall.SSHRateLimit == nil || !*parsed.Firewall.SSHRateLimit || parsed.Firewall.SSHRatePerHour != 25 || parsed.Firewall.SSHRateBurst != 12 {
		t.Fatalf("parsed compact firewall mismatch: %+v", parsed.Firewall)
	}

	seedYAML := "firewall:\n  mode: standard\n  ssh_rate_limit: false\n  ssh_rate_per_hour: 30\n  ssh_rate_burst: 10\n"
	clearedOut, err := config.SaveConfigBytesAST([]byte(seedYAML), &config.Config{
		Firewall: config.FirewallConfig{Mode: "standard"},
	})
	if err != nil {
		t.Fatalf("SaveConfigBytesAST failed: %v", err)
	}
	if strings.Contains(string(clearedOut), "ssh_rate_limit") || strings.Contains(string(clearedOut), "ssh_rate_per_hour") || strings.Contains(string(clearedOut), "ssh_rate_burst") {
		t.Fatalf("stale ssh_rate_* keys should be cleaned up when zero/nil:\n%s", string(clearedOut))
	}

	savedOut, err := config.SaveConfigBytesAST([]byte("subs: []\n"), &orig)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST with orig failed: %v", err)
	}
	if !strings.Contains(string(savedOut), "ssh_rate_limit: false") || !strings.Contains(string(savedOut), "ssh_rate_per_hour: 25") || !strings.Contains(string(savedOut), "ssh_rate_burst: 12") {
		t.Fatalf("saved YAML missing ssh_rate fields:\n%s", string(savedOut))
	}
}

func TestFirewallConfig_SSHDailyLimitAndFail2banPolicy(t *testing.T) {
	t.Parallel()

	var zero config.FirewallConfig
	if !zero.IsSSHDailyLimitEnabled() {
		t.Fatal("SSHDailyLimit should default to enabled")
	}
	if zero.EffectiveSSHDailyLimit() != 64 {
		t.Fatalf("EffectiveSSHDailyLimit() = %d, want 64", zero.EffectiveSSHDailyLimit())
	}
	if zero.EffectiveFail2banMode() != "aggressive" {
		t.Fatalf("EffectiveFail2banMode() = %q, want aggressive", zero.EffectiveFail2banMode())
	}
	if zero.EffectiveFail2banFindTime() != "6h" {
		t.Fatalf("EffectiveFail2banFindTime() = %q, want 6h", zero.EffectiveFail2banFindTime())
	}
	if zero.EffectiveFail2banMaxRetry() != 5 {
		t.Fatalf("EffectiveFail2banMaxRetry() = %d, want 5", zero.EffectiveFail2banMaxRetry())
	}
	if zero.EffectiveFail2banBanTime() != "24h" {
		t.Fatalf("EffectiveFail2banBanTime() = %q, want 24h", zero.EffectiveFail2banBanTime())
	}
	if !zero.IsFail2banIncrementEnabled() || !zero.IsFail2banRecidiveEnabled() || zero.Fail2banRecidiveAllPorts {
		t.Fatal("fail2ban policy defaults mismatch: want increment=true, recidive=true, allPorts=false")
	}

	disabledDaily := config.FirewallConfig{SSHDailyLimit: -1}
	if disabledDaily.IsSSHDailyLimitEnabled() || disabledDaily.EffectiveSSHDailyLimit() != 0 || disabledDaily.IsEmpty() {
		t.Fatalf("SSHDailyLimit=-1 should disable daily limit and not be empty: %+v", disabledDaily)
	}

	for _, tc := range []struct {
		name     string
		daily    int
		maxRetry int
		mode     string
		findTime string
		banTime  string
		wantDay  int
		wantMax  int
		wantMode string
		wantFT   string
		wantBT   string
	}{
		{"zero_defaults", 0, 0, "", "", "", 64, 5, "aggressive", "6h", "24h"},
		{"below_min", 3, 1, "ddos", "12h", "48h", 10, 2, "ddos", "12h", "48h"},
		{"above_max", 9999, 999, "extra", "1d", "7d", 2000, 50, "extra", "1d", "7d"},
		{"valid_custom", 120, 4, "NORMAL", "2h", "12h", 120, 4, "normal", "2h", "12h"},
		{"injection_fallback", 64, 5, "evil;rm", "6h;id", "24h\n[bad]", 64, 5, "aggressive", "6h", "24h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := config.FirewallConfig{
				SSHDailyLimit:    tc.daily,
				Fail2banMode:     tc.mode,
				Fail2banFindTime: tc.findTime,
				Fail2banMaxRetry: tc.maxRetry,
				Fail2banBanTime:  tc.banTime,
			}
			if got := fc.EffectiveSSHDailyLimit(); got != tc.wantDay {
				t.Fatalf("daily = %d, want %d", got, tc.wantDay)
			}
			if got := fc.EffectiveFail2banMaxRetry(); got != tc.wantMax {
				t.Fatalf("maxretry = %d, want %d", got, tc.wantMax)
			}
			if got := fc.EffectiveFail2banMode(); got != tc.wantMode {
				t.Fatalf("mode = %q, want %q", got, tc.wantMode)
			}
			if got := fc.EffectiveFail2banFindTime(); got != tc.wantFT {
				t.Fatalf("findtime = %q, want %q", got, tc.wantFT)
			}
			if got := fc.EffectiveFail2banBanTime(); got != tc.wantBT {
				t.Fatalf("bantime = %q, want %q", got, tc.wantBT)
			}
		})
	}

	orig := config.Config{
		Firewall: config.FirewallConfig{
			Mode:                     "standard",
			SSHDailyLimit:            80,
			Fail2banMode:             "ddos",
			Fail2banFindTime:         "12h",
			Fail2banMaxRetry:         3,
			Fail2banBanTime:          "48h",
			Fail2banIncrement:        new(false),
			Fail2banRecidive:         new(false),
			Fail2banRecidiveAllPorts: true,
		},
	}
	if orig.Firewall.IsFail2banIncrementEnabled() || orig.Firewall.IsFail2banRecidiveEnabled() {
		t.Fatal("explicit false pointers must disable increment and recidive")
	}
	cloned := orig.Clone()
	*cloned.Firewall.Fail2banIncrement = true
	*cloned.Firewall.Fail2banRecidive = true
	if *orig.Firewall.Fail2banIncrement || *orig.Firewall.Fail2banRecidive {
		t.Fatal("Clone() did not isolate Fail2banIncrement or Fail2banRecidive")
	}

	compactPath := filepath.Join(t.TempDir(), "compact_v3.yaml")
	compactYAML := "subs:\n  - name: s1\n    url: https://example.com/sub\nfirewall:\n  ssh_daily_limit:80\n  fail2ban_mode:ddos\n  fail2ban_findtime:12h\n  fail2ban_maxretry:3\n  fail2ban_bantime:48h\n  fail2ban_increment:false\n  fail2ban_recidive:false\n  fail2ban_recidive_all_ports:true\n"
	if err := os.WriteFile(compactPath, []byte(compactYAML), 0600); err != nil {
		t.Fatalf("write compact yaml: %v", err)
	}
	parsed, err := config.Load(compactPath)
	if err != nil {
		t.Fatalf("config.Load compact v3 firewall YAML failed: %v", err)
	}
	if parsed.Firewall.SSHDailyLimit != 80 ||
		parsed.Firewall.Fail2banMode != "ddos" ||
		parsed.Firewall.Fail2banFindTime != "12h" ||
		parsed.Firewall.Fail2banMaxRetry != 3 ||
		parsed.Firewall.Fail2banBanTime != "48h" ||
		parsed.Firewall.Fail2banIncrement == nil || *parsed.Firewall.Fail2banIncrement ||
		parsed.Firewall.Fail2banRecidive == nil || *parsed.Firewall.Fail2banRecidive ||
		!parsed.Firewall.Fail2banRecidiveAllPorts {
		t.Fatalf("parsed compact v3 firewall mismatch: %+v", parsed.Firewall)
	}

	seedYAML := "firewall:\n  mode: standard\n  ssh_daily_limit: 80\n  fail2ban_mode: ddos\n  fail2ban_findtime: 12h\n  fail2ban_maxretry: 3\n  fail2ban_bantime: 48h\n  fail2ban_increment: false\n  fail2ban_recidive: false\n  fail2ban_recidive_all_ports: true\n"
	clearedOut, err := config.SaveConfigBytesAST([]byte(seedYAML), &config.Config{
		Firewall: config.FirewallConfig{Mode: "standard"},
	})
	if err != nil {
		t.Fatalf("SaveConfigBytesAST clear failed: %v", err)
	}
	for _, staleKey := range []string{
		"ssh_daily_limit", "fail2ban_mode", "fail2ban_findtime", "fail2ban_maxretry",
		"fail2ban_bantime", "fail2ban_increment", "fail2ban_recidive", "fail2ban_recidive_all_ports",
	} {
		if strings.Contains(string(clearedOut), staleKey) {
			t.Fatalf("stale key %q should be cleaned up:\n%s", staleKey, string(clearedOut))
		}
	}

	savedOut, err := config.SaveConfigBytesAST([]byte("subs: []\n"), &orig)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST save failed: %v", err)
	}
	for _, want := range []string{
		"ssh_daily_limit: 80",
		"fail2ban_mode: ddos",
		"fail2ban_findtime: 12h",
		"fail2ban_maxretry: 3",
		"fail2ban_bantime: 48h",
		"fail2ban_increment: false",
		"fail2ban_recidive: false",
		"fail2ban_recidive_all_ports: true",
	} {
		if !strings.Contains(string(savedOut), want) {
			t.Fatalf("saved YAML missing %q:\n%s", want, string(savedOut))
		}
	}
}

func TestFirewallConfig_ServerDocSaveAndEmptyGuard(t *testing.T) {
	t.Parallel()

	serverSeed := "server: # server config\n  node_tag: \"sg\"\n  node_domain: \"node.example.com\"\n"

	tests := []struct {
		name      string
		cfg       *config.Config
		wantHasFW bool
		wantSubs  []string
		wantNoSub []string
	}{
		{
			name:      "nil_cfg_omits_firewall",
			cfg:       nil,
			wantHasFW: false,
		},
		{
			name: "empty_firewall_omits_firewall",
			cfg: &config.Config{
				Server: config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
			},
			wantHasFW: false,
		},
		{
			name: "whitelist_persists_on_server_doc_without_prior_key",
			cfg: &config.Config{
				Server:   config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
				Firewall: config.FirewallConfig{Whitelist: []string{"192.0.2.10", "198.51.100.20"}},
			},
			wantHasFW: true,
			wantSubs:  []string{"firewall:", "whitelist:", "192.0.2.10", "198.51.100.20"},
		},
		{
			name: "extra_forever_ban_persists_on_server_doc_without_prior_key",
			cfg: &config.Config{
				Server:   config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
				Firewall: config.FirewallConfig{ExtraForeverBan: []string{"203.0.113.99"}},
			},
			wantHasFW: true,
			wantSubs:  []string{"firewall:", "extra_forever_ban:", "203.0.113.99"},
		},
		{
			name: "ssh_daily_limit_positive_persists",
			cfg: &config.Config{
				Server:   config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
				Firewall: config.FirewallConfig{SSHDailyLimit: 80},
			},
			wantHasFW: true,
			wantSubs:  []string{"firewall:", "ssh_daily_limit: 80"},
		},
		{
			name: "ssh_daily_limit_disabled_persists",
			cfg: &config.Config{
				Server:   config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
				Firewall: config.FirewallConfig{SSHDailyLimit: -1},
			},
			wantHasFW: true,
			wantSubs:  []string{"firewall:", "ssh_daily_limit: -1"},
		},
		{
			name: "fail2ban_mode_persists",
			cfg: &config.Config{
				Server:   config.ServerConfig{NodeTag: "sg", NodeDomain: "node.example.com"},
				Firewall: config.FirewallConfig{Fail2banMode: "ddos"},
			},
			wantHasFW: true,
			wantSubs:  []string{"firewall:", "fail2ban_mode: ddos"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := config.SaveConfigBytesAST([]byte(serverSeed), tc.cfg)
			if err != nil {
				t.Fatalf("SaveConfigBytesAST failed: %v", err)
			}
			got := string(out)
			hasFW := strings.Contains(got, "\nfirewall:") || strings.HasPrefix(got, "firewall:")
			if hasFW != tc.wantHasFW {
				t.Fatalf("has firewall section = %v, want %v\nYAML:\n%s", hasFW, tc.wantHasFW, got)
			}
			for _, sub := range tc.wantSubs {
				if !strings.Contains(got, sub) {
					t.Fatalf("YAML missing %q:\n%s", sub, got)
				}
			}
			for _, noSub := range tc.wantNoSub {
				if strings.Contains(got, noSub) {
					t.Fatalf("YAML unexpectedly contains %q:\n%s", noSub, got)
				}
			}
			// Idempotent second save
			out2, err := config.SaveConfigBytesAST(out, tc.cfg)
			if err != nil {
				t.Fatalf("second SaveConfigBytesAST failed: %v", err)
			}
			hasFW2 := strings.Contains(string(out2), "\nfirewall:") || strings.HasPrefix(string(out2), "firewall:")
			if hasFW2 != tc.wantHasFW {
				t.Fatalf("idempotent save has firewall = %v, want %v\nYAML:\n%s", hasFW2, tc.wantHasFW, string(out2))
			}
		})
	}
}
