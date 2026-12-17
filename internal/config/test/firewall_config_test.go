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
