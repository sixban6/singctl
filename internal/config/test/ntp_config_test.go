// 文件职责：覆盖 NTPConfig 预设档位默认值、边界钳制、深拷贝隔离、YAML 紧凑冒号预处理及 AST 无损保存清理测试。
package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/config"
)

func TestNTPConfig_DefaultsBoundsCloneAndASTSave(t *testing.T) {
	t.Parallel()

	var zero config.NTPConfig
	if !zero.IsEmpty() {
		t.Fatal("zero NTPConfig should be empty")
	}
	if zero.EffectiveProfile() != config.NTPProfileBalanced {
		t.Fatalf("default profile = %q, want balanced", zero.EffectiveProfile())
	}
	wantServers := []string{
		"ntp.ntsc.ac.cn",
		"ntp.aliyun.com",
		"time1.cloud.tencent.com",
		"ntp.tuna.tsinghua.edu.cn",
		"ntp.tencent.com",
	}
	if got := zero.EffectiveServers(); !slices.Equal(got, wantServers) {
		t.Fatalf("default servers = %v, want %v", got, wantServers)
	}
	if !zero.EffectiveServeLAN() {
		t.Fatal("default ServeLAN should be true")
	}
	if zero.EffectiveMinSources() != 2 || zero.EffectiveMaxDelayMs() != 60 || zero.EffectiveMaxDelaySec() != 0.06 || zero.EffectiveMaxDelayRatio() != 1.5 {
		t.Fatalf("balanced defaults mismatch: min=%d delayMs=%d delaySec=%v ratio=%v",
			zero.EffectiveMinSources(), zero.EffectiveMaxDelayMs(), zero.EffectiveMaxDelaySec(), zero.EffectiveMaxDelayRatio())
	}

	strict := config.NTPConfig{Profile: " STRICT "}
	if strict.EffectiveProfile() != config.NTPProfileStrict {
		t.Fatalf("strict profile = %q", strict.EffectiveProfile())
	}
	if strict.EffectiveMinSources() != 3 || strict.EffectiveMaxDelayMs() != 30 || strict.EffectiveMaxDelaySec() != 0.03 || strict.EffectiveMaxDelayRatio() != 1.5 {
		t.Fatalf("strict defaults mismatch: min=%d delayMs=%d delaySec=%v ratio=%v",
			strict.EffectiveMinSources(), strict.EffectiveMaxDelayMs(), strict.EffectiveMaxDelaySec(), strict.EffectiveMaxDelayRatio())
	}

	if p, ok := config.NormalizeNTPProfile("bogus"); ok || p != "" {
		t.Fatalf("bogus profile should fail, got %q %v", p, ok)
	}

	clamped := config.NTPConfig{
		Profile:       "unknown",
		Servers:       []string{"  ntp.example.com ", "", "ntp.example.com", "203.0.113.10"},
		MinSources:    99,
		MaxDelayMs:    9999,
		MaxDelayRatio: 99,
	}
	if clamped.EffectiveProfile() != config.NTPProfileBalanced {
		t.Fatalf("unknown profile fallback = %q", clamped.EffectiveProfile())
	}
	if !slices.Equal(clamped.EffectiveServers(), []string{"ntp.example.com", "203.0.113.10"}) {
		t.Fatalf("cleaned servers = %v", clamped.EffectiveServers())
	}
	if clamped.EffectiveMinSources() != 6 || clamped.EffectiveMaxDelayMs() != 500 || clamped.EffectiveMaxDelayRatio() != 10.0 {
		t.Fatalf("upper clamp mismatch: min=%d delay=%d ratio=%v",
			clamped.EffectiveMinSources(), clamped.EffectiveMaxDelayMs(), clamped.EffectiveMaxDelayRatio())
	}

	lowClamped := config.NTPConfig{MinSources: -3, MaxDelayMs: 2, MaxDelayRatio: 0.5}
	if lowClamped.EffectiveMinSources() != 2 || lowClamped.EffectiveMaxDelayMs() != 10 || lowClamped.EffectiveMaxDelayRatio() != 1.1 {
		t.Fatalf("lower clamp mismatch: min=%d delay=%d ratio=%v",
			lowClamped.EffectiveMinSources(), lowClamped.EffectiveMaxDelayMs(), lowClamped.EffectiveMaxDelayRatio())
	}

	orig := config.Config{
		NTP: config.NTPConfig{
			Enabled:       true,
			Profile:       config.NTPProfileStrict,
			Servers:       []string{"ntp1.example.com", "ntp2.example.com"},
			EnableNTS:     true,
			DHCPOption42:  true,
			InterceptLAN:  true,
			MinSources:    3,
			MaxDelayMs:    35,
			MaxDelayRatio: 1.6,
		},
	}
	orig.NTP.SetServeLAN(false)
	cloned := orig.Clone()
	cloned.NTP.Servers[0] = "mutated.example.com"
	cloned.NTP.SetServeLAN(true)
	if orig.NTP.Servers[0] != "ntp1.example.com" || orig.NTP.EffectiveServeLAN() {
		t.Fatal("Clone() did not isolate NTPConfig fields")
	}

	seedYAML := "# header comment\nsubs:\n  - name: main\n    url: https://example.com/sub\n"
	emptyOut, err := config.SaveConfigBytesAST([]byte(seedYAML), &config.Config{
		Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}},
	})
	if err != nil {
		t.Fatalf("SaveConfigBytesAST empty NTP: %v", err)
	}
	if strings.Contains(string(emptyOut), "\nntp:") {
		t.Fatalf("empty NTP should not be emitted:\n%s", string(emptyOut))
	}

	withNTPOut, err := config.SaveConfigBytesAST(emptyOut, &orig)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST with NTP: %v", err)
	}
	if !strings.Contains(string(withNTPOut), "# header comment") || !strings.Contains(string(withNTPOut), "ntp:") || !strings.Contains(string(withNTPOut), "dhcp_option42: true") {
		t.Fatalf("AST save missing header or ntp block:\n%s", string(withNTPOut))
	}

	clearedOut, err := config.SaveConfigBytesAST(withNTPOut, &config.Config{
		Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}},
	})
	if err != nil {
		t.Fatalf("SaveConfigBytesAST clear NTP: %v", err)
	}
	if strings.Contains(string(clearedOut), "\nntp:") {
		t.Fatalf("cleared NTP should be removed:\n%s", string(clearedOut))
	}

	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	compactYAML := "ntp:\n  enabled:true\n  profile:strict\n  enable_nts:true\n  serve_lan:false\n  dhcp_option42:true\n  intercept_lan:true\n  min_sources:3\n  max_delay_ms:30\n  max_delay_ratio:1.5\n"
	if err := os.WriteFile(cfgPath, []byte(compactYAML), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load compact NTP yaml: %v", err)
	}
	if !loaded.NTP.Enabled || loaded.NTP.EffectiveProfile() != config.NTPProfileStrict || !loaded.NTP.EnableNTS ||
		loaded.NTP.EffectiveServeLAN() || !loaded.NTP.DHCPOption42 || !loaded.NTP.InterceptLAN ||
		loaded.NTP.EffectiveMinSources() != 3 || loaded.NTP.EffectiveMaxDelayMs() != 30 || loaded.NTP.EffectiveMaxDelayRatio() != 1.5 {
		t.Fatalf("loaded compact NTP mismatch: %+v", loaded.NTP)
	}
}
