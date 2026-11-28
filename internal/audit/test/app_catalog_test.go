// 文件职责：声明式 YAML 应用识别词典（内置基线、格式校验、本地增量覆写、热重载与并发安全）黑盒测试。
package audit_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
)

func TestAppCatalog_EmbeddedYAMLValidAndComplete(t *testing.T) {
	if err := audit.ValidateAppCatalogYAML(configs.DefaultAppCatalogYAML); err != nil {
		t.Fatalf("embedded configs/app_catalog.yaml failed validation: %v", err)
	}

	store := audit.NewAppCatalogStore("")
	stats := store.Stats()
	if stats.LastErr != nil {
		t.Fatalf("NewAppCatalogStore(\"\") returned LastErr: %v", stats.LastErr)
	}
	if stats.HasOverride {
		t.Fatalf("expected HasOverride=false when overridePath is empty")
	}
	if stats.AppCount < 50 || stats.SuffixCount < 140 || stats.AliasCount < 2 {
		t.Fatalf("embedded catalog looks incomplete: %+v", stats)
	}

	cases := []struct {
		target   string
		destIP   string
		rule     string
		wantName string
		wantCat  audit.AppCategory
		wantInf  bool
	}{
		// Multi-tenant suffix specificity
		{target: "szshort.weixin.qq.com", wantName: "微信", wantCat: audit.AppCategorySocial, wantInf: false},
		{target: "v.qq.com", wantName: "腾讯视频", wantCat: audit.AppCategoryVideo, wantInf: false},
		{target: "y.qq.com", wantName: "QQ音乐", wantCat: audit.AppCategoryGamingMusic, wantInf: false},
		{target: "game.qq.com", wantName: "腾讯游戏", wantCat: audit.AppCategoryGamingMusic, wantInf: false},
		{target: "api.qq.com", wantName: "QQ", wantCat: audit.AppCategorySocial, wantInf: false},
		{target: "music.apple.com", wantName: "Apple Music", wantCat: audit.AppCategoryGamingMusic, wantInf: false},
		{target: "swscan.apple.com", wantName: "Apple", wantCat: audit.AppCategorySystem, wantInf: true},
		{target: "gemini.google.com", wantName: "Gemini", wantCat: audit.AppCategoryAIDev, wantInf: false},
		{target: "clients4.google.com", wantName: "Google", wantCat: audit.AppCategorySystem, wantInf: true},

		// Aliases (via rule_set fallback names or builtin fallbacks)
		{target: "unknown.example.com", rule: "rule_set=geosite-openai => route(#VPS)", wantName: "OpenAI / ChatGPT", wantCat: audit.AppCategoryAIDev, wantInf: false},
		{target: "unknown.example.com", rule: "rule_set=geosite-chat => route(AI)", wantName: "OpenAI / ChatGPT", wantCat: audit.AppCategoryAIDev, wantInf: false},
		{target: "controlplane.tailscale.something.example", wantName: "Tailscale 组网", wantCat: audit.AppCategorySystem, wantInf: true},

		// Metadata-only entries (rule_set / DNS / IoT fallbacks)
		{target: "unknown.example.com", rule: "rule_set=geosite-hok => route(#Nodes)", wantName: "王者荣耀国际服", wantCat: audit.AppCategoryGamingMusic, wantInf: false},
		{target: "unknown.example.com", rule: "rule_set=geosite-ctm_cn => route(#DC)", wantName: "自定义直连", wantCat: audit.AppCategorySystem, wantInf: true},
		{target: "1.1.1.1", destIP: "1.1.1.1", wantName: "Cloudflare DNS", wantCat: audit.AppCategorySystem, wantInf: true},
		{target: "114.114.114.114", destIP: "114.114.114.114", wantName: "114 DNS", wantCat: audit.AppCategorySystem, wantInf: true},
	}

	for _, tc := range cases {
		got := store.ClassifyApp(tc.target, tc.destIP, tc.rule)
		if got.Name != tc.wantName || got.Category != tc.wantCat || got.IsInfra != tc.wantInf {
			t.Errorf("store.ClassifyApp(%q, %q, %q) = %+v, want Name=%q Category=%q IsInfra=%v",
				tc.target, tc.destIP, tc.rule, got, tc.wantName, tc.wantCat, tc.wantInf)
		}
	}
}

func TestAppCatalog_ValidateErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name:    "malformed YAML syntax",
			yaml:    "version: 1\napps:\n  - name: [unclosed\n",
			wantSub: "",
		},
		{
			name:    "unsupported version",
			yaml:    "version: 99\napps: []\n",
			wantSub: "version",
		},
		{
			name:    "unsupported mode",
			yaml:    "version: 1\nmode: bogus\napps: []\n",
			wantSub: "mode",
		},
		{
			name:    "empty app name",
			yaml:    "version: 1\napps:\n  - name: \"   \"\n    category: video\n",
			wantSub: "name",
		},
		{
			name:    "invalid category",
			yaml:    "version: 1\napps:\n  - name: Demo\n    category: bogus_cat\n    suffixes:\n      - demo.example.com\n",
			wantSub: "category",
		},
		{
			name:    "duplicate suffix in same app",
			yaml:    "version: 1\napps:\n  - name: Demo\n    category: video\n    suffixes:\n      - demo.example.com\n      - .DEMO.example.com.\n",
			wantSub: "duplicate",
		},
		{
			name:    "duplicate suffix across apps",
			yaml:    "version: 1\napps:\n  - name: AppA\n    category: video\n    suffixes: [shared.example.com]\n  - name: AppB\n    category: social\n    suffixes: [SHARED.EXAMPLE.COM]\n",
			wantSub: "duplicate",
		},
		{
			name:    "IP address in suffix",
			yaml:    "version: 1\napps:\n  - name: BadIP\n    category: system\n    suffixes: [192.0.2.1]\n",
			wantSub: "suffix",
		},
		{
			name:    "whitespace in suffix",
			yaml:    "version: 1\napps:\n  - name: BadSpace\n    category: system\n    suffixes: [\"bad domain.example\"]\n",
			wantSub: "suffix",
		},
		{
			name:    "empty suffix",
			yaml:    "version: 1\napps:\n  - name: EmptySuffix\n    category: system\n    suffixes: [\"\"]\n",
			wantSub: "suffix",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := audit.ValidateAppCatalogYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantSub != "" && !strings.Contains(strings.ToLower(err.Error()), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestAppCatalog_LocalOverrideMergeAndHotReload(t *testing.T) {
	tmp := t.TempDir()
	overridePath := filepath.Join(tmp, "app-catalog.yaml")

	curNow := time.Date(2026, 11, 28, 21, 30, 0, 0, time.UTC)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}
	advanceClock := func(d time.Duration) {
		nowMu.Lock()
		curNow = curNow.Add(d)
		nowMu.Unlock()
	}

	store := audit.NewAppCatalogStore(
		overridePath,
		audit.WithCatalogNowFunc(nowFn),
		audit.WithCatalogCheckTTL(5*time.Second),
	)

	// 1. No override file initially -> baseline only
	if st := store.Stats(); st.HasOverride || st.OverridePath != overridePath || st.LastErr != nil {
		t.Fatalf("unexpected initial stats without override file: %+v", st)
	}
	if got := store.ClassifyApp("nas.private.example.com", "", ""); got.Name != "" {
		t.Fatalf("expected unknown before override, got %+v", got)
	}

	// 2. Write merge override file:
	//    - Adds new app "家庭 NAS"
	//    - Appends suffix to existing "Apple" WITHOUT specifying category/infra -> must inherit system + infra=true!
	//    - Reassigns built-in "ghfast.top" to custom app "自建加速"
	//    - Adds alias mapping
	mergeYAML := `version: 1
mode: merge
apps:
  - name: 家庭 NAS
    category: system
    infra: true
    aliases:
      - Home NAS
    suffixes:
      - nas.private.example.com
  - name: Apple
    suffixes:
      - extra-apple.example.com
  - name: 自建加速
    category: ai_dev
    infra: false
    suffixes:
      - ghfast.top
`
	if err := os.WriteFile(overridePath, []byte(mergeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	t1 := curNow.Add(2 * time.Second)
	_ = os.Chtimes(overridePath, t1, t1)

	// Before TTL (5s) elapses, hot path avoids unnecessary os.Stat syscalls
	advanceClock(1 * time.Second)
	if got := store.ClassifyApp("nas.private.example.com", "", ""); got.Name != "" {
		t.Fatalf("expected TTL throttle before 5s elapsed, got %+v", got)
	}

	// Advance past checkTTL -> automatic hot reload on ClassifyApp!
	advanceClock(6 * time.Second)
	gotNAS := store.ClassifyApp("sub.nas.private.example.com", "", "")
	if gotNAS.Name != "家庭 NAS" || gotNAS.Category != audit.AppCategorySystem || !gotNAS.IsInfra {
		t.Fatalf("expected overridden new app 家庭 NAS (system, infra=true), got %+v", gotNAS)
	}

	gotApple := store.ClassifyApp("extra-apple.example.com", "", "")
	if gotApple.Name != "Apple" || gotApple.Category != audit.AppCategorySystem || !gotApple.IsInfra {
		t.Fatalf("expected Apple merge to preserve category=system infra=true, got %+v", gotApple)
	}

	gotOverride := store.ClassifyApp("dl.ghfast.top", "", "")
	if gotOverride.Name != "自建加速" || gotOverride.Category != audit.AppCategoryAIDev || gotOverride.IsInfra {
		t.Fatalf("expected override suffix ghfast.top -> 自建加速 (ai_dev, infra=false), got %+v", gotOverride)
	}

	// Verify baseline apps not touched remain intact
	if gotDY := store.ClassifyApp("v26.douyin.com", "", ""); gotDY.Name != "抖音" {
		t.Fatalf("expected baseline 抖音 intact in merge mode, got %+v", gotDY)
	}
	if !store.Stats().HasOverride {
		t.Fatalf("expected Stats().HasOverride=true after loading override")
	}

	// 3. Switch override file to mode: replace -> built-in douyin.com must disappear from fine catalog
	replaceYAML := `version: 1
mode: replace
apps:
  - name: 仅测试应用
    category: shopping
    infra: false
    suffixes:
      - only.example.com
`
	if err := os.WriteFile(overridePath, []byte(replaceYAML), 0600); err != nil {
		t.Fatal(err)
	}
	t2 := curNow.Add(2 * time.Second)
	_ = os.Chtimes(overridePath, t2, t2)
	advanceClock(6 * time.Second)

	if got := store.ClassifyApp("only.example.com", "", ""); got.Name != "仅测试应用" || got.Category != audit.AppCategoryShopping {
		t.Fatalf("expected replaced app 仅测试应用, got %+v", got)
	}
	// Note: Test with a domain that ONLY exists in fineAppSuffixCatalog (not matchBuiltinService keyword fallback), e.g., honorofkings.com
	if got := store.ClassifyApp("camp.honorofkings.com", "", ""); got.Name != "" {
		t.Fatalf("expected built-in honorofkings.com absent in replace mode, got %+v", got)
	}

	// 4. Delete override file -> cleanly reverts back to embedded baseline
	if err := os.Remove(overridePath); err != nil {
		t.Fatal(err)
	}
	advanceClock(6 * time.Second)

	if got := store.ClassifyApp("camp.honorofkings.com", "", ""); got.Name != "王者荣耀国际服" {
		t.Fatalf("expected revert to embedded baseline after removing override file, got %+v", got)
	}
	if st := store.Stats(); st.HasOverride || st.LastErr != nil {
		t.Fatalf("expected HasOverride=false and LastErr=nil after deleting override, got %+v", st)
	}
}

func TestAppCatalog_MalformedAndOversizedOverrideKeepsLastKnownGood(t *testing.T) {
	tmp := t.TempDir()
	overridePath := filepath.Join(tmp, "app-catalog.yaml")

	validYAML := `version: 1
mode: merge
apps:
  - name: 家庭 NAS
    category: system
    infra: true
    suffixes:
      - nas.private.example.com
`
	if err := os.WriteFile(overridePath, []byte(validYAML), 0600); err != nil {
		t.Fatal(err)
	}

	curNow := time.Date(2026, 11, 28, 21, 40, 0, 0, time.UTC)
	store := audit.NewAppCatalogStore(
		overridePath,
		audit.WithBaseYAML(configs.DefaultAppCatalogYAML),
		audit.WithCatalogNowFunc(func() time.Time { return curNow }),
		audit.WithCatalogCheckTTL(5*time.Second),
	)

	if got := store.ClassifyApp("nas.private.example.com", "", ""); got.Name != "家庭 NAS" {
		t.Fatalf("expected initial override loaded, got %+v", got)
	}

	// 1. Malformed YAML -> must preserve last-known-good snapshot!
	if err := os.WriteFile(overridePath, []byte("version: 1\napps:\n  - name: [broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tBad := curNow.Add(2 * time.Second)
	_ = os.Chtimes(overridePath, tBad, tBad)
	curNow = curNow.Add(6 * time.Second)

	if got := store.ClassifyApp("nas.private.example.com", "", ""); got.Name != "家庭 NAS" {
		t.Fatalf("malformed override MUST keep last-known-good snapshot, got %+v", got)
	}
	if store.Stats().LastErr == nil {
		t.Fatalf("expected Stats().LastErr != nil after malformed override")
	}

	// 2. Oversized file (> 2 MiB) -> must still preserve last-known-good snapshot!
	huge := strings.Repeat("# padding comment\n", 140000) // ~2.5 MiB
	if err := os.WriteFile(overridePath, []byte(huge), 0600); err != nil {
		t.Fatal(err)
	}
	tHuge := curNow.Add(2 * time.Second)
	_ = os.Chtimes(overridePath, tHuge, tHuge)
	curNow = curNow.Add(6 * time.Second)

	if got := store.ClassifyApp("nas.private.example.com", "", ""); got.Name != "家庭 NAS" {
		t.Fatalf("oversized override MUST keep last-known-good snapshot, got %+v", got)
	}
	if store.Stats().LastErr == nil {
		t.Fatalf("expected Stats().LastErr != nil after oversized override")
	}

	// 3. Recover with valid YAML -> LastErr clears and new app appears
	recoveredYAML := `version: 1
apps:
  - name: 新媒体库
    category: video
    suffixes:
      - media.private.example.com
`
	if err := os.WriteFile(overridePath, []byte(recoveredYAML), 0600); err != nil {
		t.Fatal(err)
	}
	tGood := curNow.Add(2 * time.Second)
	_ = os.Chtimes(overridePath, tGood, tGood)
	changed, err := store.ReloadIfChanged(false)
	if err != nil || !changed {
		t.Fatalf("expected recovery reload changed=true err=nil, got changed=%v err=%v", changed, err)
	}
	if store.Stats().LastErr != nil {
		t.Fatalf("expected LastErr=nil after recovery, got %v", store.Stats().LastErr)
	}
	if got := store.ClassifyApp("media.private.example.com", "", ""); got.Name != "新媒体库" || got.Category != audit.AppCategoryVideo {
		t.Fatalf("expected recovered app 新媒体库, got %+v", got)
	}
}

func TestAppCatalog_ConcurrentReadAndHotReloadRace(t *testing.T) {
	tmp := t.TempDir()
	overridePath := filepath.Join(tmp, "app-catalog.yaml")

	store := audit.NewAppCatalogStore(
		overridePath,
		audit.WithCatalogCheckTTL(1*time.Millisecond),
	)

	var stop atomic.Bool
	var wg sync.WaitGroup

	for r := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; !stop.Load(); i++ {
				_ = store.ClassifyApp("v26.douyin.com", "", "")
				_ = store.ClassifyApp("race.private.example.com", "", "")
				if i%10 == 0 {
					_ = store.Stats()
				}
				_ = id
			}
		}(r)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer stop.Store(true)
		for i := range 20 {
			switch i % 3 {
			case 0:
				content := fmt.Sprintf("version: 1\napps:\n  - name: RaceApp%d\n    category: ai_dev\n    suffixes:\n      - race.private.example.com\n", i)
				_ = os.WriteFile(overridePath, []byte(content), 0600)
			case 1:
				_ = os.WriteFile(overridePath, []byte("invalid: [yaml\n"), 0600)
			case 2:
				_ = os.Remove(overridePath)
			}
			_, _ = store.ReloadIfChanged(false)
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()
}
