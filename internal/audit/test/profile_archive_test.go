// 文件职责：TDD 黑盒测试画像历史空间优先自适应预算、热/温/冷三级月度压缩归档、30d/90d 跨层汇总、安全水位 FIFO 淘汰、权限校验与并发竞态。
package audit_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func readGzipArchiveMap(t *testing.T, path string) map[string]any {
	t.Helper()
	f, err := os.Open(path)
	testkit.AssertNoErr(t, err)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	testkit.AssertNoErr(t, err)
	defer gz.Close()
	var out map[string]any
	testkit.AssertNoErr(t, json.NewDecoder(gz).Decode(&out))
	return out
}

func makeRichDaySnapshot(dateStr, ip, mac, name string, fg int, appCount int, qm, oq string) map[string]any {
	apps := make(map[string]any, appCount)
	for i := range appCount {
		appName := fmt.Sprintf("App-%02d", i+1)
		appFg := max(1, fg-i)
		if i == 0 {
			appName = "GitHub"
			appFg = fg
		}
		apps[appName] = map[string]any{
			"n":  appName,
			"c":  "ai_dev",
			"fg": appFg,
			"sc": 2,
			"lm": max(1, appFg/2),
			"up": int64((i + 1) * 10240),
			"dn": int64((i + 1) * 102400),
			"pb": int64((i + 1) * 80000),
			"db": int64((i + 1) * 32640),
			"pp": "晚间 18-24",
			"ob": "Proxy",
			"st": []string{fmt.Sprintf("a%d.example.com", i), fmt.Sprintf("b%d.example.com", i)},
		}
	}
	return map[string]any{
		"date": dateStr,
		"devices": map[string]any{
			"mac:" + mac: map[string]any{
				"ip": ip, "mac": mac, "name": name, "role": "mobile",
				"fg": fg, "up": 50000, "dn": 500000, "pb": 350000, "db": 200000,
				"qm": qm, "oq": oq,
				"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, fg},
				"hk":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 500},
				"ff":   601, "lf": 660, "fa": "GitHub", "la": "GitHub",
				"apps": apps,
			},
		},
	}
}

func TestProfileArchive_BudgetMatrix(t *testing.T) {
	t.Parallel()
	const mib = uint64(1 << 20)

	cases := []struct {
		name           string
		lowMem         bool
		ultraLowMem    bool
		hotOverride    int
		availMiB       uint64
		diskErr        error
		cfg            config.AuditConfig
		wantTier       string
		wantRetDays    int
		wantHotMax     int
		wantArchEnable bool
		wantArchMax    int64
	}{
		{
			name: "tight_flash_16mb_openwrt", availMiB: 10,
			wantTier: audit.ArchiveTierHotOnly, wantRetDays: 14, wantHotMax: 128 << 10, wantArchEnable: false, wantArchMax: 0,
		},
		{
			name: "tight_flash_31mb", availMiB: 31,
			wantTier: audit.ArchiveTierHotOnly, wantRetDays: 14, wantHotMax: 128 << 10, wantArchEnable: false, wantArchMax: 0,
		},
		{
			name: "ultra_low_ram_overrides_big_disk", lowMem: true, ultraLowMem: true, availMiB: 4096,
			wantTier: audit.ArchiveTierHotOnly, wantRetDays: 14, wantHotMax: 96 << 10, wantArchEnable: false, wantArchMax: 0,
		},
		{
			name: "statfs_error_fails_safe_hot_only", diskErr: errors.New("statfs failed"),
			wantTier: audit.ArchiveTierHotOnly, wantRetDays: 14, wantHotMax: 512 << 10, wantArchEnable: false, wantArchMax: 0,
		},
		{
			name: "standard_openwrt_32mb_uses_2pct", availMiB: 32,
			wantTier: audit.ArchiveTierStandard, wantRetDays: 90, wantHotMax: 512 << 10, wantArchEnable: true, wantArchMax: int64((32 * mib * 2) / 100),
		},
		{
			name: "standard_openwrt_180mb_capped_2mb", availMiB: 180,
			wantTier: audit.ArchiveTierStandard, wantRetDays: 90, wantHotMax: 512 << 10, wantArchEnable: true, wantArchMax: 2 << 20,
		},
		{
			name: "spacious_256mb_uses_2pct", availMiB: 256,
			wantTier: audit.ArchiveTierSpacious, wantRetDays: 365, wantHotMax: 512 << 10, wantArchEnable: true, wantArchMax: int64((256 * mib * 2) / 100),
		},
		{
			name: "spacious_n1_4gb_capped_8mb", availMiB: 4096,
			wantTier: audit.ArchiveTierSpacious, wantRetDays: 365, wantHotMax: 512 << 10, wantArchEnable: true, wantArchMax: 8 << 20,
		},
		{
			name: "custom_override_days_and_mb", availMiB: 4096,
			cfg:      config.AuditConfig{HistoryMaxMB: 16, HistoryRetentionDays: 180},
			wantTier: audit.ArchiveTierCustom, wantRetDays: 180, wantHotMax: 512 << 10, wantArchEnable: true, wantArchMax: 16 << 20,
		},
		{
			name: "custom_override_14d_disables_archive", availMiB: 4096,
			cfg:      config.AuditConfig{HistoryRetentionDays: 14},
			wantTier: audit.ArchiveTierCustom, wantRetDays: 14, wantHotMax: 512 << 10, wantArchEnable: false, wantArchMax: 0,
		},
		{
			name: "custom_mb_capped_by_safety_floor", availMiB: 20,
			cfg:      config.AuditConfig{HistoryMaxMB: 10, HistoryRetentionDays: 60},
			wantTier: audit.ArchiveTierCustom, wantRetDays: 60, wantHotMax: 128 << 10, wantArchEnable: true, wantArchMax: 4 << 20,
		},
		{
			name: "custom_below_safety_floor_disables_archive", availMiB: 12,
			cfg:      config.AuditConfig{HistoryMaxMB: 10, HistoryRetentionDays: 60},
			wantTier: audit.ArchiveTierCustom, wantRetDays: 60, wantHotMax: 128 << 10, wantArchEnable: false, wantArchMax: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ds := sysinfo.DiskSpace{TotalBytes: max(tc.availMiB*2, 16) * mib, AvailBytes: tc.availMiB * mib}
			got := audit.ComputeProfileStorageBudget(tc.lowMem, tc.ultraLowMem, tc.hotOverride, ds, tc.diskErr, tc.cfg)
			chk(t, got.TierMode == tc.wantTier, "TierMode", got.TierMode, "want", tc.wantTier)
			chk(t, got.RetentionDays == tc.wantRetDays, "RetentionDays", got.RetentionDays, "want", tc.wantRetDays)
			chk(t, got.HotMaxBytes == tc.wantHotMax, "HotMaxBytes", got.HotMaxBytes, "want", tc.wantHotMax)
			chk(t, got.ArchiveEnabled == tc.wantArchEnable, "ArchiveEnabled", got.ArchiveEnabled, "want", tc.wantArchEnable)
			chk(t, got.ArchiveMaxBytes == tc.wantArchMax, "ArchiveMaxBytes", got.ArchiveMaxBytes, "want", tc.wantArchMax)
		})
	}
}

func TestProfileArchive_HotWarmColdMigrationRangesEvictionClearAndRace(t *testing.T) {
	t.Parallel()
	const mib = uint64(1 << 20)
	tz := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, tz)

	allRanges := audit.AllProfileRanges()
	chk(t, slices.Contains(allRanges, audit.ProfileRange30d) && slices.Contains(allRanges, audit.ProfileRange90d), "AllProfileRanges must include 30d and 90d", allRanges)

	t.Run("hot_warm_cold_compaction_30d_90d_rollup_and_zero_write_amp", func(t *testing.T) {
		t.Parallel()
		srv, setConns, _ := newMockClashServer(t, "")
		cfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "p_arch", Name: "归档成员", DeviceIPs: []string{"192.168.1.241"}},
				},
			},
		}
		c, dir := newTestCollector(t, cfg, []string{srv.URL}, "", audit.CollectorOptions{
			LowMemory:     new(false),
			MemTotalBytes: 2 << 30,
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 8192 * mib, AvailBytes: 4096 * mib}, nil
			},
		})
		nowFn, setNow, _ := newTestClock(now)
		c.SetNowFuncForTest(nowFn)
		leasePath := filepath.Join(dir, "dhcp.leases")
		testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:fa:01:01 192.168.1.241 iPhone-Arch *\n"))
		c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		histPath := filepath.Join(dir, "audit-profile-history.json")

		qmSample := makeQMString(map[int]int{40: 15, 41: 15, 42: 15})
		oqSample := makeOQMask(makeRangeSlots(32, 88)...)

		// Seed:
		// - 13 recent hot days (offset 1..13): 20m/day
		// - 12 warm days (offset 14..25, spanning Nov/Dec): 30m/day, 14 apps each (must compact to Top 10 & strip SampleTargets)
		// - 5 older warm days (offset 50..54, Oct): 25m/day
		// - 3 cold days (offset 100..102, Sep): 15m/day, 12 apps each (must compact to Top 6 & drop qm/oq)
		// - 1 expired day (offset 400): must be pruned and never archived
		seedDays := make(map[string]any)
		for off := 1; off <= 13; off++ {
			d := now.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[d] = makeRichDaySnapshot(d, "192.168.1.241", "00:03:93:fa:01:01", "iPhone-Arch", 20, 14, qmSample, oqSample)
		}
		for off := 14; off <= 25; off++ {
			d := now.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[d] = makeRichDaySnapshot(d, "192.168.1.241", "00:03:93:fa:01:01", "iPhone-Arch", 30, 14, qmSample, oqSample)
		}
		for off := 50; off <= 54; off++ {
			d := now.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[d] = makeRichDaySnapshot(d, "192.168.1.241", "00:03:93:fa:01:01", "iPhone-Arch", 25, 14, qmSample, oqSample)
		}
		for off := 100; off <= 102; off++ {
			d := now.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[d] = makeRichDaySnapshot(d, "192.168.1.241", "00:03:93:fa:01:01", "iPhone-Arch", 15, 12, qmSample, oqSample)
		}
		expiredDate := now.AddDate(0, 0, -400).Format("2006-01-02")
		seedDays[expiredDate] = makeRichDaySnapshot(expiredDate, "192.168.1.241", "00:03:93:fa:01:01", "iPhone-Arch", 99, 5, qmSample, oqSample)

		rawSeed, err := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Add(-time.Hour).Unix(), "days": seedDays})
		testkit.AssertNoErr(t, err)
		testkit.WriteFile0600(t, histPath, rawSeed)
		c.SetProfileHistoryPathForTest(histPath, 0)

		// Sample 5m today so today is also present (14 hot days total: today + 13 past)
		emitProfileMinutes(t, setNow, setConns, c, time.Date(2026, 12, 15, 0, 0, 0, 0, tz), 10*60, 5, "192.168.1.241", "api.github.com", true, 16*1024, 120*1024)
		setNow(now)
		c.FlushProfileHistory()

		// 1. Hot file stays <= 14 days & 0600
		testkit.AssertPerm0600(t, histPath)
		var hotDoc struct {
			Days map[string]any `json:"days"`
		}
		hotRaw, err := os.ReadFile(histPath)
		testkit.AssertNoErr(t, err)
		testkit.AssertNoErr(t, json.Unmarshal(hotRaw, &hotDoc))
		chk(t, len(hotDoc.Days) == 14, "hot file must keep exactly 14 days", len(hotDoc.Days))

		// 2. Archive dir 0700 and monthly .json.gz files 0600
		archDir := filepath.Join(dir, "audit-history-archive")
		dirInfo, err := os.Stat(archDir)
		testkit.AssertNoErr(t, err)
		chk(t, dirInfo.IsDir() && dirInfo.Mode().Perm() == 0700, "archive dir must be 0700", dirInfo.Mode().Perm())

		// Expired year-ago month must NOT exist
		expiredMonthPath := filepath.Join(archDir, expiredDate[:7]+".json.gz")
		_, expErr := os.Stat(expiredMonthPath)
		chk(t, os.IsNotExist(expErr), "expired >365d day must not be archived", expiredMonthPath)

		// Check warm archive (Nov 2026): Top 10 apps, SampleTargets stripped, qm/oq kept
		warmPath := filepath.Join(archDir, "2026-11.json.gz")
		testkit.AssertPerm0600(t, warmPath)
		warmDoc := readGzipArchiveMap(t, warmPath)
		warmDays := warmDoc["days"].(map[string]any)
		var anyWarmDev map[string]any
		for _, v := range warmDays {
			devs := v.(map[string]any)["devices"].(map[string]any)
			anyWarmDev = devs["mac:00:03:93:fa:01:01"].(map[string]any)
			break
		}
		chk(t, anyWarmDev != nil, "warm device missing")
		chk(t, anyWarmDev["qm"] == qmSample && anyWarmDev["oq"] == oqSample, "warm archive must keep qm and oq", anyWarmDev["qm"], anyWarmDev["oq"])
		warmApps := anyWarmDev["apps"].(map[string]any)
		chk(t, len(warmApps) == 10, "warm archive must cap apps to Top 10", len(warmApps))
		for appK, appV := range warmApps {
			_, hasST := appV.(map[string]any)["st"]
			chk(t, !hasST, "warm archive must strip SampleTargets", appK)
		}

		// Check cold archive (Sep 2026, age 100..102d): Top 6 apps, SampleTargets stripped, qm/oq dropped
		coldPath := filepath.Join(archDir, "2026-09.json.gz")
		testkit.AssertPerm0600(t, coldPath)
		coldDoc := readGzipArchiveMap(t, coldPath)
		chk(t, coldDoc["tier"] == "cold", "Sep archive must be marked cold", coldDoc["tier"])
		coldDays := coldDoc["days"].(map[string]any)
		var anyColdDev map[string]any
		for _, v := range coldDays {
			devs := v.(map[string]any)["devices"].(map[string]any)
			anyColdDev = devs["mac:00:03:93:fa:01:01"].(map[string]any)
			break
		}
		chk(t, anyColdDev != nil, "cold device missing")
		_, hasQM := anyColdDev["qm"]
		_, hasOQ := anyColdDev["oq"]
		chk(t, !hasQM && !hasOQ, "cold archive must drop qm and oq", anyColdDev)
		coldApps := anyColdDev["apps"].(map[string]any)
		chk(t, len(coldApps) == 6, "cold archive must cap apps to Top 6", len(coldApps))
		for appK, appV := range coldApps {
			_, hasST := appV.(map[string]any)["st"]
			chk(t, !hasST, "cold archive must strip SampleTargets", appK)
		}

		// 3. Zero write amplification: repeated daytime flush must NOT touch warmPath mtime
		warmStatBefore, err := os.Stat(warmPath)
		testkit.AssertNoErr(t, err)
		time.Sleep(15 * time.Millisecond)
		emitProfileMinutes(t, setNow, setConns, c, time.Date(2026, 12, 15, 0, 0, 0, 0, tz), 11*60, 1, "192.168.1.241", "api.github.com", true, 16*1024, 120*1024)
		setNow(now.Add(5 * time.Minute))
		c.FlushProfileHistory()
		warmStatAfter, err := os.Stat(warmPath)
		testkit.AssertNoErr(t, err)
		chk(t, warmStatBefore.ModTime().Equal(warmStatAfter.ModTime()), "daytime flush must not rewrite unchanged archive files", warmStatBefore.ModTime(), warmStatAfter.ModTime())

		// 4. Ranges 14d / 30d / 90d & DeviceProfileStorage metadata
		p14 := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.241", audit.ProfileRange14d)
		p30 := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.241", audit.ProfileRange30d)
		p90 := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.241", audit.ProfileRange90d)

		// Today has 6m (5m + 1m), 13 hot past days * 20m = 260m => 14d = 266m
		// 12 warm days (offset 14..25) * 30m = 360m => 30d = 266 + 360 = 626m
		// 5 older warm days (offset 50..54) * 25m = 125m => 90d = 626 + 125 = 751m
		chk(t, len(p14.DailyTrend) == 14 && p14.TotalForegroundMinutes == 266, "14d total", len(p14.DailyTrend), p14.TotalForegroundMinutes)
		chk(t, len(p30.DailyTrend) == 30 && p30.TotalForegroundMinutes == 626, "30d total across hot+warm", len(p30.DailyTrend), p30.TotalForegroundMinutes)
		chk(t, len(p90.DailyTrend) == 90 && p90.TotalForegroundMinutes == 751, "90d total across hot+warm", len(p90.DailyTrend), p90.TotalForegroundMinutes)

		// Storage fields
		st := p30.Storage
		chk(t, st.TierMode == audit.ArchiveTierSpacious && st.RetentionDays == 365, "spacious storage tier", st)
		chk(t, st.HotDays == 14 && st.ArchiveDays == 20 && st.HistoryDays == 34, "hot(14)+archive(20)=34 days", st)
		chk(t, st.MaxHistoryBytes == 512<<10 && st.ArchiveBytes > 0 && st.ArchiveMaxBytes == 8<<20, "storage byte budgets", st)

		// DeepPersona must stay range-invariant across 14d / 30d / 90d
		chk(t, p14.DeepPersona.AgeBracket.EstimatedAge == p30.DeepPersona.AgeBracket.EstimatedAge &&
			p14.DeepPersona.AgeBracket.EstimatedAge == p90.DeepPersona.AgeBracket.EstimatedAge,
			"DeepPersona age invariant across 14d/30d/90d", p14.DeepPersona.AgeBracket, p30.DeepPersona.AgeBracket, p90.DeepPersona.AgeBracket)

		// House overview & person union on 30d/90d
		ov30 := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange30d)
		ov90 := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange90d)
		chk(t, ov30.Range == audit.ProfileRange30d && ov30.TotalForegroundMinutes == 626 && len(ov30.Persons) == 1 && ov30.Persons[0].TotalForegroundMinutes == 626, "house 30d", ov30.TotalForegroundMinutes, ov30.Persons)
		chk(t, ov90.Range == audit.ProfileRange90d && ov90.TotalForegroundMinutes == 751 && len(ov90.Persons) == 1 && ov90.Persons[0].TotalForegroundMinutes == 751, "house 90d", ov90.TotalForegroundMinutes, ov90.Persons)

		// Offline AI summary labels for 30d / 90d
		ai30 := audit.NewAdvisor(config.AuditAIConfig{}).SummarizeDeviceProfile(t.Context(), p30, "")
		ai90 := audit.NewAdvisor(config.AuditAIConfig{}).SummarizeDeviceProfile(t.Context(), p90, "")
		chk(t, ai30.OK && strings.Contains(ai30.Summary, "过去 30 天"), "AI 30d label", ai30.Summary)
		chk(t, ai90.OK && strings.Contains(ai90.Summary, "过去 90 天"), "AI 90d label", ai90.Summary)

		// 5. Corrupt & stray files in archive dir must not break reads or get deleted
		testkit.WriteFile0600(t, filepath.Join(archDir, "2026-08.json.gz"), []byte("not-valid-gzip"))
		testkit.WriteFile0600(t, filepath.Join(archDir, "unrelated.txt"), []byte("keep-me"))
		p90AfterCorrupt := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.241", audit.ProfileRange90d)
		chk(t, p90AfterCorrupt.TotalForegroundMinutes == 751, "corrupt archive must be tolerated", p90AfterCorrupt.TotalForegroundMinutes)
		_, keepErr := os.Stat(filepath.Join(archDir, "unrelated.txt"))
		chk(t, keepErr == nil, "unrelated files must never be removed")

		// 6. ClearDeviceProfile removes device from BOTH hot and monthly archives
		chk(t, c.ClearDeviceProfile("192.168.1.241"), "ClearDeviceProfile must return true")
		p90Cleared := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.241", audit.ProfileRange90d)
		chk(t, p90Cleared.TotalForegroundMinutes == 0 && len(p90Cleared.TopApps) == 0, "cleared device must be absent from 90d archive too", p90Cleared.TotalForegroundMinutes)
	})

	t.Run("safety_floor_and_budget_fifo_eviction", func(t *testing.T) {
		t.Parallel()
		srv, _, _ := newMockClashServer(t, "")
		availMiB := uint64(4096)
		c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "", audit.CollectorOptions{
			LowMemory:     new(false),
			MemTotalBytes: 2 << 30,
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 8192 * mib, AvailBytes: availMiB * mib}, nil
			},
		})
		c.SetNowFuncForTest(func() time.Time { return now })
		histPath := filepath.Join(dir, "audit-profile-history.json")

		// Seed 4 aged months (Jul, Aug, Sep, Oct) + 1 hot day
		seedDays := map[string]any{
			now.Format("2006-01-02"): makeRichDaySnapshot(now.Format("2006-01-02"), "192.168.1.242", "00:03:93:fa:02:02", "Phone-FIFO", 20, 4, "", ""),
			"2026-10-15":             makeRichDaySnapshot("2026-10-15", "192.168.1.242", "00:03:93:fa:02:02", "Phone-FIFO", 20, 8, "", ""),
			"2026-09-20":             makeRichDaySnapshot("2026-09-20", "192.168.1.242", "00:03:93:fa:02:02", "Phone-FIFO", 20, 8, "", ""),
			"2026-08-15":             makeRichDaySnapshot("2026-08-15", "192.168.1.242", "00:03:93:fa:02:02", "Phone-FIFO", 20, 8, "", ""),
			"2026-07-15":             makeRichDaySnapshot("2026-07-15", "192.168.1.242", "00:03:93:fa:02:02", "Phone-FIFO", 20, 8, "", ""),
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 0)
		// Trigger load + archival migration
		_ = c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.242", audit.ProfileRange14d)
		c.FlushProfileHistory()

		archDir := filepath.Join(dir, "audit-history-archive")
		var monthSizes [4]int64
		for i, m := range []string{"2026-07", "2026-08", "2026-09", "2026-10"} {
			fi, err := os.Stat(filepath.Join(archDir, m+".json.gz"))
			chk(t, err == nil, "archive month must exist before eviction", m, err)
			monthSizes[i] = fi.Size()
		}

		// 1. Budget overflow FIFO (disk above 16 MiB safety floor, but safe margin < total of 4 months):
		// Leave margin enough for 3 newest months, forcing oldest 2026-07.json.gz to be FIFO evicted!
		marginFor3 := uint64(monthSizes[1] + monthSizes[2] + monthSizes[3] + 32)
		c.UpdateConfig(&config.Config{Audit: config.AuditConfig{HistoryMaxMB: 1, HistoryRetentionDays: 365}})
		c.SetStatfsForTest(func(string) (sysinfo.DiskSpace, error) {
			return sysinfo.DiskSpace{TotalBytes: 256 * mib, AvailBytes: 16*mib + marginFor3}, nil
		})
		c.FlushProfileHistory()
		_, err07Budget := os.Stat(filepath.Join(archDir, "2026-07.json.gz"))
		_, err08Budget := os.Stat(filepath.Join(archDir, "2026-08.json.gz"))
		_, err09Budget := os.Stat(filepath.Join(archDir, "2026-09.json.gz"))
		_, err10Budget := os.Stat(filepath.Join(archDir, "2026-10.json.gz"))
		chk(t, os.IsNotExist(err07Budget), "budget overflow must FIFO-evict oldest 2026-07", err07Budget)
		chk(t, err08Budget == nil && err09Budget == nil && err10Budget == nil, "budget overflow must preserve 2026-08..10", err08Budget, err09Budget, err10Budget)

		// 2. Drop disk below 16 MiB safety floor (dynamic: recovers after 1 more deletion -> evicts 2026-08)
		c.UpdateConfig(&config.Config{})
		evictedCalls := 0
		c.SetStatfsForTest(func(string) (sysinfo.DiskSpace, error) {
			curFiles := 0
			for _, m := range []string{"2026-07", "2026-08", "2026-09", "2026-10"} {
				if _, err := os.Stat(filepath.Join(archDir, m+".json.gz")); err == nil {
					curFiles++
				}
			}
			evictedCalls++
			if curFiles > 2 {
				return sysinfo.DiskSpace{TotalBytes: 256 * mib, AvailBytes: 12 * mib}, nil
			}
			return sysinfo.DiskSpace{TotalBytes: 256 * mib, AvailBytes: 64 * mib}, nil
		})
		c.FlushProfileHistory()
		chk(t, evictedCalls > 0, "statfs should be probed")

		// FIFO: 2026-08 evicted by safety floor, 2026-09 and 2026-10 preserved!
		_, err08 := os.Stat(filepath.Join(archDir, "2026-08.json.gz"))
		_, err09 := os.Stat(filepath.Join(archDir, "2026-09.json.gz"))
		_, err10 := os.Stat(filepath.Join(archDir, "2026-10.json.gz"))
		chk(t, os.IsNotExist(err08), "safety floor must FIFO-evict 2026-08", err08)
		chk(t, err09 == nil && err10 == nil, "newer months 2026-09/10 must survive once safety floor recovers", err09, err10)

		// Tight flash disables archiving completely when flushing new aged days
		cTight, tightDir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "", audit.CollectorOptions{
			LowMemory:     new(false),
			MemTotalBytes: 1 << 30,
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 32 * mib, AvailBytes: 10 * mib}, nil
			},
		})
		cTight.SetNowFuncForTest(func() time.Time { return now })
		tightHist := filepath.Join(tightDir, "tight.json")
		testkit.WriteFile0600(t, tightHist, raw)
		cTight.SetProfileHistoryPathForTest(tightHist, 0)
		pTight := cTight.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.242", audit.ProfileRange14d)
		cTight.FlushProfileHistory()
		_, tightArchErr := os.Stat(filepath.Join(tightDir, "audit-history-archive"))
		chk(t, os.IsNotExist(tightArchErr), "tight flash must not create archive directory", tightArchErr)
		chk(t, pTight.Storage.TierMode == audit.ArchiveTierHotOnly && pTight.Storage.RetentionDays == 14 && pTight.Storage.MaxHistoryBytes == 128<<10, "tight flash storage report", pTight.Storage)
	})

	t.Run("concurrent_race_and_ipc_30d_90d", func(t *testing.T) {
		t.Parallel()
		col, _, cfg, _ := seedIPCCollector(t)
		col.SetStatfsForTest(func(string) (sysinfo.DiskSpace, error) {
			return sysinfo.DiskSpace{TotalBytes: 8192 * mib, AvailBytes: 4096 * mib}, nil
		})
		sockPath := newTempSockPath(t)
		ipcSrv := audit.NewIPCServer(sockPath, col, func() *config.Config { return cfg }, nil)
		testkit.AssertNoErr(t, ipcSrv.Start(t.Context()))
		t.Cleanup(func() { _ = ipcSrv.Close(context.Background()) })

		cli := audit.NewIPCClient(sockPath)
		t.Cleanup(cli.Close)

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRange30d, audit.ProfileRange90d} {
			prof, err := cli.BuildDeviceProfile(t.Context(), "192.168.1.50", rng)
			testkit.AssertNoErr(t, err)
			chk(t, prof != nil && prof.Range == rng && prof.Storage.TierMode == audit.ArchiveTierSpacious && prof.Storage.RetentionDays == 365, "IPC 30d/90d", rng, prof)

			ov, err := cli.BuildHouseProfileOverview(t.Context(), rng)
			testkit.AssertNoErr(t, err)
			chk(t, ov != nil && ov.Range == rng, "IPC overview 30d/90d", rng, ov)
		}

		raceN(6, func(g int) {
			rngs := []audit.DeviceProfileRange{audit.ProfileRange24h, audit.ProfileRange14d, audit.ProfileRange30d, audit.ProfileRange90d}
			for i := range 5 {
				_ = col.BuildDeviceProfile(t.Context(), cfg, "192.168.1.50", rngs[(g+i)%len(rngs)])
				if i%2 == 0 {
					_ = col.BuildHouseProfileOverview(t.Context(), cfg, rngs[(g+i)%len(rngs)])
				}
				if g == 0 {
					col.FlushProfileHistory()
				}
			}
		})
	})
}
