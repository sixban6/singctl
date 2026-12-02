// 文件职责：TDD 回归测试审计状态写盘防抖（SampleActiveConnectionsDebounced）、优雅退出刷盘（Flush）、封禁绕过、NTP 回拨与并发竞态安全。
package audit_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func backdateFile(t *testing.T, path string, ts time.Time) {
	t.Helper()
	testkit.AssertNoErr(t, os.Chtimes(path, ts, ts))
}

func fileModTime(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Stat(path)
	testkit.AssertNoErr(t, err)
	return fi.ModTime()
}

func readStateFlowBytes(t *testing.T, statePath, target string) (int64, bool) {
	t.Helper()
	raw, err := os.ReadFile(statePath)
	testkit.AssertNoErr(t, err)
	var doc struct {
		Flows map[string]struct {
			Target        string `json:"target"`
			UploadBytes   int64  `json:"uploadBytes"`
			DownloadBytes int64  `json:"downloadBytes"`
		} `json:"flows"`
	}
	testkit.AssertNoErr(t, json.Unmarshal(raw, &doc))
	for _, f := range doc.Flows {
		if f.Target == target {
			return f.UploadBytes + f.DownloadBytes, true
		}
	}
	return 0, false
}

func TestAuditStateDebounce_FirstSaveWindowInMemoryAnd60sFlush(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.20", "198.51.100.10", "api.bilibili.com", 10_000, 90_000, t0),
	)
	cfg := &config.Config{}
	c, dir := newTestCollector(t, cfg, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")

	// 1. 首次采样（状态文件缺失且 lastSavedUnix==0）：即使配置 60s 防抖，也必须立即落盘 0600。
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial sample should succeed")
	testkit.AssertPerm0600(t, statePath)
	diskBytes0, ok := readStateFlowBytes(t, statePath, "api.bilibili.com")
	chk(t, ok && diskBytes0 == 100_000, "initial disk bytes mismatch", diskBytes0, ok)

	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	backdateFile(t, statePath, oldMtime)
	rawBefore, err := os.ReadFile(statePath)
	testkit.AssertNoErr(t, err)

	// 2. +15s / +30s / +45s 位于 60s 防抖窗内：不重写磁盘，但内存画像与实时收集立即可见最新流量。
	steps := []struct {
		delta time.Duration
		dn    int64
		extra bool
	}{
		{15 * time.Second, 190_000, false},
		{15 * time.Second, 340_000, true},
		{15 * time.Second, 490_000, true},
	}
	for i, st := range steps {
		advance(st.delta)
		batch := []mockConn{
			sMC("c1", "192.168.1.20", "198.51.100.10", "api.bilibili.com", 10_000, st.dn, t0),
		}
		if st.extra {
			batch = append(batch, sMC("c2", "192.168.1.20", "198.51.100.11", "www.zhihu.com", 4_000, 60_000, nowFn()))
		}
		setConns(batch)
		chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "debounced sample failed at step", i)

		// 磁盘不得被重写
		chk(t, fileModTime(t, statePath).Equal(oldMtime), "state file must NOT be rewritten within 60s window at step", i)
		rawNow, rErr := os.ReadFile(statePath)
		testkit.AssertNoErr(t, rErr)
		chk(t, string(rawNow) == string(rawBefore), "state file bytes must remain unchanged within 60s window at step", i)

		// 内存画像立即可见最新数据
		prof := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.20", audit.ProfileRange24h)
		chk(t, prof != nil && prof.UploadBytes+prof.DownloadBytes >= 10_000+st.dn, "in-memory profile should reflect live traffic immediately", i, prof)
		if st.extra {
			foundZhihu := false
			for _, app := range prof.TopApps {
				if strings.Contains(app.AppName, "知乎") {
					foundZhihu = true
					break
				}
			}
			chk(t, foundZhihu, "in-memory profile should reflect newly seen app inside debounce window", i)
		}
	}

	// 2b. 在 +45s 内，Collect 在其自身的 30s 窗内也立即可见内存最新字节数（再检验 +5s 处，距 t0 为 50s -> 注意 Collect 的 read-path 防抖为 30s，故验证用新 collector 前先在 +15s 场景单独覆盖 Collect）。
	// 3. 推进到 +60s（t0+60s 整）：必须触发落盘更新 0600，重启后新 Collector 可无损读取全部字节。
	advance(15 * time.Second)
	setConns([]mockConn{
		sMC("c1", "192.168.1.20", "198.51.100.10", "api.bilibili.com", 10_000, 640_000, t0),
		sMC("c2", "192.168.1.20", "198.51.100.11", "www.zhihu.com", 4_000, 60_000, nowFn()),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "sample at +60s should succeed")
	testkit.AssertPerm0600(t, statePath)
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "state file MUST be rewritten at +60s")
	diskBytes60, ok := readStateFlowBytes(t, statePath, "api.bilibili.com")
	chk(t, ok && diskBytes60 == 650_000, "persisted bytes at +60s mismatch", diskBytes60, ok)
	zhihuBytes, okZ := readStateFlowBytes(t, statePath, "www.zhihu.com")
	chk(t, okZ && zhihuBytes == 64_000, "persisted zhihu bytes at +60s mismatch", zhihuBytes, okZ)
}

func TestAuditStateDebounce_CollectSeesInMemoryDuringWindow(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 11, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.21", "198.51.100.20", "api.bilibili.com", 10_000, 40_000, t0),
	)
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")

	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial sample")
	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	backdateFile(t, statePath, oldMtime)

	advance(15 * time.Second)
	setConns([]mockConn{
		sMC("c1", "192.168.1.21", "198.51.100.20", "api.bilibili.com", 10_000, 290_000, t0),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "debounced +15s sample")
	chk(t, fileModTime(t, statePath).Equal(oldMtime), "disk unchanged at +15s")

	// Collect 在 +20s（同样在 30s read-path 防抖内）：不写盘，但直接从内存返回 300_000 字节。
	advance(5 * time.Second)
	rep := c.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	chk(t, rep != nil && len(rep.Flows) == 1 && rep.Flows[0].DownloadBytes == 290_000, "Collect must see fresh in-memory bytes", rep)
	chk(t, fileModTime(t, statePath).Equal(oldMtime), "Collect within 30s read-path debounce must not rewrite disk")
}

func TestAuditStateDebounce_BlockTrimmedBypassesDebounce(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.30", "203.0.113.10", "tracker.example.com", 5_000, 15_000, t0),
		sMC("c2", "192.168.1.30", "203.0.113.11", "api.bilibili.com", 5_000, 45_000, t0),
	)
	cfg := &config.Config{}
	c, dir := newTestCollector(t, cfg, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")

	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial sample")
	_, hasTracker := readStateFlowBytes(t, statePath, "tracker.example.com")
	chk(t, hasTracker, "tracker should initially be persisted")

	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	backdateFile(t, statePath, oldMtime)

	// 仅过 +10s（远小于 60s），新增封禁规则使 blockTrimmed=true -> 必须绕过防抖立即落盘清除。
	advance(10 * time.Second)
	blockedCfg := &config.Config{
		CustomRules: config.CustomRulesConfig{
			Block: []config.BlockRule{{Target: "tracker.example.com"}},
		},
	}
	c.UpdateConfig(blockedCfg)
	setConns([]mockConn{
		sMC("c2", "192.168.1.30", "203.0.113.11", "api.bilibili.com", 5_000, 55_000, t0),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "sample after block")
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "blockTrimmed MUST bypass 60s debounce and write immediately")
	_, stillHasTracker := readStateFlowBytes(t, statePath, "tracker.example.com")
	chk(t, !stillHasTracker, "blocked tracker must be purged from persisted state immediately")
}

func TestAuditStateDebounce_BackwardCompatibilityImmediatePersist(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 13, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.40", "198.51.100.40", "api.bilibili.com", 1_000, 10_000, t0),
	)
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")

	chk(t, c.SampleActiveConnections(t.Context()), "initial immediate sample")
	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)

	// 1. SampleActiveConnections 保持 100% 立即落盘行为
	backdateFile(t, statePath, oldMtime)
	advance(5 * time.Second)
	setConns([]mockConn{sMC("c1", "192.168.1.40", "198.51.100.40", "api.bilibili.com", 1_000, 30_000, t0)})
	chk(t, c.SampleActiveConnections(t.Context()), "second immediate sample")
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "SampleActiveConnections must still persist immediately")
	b1, ok1 := readStateFlowBytes(t, statePath, "api.bilibili.com")
	chk(t, ok1 && b1 == 31_000, "SampleActiveConnections persisted bytes mismatch", b1)

	// 2. Debounce <= 0 (0 和 负数) 也退化为立即落盘
	for _, iv := range []time.Duration{0, -10 * time.Second} {
		backdateFile(t, statePath, oldMtime)
		advance(5 * time.Second)
		b1 += 20_000
		setConns([]mockConn{sMC("c1", "192.168.1.40", "198.51.100.40", "api.bilibili.com", 1_000, b1-1_000, t0)})
		chk(t, c.SampleActiveConnectionsDebounced(t.Context(), iv), "non-positive debounce sample", iv)
		chk(t, !fileModTime(t, statePath).Equal(oldMtime), "minSaveInterval <= 0 must persist immediately", iv)
		got, ok := readStateFlowBytes(t, statePath, "api.bilibili.com")
		chk(t, ok && got == b1, "bytes mismatch for interval", iv, got, b1)
	}
}

func TestAuditStateDebounce_FlushPersistsDirtyStateAndHistoryIdempotently(t *testing.T) {
	t.Parallel()
	// Nil receiver 与未初始化 Collector 安全无 panic 且无副作用写盘。
	var nilCol *audit.Collector
	nilCol.Flush()

	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 14, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.50", "198.51.100.50", "api.bilibili.com", 8_000, 80_000, t0),
	)
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")
	histPath := statePath + ".profile-history.json"

	// 未采样前 Flush 为纯 no-op
	c.Flush()
	_, stErr := os.Stat(statePath)
	_, histErr := os.Stat(histPath)
	chk(t, os.IsNotExist(stErr) && os.IsNotExist(histErr), "Flush on uninitialized collector must be no-op")

	// 首次采样（状态落盘，但画像历史只有 1 分钟数据且未达周期门槛，但首个文件不存在时会创建；再推进 2 分钟产生未落盘的脏历史与脏状态）。
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial sample")
	testkit.AssertPerm0600(t, statePath)

	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	backdateFile(t, statePath, oldMtime)
	if _, err := os.Stat(histPath); err == nil {
		backdateFile(t, histPath, oldMtime)
	}

	// +20s 处于 60s 状态防抖窗内、且远未达 20 分钟历史刷盘阈值：此时 stateDirty=true 且 historyDirty=true，两者均未落盘。
	advance(20 * time.Second)
	setConns([]mockConn{
		sMC("c1", "192.168.1.50", "198.51.100.50", "api.bilibili.com", 8_000, 320_000, t0),
		sMC("c2", "192.168.1.50", "198.51.100.51", "www.xiaohongshu.com", 4_000, 120_000, nowFn()),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "dirty debounced sample")
	chk(t, fileModTime(t, statePath).Equal(oldMtime), "state must remain debounced before Flush")
	if _, err := os.Stat(histPath); err == nil {
		chk(t, fileModTime(t, histPath).Equal(oldMtime), "history must remain debounced before Flush")
	}

	// 调用 Flush()：立即将脏状态与脏画像历史双双原子刷盘（0600）！
	c.Flush()
	testkit.AssertPerm0600(t, statePath)
	testkit.AssertPerm0600(t, histPath)
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "Flush must persist dirty state")
	chk(t, !fileModTime(t, histPath).Equal(oldMtime), "Flush must persist dirty profile history")
	gotBili, okB := readStateFlowBytes(t, statePath, "api.bilibili.com")
	gotXHS, okX := readStateFlowBytes(t, statePath, "www.xiaohongshu.com")
	chk(t, okB && gotBili == 328_000 && okX && gotXHS == 124_000, "flushed state bytes mismatch", gotBili, gotXHS)

	// 再次 Flush()：干净态必须严格幂等 no-op（不得重写磁盘）。
	backdateFile(t, statePath, oldMtime)
	backdateFile(t, histPath, oldMtime)
	c.Flush()
	chk(t, fileModTime(t, statePath).Equal(oldMtime), "repeat Flush on clean state must be no-op")
	chk(t, fileModTime(t, histPath).Equal(oldMtime), "repeat Flush on clean history must be no-op")

	// 重启恢复校验：新建 Collector 从落盘文件冷启动，确认零数据丢失。
	restarted := audit.NewCollector(&config.Config{})
	restarted.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	restarted.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	restarted.SetNowFuncForTest(nowFn)
	prof := restarted.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.50", audit.ProfileRange24h)
	chk(t, prof != nil && prof.UploadBytes+prof.DownloadBytes >= 452_000, "restarted collector must preserve flushed traffic", prof)
}

func TestAuditStateDebounce_NTPBackwardClockSkewDoesNotStall(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 15, 0, 0, 0, loc)
	nowFn, setNow, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.60", "198.51.100.60", "api.bilibili.com", 2_000, 20_000, t0),
	)
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(dir, "audit-state.json")

	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial sample")
	oldMtime := t0.Add(-2 * time.Hour).Truncate(time.Second)
	backdateFile(t, statePath, oldMtime)

	// 模拟 NTP 将时钟大幅回拨 10 分钟：不得陷入长达 11 分钟的落盘卡死，应立即保存并重新锚定 lastSaved。
	tBack := t0.Add(-10 * time.Minute)
	setNow(tBack)
	setConns([]mockConn{
		sMC("c1", "192.168.1.60", "198.51.100.60", "api.bilibili.com", 2_000, 80_000, tBack),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "sample after backward skew")
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "backward clock skew must re-anchor and save immediately")
	bBack, ok := readStateFlowBytes(t, statePath, "api.bilibili.com")
	chk(t, ok && bBack == 82_000, "bytes after backward skew mismatch", bBack)

	// 回拨重新锚定后，+15s 应恢复正常防抖，+60s 应正常落盘。
	backdateFile(t, statePath, oldMtime)
	advance(15 * time.Second)
	setConns([]mockConn{
		sMC("c1", "192.168.1.60", "198.51.100.60", "api.bilibili.com", 2_000, 120_000, tBack),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "sample +15s after re-anchor")
	chk(t, fileModTime(t, statePath).Equal(oldMtime), "debounce must resume normally at +15s after re-anchor")

	advance(45 * time.Second)
	setConns([]mockConn{
		sMC("c1", "192.168.1.60", "198.51.100.60", "api.bilibili.com", 2_000, 160_000, tBack),
	})
	chk(t, c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "sample +60s after re-anchor")
	chk(t, !fileModTime(t, statePath).Equal(oldMtime), "save must trigger at +60s after re-anchor")
	bEnd, okEnd := readStateFlowBytes(t, statePath, "api.bilibili.com")
	chk(t, okEnd && bEnd == 162_000, "bytes at +60s after re-anchor mismatch", bEnd)
}

func TestAuditStateDebounce_ConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 16, 0, 0, 0, loc)
	nowFn, _, advance := newTestClock(t0)

	srv, setConns, _ := newMockClashServer(t, "",
		sMC("c1", "192.168.1.70", "198.51.100.70", "api.bilibili.com", 4_000, 40_000, t0),
	)
	c, _ := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)

	raceN(8, func(id int) {
		for step := range 6 {
			advance(10 * time.Second)
			setConns([]mockConn{
				sMC("c1", "192.168.1.70", "198.51.100.70", "api.bilibili.com", int64(4_000+step*1000), int64(40_000+step*5000+id*100), t0),
			})
			switch (id + step) % 4 {
			case 0:
				_ = c.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second)
			case 1:
				c.Flush()
			case 2:
				_ = c.Collect(t.Context(), audit.CollectOptions{Limit: 10})
			case 3:
				_ = c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.70", audit.ProfileRange24h)
			}
		}
	})
	c.Flush()
}
