// 文件职责：TDD 回归测试守护进程优雅退出时通过生命周期钩子自动刷盘防抖审计状态与 7 天画像历史。
package daemon_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/testkit"
)

func TestDaemon_LifecycleCloseFlushesDebouncedAuditStateAndHistory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	var mu sync.Mutex
	var conns []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		snap := slices.Clone(conns)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"connections": snap})
	}))
	t.Cleanup(srv.Close)

	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 18, 0, 0, 0, loc)
	var nowMu sync.Mutex
	curNow := t0

	cfg := &config.Config{}
	col := audit.NewCollectorWithOptions(cfg, audit.CollectorOptions{LowMemory: new(false), MemTotalBytes: 2 << 30})
	statePath := filepath.Join(dir, "audit-state.json")
	histPath := statePath + ".profile-history.json"
	col.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	col.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	})

	makeConn := func(id, host string, dn int64, st time.Time) map[string]any {
		return map[string]any{
			"id": id, "upload": 4_000, "download": dn, "start": st.Format(time.RFC3339),
			"chains": []string{"DIRECT"}, "rule": "final",
			"metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.88", "destinationIP": "198.51.100.88", "destinationPort": "443", "host": host},
		}
	}

	mu.Lock()
	conns = []map[string]any{makeConn("c1", "api.bilibili.com", 50_000, t0)}
	mu.Unlock()
	chk(t, col.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "initial debounced sample")

	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	testkit.AssertNoErr(t, os.Chtimes(statePath, oldMtime, oldMtime))
	if _, err := os.Stat(histPath); err == nil {
		testkit.AssertNoErr(t, os.Chtimes(histPath, oldMtime, oldMtime))
	}

	// +15s 处新增未落盘流量（在 60s 防抖窗内）
	nowMu.Lock()
	curNow = t0.Add(15 * time.Second)
	nowMu.Unlock()
	mu.Lock()
	conns = []map[string]any{
		makeConn("c1", "api.bilibili.com", 250_000, t0),
		makeConn("c2", "www.zhihu.com", 90_000, t0.Add(15*time.Second)),
	}
	mu.Unlock()
	chk(t, col.SampleActiveConnectionsDebounced(t.Context(), 60*time.Second), "debounced dirty sample")

	fiBefore, err := os.Stat(statePath)
	testkit.AssertNoErr(t, err)
	chk(t, fiBefore.ModTime().Equal(oldMtime), "state file must still be debounced prior to daemon shutdown")

	d := daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
		Paths:           testDaemonPaths(dir),
		SkipSignalSetup: true,
		PidWriter:       func() error { return nil },
		PidRemover:      func() error { return nil },
		AuditCollector:  col,
	})
	lc := d.BuildForegroundLifecycle()
	testkit.AssertNoErr(t, lc.Start(t.Context()))
	testkit.AssertNoErr(t, lc.Close())

	// 优雅退出 Close() 必须立即刷盘状态与画像历史（0600），包含 +15s 的新连接！
	testkit.AssertPerm0600(t, statePath)
	testkit.AssertPerm0600(t, histPath)
	fiAfter, err := os.Stat(statePath)
	testkit.AssertNoErr(t, err)
	chk(t, !fiAfter.ModTime().Equal(oldMtime), "daemon lifecycle Close must flush debounced audit state")

	raw, err := os.ReadFile(statePath)
	testkit.AssertNoErr(t, err)
	var doc struct {
		Flows map[string]struct {
			Target        string `json:"target"`
			DownloadBytes int64  `json:"downloadBytes"`
		} `json:"flows"`
	}
	testkit.AssertNoErr(t, json.Unmarshal(raw, &doc))
	foundBili, foundZhihu := false, false
	for _, f := range doc.Flows {
		if f.Target == "api.bilibili.com" && f.DownloadBytes == 250_000 {
			foundBili = true
		}
		if f.Target == "www.zhihu.com" && f.DownloadBytes == 90_000 {
			foundZhihu = true
		}
	}
	chk(t, foundBili && foundZhihu, "flushed state after daemon shutdown must preserve debounced flows", doc.Flows)
}
