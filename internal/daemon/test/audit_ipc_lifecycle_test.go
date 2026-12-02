// 文件职责：TDD 回归测试守护进程集成 Audit IPC 服务（0600 套接字启停、配置热重载、10m/60s 防抖自适应与优雅退出先停 IPC 再刷盘）。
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

func newTempDaemonSock(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "scdmipc-*")
	testkit.AssertNoErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "a.sock")
}

func TestDaemon_AuditIPCLifecycleIntervalReloadAndShutdownFlush(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	initCfg := &config.Config{}
	testkit.AssertNoErr(t, config.Save(cfgPath, initCfg))

	var mu sync.Mutex
	conns := []map[string]any{
		{
			"id": "c1", "upload": 4_000, "download": 80_000, "start": "2026-12-03T19:00:00+08:00",
			"chains": []string{"DIRECT"}, "rule": "final",
			"metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.91", "destinationIP": "198.51.100.91", "destinationPort": "443", "host": "api.bilibili.com"},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		snap := slices.Clone(conns)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"connections": snap})
	}))
	t.Cleanup(srv.Close)

	loc := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 12, 3, 19, 0, 0, 0, loc)
	var nowMu sync.Mutex
	curNow := t0

	col := audit.NewCollectorWithOptions(initCfg, audit.CollectorOptions{LowMemory: new(false), MemTotalBytes: 2 << 30})
	statePath := filepath.Join(dir, "audit-state.json")
	col.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	col.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return curNow })
	chk(t, col.SampleActiveConnectionsDebounced(t.Context(), 10*time.Minute), "initial seed")

	sockPath := newTempDaemonSock(t)
	d := daemon.NewDaemonWithOptions(initCfg, daemon.DaemonOptions{
		ConfigPath:         cfgPath,
		Paths:              testDaemonPaths(dir),
		SkipSignalSetup:    true,
		PidWriter:          func() error { return nil },
		PidRemover:         func() error { return nil },
		AuditCollector:     col,
		AuditIPCSocketPath: sockPath,
	})
	// 启动前未运行 IPC -> 60s 默认防抖
	chk(t, !d.AuditIPCServerRunning() && d.AuditStateSaveInterval() == 60*time.Second, "before start save interval must be 60s")

	lc := d.BuildForegroundLifecycle()
	testkit.AssertNoErr(t, lc.Start(t.Context()))

	// 启动后 IPC 运行中 -> 0600 套接字 + 10m 防抖
	chk(t, d.AuditIPCServerRunning() && d.AuditStateSaveInterval() == 10*time.Minute, "running IPC must raise save interval to 10m")
	fi, err := os.Stat(sockPath)
	testkit.AssertNoErr(t, err)
	chk(t, fi.Mode()&os.ModeSocket != 0 && fi.Mode().Perm() == 0600, "daemon unix socket must be 0600")

	// 通过 IPC 读取数据 + 触发配置热重载（磁盘写入新直连设备，IPC reload 后立即生效）
	cli := audit.NewIPCClient(sockPath)
	t.Cleanup(cli.Close)
	rep, err := cli.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	testkit.AssertNoErr(t, err)
	chk(t, rep != nil && len(rep.Flows) == 1 && rep.Flows[0].Target == "api.bilibili.com", "daemon IPC Collect mismatch", rep)

	updatedCfg := &config.Config{Audit: config.AuditConfig{DirectDevices: []string{"192.168.1.91"}}}
	testkit.AssertNoErr(t, config.Save(cfgPath, updatedCfg))
	testkit.AssertNoErr(t, cli.NotifyConfigReload(t.Context()))
	rep2, err := cli.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	testkit.AssertNoErr(t, err)
	chk(t, rep2 != nil && slices.Contains(rep2.DirectDevices, "192.168.1.91"), "IPC config reload must refresh daemon cfgStore and collector", rep2.DirectDevices)

	// 在 10m 防抖窗内产生脏数据 -> 关闭生命周期时必须先关 IPC 套接字，再原子刷盘脏状态！
	oldMtime := t0.Add(-1 * time.Hour).Truncate(time.Second)
	testkit.AssertNoErr(t, os.Chtimes(statePath, oldMtime, oldMtime))
	nowMu.Lock()
	curNow = t0.Add(2 * time.Minute)
	nowMu.Unlock()
	mu.Lock()
	conns = append(conns, map[string]any{
		"id": "c2", "upload": 4_000, "download": 120_000, "start": "2026-12-03T19:02:00+08:00",
		"chains": []string{"DIRECT"}, "rule": "final",
		"metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.91", "destinationIP": "198.51.100.92", "destinationPort": "443", "host": "www.zhihu.com"},
	})
	mu.Unlock()
	chk(t, col.SampleActiveConnectionsDebounced(t.Context(), d.AuditStateSaveInterval()), "debounced +2m sample")

	testkit.AssertNoErr(t, lc.Close())
	chk(t, !d.AuditIPCServerRunning(), "IPC server must stop on Close")
	_, sErr := os.Stat(sockPath)
	chk(t, os.IsNotExist(sErr), "socket file must be removed on Close")

	fiSt, err := os.Stat(statePath)
	testkit.AssertNoErr(t, err)
	chk(t, !fiSt.ModTime().Equal(oldMtime), "debounced dirty state must be flushed on Close")
	testkit.AssertPerm0600(t, statePath)

	// 禁用 IPC 的守护进程保持 60s 防抖且不监听套接字
	dOff := daemon.NewDaemonWithOptions(initCfg, daemon.DaemonOptions{
		ConfigPath: cfgPath, Paths: testDaemonPaths(t.TempDir()),
		SkipSignalSetup: true, DisableAuditIPC: true,
	})
	chk(t, !dOff.AuditIPCServerRunning() && dOff.AuditStateSaveInterval() == 60*time.Second, "disabled IPC daemon must use 60s save interval")
}
