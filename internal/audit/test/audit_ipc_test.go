// 文件职责：TDD 回归测试审计 Unix Domain Socket IPC（全 11 项操作、0600 权限、陈旧套接字恢复、防抢占活套接字、0ms 快失败与并发 -race 安全）。
package audit_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func newTempSockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "scipc-*")
	testkit.AssertNoErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "a.sock")
}

func seedIPCCollector(t *testing.T) (*audit.Collector, *audit.AppCatalogStore, *config.Config, func() []string) {
	t.Helper()
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 3, 20, 15, 0, 0, loc)
	srv, _, popDeleted := newMockClashServer(t, "",
		sMC("c-yt", "192.168.1.50", "203.0.113.10", "www.youtube.com", 12_000, 320_000, now),
		sMC("c-unk", "192.168.1.50", "203.0.113.11", "portal.myipcapp.example.com", 8_000, 160_000, now),
		sMC("c-gh", "192.168.1.51", "203.0.113.12", "api.github.com", 16_000, 96_000, now),
	)
	cfg := &config.Config{}
	col, dir := newTestCollector(t, cfg, []string{srv.URL}, "")
	store := audit.NewAppCatalogStore(filepath.Join(dir, "app-catalog.yaml"), audit.WithBaseYAML(configs.DefaultAppCatalogYAML))
	col.SetAppCatalogStoreForTest(store)
	col.SetNowFuncForTest(func() time.Time { return now })
	chk(t, col.SampleActiveConnections(t.Context()), "seed ipc collector")
	return col, store, cfg, popDeleted
}

func TestAuditIPC_All11OperationsAndSocketMode0600(t *testing.T) {
	t.Parallel()
	col, store, cfg, popDeleted := seedIPCCollector(t)
	sockPath := newTempSockPath(t)

	var reloadCalls atomic.Int32
	ipcSrv := audit.NewIPCServer(sockPath, col, func() *config.Config { return cfg }, func() {
		reloadCalls.Add(1)
	})
	testkit.AssertNoErr(t, ipcSrv.Start(t.Context()))
	t.Cleanup(func() { _ = ipcSrv.Close(context.Background()) })

	chk(t, ipcSrv.Running(), "ipc server must report Running=true after Start")
	fi, err := os.Stat(sockPath)
	testkit.AssertNoErr(t, err)
	chk(t, fi.Mode()&os.ModeSocket != 0, "sockPath must be unix socket")
	chk(t, fi.Mode().Perm() == 0600, "unix socket mode must be strictly 0600, got", fi.Mode().Perm())

	cli := audit.NewIPCClient(sockPath)
	t.Cleanup(cli.Close)

	// 0. Health
	testkit.AssertNoErr(t, cli.Health(t.Context()))

	// 1. Collect
	rep, err := cli.Collect(t.Context(), audit.CollectOptions{Limit: -1, SortBy: "active"})
	testkit.AssertNoErr(t, err)
	chk(t, rep != nil && rep.Reachable && len(rep.Flows) >= 3, "IPC Collect mismatch", rep)

	// 2. BuildHouseProfileOverview
	ov, err := cli.BuildHouseProfileOverview(t.Context(), audit.ProfileRange24h)
	testkit.AssertNoErr(t, err)
	chk(t, ov != nil && len(ov.Devices) >= 2, "IPC Overview mismatch", ov)

	// 3. BuildDeviceProfile
	prof, err := cli.BuildDeviceProfile(t.Context(), "192.168.1.50", audit.ProfileRange24h)
	testkit.AssertNoErr(t, err)
	chk(t, prof != nil && prof.DeviceIP == "192.168.1.50" && prof.DownloadBytes > 0, "IPC BuildDeviceProfile mismatch", prof)

	// 4. MergeDeviceIdentities (成功 + 语义错误不得伪装成 ErrIPCUnavailable)
	badErr := cli.MergeDeviceIdentities(t.Context(), "not-an-ip", "192.168.1.51")
	chk(t, badErr != nil && !errors.Is(badErr, audit.ErrIPCUnavailable), "semantic merge validation error must NOT wrap ErrIPCUnavailable", badErr)
	testkit.AssertNoErr(t, cli.MergeDeviceIdentities(t.Context(), "192.168.1.50", "192.168.1.51"))

	// 5. EvaluateIdentityDrift
	snap, err := cli.EvaluateIdentityDrift(t.Context())
	testkit.AssertNoErr(t, err)
	chk(t, snap != nil && len(snap.Links) >= 1, "IPC EvaluateIdentityDrift should expose merged link", snap)

	// 6. CommitDriftPolicySync
	changed, err := cli.CommitDriftPolicySync(t.Context(), []audit.DriftPolicyPlannedGrant{
		{
			LinkKey: "192.168.1.50|192.168.1.51",
			Grant: audit.IdentityPolicyGrant{
				Kind:          audit.DriftPolicyKindDirectDevice,
				TargetIP:      "192.168.1.51",
				SourceIP:      "192.168.1.50",
				GrantedAtUnix: time.Now().Unix(),
			},
		},
	}, nil)
	testkit.AssertNoErr(t, err)
	chk(t, changed, "IPC CommitDriftPolicySync should record grant")

	// 7. SplitDeviceIdentities
	splitOK, err := cli.SplitDeviceIdentities(t.Context(), "192.168.1.50", "192.168.1.51")
	testkit.AssertNoErr(t, err)
	chk(t, splitOK, "IPC SplitDeviceIdentities should succeed")

	// 8. ReclassifyProfiles (写入词典覆写后立即重分类未知域名)
	_, err = store.UpsertOverrideItem(audit.AppCatalogUpsertRequest{
		Name:     "IPC 测试网盘",
		Category: string(audit.AppCategoryAIDev),
		Suffixes: []string{"myipcapp.example.com"},
	})
	testkit.AssertNoErr(t, err)
	reclassified, err := cli.ReclassifyProfiles(t.Context())
	testkit.AssertNoErr(t, err)
	chk(t, reclassified >= 1, "IPC ReclassifyProfiles should reclassify unknown domain", reclassified)

	// 9. CloseConnections
	closeRes, err := cli.CloseConnections(t.Context(), audit.CloseConnectionsRequest{ConnIDs: []string{"c-yt"}})
	testkit.AssertNoErr(t, err)
	chk(t, closeRes.Closed == 1 && len(popDeleted()) == 1, "IPC CloseConnections should forward close to Clash", closeRes)

	// 10. NotifyConfigReload
	testkit.AssertNoErr(t, cli.NotifyConfigReload(t.Context()))
	chk(t, reloadCalls.Load() == 1, "IPC NotifyConfigReload should trigger server callback", reloadCalls.Load())

	// 11. ClearDeviceProfile
	cleared, err := cli.ClearDeviceProfile(t.Context(), "192.168.1.50")
	testkit.AssertNoErr(t, err)
	chk(t, cleared, "IPC ClearDeviceProfile should clear existing device")

	// Close 清理套接字且幂等
	testkit.AssertNoErr(t, ipcSrv.Close(context.Background()))
	chk(t, !ipcSrv.Running(), "Running must be false after Close")
	_, statErr := os.Stat(sockPath)
	chk(t, os.IsNotExist(statErr), "Close must remove owned unix socket file")
	testkit.AssertNoErr(t, ipcSrv.Close(context.Background()))
}

func TestAuditIPC_StaleSocketRecoveryAndActiveProtection(t *testing.T) {
	t.Parallel()
	col, _, cfg, _ := seedIPCCollector(t)

	// 1. 陈旧死套接字自动清理恢复
	staleSock := newTempSockPath(t)
	rawLn, err := net.Listen("unix", staleSock)
	testkit.AssertNoErr(t, err)
	// 用 SetUnlinkOnClose(false) 模拟进程崩溃遗留陈旧 socket 文件
	if uln, ok := rawLn.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	testkit.AssertNoErr(t, rawLn.Close())
	_, statErr := os.Stat(staleSock)
	testkit.AssertNoErr(t, statErr)

	srv1 := audit.NewIPCServer(staleSock, col, func() *config.Config { return cfg }, nil)
	testkit.AssertNoErr(t, srv1.Start(t.Context()))
	t.Cleanup(func() { _ = srv1.Close(context.Background()) })

	cli := audit.NewIPCClient(staleSock)
	t.Cleanup(cli.Close)
	testkit.AssertNoErr(t, cli.Health(t.Context()))

	// 2. 活套接字绝对禁止被第二个实例抢占或删除
	srv2 := audit.NewIPCServer(staleSock, col, func() *config.Config { return cfg }, nil)
	err2 := srv2.Start(t.Context())
	chk(t, errors.Is(err2, audit.ErrIPCAlreadyRunning), "second server must fail with ErrIPCAlreadyRunning", err2)
	chk(t, !srv2.Running(), "rejected second server must not report Running")
	testkit.AssertNoErr(t, srv2.Close(context.Background()))
	// 关闭被拒绝的 srv2 不得误删 srv1 的活套接字！
	testkit.AssertNoErr(t, cli.Health(t.Context()))

	// 3. 普通文件（非 socket）保护：绝不误删普通文件
	regPath := filepath.Join(t.TempDir(), "not-a-socket.txt")
	testkit.WriteFile0600(t, regPath, []byte("keep-me"))
	srv3 := audit.NewIPCServer(regPath, col, func() *config.Config { return cfg }, nil)
	chk(t, srv3.Start(t.Context()) != nil, "Start must refuse to unlink regular non-socket file")
	raw, rErr := os.ReadFile(regPath)
	testkit.AssertNoErr(t, rErr)
	chk(t, string(raw) == "keep-me", "regular file must remain intact")
}

func TestAuditIPC_FastFailUnavailableWhenMissingOrStopped(t *testing.T) {
	t.Parallel()
	missingSock := filepath.Join(t.TempDir(), "nonexistent.sock")
	cli := audit.NewIPCClient(missingSock)
	t.Cleanup(cli.Close)

	start := time.Now()
	chk(t, errors.Is(cli.Health(t.Context()), audit.ErrIPCUnavailable), "missing sock Health must wrap ErrIPCUnavailable")
	_, cErr := cli.Collect(t.Context(), audit.CollectOptions{})
	chk(t, errors.Is(cErr, audit.ErrIPCUnavailable), "missing sock Collect must wrap ErrIPCUnavailable")
	_, ovErr := cli.BuildHouseProfileOverview(t.Context(), audit.ProfileRange24h)
	chk(t, errors.Is(ovErr, audit.ErrIPCUnavailable), "missing sock Overview must wrap ErrIPCUnavailable")
	chk(t, time.Since(start) < 100*time.Millisecond, "missing socket fast-path must return instantly without dial wait")

	// 停服后立即返回 ErrIPCUnavailable
	col, _, cfg, _ := seedIPCCollector(t)
	sockPath := newTempSockPath(t)
	srv := audit.NewIPCServer(sockPath, col, func() *config.Config { return cfg }, nil)
	testkit.AssertNoErr(t, srv.Start(t.Context()))
	cliLive := audit.NewIPCClient(sockPath)
	t.Cleanup(cliLive.Close)
	testkit.AssertNoErr(t, cliLive.Health(t.Context()))

	testkit.AssertNoErr(t, srv.Close(context.Background()))
	_, afterErr := cliLive.BuildDeviceProfile(t.Context(), "192.168.1.50", audit.ProfileRange24h)
	chk(t, errors.Is(afterErr, audit.ErrIPCUnavailable), "stopped server must return ErrIPCUnavailable", afterErr)
}

func TestAuditIPC_ConcurrentRaceSafetyAndShutdown(t *testing.T) {
	t.Parallel()
	col, _, cfg, _ := seedIPCCollector(t)
	sockPath := newTempSockPath(t)
	srv := audit.NewIPCServer(sockPath, col, func() *config.Config { return cfg }, func() {})
	testkit.AssertNoErr(t, srv.Start(t.Context()))

	cli := audit.NewIPCClient(sockPath)
	t.Cleanup(cli.Close)

	raceN(8, func(id int) {
		for step := range 5 {
			switch (id + step) % 6 {
			case 0:
				_, _ = cli.Collect(t.Context(), audit.CollectOptions{Limit: 20})
			case 1:
				_, _ = cli.BuildHouseProfileOverview(t.Context(), audit.ProfileRange24h)
			case 2:
				_, _ = cli.BuildDeviceProfile(t.Context(), "192.168.1.50", audit.ProfileRange24h)
			case 3:
				_, _ = cli.EvaluateIdentityDrift(t.Context())
			case 4:
				_, _ = cli.ReclassifyProfiles(t.Context())
			case 5:
				_ = cli.NotifyConfigReload(t.Context())
			}
		}
	})
	testkit.AssertNoErr(t, srv.Close(context.Background()))
}
