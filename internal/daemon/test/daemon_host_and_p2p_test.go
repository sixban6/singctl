// 文件职责：覆盖守护进程小内存宿主机自适应调优、HomeDomain Split-DNS 与 DHCP MAC 跟随、P2P 事件节流、Tailscale P2P 缺失 nft 退避、统一合体模式与 256KiB 日志截断测试。
package daemon_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/homedomain"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func writeFiles(root string, files map[string]string, perm os.FileMode) {
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0755)
		_ = os.WriteFile(p, []byte(body), perm)
	}
}
func readTrim(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }

func TestLowMemHostTune_AndUserSysctlRespect(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024
	for _, tc := range [][2]string{{"[lzo] lzo-rle", "lzo-rle"}, {"lzo [lzo-rle]", ""}, {"[lzo] lzo-rle lz4 zstd", "zstd"}, {"[lzo] lz4 lzo-rle", "lz4"}, {"[zstd] lz4 lzo", ""}, {"", ""}} {
		chk(t, daemon.SelectBestZramCompAlgo(tc[0]) == tc[1], tc)
	}
	root := t.TempDir()
	tmpDir, procSys, sysctlDir, initdDir, rcdDir := filepath.Join(root, "tmp"), filepath.Join(root, "proc/sys"), filepath.Join(root, "etc/sysctl.d"), filepath.Join(root, "etc/init.d"), filepath.Join(root, "etc/rc.d")
	_ = os.MkdirAll(sysctlDir, 0755)
	_ = os.MkdirAll(rcdDir, 0755)
	bigBin := string(bytes.Repeat([]byte("A"), 2*mib))
	stale, kept := []string{"tmp/singctl.v182.bak", "tmp/singctl.v1.14.179.bak", "tmp/singctl.bak.20261125"}, []string{"tmp/singctl.yaml.v182.bak", "tmp/other-app.bak"}
	for _, p := range slices.Concat(stale, kept) {
		writeFiles(root, map[string]string{p: bigBin}, 0600)
	}
	tsInit := filepath.Join(initdDir, "tailscale")
	writeFiles(root, map[string]string{
		"proc/sys/net/netfilter/nf_conntrack_max": "65536\n", "proc/sys/vm/vfs_cache_pressure": "100\n", "proc/sys/vm/min_free_kbytes": "8192\n",
		"sys/block/zram0/comp_algorithm": "[lzo] lzo-rle\n", "etc/init.d/singctl-web": "#!/bin/sh /etc/rc.common\n",
		"etc/init.d/tailscale": "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nstart_service() {\n    procd_open_instance\n    procd_set_param command /usr/sbin/tailscaled\n    procd_close_instance\n}\n",
	}, 0755)
	_ = os.Symlink("../init.d/tailscale", filepath.Join(rcdDir, "S80tailscale"))
	_ = os.Symlink("../init.d/singctl-web", filepath.Join(rcdDir, "S95singctl-web"))
	uci := map[string]string{"system.@system[0].log_size": "512", "system.@system[0].zram_comp_algo": "lzo"}
	sysConf := filepath.Join(sysctlDir, "99-singctl-lowmem.conf")
	res := daemon.ReconcileLowMemHost(t.Context(), daemon.LowMemHostTuneDeps{
		TotalRAMBytes: 224 * mib, IsOpenWrt: true, WebEmbedded: true, TmpDir: tmpDir, ProcSysRoot: procSys, SysctlConfPath: sysConf, ZramCompAlgoPath: filepath.Join(root, "sys/block/zram0/comp_algorithm"), TailscaleInitdPath: tsInit, TailscaleSystemd: filepath.Join(root, "missing.service"), OpenWrtRcdDir: rcdDir, ServiceMgr: servicemgr.NewMock(),
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "get" {
				return uci[args[1]], nil
			}
			if len(args) >= 2 && args[0] == "set" {
				if k, v, ok := strings.Cut(args[1], "="); ok {
					uci[k] = v
				}
			}
			return "", nil
		},
	})
	for _, p := range slices.Concat(stale, kept) {
		_, e := os.Stat(filepath.Join(root, filepath.FromSlash(p)))
		chk(t, os.IsNotExist(e) == slices.Contains(stale, p), p)
	}
	for rel, want := range map[string]string{"net/netfilter/nf_conntrack_max": "16384", "vm/vfs_cache_pressure": "150", "vm/min_free_kbytes": "4096"} {
		chk(t, readTrim(filepath.Join(procSys, rel)) == want, rel)
	}
	bigRoot := t.TempDir()
	writeFiles(bigRoot, map[string]string{
		"tmp/singctl.v182.bak": bigBin, "proc/sys/net/netfilter/nf_conntrack_max": "65536\n",
		"init.d/tailscale":   "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nstart_service() {\n    procd_open_instance\n    procd_set_param command /usr/sbin/tailscaled\n    procd_close_instance\n}\n",
		"init.d/AdGuardHome": "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nstart_service() {\n    procd_open_instance \"AdGuardHome\"\n    procd_set_param command /usr/bin/AdGuardHome\n    procd_close_instance\n}\n",
	}, 0755)
	bigTS, bigAGH := filepath.Join(bigRoot, "init.d/tailscale"), filepath.Join(bigRoot, "init.d/AdGuardHome")
	bigMgr := servicemgr.NewMock()
	_ = bigMgr.Start(t.Context(), "AdGuardHome")
	bigRes := daemon.ReconcileLowMemHost(t.Context(), daemon.LowMemHostTuneDeps{TotalRAMBytes: 2048 * mib, IsOpenWrt: true, TmpDir: filepath.Join(bigRoot, "tmp"), ProcSysRoot: filepath.Join(bigRoot, "proc/sys"), TailscaleInitdPath: bigTS, AdGuardInitdPath: bigAGH, ServiceMgr: bigMgr, RestartTailscaleNow: true, RestartAdGuardNow: true})
	calls := strings.Join(bigMgr.Calls(), ",")
	uRoot := t.TempDir()
	uPS, uUser, uLow := filepath.Join(uRoot, "proc/sys"), filepath.Join(uRoot, "etc/sysctl.conf"), filepath.Join(uRoot, "etc/sysctl.d/99-singctl-lowmem.conf")
	writeFiles(uRoot, map[string]string{
		"proc/sys/net/netfilter/nf_conntrack_max": "65536\n", "proc/sys/vm/vfs_cache_pressure": "100\n",
		"etc/sysctl.conf": "net.ipv4.tcp_congestion_control=bbr\nnet.netfilter.nf_conntrack_max=65536\n", "etc/sysctl.d/99-singctl-lowmem.conf": "net.netfilter.nf_conntrack_max = 32768\nvm.vfs_cache_pressure = 125\n",
	}, 0644)
	daemon.ReconcileLowMemHost(t.Context(), daemon.LowMemHostTuneDeps{TotalRAMBytes: 479 * mib, IsOpenWrt: true, ProcSysRoot: uPS, SysctlConfPath: uLow, UserSysctlConfPath: uUser})
	rConn, rVfs, rLow := readTrim(filepath.Join(uPS, "net/netfilter/nf_conntrack_max")), readTrim(filepath.Join(uPS, "vm/vfs_cache_pressure")), readTrim(uLow)
	_ = os.WriteFile(uUser, []byte("# net.netfilter.nf_conntrack_max=65536\n"), 0644)
	_ = os.WriteFile(filepath.Join(uPS, "net/netfilter/nf_conntrack_max"), []byte("65536\n"), 0644)
	daemon.ReconcileLowMemHost(t.Context(), daemon.LowMemHostTuneDeps{TotalRAMBytes: 479 * mib, IsOpenWrt: true, ProcSysRoot: uPS, SysctlConfPath: uLow, UserSysctlConfPath: uUser})
	chk(t, res.RemovedTmpBackups == 3 && res.FreedTmpBytes >= 6*mib && res.TailscaleEnvUpdated && res.DisabledStandaloneWeb && uci["system.@system[0].zram_comp_algo"] == "lzo-rle" && uci["system.@system[0].log_size"] == "64" &&
		strings.Contains(readTrim(sysConf), "net.netfilter.nf_conntrack_max = 16384") && bigRes.RemovedTmpBackups == 1 && bigRes.TailscaleEnvUpdated && bigRes.AdGuardEnvUpdated && len(bigRes.SysctlUpdatedKeys) == 0 && !bigRes.LogSizeCapped &&
		strings.Contains(readTrim(bigTS), "GOMEMLIMIT=64MiB") && strings.Contains(readTrim(bigAGH), "GOMEMLIMIT=256MiB") && strings.Contains(calls, "restart AdGuardHome") && !strings.Contains(calls, "restart tailscale") &&
		!daemon.ReconcileLowMemHost(t.Context(), daemon.LowMemHostTuneDeps{TotalRAMBytes: 0, TmpDir: filepath.Join(bigRoot, "tmp")}).AppliedAny() &&
		rConn == "65536" && rVfs == "125" && !strings.Contains(rLow, "nf_conntrack_max") && strings.Contains(rLow, "vm.vfs_cache_pressure = 125") &&
		readTrim(filepath.Join(uPS, "net/netfilter/nf_conntrack_max")) == "32768", "lowmem host tune")
}

func TestHomeDomainWorker_AndP2PEventGate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	leasesPath, arpPath := filepath.Join(dir, "dhcp.leases"), filepath.Join(dir, "arp")
	writeFiles(dir, map[string]string{"dhcp.leases": "1799999999 aa:bb:cc:dd:ee:01 192.0.2.10 MyNAS 01:aa\n", "arp": "IP address HW type Flags HW address Mask Device\n192.0.2.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n"}, 0644)
	cfg := &config.Config{HomeDomain: config.HomeDomainConfig{Suffix: "home", Devices: []config.HomeDomainDevice{{Alias: "nas", DisplayName: "家庭NAS", IP: "192.0.2.10", MAC: "aa:bb:cc:dd:ee:01", Source: "lan"}}}}
	store, stateStore := config.NewStore(testkit.NewTempConfig(t, cfg), config.WithInitialConfig(cfg)), daemon.NewStateStore(testDaemonPaths(dir))
	w := daemon.NewHomeDomainWorker(daemon.HomeDomainWorkerDeps{
		ConfigStore: store, StateStore: stateStore, ListenAddrForTest: "127.0.0.1:0", DnsmasqDeps: homedomain.DnsmasqDeps{IsOpenWrt: func() bool { return false }},
		DiscoveryDeps: homedomain.DiscoveryDeps{LeaseFiles: []string{leasesPath}, ARPFile: arpPath, HostnameFunc: func() (string, error) { return "n4120", nil }, PrimaryLANIP: func() string { return "192.0.2.1" }, TailscaleStatus: func(context.Context) ([]byte, error) { return nil, os.ErrNotExist }},
	})
	defer func() { _ = w.Close() }()
	shortCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	testkit.AssertNoErr(t, w.Reconcile(shortCtx, store.Get()))
	cancel()
	time.Sleep(30 * time.Millisecond)
	snap := stateStore.Load()
	ips, _, err := homedomain.ProbeDNSRecord(t.Context(), snap.HomeDomainDNS.ListenAddr, "nas.home", 2*time.Second)
	writeFiles(dir, map[string]string{"dhcp.leases": "1799999999 aa:bb:cc:dd:ee:01 192.0.2.55 MyNAS 01:aa\n", "arp": "IP address HW type Flags HW address Mask Device\n192.0.2.55 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n"}, 0644)
	dhcpOK := w.ReconcileDHCP(t.Context())
	ips2, _, err2 := homedomain.ProbeDNSRecord(t.Context(), snap.HomeDomainDNS.ListenAddr, "nas.home", 2*time.Second)
	testkit.AssertNoErr(t, w.Close())
	after := stateStore.Load()
	gate, base := daemon.NewP2PEventGate(), time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	msgA, msgB := "节点 router-a 瞬时直连完成 (850ms)", "节点 router-b 瞬时直连完成 (420ms)"
	chk(t, snap.HomeDomainDNS.Running && err == nil && slices.Equal(ips, []string{"192.0.2.10"}) && dhcpOK && err2 == nil && slices.Equal(ips2, []string{"192.0.2.55"}) &&
		(after.HomeDomainDNS == nil || !after.HomeDomainDNS.Running) && gate.ShouldAppendRuntimeEvent("TS_P2P_DIRECT_OK", msgA, base) &&
		!gate.ShouldAppendRuntimeEvent("TS_P2P_DIRECT_OK", msgA, base.Add(31*time.Minute)) && gate.ShouldAppendRuntimeEvent("TS_P2P_DIRECT_OK", msgB, base.Add(31*time.Minute)) &&
		gate.ShouldAppendRuntimeEvent("TS_P2P_DIRECT_OK", msgA, base.Add(2*time.Hour)), ips, ips2)
	for i := range 5 {
		chk(t, gate.ShouldAppendRuntimeEvent("TS_P2P_COOLDOWN", "router-a", base.Add(time.Duration(i)*time.Minute)) && gate.ShouldAppendRuntimeEvent("TS_P2P_POKE", "router-a", base.Add(time.Duration(i)*time.Minute)), i)
	}
}

func TestHomeDomainWorker_ServesLANHTTPSHostnamesOverTailscale(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Zero home_domain devices, only LANHTTPS enabled (acme_cf) -> responder must still start and serve both .home & acme_cf hosts!
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{Suffix: "home"},
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:  true,
			CertMode: config.LANHTTPSCertModeACMECF,
			Domain:   "lan.example.com",
			CFDNSKey: "cf-test-token",
		},
	}
	store, stateStore := config.NewStore(testkit.NewTempConfig(t, cfg), config.WithInitialConfig(cfg)), daemon.NewStateStore(testDaemonPaths(dir))
	tsJSON := `{"BackendState":"Running","Self":{"HostName":"gw","TailscaleIPs":["100.64.0.1"],"Online":true}}`
	w := daemon.NewHomeDomainWorker(daemon.HomeDomainWorkerDeps{
		ConfigStore:       store,
		StateStore:        stateStore,
		ListenAddrForTest: "127.0.0.1:0",
		DnsmasqDeps:       homedomain.DnsmasqDeps{IsOpenWrt: func() bool { return false }},
		DiscoveryDeps: homedomain.DiscoveryDeps{
			HostnameFunc:    func() (string, error) { return "gw", nil },
			PrimaryLANIP:    func() string { return "192.0.2.1" },
			TailscaleStatus: func(context.Context) ([]byte, error) { return []byte(tsJSON), nil },
		},
	})
	defer func() { _ = w.Close() }()

	testkit.AssertNoErr(t, w.Reconcile(t.Context(), cfg))
	snap := stateStore.Load()
	chk(t, snap.HomeDomainDNS != nil && snap.HomeDomainDNS.Running, "responder must run when only LANHTTPS is enabled")
	ips1, _, err1 := homedomain.ProbeDNSRecord(t.Context(), snap.HomeDomainDNS.ListenAddr, "singctl.home", 2*time.Second)
	ips2, _, err2 := homedomain.ProbeDNSRecord(t.Context(), snap.HomeDomainDNS.ListenAddr, "singctl.lan.example.com", 2*time.Second)
	chk(t, err1 == nil && slices.Equal(ips1, []string{"100.64.0.1"}) && err2 == nil && slices.Equal(ips2, []string{"100.64.0.1"}), "expected Tailscale IP 100.64.0.1 for LAN HTTPS hosts: ", ips1, err1, ips2, err2)

	// Device nas.home proxied -> 100.64.0.1; excluded -> direct 192.0.2.20.
	cfg2 := cfg.Clone()
	cfg2.HomeDomain.Devices = []config.HomeDomainDevice{{Alias: "nas", IP: "192.0.2.20"}}
	testkit.AssertNoErr(t, w.Reconcile(t.Context(), cfg2))
	snap2 := stateStore.Load()
	nasProxied, _, err3 := homedomain.ProbeDNSRecord(t.Context(), snap2.HomeDomainDNS.ListenAddr, "nas.home", 2*time.Second)
	chk(t, err3 == nil && slices.Equal(nasProxied, []string{"100.64.0.1"}), "proxied nas.home over Tailscale should resolve to router Tailscale IP: ", nasProxied, err3)

	cfg3 := cfg2.Clone()
	cfg3.LANHTTPS.ExcludedHosts = []string{"nas.home"}
	testkit.AssertNoErr(t, w.Reconcile(t.Context(), cfg3))
	snap3 := stateStore.Load()
	nasDirect, _, err4 := homedomain.ProbeDNSRecord(t.Context(), snap3.HomeDomainDNS.ListenAddr, "nas.home", 2*time.Second)
	chk(t, err4 == nil && slices.Equal(nasDirect, []string{"192.0.2.20"}), "excluded nas.home should resolve to direct device IP: ", nasDirect, err4)

	// Disable LANHTTPS with zero devices -> responder stops cleanly.
	cfgOff := &config.Config{HomeDomain: config.HomeDomainConfig{Suffix: "home"}}
	testkit.AssertNoErr(t, w.Reconcile(t.Context(), cfgOff))
	afterOff := stateStore.Load()
	chk(t, afterOff.HomeDomainDNS == nil || !afterOff.HomeDomainDNS.Running, "responder should stop when neither HomeDomain devices nor LANHTTPS is active")
}

func TestUnifiedEmbedded_ThresholdLifecycleAnd256KiBLogTruncation(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024
	for _, tc := range []struct {
		tot, av uint64
		env     string
		want    bool
	}{
		{491040 * 1024, 210260 * 1024, "", true}, {224 * mib, 120 * mib, "", true}, {512 * mib, 300 * mib, "", true}, {1024 * mib, 200 * mib, "", true},
		{1024 * mib, 256 * mib, "", true}, {1024 * mib, 600 * mib, "", false}, {0, 0, "", false}, {16384 * mib, 12000 * mib, "1", true},
		{0, 0, "  true ", true}, {224 * mib, 100 * mib, "0", false}, {491040 * 1024, 210260 * 1024, "FALSE", false}, {256 * mib, 128 * mib, "invalid;rm", true},
	} {
		chk(t, daemon.ShouldEnableUnifiedDaemon(sysinfo.MemInfo{TotalBytes: tc.tot, AvailableBytes: tc.av}, tc.env) == tc.want, tc)
	}
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 35\n  down: 200\n")
	startedCh, stoppedCh := make(chan *config.Store, 1), make(chan struct{})
	var d *daemon.Daemon
	d, paths := newTestDaemon(t, &config.Config{}, pidHooks, func(o *daemon.DaemonOptions) {
		o.ConfigPath, o.Version, o.WebEmbeddedListen = cfgPath, "v1.14.161-test", ":8090"
		o.EmbeddedService = func(ctx context.Context, s *config.Store) error {
			d.RecordWebEmbeddedListen("127.0.0.1:18090")
			startedCh <- s
			<-ctx.Done()
			close(stoppedCh)
			return nil
		}
	})
	lc := d.BuildForegroundLifecycle()
	testkit.AssertNoErr(t, lc.Start(t.Context()))
	stGot := <-startedCh == d.ConfigStore()
	testkit.AssertPerm0600(t, paths.WebEmbeddedFile)
	st, ok := daemon.ReadWebEmbeddedStateAt(paths.WebEmbeddedFile, paths.StateFile, paths.PidFile, func(pid int) bool { return pid == os.Getpid() })
	_, badPid := daemon.ReadWebEmbeddedStateAt(paths.WebEmbeddedFile, paths.StateFile, paths.PidFile, func(int) bool { return false })
	snap := daemon.NewStateStore(paths).Load()
	raceN(8, func() {
		d.RecordWebEmbeddedListen(":8090")
		_, _ = daemon.ReadWebEmbeddedStateAt(paths.WebEmbeddedFile, paths.StateFile, paths.PidFile, func(int) bool { return true })
	})
	testkit.AssertNoErr(t, lc.Close())
	<-stoppedCh
	_, stErr := os.Stat(paths.WebEmbeddedFile)
	errDone := make(chan struct{})
	dErr, pErr := newTestDaemon(t, nil, pidHooks, func(o *daemon.DaemonOptions) {
		o.WebEmbeddedListen, o.EmbeddedService = ":8090", func(context.Context, *config.Store) error { defer close(errDone); return errors.New("in use") }
	})
	startLC(t, dErr)
	<-errDone
	cleared := false
	for dl := time.Now().Add(500 * time.Millisecond); time.Now().Before(dl); time.Sleep(10 * time.Millisecond) {
		if _, ok := daemon.ReadWebEmbeddedStateAt(pErr.WebEmbeddedFile, pErr.StateFile, pErr.PidFile, func(int) bool { return true }); !ok {
			cleared = true
			break
		}
	}
	bigChunk, lowMem := bytes.Repeat([]byte("2026-11-22 12:00:00 [INFO] [WATCHDOG] low-memory router log line padding\n"), 6000), true
	dLog, pLog := newTestDaemon(t, nil, noopPidHooks, func(o *daemon.DaemonOptions) { o.LowMemoryMode = &lowMem })
	for _, p := range []string{pLog.LogFile, pLog.WebLogFile} {
		_ = os.WriteFile(p, bigChunk, 0644)
	}
	startLC(t, dLog)
	for _, p := range []string{pLog.LogFile, pLog.WebLogFile} {
		fi, err := os.Stat(p)
		chk(t, err == nil && fi.Size() <= daemon.MaxLowMemDaemonLogBytes && fi.Mode().Perm() == 0600, p, err)
		f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0600)
		_, _ = f.Write(bigChunk)
		if p == pLog.WebLogFile {
			_, _ = f.WriteString("LATEST_WEB_TAIL_MARKER\n")
		}
		_ = f.Close()
	}
	dLog.RotateLogsNow()
	wr, fi := readTrim(pLog.WebLogFile), func() os.FileInfo { info, _ := os.Stat(pLog.LogFile); return info }()
	chk(t, stGot && ok && st.Listen == "127.0.0.1:18090" && !badPid && snap.WebEmbedded && snap.WebEmbeddedListen == "127.0.0.1:18090" &&
		os.IsNotExist(stErr) && cleared && fi.Size() <= daemon.MaxLowMemDaemonLogBytes && strings.Contains(wr, "LATEST_WEB_TAIL_MARKER"), "unified/log")
}

type lockedBufferWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBufferWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

type stubDaemonTSLocalAPI struct{}

func (s *stubDaemonTSLocalAPI) Status(context.Context) (*tailscale.StatusSnapshot, error) {
	return &tailscale.StatusSnapshot{BackendState: "Running"}, nil
}
func (s *stubDaemonTSLocalAPI) NetMap(context.Context) (*tailscale.NetMapSnapshot, error) {
	return &tailscale.NetMapSnapshot{PeerEndpoints: map[string][]string{}}, nil
}
func (s *stubDaemonTSLocalAPI) PingDisco(context.Context, string) (*tailscale.PingResult, error) {
	return &tailscale.PingResult{}, nil
}

func TestDaemon_ReconcileTailscaleP2P_MissingNFTLogsOnceAndBackoff(t *testing.T) {
	var logMu, clockMu sync.Mutex
	var logBuf bytes.Buffer
	logger.SetOutput(&lockedBufferWriter{mu: &logMu, buf: &logBuf})
	logger.SetColor(false)
	defer logger.SetOutput(os.Stdout)
	curNow := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	var lookN atomic.Int32
	var nftOK atomic.Bool
	advClock := func(d time.Duration) { clockMu.Lock(); curNow = curNow.Add(d); clockMu.Unlock() }
	p2p := &tailscale.P2PAssistController{
		Now: func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curNow },
		LookPath: func(file string) (string, error) {
			if file == "nft" {
				lookN.Add(1)
			}
			if !nftOK.Load() || file != "nft" {
				return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
			}
			return "/usr/sbin/nft", nil
		},
		FW4: &tailscale.FW4Manager{BaseDir: t.TempDir(), Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
			return map[bool][]byte{true: []byte(`{"nftables":[]}`)}[name == "nft" && len(args) >= 4 && args[0] == "-j"], nil
		}},
		LocalAPI: &stubDaemonTSLocalAPI{},
	}
	d, paths := newTestDaemon(t, &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true}}}, func(o *daemon.DaemonOptions) { o.P2PController = p2p })
	for i := range 10 {
		d.ReconcileTailscaleP2POnce(t.Context(), i == 0)
		advClock(3 * time.Second)
	}
	raceN(6, func() { d.ReconcileTailscaleP2POnce(t.Context(), false) })
	got1 := lookN.Load()
	nftOK.Store(true)
	logMu.Lock()
	warnN := strings.Count(logBuf.String(), "[Tailscale-P2P]")
	logMu.Unlock()
	prevErr := daemon.NewStateStore(paths).Load().TailscaleP2P.LastError
	advClock(31 * time.Minute)
	d.ReconcileTailscaleP2POnce(t.Context(), false)
	chk(t, got1 == 1 && warnN == 1 && prevErr != "" && daemon.NewStateStore(paths).Load().TailscaleP2P.LastError == "", got1, warnN, prevErr)
}

type toggleDaemonTSLocalAPI struct{ running atomic.Bool }

func (s *toggleDaemonTSLocalAPI) Status(context.Context) (*tailscale.StatusSnapshot, error) {
	if s.running.Load() {
		return &tailscale.StatusSnapshot{BackendState: "Running"}, nil
	}
	return &tailscale.StatusSnapshot{BackendState: "Stopped"}, nil
}
func (s *toggleDaemonTSLocalAPI) NetMap(context.Context) (*tailscale.NetMapSnapshot, error) {
	return &tailscale.NetMapSnapshot{PeerEndpoints: map[string][]string{}}, nil
}
func (s *toggleDaemonTSLocalAPI) PingDisco(context.Context, string) (*tailscale.PingResult, error) {
	return &tailscale.PingResult{}, nil
}

func TestDaemon_ReconcileTailscaleP2P_DownstreamV4TransitionUpdatesSnapshot(t *testing.T) {
	t.Parallel()
	api := &toggleDaemonTSLocalAPI{}
	p2p := &tailscale.P2PAssistController{
		LookPath: func(file string) (string, error) {
			if file == "nft" {
				return "/usr/sbin/nft", nil
			}
			return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
		},
		FW4: &tailscale.FW4Manager{BaseDir: t.TempDir(), Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
			if name == "nft" && len(args) >= 4 && args[0] == "-j" {
				return []byte(`{"nftables":[]}`), nil
			}
			return nil, nil
		}},
		LocalAPI: api,
	}
	d, paths := newTestDaemon(t, &config.Config{
		Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)}},
	}, func(o *daemon.DaemonOptions) { o.P2PController = p2p })

	// 1. Local tailscaled stopped -> DownstreamV4Active=true, no warning.
	d.ReconcileTailscaleP2POnce(t.Context(), true)
	snap1 := daemon.NewStateStore(paths).Load().TailscaleP2P
	chk(t, snap1 != nil && snap1.DownstreamV4Active && snap1.DownstreamV4Reason == "", snap1)

	// 2. Local tailscaled starts -> snapshot must update immediately to DownstreamV4Active=false + conflict reason.
	api.running.Store(true)
	d.ReconcileTailscaleP2POnce(t.Context(), false)
	snap2 := daemon.NewStateStore(paths).Load().TailscaleP2P
	chk(t, snap2 != nil && !snap2.DownstreamV4Active && snap2.DownstreamV4Reason == tailscale.DownstreamV4ReasonLocalTailscaleConflict && strings.Contains(snap2.DownstreamV4Warning, "41641"), snap2)

	// 3. Local tailscaled stops again -> snapshot must flip back to DownstreamV4Active=true + empty reason.
	api.running.Store(false)
	d.ReconcileTailscaleP2POnce(t.Context(), false)
	snap3 := daemon.NewStateStore(paths).Load().TailscaleP2P
	chk(t, snap3 != nil && snap3.DownstreamV4Active && snap3.DownstreamV4Reason == "" && snap3.DownstreamV4Warning == "", snap3)
}
