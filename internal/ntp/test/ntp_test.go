// 文件职责：覆盖 SNTP 探针、Chrony 配置安全校验与渲染、chronyc CSV 解析及多平台服务全生命周期编排与竞态测试。
package ntp_test

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
)

const ntpUnixEpochOffset = 2208988800

func startMockNTPServer(t *testing.T, skew time.Duration, mode string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ntp udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 128)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if mode == "short" {
				_, _ = pc.WriteTo([]byte{0x24, 0x01, 0x04, 0xec}, addr)
				continue
			}
			if mode == "silent" || n < 48 {
				continue
			}
			resp := make([]byte, 48)
			resp[0] = (0 << 6) | (4 << 3) | 4 // LI=0, VN=4, Mode=4 (Server)
			resp[1] = 2                        // Stratum 2
			resp[2] = buf[2]
			resp[3] = 0xec
			copy(resp[24:32], buf[40:48]) // Originate = client Transmit
			now := time.Now().Add(skew)
			writeNTPTime := func(dst []byte, tm time.Time) {
				secs := uint32(tm.Unix() + ntpUnixEpochOffset)
				frac := uint32((uint64(tm.Nanosecond()) << 32) / 1_000_000_000)
				binary.BigEndian.PutUint32(dst[0:4], secs)
				binary.BigEndian.PutUint32(dst[4:8], frac)
			}
			writeNTPTime(resp[16:24], now)
			writeNTPTime(resp[32:40], now)
			writeNTPTime(resp[40:48], now)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestProbeClockOffset_LocalUDPMockAndErrors(t *testing.T) {
	t.Parallel()
	posAddr := startMockNTPServer(t, 12*time.Second, "ok")
	res, err := ntp.ProbeClockOffset(t.Context(), []string{posAddr}, time.Second)
	if err != nil {
		t.Fatalf("ProbeClockOffset positive skew failed: %v", err)
	}
	if res.Server != posAddr || res.Stratum != 2 || math.Abs(res.OffsetMs-12000) > 600 || res.RTTMs < 0 {
		t.Fatalf("unexpected positive skew result: %+v", res)
	}

	negAddr := startMockNTPServer(t, -25*time.Second, "ok")
	resNeg, err := ntp.ProbeClockOffset(t.Context(), []string{negAddr}, time.Second)
	if err != nil {
		t.Fatalf("ProbeClockOffset negative skew failed: %v", err)
	}
	if math.Abs(resNeg.OffsetMs+25000) > 600 {
		t.Fatalf("unexpected negative skew result: %+v", resNeg)
	}

	shortAddr := startMockNTPServer(t, 0, "short")
	silentAddr := startMockNTPServer(t, 0, "silent")
	if _, err := ntp.ProbeClockOffset(t.Context(), []string{shortAddr, silentAddr}, 180*time.Millisecond); err == nil {
		t.Fatal("expected error when all mock servers return malformed or silent responses")
	}
	if _, err := ntp.ProbeClockOffset(t.Context(), nil, 100*time.Millisecond); err == nil {
		t.Fatal("expected error for empty server list")
	}
}

func TestValidateAndRenderChronyConf_SecurityBoundsAndProfiles(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"ntp.ntsc.ac.cn", "time1.cloud.tencent.com", "192.0.2.10", "2001:db8::123"} {
		if got, err := ntp.ValidateServerHost("  " + valid + " "); err != nil || got != valid {
			t.Fatalf("ValidateServerHost(%q) = (%q, %v)", valid, got, err)
		}
	}
	for _, bad := range []string{"", " ", "ntp.example.com\nallow all", "ntp.example.com;rm -rf /", "ntp.example.com iburst", "http://ntp.example.com", "bad_host!", "ntp.example.com/path", "-leading.dash.example.com"} {
		if _, err := ntp.ValidateServerHost(bad); err == nil {
			t.Fatalf("ValidateServerHost(%q) must fail", bad)
		}
	}

	if err := ntp.ValidateConfig(config.NTPConfig{Servers: []string{"ntp1.example.com", "ntp2.example.com"}, MinSources: 4}); err == nil {
		t.Fatal("min_sources > server count must fail")
	}
	if err := ntp.ValidateConfig(config.NTPConfig{Servers: []string{"ntp1.example.com", "ntp2.example.com"}, EnableNTS: true, MinSources: 3}); err != nil {
		t.Fatalf("EnableNTS adds cloudflare nts source, min_sources=3 should pass: %v", err)
	}
	if err := ntp.ValidateConfig(config.NTPConfig{Profile: "bogus"}); err == nil {
		t.Fatal("invalid profile must fail")
	}

	confBal, warnsBal, err := ntp.RenderChronyConf(config.NTPConfig{Enabled: true}, ntp.RenderOptions{DriftFile: "/etc/singctl/ntp-state/chrony.drift"})
	if err != nil {
		t.Fatalf("RenderChronyConf balanced: %v", err)
	}
	if len(warnsBal) != 0 {
		t.Fatalf("unexpected balanced warnings: %v", warnsBal)
	}
	for _, want := range []string{
		"server ntp.ntsc.ac.cn iburst minpoll 4 maxpoll 6 maxdelay 0.060 maxdelayratio 1.50",
		"server ntp.tencent.com iburst minpoll 4 maxpoll 6 maxdelay 0.060 maxdelayratio 1.50",
		"minsources 2",
		"driftfile /etc/singctl/ntp-state/chrony.drift",
		"makestep 0.1 3",
		"bindcmdaddress 127.0.0.1",
		"allow 192.168.0.0/16",
	} {
		if !strings.Contains(confBal, want) {
			t.Fatalf("balanced conf missing %q:\n%s", want, confBal)
		}
	}
	for _, forbid := range []string{"confdir /var/etc/chrony.d", "sourcedir /var/run/chrony-dhcp", "allow all", "allow 0/0", "cmdport 0", "local stratum"} {
		if strings.Contains(confBal, forbid) {
			t.Fatalf("balanced conf must not contain %q:\n%s", forbid, confBal)
		}
	}

	strictCfg := config.NTPConfig{Enabled: true, Profile: config.NTPProfileStrict, EnableNTS: true}
	strictCfg.SetServeLAN(false)
	confNoNTS, warnsNoNTS, err := ntp.RenderChronyConf(strictCfg, ntp.RenderOptions{SupportsNTS: false, DriftFile: "/var/lib/chrony/drift"})
	if err != nil {
		t.Fatalf("RenderChronyConf strict no-NTS: %v", err)
	}
	if len(warnsNoNTS) == 0 || strings.Contains(confNoNTS, "time.cloudflare.com") || !strings.Contains(confNoNTS, "port 0") || strings.Contains(confNoNTS, "allow 192.168.0.0/16") || !strings.Contains(confNoNTS, "minsources 3") || !strings.Contains(confNoNTS, "maxdelay 0.030") {
		t.Fatalf("strict/no-NTS/no-LAN render mismatch warns=%v:\n%s", warnsNoNTS, confNoNTS)
	}

	confWithNTS, warnsWithNTS, err := ntp.RenderChronyConf(config.NTPConfig{Enabled: true, EnableNTS: true}, ntp.RenderOptions{SupportsNTS: true, DriftFile: "/var/lib/chrony/drift"})
	if err != nil || len(warnsWithNTS) != 0 || !strings.Contains(confWithNTS, "server time.cloudflare.com iburst nts") {
		t.Fatalf("strict+NTS render failed err=%v warns=%v:\n%s", err, warnsWithNTS, confWithNTS)
	}
}

func TestParseChronyCSV_TrackingAndSources(t *testing.T) {
	t.Parallel()
	unsyncRaw := "00000000,,0,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,1.000000000,1.000000000,0.0,Not synchronised\n"
	trUnsync, err := ntp.ParseTrackingCSV(unsyncRaw)
	if err != nil || trUnsync.Synchronized || trUnsync.LeapStatus != "Not synchronised" {
		t.Fatalf("unsync parse = (%+v, %v)", trUnsync, err)
	}

	syncRaw := "CB6B0658,203.107.6.88,2,1765271845.123456789,-0.000425000,0.000180000,0.000620000,-12.345,0.012,0.004,0.011200000,0.001500000,16.0,Normal\n"
	trSync, err := ntp.ParseTrackingCSV(syncRaw)
	if err != nil || !trSync.Synchronized || trSync.RefName != "203.107.6.88" || trSync.Stratum != 2 ||
		math.Abs(trSync.SystemOffsetMs+0.425) > 0.001 || math.Abs(trSync.RMSOffsetMs-0.62) > 0.001 ||
		math.Abs(trSync.FreqPPM+12.345) > 0.001 || math.Abs(trSync.RootDelayMs-11.2) > 0.01 {
		t.Fatalf("sync parse = (%+v, %v)", trSync, err)
	}
	if _, err := ntp.ParseTrackingCSV("bad,line"); err == nil {
		t.Fatal("malformed tracking CSV must fail")
	}

	srcCSV := strings.Join([]string{
		"^,*,192.0.2.10,1,4,377,12,0.000310000,0.000290000,0.004200000",
		"^,+,198.51.100.20,2,5,377,20,-0.000510000,-0.000500000,0.006100000",
		"^,-,203.0.113.30,2,4,177,15,0.002100000,0.002000000,0.012000000",
		"^,x,198.51.100.40,2,6,377,31,0.520000000,0.520000000,0.025000000",
		"^,~,203.0.113.50,2,4,377,8,-0.001000000,-0.001000000,0.080000000",
		"^,?,192.0.2.60,0,6,0,4294967295,0.000000000,0.000000000,0.000000000",
		"broken,row",
	}, "\n")
	srcs := ntp.ParseSourcesCSV(srcCSV)
	if len(srcs) != 6 {
		t.Fatalf("expected 6 parsed sources, got %d (%+v)", len(srcs), srcs)
	}
	if srcs[0].State != "*" || srcs[0].PollSec != 16 || srcs[0].ReachPercent != 100 || math.Abs(srcs[0].OffsetMs-0.31) > 0.001 {
		t.Fatalf("src[0] mismatch: %+v", srcs[0])
	}
	if srcs[2].State != "-" || srcs[2].ReachPercent != 88 { // 0177 octal = 7 bits / 8 = 87.5 -> 88%
		t.Fatalf("src[2] mismatch: %+v", srcs[2])
	}
	if srcs[3].State != "x" || srcs[4].State != "~" || srcs[5].State != "?" || srcs[5].ReachPercent != 0 {
		t.Fatalf("src[3..5] mismatch: %+v", srcs[3:6])
	}
}

func TestService_LifecycleOpenWrtApkOpkgDebianGuardsAndRace(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024

	// 1. 非 Linux 不支持
	winSvc := ntp.NewService(ntp.Deps{GOOS: "windows"})
	if winSvc.QuickSupported() {
		t.Fatal("windows should not be supported")
	}
	if _, err := winSvc.Apply(t.Context(), config.NTPConfig{Enabled: true}); !errors.Is(err, ntp.ErrUnsupported) {
		t.Fatalf("windows Apply = %v, want ErrUnsupported", err)
	}

	// 2. 磁盘 / 内存准入护栏
	lowDiskSvc := ntp.NewService(ntp.Deps{
		GOOS:      "linux",
		IsOpenWrt: func() bool { return true },
		LookPath:  func(string) (string, error) { return "", errors.New("not found") },
		Statfs:    func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 3 * mib}, nil },
	})
	if _, err := lowDiskSvc.Apply(t.Context(), config.NTPConfig{Enabled: true}); !errors.Is(err, ntp.ErrHardwareDenied) {
		t.Fatalf("low disk Apply = %v, want ErrHardwareDenied", err)
	}

	// 3. OpenWrt apk 全流程：安装 chrony -> 备份原 conf -> 停 sysntpd -> 写入 conf (0644) -> dhcp option 42 -> 透明重定向 nft -> 状态查询 -> 强制校准 -> 关闭还原
	tmpRoot := t.TempDir()
	stateDir := filepath.Join(tmpRoot, "ntp-state")
	confPath := filepath.Join(tmpRoot, "etc/chrony/chrony.conf")
	_ = os.MkdirAll(filepath.Dir(confPath), 0755)
	_ = os.WriteFile(confPath, []byte("# original openwrt chrony.conf\nconfdir /var/etc/chrony.d\n"), 0644)

	var installed atomic.Bool
	var dhcpOpts []string
	var cmds []string
	var capturedNFT string
	var cmdMu sync.Mutex
	mockMgr := servicemgr.NewMock()
	_ = mockMgr.Start(t.Context(), "sysntpd")
	mockMgr.SetEnabled("sysntpd", true)

	svc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          stateDir,
		ChronyConfPath:    confPath,
		ChronyServiceName: "chronyd",
		DriftFile:         filepath.Join(tmpRoot, "var/run/chrony/drift"),
		ServiceMgr:        mockMgr,
		Statfs:            func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 40 * mib}, nil },
		ReadMemInfo:       func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: 512 * mib, AvailableBytes: 200 * mib}, nil },
		LANIPFunc:         func() string { return "192.168.1.1" },
		LookPath: func(file string) (string, error) {
			switch file {
			case "apk", "uci", "nft":
				return "/sbin/" + file, nil
			case "chronyd", "chronyc":
				if installed.Load() {
					return "/usr/sbin/" + file, nil
				}
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmdMu.Lock()
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			cmdMu.Unlock()
			switch name {
			case "apk":
				if len(args) >= 2 && args[0] == "add" {
					installed.Store(true)
				}
				return []byte("OK\n"), nil
			case "chronyd":
				if slices.Contains(args, "--version") {
					return []byte("chronyd (chrony) version 4.9 (+CMDMON +REFCLOCK -RTC +PRIVDROP -NTS +IPV6)\n"), nil
				}
				return []byte("minsources 2\n"), nil
			case "chronyc":
				if slices.Contains(args, "tracking") {
					return []byte("CB6B0658,203.107.6.88,2,1765271845.123,-0.000500,0.000200,0.000800,-10.500,0.010,0.002,0.012000,0.001000,16.0,Normal\n"), nil
				}
				if slices.Contains(args, "sources") {
					return []byte("^,*,192.0.2.10,1,4,377,10,0.000400,0.000400,0.005000\n^,+,198.51.100.11,2,4,377,12,-0.000600,-0.000600,0.008000\n"), nil
				}
				return []byte("200 OK\n"), nil
			case "uci":
				if slices.Contains(args, "get") && slices.Contains(args, "dhcp.lan.dhcp_option") {
					if len(dhcpOpts) == 0 {
						return nil, errors.New("uci: Entry not found")
					}
					return []byte(strings.Join(dhcpOpts, " ") + "\n"), nil
				}
				if len(args) >= 2 && args[0] == "add_list" {
					_, val, _ := strings.Cut(args[1], "=")
					dhcpOpts = append(dhcpOpts, val)
				}
				if len(args) >= 2 && args[0] == "del_list" {
					_, val, _ := strings.Cut(args[1], "=")
					dhcpOpts = slices.DeleteFunc(dhcpOpts, func(s string) bool { return s == val })
				}
				return []byte(""), nil
			case "nft":
				if len(args) >= 2 && args[0] == "-f" {
					if raw, rErr := os.ReadFile(args[1]); rErr == nil {
						capturedNFT = string(raw)
					}
				}
				return []byte(""), nil
			}
			return nil, nil
		},
	})

	enableCfg := config.NTPConfig{
		Enabled:      true,
		Profile:      config.NTPProfileBalanced,
		EnableNTS:    true,
		DHCPOption42: true,
		InterceptLAN: true,
	}
	res, err := svc.Apply(t.Context(), enableCfg)
	if err != nil {
		t.Fatalf("Apply enable failed: %v", err)
	}
	if !res.OK || len(res.Warnings) == 0 || !res.Status.Running || !res.Status.Synchronized || !res.Status.ConsensusReached || res.Status.SyncedSources != 2 {
		t.Fatalf("unexpected Apply result: %+v", res)
	}
	st, err := os.Stat(confPath)
	if err != nil || st.Mode().Perm() != 0644 {
		t.Fatalf("chrony.conf perm = %v (err=%v), want 0644", st.Mode().Perm(), err)
	}
	origStat, err := os.Stat(filepath.Join(stateDir, "chrony.conf.orig"))
	if err != nil || origStat.Mode().Perm() != 0600 {
		t.Fatalf("backup chrony.conf.orig perm = %v (err=%v), want 0600", origStat.Mode().Perm(), err)
	}
	stateStat, err := os.Stat(filepath.Join(stateDir, "state.json"))
	if err != nil || stateStat.Mode().Perm() != 0600 {
		t.Fatalf("state.json perm = %v (err=%v), want 0600", stateStat.Mode().Perm(), err)
	}
	if !slices.Contains(dhcpOpts, "42,192.168.1.1") {
		t.Fatalf("dhcp_option missing 42,192.168.1.1: %v", dhcpOpts)
	}
	if !strings.Contains(capturedNFT, "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }") ||
		!strings.Contains(capturedNFT, "ip6 saddr { fc00::/7, fe80::/10 }") {
		t.Fatalf("nft redirect script must restrict to private v4/v6 source CIDRs, got:\n%s", capturedNFT)
	}
	if mockMgr.IsActive(t.Context(), "sysntpd") || !mockMgr.IsActive(t.Context(), "chronyd") {
		t.Fatalf("sysntpd should be stopped and chronyd active, calls=%v", mockMgr.Calls())
	}
	if err := svc.ForceSync(t.Context()); err != nil {
		t.Fatalf("ForceSync failed: %v", err)
	}

	// QuickStatus 在运行态检查不触发 chronyc
	cmdCountBeforeQuick := len(cmds)
	qs := svc.QuickStatus(enableCfg)
	if !qs.Supported || !qs.Installed || !qs.Running || len(cmds) != cmdCountBeforeQuick {
		t.Fatalf("QuickStatus invalid or ran commands: qs=%+v cmdsBefore=%d cmdsAfter=%d", qs, cmdCountBeforeQuick, len(cmds))
	}

	// 并发 Status() 读取不应存在数据竞争
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			s := svc.Status(t.Context(), enableCfg)
			if !s.Running || len(s.Sources) != 2 {
				t.Errorf("concurrent Status mismatch: %+v", s)
			}
		})
	}
	wg.Wait()

	// 4. 离线语法预检失败时不覆盖已有有效 chrony.conf
	badConfSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          stateDir,
		ChronyConfPath:    confPath,
		ChronyServiceName: "chronyd",
		ServiceMgr:        mockMgr,
		LookPath:          func(file string) (string, error) { return "/usr/sbin/" + file, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "chronyd" && slices.Contains(args, "-p") {
				return []byte("syntax error at line 3"), errors.New("exit 1")
			}
			return []byte("chronyd (chrony) version 4.9\n"), nil
		},
	})
	prevBytes, _ := os.ReadFile(confPath)
	if _, err := badConfSvc.Apply(t.Context(), config.NTPConfig{Enabled: true, Servers: []string{"bad-test.example.com"}}); err == nil {
		t.Fatal("expected preflight failure when chronyd -p fails")
	}
	afterBytes, _ := os.ReadFile(confPath)
	if string(prevBytes) != string(afterBytes) {
		t.Fatal("chrony.conf was overwritten despite chronyd -p failure")
	}

	// 5. 关闭开关必须清理重定向、删除 option 42、停用 chronyd、恢复原 chrony.conf 与 sysntpd
	disRes, err := svc.Apply(t.Context(), config.NTPConfig{Enabled: false})
	if err != nil || !disRes.OK {
		t.Fatalf("Apply disable failed: %v %+v", err, disRes)
	}
	restoredBytes, _ := os.ReadFile(confPath)
	if !strings.Contains(string(restoredBytes), "# original openwrt chrony.conf") {
		t.Fatalf("chrony.conf not restored: %s", string(restoredBytes))
	}
	if len(dhcpOpts) != 0 {
		t.Fatalf("dhcp option 42 not cleaned: %v", dhcpOpts)
	}
	if !mockMgr.IsActive(t.Context(), "sysntpd") || mockMgr.IsActive(t.Context(), "chronyd") {
		t.Fatalf("sysntpd should be restored and chronyd stopped, calls=%v", mockMgr.Calls())
	}

	// 6. Debian + systemd-timesyncd + apt-get 路径验证（禁止裸调 systemctl，全走 ServiceMgr）
	debRoot := t.TempDir()
	debConf := filepath.Join(debRoot, "etc/chrony/chrony.conf")
	_ = os.MkdirAll(filepath.Dir(debConf), 0755)
	debMgr := servicemgr.NewMock()
	_ = debMgr.Start(t.Context(), "systemd-timesyncd")
	debMgr.SetEnabled("systemd-timesyncd", true)
	var debInstalled atomic.Bool
	var debCmds []string
	debSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return false },
		StateDir:          filepath.Join(debRoot, "state"),
		ChronyConfPath:    debConf,
		ChronyServiceName: "chrony",
		DriftFile:         filepath.Join(debRoot, "var/lib/chrony/drift"),
		ServiceMgr:        debMgr,
		Statfs:            func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 500 * mib}, nil },
		ReadMemInfo:       func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: 2048 * mib, AvailableBytes: 1024 * mib}, nil },
		LookPath: func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			if (file == "chronyd" || file == "chronyc") && debInstalled.Load() {
				return "/usr/sbin/" + file, nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			debCmds = append(debCmds, name+" "+strings.Join(args, " "))
			if name == "apt-get" && slices.Contains(args, "install") {
				debInstalled.Store(true)
			}
			if name == "chronyd" && slices.Contains(args, "--version") {
				return []byte("chronyd (chrony) version 4.5 (+NTS)\n"), nil
			}
			return []byte("OK\n"), nil
		},
	})
	if _, err := debSvc.Apply(t.Context(), config.NTPConfig{Enabled: true, EnableNTS: true}); err != nil {
		t.Fatalf("Debian Apply failed: %v", err)
	}
	if !slices.ContainsFunc(debCmds, func(c string) bool { return strings.HasPrefix(c, "apt-get install -y --no-install-recommends chrony") }) {
		t.Fatalf("expected apt-get single-package install, got %v", debCmds)
	}
	if debMgr.IsActive(t.Context(), "systemd-timesyncd") || !debMgr.IsActive(t.Context(), "chrony") {
		t.Fatalf("systemd-timesyncd must stop and chrony active: %v", debMgr.Calls())
	}
	if _, err := debSvc.Disable(t.Context()); err != nil {
		t.Fatalf("Debian Disable failed: %v", err)
	}
	if !debMgr.IsActive(t.Context(), "systemd-timesyncd") || debMgr.IsActive(t.Context(), "chrony") {
		t.Fatalf("systemd-timesyncd must restore on Disable: %v", debMgr.Calls())
	}

	// 7. OpenWrt opkg + iptables (无 nft) 透明重定向闭环验证
	opkgRoot := t.TempDir()
	opkgConf := filepath.Join(opkgRoot, "etc/chrony/chrony.conf")
	_ = os.MkdirAll(filepath.Dir(opkgConf), 0755)
	opkgMgr := servicemgr.NewMock()
	_ = opkgMgr.Start(t.Context(), "sysntpd")
	opkgMgr.SetEnabled("sysntpd", true)
	var opkgInstalled atomic.Bool
	var opkgCmds []string
	opkgSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          filepath.Join(opkgRoot, "state"),
		ChronyConfPath:    opkgConf,
		ChronyServiceName: "chronyd",
		DriftFile:         filepath.Join(opkgRoot, "var/run/chrony/drift"),
		ServiceMgr:        opkgMgr,
		Statfs:            func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 40 * mib}, nil },
		ReadMemInfo:       func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: 512 * mib, AvailableBytes: 200 * mib}, nil },
		LookPath: func(file string) (string, error) {
			switch file {
			case "opkg", "iptables":
				return "/sbin/" + file, nil
			case "chronyd", "chronyc":
				if opkgInstalled.Load() {
					return "/usr/sbin/" + file, nil
				}
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			opkgCmds = append(opkgCmds, name+" "+strings.Join(args, " "))
			if name == "opkg" && len(args) >= 2 && args[0] == "install" {
				opkgInstalled.Store(true)
			}
			if name == "chronyd" && slices.Contains(args, "--version") {
				return []byte("chronyd (chrony) version 4.3 (+CMDMON)\n"), nil
			}
			return []byte("OK\n"), nil
		},
	})
	if _, err := opkgSvc.Apply(t.Context(), config.NTPConfig{Enabled: true, InterceptLAN: true}); err != nil {
		t.Fatalf("OpenWrt opkg+iptables Apply failed: %v", err)
	}
	if !slices.ContainsFunc(opkgCmds, func(c string) bool { return strings.HasPrefix(c, "opkg install chrony") }) {
		t.Fatalf("expected opkg install chrony, got %v", opkgCmds)
	}
	if !slices.ContainsFunc(opkgCmds, func(c string) bool { return strings.Contains(c, "iptables -t nat -A SINGCTL_NTP_LAN") }) {
		t.Fatalf("expected iptables SINGCTL_NTP_LAN redirect rule, got %v", opkgCmds)
	}
	for _, wantSub := range []string{
		"-m addrtype --dst-type LOCAL -j RETURN",
		"-s 10.0.0.0/8",
		"-s 172.16.0.0/12",
		"-s 192.168.0.0/16",
		"-s 100.64.0.0/10",
	} {
		if !slices.ContainsFunc(opkgCmds, func(c string) bool { return strings.Contains(c, wantSub) }) {
			t.Fatalf("expected iptables rule containing %q, got %v", wantSub, opkgCmds)
		}
	}
	if _, err := opkgSvc.Disable(t.Context()); err != nil {
		t.Fatalf("OpenWrt opkg+iptables Disable failed: %v", err)
	}
	if !slices.ContainsFunc(opkgCmds, func(c string) bool { return strings.Contains(c, "iptables -t nat -X SINGCTL_NTP_LAN") }) {
		t.Fatalf("expected iptables SINGCTL_NTP_LAN cleanup, got %v", opkgCmds)
	}
}

type failRestartServiceMgr struct {
	*servicemgr.MockManager
	failRestartSvc string
}

func (f *failRestartServiceMgr) Restart(ctx context.Context, name string) error {
	if name == f.failRestartSvc {
		return errors.New("mock restart failed: procd unavailable")
	}
	return f.MockManager.Restart(ctx, name)
}

func TestService_ApplyRollbackOnRestartFailure(t *testing.T) {
	tmpRoot := t.TempDir()
	stateDir := filepath.Join(tmpRoot, "etc/singctl/ntp-state")
	confPath := filepath.Join(tmpRoot, "etc/chrony/chrony.conf")
	_ = os.MkdirAll(filepath.Dir(confPath), 0755)
	_ = os.WriteFile(confPath, []byte("# original router chrony.conf\n"), 0644)

	baseMgr := servicemgr.NewMock()
	_ = baseMgr.Start(t.Context(), "sysntpd")
	baseMgr.SetEnabled("sysntpd", true)
	mgr := &failRestartServiceMgr{MockManager: baseMgr, failRestartSvc: "chronyd"}

	svc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          stateDir,
		ChronyConfPath:    confPath,
		ChronyServiceName: "chronyd",
		DriftFile:         filepath.Join(tmpRoot, "var/run/chrony/drift"),
		ServiceMgr:        mgr,
		LookPath:          func(file string) (string, error) { return "/usr/sbin/" + file, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "chronyd" && slices.Contains(args, "--version") {
				return []byte("chronyd (chrony) version 4.9\n"), nil
			}
			return []byte("OK\n"), nil
		},
	})

	_, err := svc.Apply(t.Context(), config.NTPConfig{Enabled: true, Profile: config.NTPProfileBalanced})
	if err == nil {
		t.Fatal("expected Apply to fail when chronyd restart fails")
	}
	gotConf, rErr := os.ReadFile(confPath)
	if rErr != nil || !strings.Contains(string(gotConf), "# original router chrony.conf") {
		t.Fatalf("expected original chrony.conf restored on rollback, got %q (err=%v)", string(gotConf), rErr)
	}
	if !baseMgr.IsActive(t.Context(), "sysntpd") || !baseMgr.IsEnabled(t.Context(), "sysntpd") {
		t.Fatalf("expected sysntpd restored active & enabled on rollback, calls=%v", baseMgr.Calls())
	}
	if baseMgr.IsEnabled(t.Context(), "chronyd") {
		t.Fatalf("expected chronyd disabled on rollback, calls=%v", baseMgr.Calls())
	}
}

func TestService_EnsureLANIntercept_IdempotentAndGuards(t *testing.T) {
	t.Parallel()

	t.Run("nft_guards_and_idempotency", func(t *testing.T) {
		t.Parallel()
		tmpRoot := t.TempDir()
		stateDir := filepath.Join(tmpRoot, "ntp-state")
		mgr := servicemgr.NewMock()
		var nftPresent atomic.Bool
		var nftApplyCount atomic.Int32
		var capturedNFT string

		svc := ntp.NewService(ntp.Deps{
			GOOS:              "linux",
			IsOpenWrt:         func() bool { return true },
			StateDir:          stateDir,
			ChronyServiceName: "chronyd",
			ServiceMgr:        mgr,
			LookPath: func(file string) (string, error) {
				if file == "nft" {
					return "/usr/sbin/nft", nil
				}
				return "", errors.New("not found")
			},
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "nft" {
					return nil, nil
				}
				if len(args) >= 3 && args[0] == "list" && args[1] == "table" && args[2] == "inet" {
					if nftPresent.Load() {
						return []byte("table inet singctl_ntp_lan {}\n"), nil
					}
					return []byte("Error: No such file or directory"), errors.New("exit 1")
				}
				if len(args) >= 2 && args[0] == "-f" {
					if raw, err := os.ReadFile(args[1]); err == nil {
						capturedNFT = string(raw)
					}
					nftApplyCount.Add(1)
					nftPresent.Store(true)
					return []byte(""), nil
				}
				return nil, nil
			},
		})

		// 1. Disabled / intercept_lan=false / serve_lan=false -> no-op
		falsePtr := false
		for _, cfg := range []config.NTPConfig{
			{Enabled: false, InterceptLAN: true},
			{Enabled: true, InterceptLAN: false},
			{Enabled: true, ServeLAN: &falsePtr, InterceptLAN: true},
		} {
			applied, warns := svc.EnsureLANIntercept(t.Context(), cfg)
			if applied || len(warns) != 0 || nftApplyCount.Load() != 0 {
				t.Fatalf("expected no-op for cfg=%+v, got applied=%v warns=%v applyCount=%d", cfg, applied, warns, nftApplyCount.Load())
			}
		}

		// 2. chronyd not running -> do not hijack UDP 123 to closed port
		enabledCfg := config.NTPConfig{Enabled: true, InterceptLAN: true}
		if applied, warns := svc.EnsureLANIntercept(t.Context(), enabledCfg); applied || len(warns) != 0 || nftApplyCount.Load() != 0 {
			t.Fatalf("expected no-op while chronyd stopped, got applied=%v warns=%v", applied, warns)
		}

		// 3. chronyd running + table missing -> recreates table with private CIDR rules
		_ = mgr.Start(t.Context(), "chronyd")
		applied, warns := svc.EnsureLANIntercept(t.Context(), enabledCfg)
		if !applied || len(warns) != 0 || nftApplyCount.Load() != 1 {
			t.Fatalf("expected nft table restore, got applied=%v warns=%v count=%d", applied, warns, nftApplyCount.Load())
		}
		if !strings.Contains(capturedNFT, "192.168.0.0/16") || !strings.Contains(capturedNFT, "fc00::/7") {
			t.Fatalf("restored nft script missing private CIDR rules: %s", capturedNFT)
		}

		// 4. Repeat call while table exists -> idempotent no-op
		applied, warns = svc.EnsureLANIntercept(t.Context(), enabledCfg)
		if applied || len(warns) != 0 || nftApplyCount.Load() != 1 {
			t.Fatalf("expected idempotent no-op on second call, got applied=%v warns=%v count=%d", applied, warns, nftApplyCount.Load())
		}
	})

	t.Run("iptables_fallback_idempotency", func(t *testing.T) {
		t.Parallel()
		tmpRoot := t.TempDir()
		mgr := servicemgr.NewMock()
		_ = mgr.Start(t.Context(), "chronyd")
		var chainMounted atomic.Bool
		var mountCalls atomic.Int32

		svc := ntp.NewService(ntp.Deps{
			GOOS:              "linux",
			IsOpenWrt:         func() bool { return true },
			StateDir:          filepath.Join(tmpRoot, "ntp-state"),
			ChronyServiceName: "chronyd",
			ServiceMgr:        mgr,
			LookPath: func(file string) (string, error) {
				if file == "iptables" {
					return "/usr/sbin/iptables", nil
				}
				return "", errors.New("not found")
			},
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "iptables" {
					return nil, nil
				}
				if slices.Contains(args, "-C") {
					if chainMounted.Load() {
						return []byte(""), nil
					}
					return []byte("iptables: No chain/target/match by that name."), errors.New("exit 1")
				}
				if slices.Contains(args, "PREROUTING") && slices.Contains(args, "-A") {
					mountCalls.Add(1)
					chainMounted.Store(true)
				}
				return []byte(""), nil
			},
		})

		cfg := config.NTPConfig{Enabled: true, InterceptLAN: true}
		if applied, warns := svc.EnsureLANIntercept(t.Context(), cfg); !applied || len(warns) != 0 || mountCalls.Load() != 1 {
			t.Fatalf("expected iptables chain restore, got applied=%v warns=%v calls=%d", applied, warns, mountCalls.Load())
		}
		if applied, warns := svc.EnsureLANIntercept(t.Context(), cfg); applied || len(warns) != 0 || mountCalls.Load() != 1 {
			t.Fatalf("expected idempotent iptables no-op, got applied=%v warns=%v calls=%d", applied, warns, mountCalls.Load())
		}
	})
}
