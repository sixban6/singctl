// 文件职责：覆盖客户端 WebUI NTP 授时配置读写、事务回滚、权限 0600、/api/status 零阻塞快路径与并发安全测试。
package webui_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestNTPAPI_StatusConfigRollbackSyncProbeAndRace(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024
	tmpRoot := t.TempDir()
	cfgPath := filepath.Join(tmpRoot, "singctl.yaml")
	ok(t, os.WriteFile(cfgPath, []byte("subs:\n  - name: main\n    url: https://sub.example.com/s\n"), 0600))

	confPath := filepath.Join(tmpRoot, "etc/chrony/chrony.conf")
	_ = os.MkdirAll(filepath.Dir(confPath), 0755)
	_ = os.WriteFile(confPath, []byte("# orig\n"), 0644)

	mgr := servicemgr.NewMock()
	_ = mgr.Start(t.Context(), "sysntpd")
	mgr.SetEnabled("sysntpd", true)

	var installed atomic.Bool
	var chronycCalls atomic.Int32
	var forceFailApply atomic.Bool
	var probeCalls atomic.Int32

	ntpSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          filepath.Join(tmpRoot, "ntp-state"),
		ChronyConfPath:    confPath,
		ChronyServiceName: "chronyd",
		DriftFile:         filepath.Join(tmpRoot, "var/run/chrony/drift"),
		ServiceMgr:        mgr,
		Statfs:            func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 40 * mib}, nil },
		ReadMemInfo:       func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: 512 * mib, AvailableBytes: 200 * mib}, nil },
		LANIPFunc:         func() string { return "192.168.1.1" },
		ClockProbeFunc: func(_ context.Context, servers []string, _ time.Duration) (ntp.ClockProbeResult, error) {
			probeCalls.Add(1)
			return ntp.ClockProbeResult{Server: servers[0], OffsetMs: -1.25, RTTMs: 8.4, Stratum: 2, CheckedAt: time.Now()}, nil
		},
		LookPath: func(file string) (string, error) {
			if file == "apk" || file == "uci" || file == "nft" {
				return "/sbin/" + file, nil
			}
			if (file == "chronyd" || file == "chronyc") && installed.Load() {
				return "/usr/sbin/" + file, nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if forceFailApply.Load() && name == "chronyd" && slices.Contains(args, "-p") {
				return []byte("simulated syntax error"), errors.New("exit 1")
			}
			switch name {
			case "apk":
				if len(args) >= 2 && args[0] == "add" {
					installed.Store(true)
				}
				return []byte("OK\n"), nil
			case "chronyd":
				if slices.Contains(args, "--version") {
					return []byte("chronyd (chrony) version 4.9 (+CMDMON)\n"), nil
				}
				return []byte("OK\n"), nil
			case "chronyc":
				chronycCalls.Add(1)
				if slices.Contains(args, "tracking") {
					return []byte("CB6B0658,203.107.6.88,2,1765271845.123,-0.000500,0.000200,0.000800,-10.500,0.010,0.002,0.012000,0.001000,16.0,Normal\n"), nil
				}
				if slices.Contains(args, "sources") {
					return []byte("^,*,192.0.2.10,1,4,377,10,0.000400,0.000400,0.005000\n^,+,198.51.100.11,2,4,377,12,-0.000600,-0.000600,0.008000\n"), nil
				}
				return []byte("200 OK\n"), nil
			case "uci", "nft":
				return []byte(""), nil
			}
			return nil, nil
		},
	})

	s := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.NTPServiceForTest = ntpSvc
	})

	// 1. /api/status 热路径不得触发 chronyc，且必须上报 host.capabilities.ntp 和 ntp 快照
	statusResp := doMap(t, s, http.MethodGet, "/api/status", nil)
	hostMap, _ := statusResp["host"].(map[string]any)
	capsMap, _ := hostMap["capabilities"].(map[string]any)
	ntpQuick, _ := statusResp["ntp"].(map[string]any)
	chk(t, capsMap != nil && capsMap["ntp"] == true, "host.capabilities.ntp must be true: ", capsMap)
	chk(t, ntpQuick != nil && ntpQuick["supported"] == true && ntpQuick["enabled"] == false, "status.ntp mismatch: ", ntpQuick)
	chk(t, chronycCalls.Load() == 0, "/api/status must not invoke chronyc")

	// 2. 开启高精度授时：写入 singctl.yaml (0600) + 安装配置并启动 chronyd
	enablePayload := map[string]any{
		"enabled":      true,
		"profile":      "balanced",
		"servers":      []string{"ntp.ntsc.ac.cn", "ntp.aliyun.com", "time1.cloud.tencent.com"},
		"serveLan":     true,
		"dhcpOption42": true,
	}
	putResp := doMap(t, s, http.MethodPut, "/api/ntp/config", enablePayload)
	chk(t, putResp["ok"] == true, "PUT /api/ntp/config failed: ", putResp)
	testkit.AssertPerm0600(t, cfgPath)
	savedCfg := loadCfg(t, cfgPath)
	chk(t, savedCfg.NTP.Enabled && savedCfg.NTP.EffectiveProfile() == config.NTPProfileBalanced && savedCfg.NTP.DHCPOption42, "config not persisted: ", savedCfg.NTP)

	// 3. GET /api/ntp/status 缓存生效，?fresh=1 强制穿透刷新
	chronycBefore := chronycCalls.Load()
	st1 := doMap(t, s, http.MethodGet, "/api/ntp/status", nil)
	chk(t, st1["running"] == true && st1["synchronized"] == true && st1["consensusReached"] == true, "GET /api/ntp/status mismatch: ", st1)
	chronycAfterFirst := chronycCalls.Load()
	_ = doMap(t, s, http.MethodGet, "/api/ntp/status", nil)
	chk(t, chronycCalls.Load() == chronycAfterFirst, "cached GET /api/ntp/status should not re-run chronyc")
	_ = doMap(t, s, http.MethodGet, "/api/ntp/status?fresh=1", nil)
	chk(t, chronycCalls.Load() > chronycAfterFirst && chronycAfterFirst > chronycBefore, "?fresh=1 must bypass cache")

	// 4. 注入恶意主机名返回 400 且不污染配置文件
	mustCode(t, s, http.MethodPut, "/api/ntp/config", map[string]any{
		"enabled": true,
		"servers": []string{"ntp.example.com\nallow all"},
	}, http.StatusBadRequest)
	chk(t, !strings.Contains(readStr(t, cfgPath), "allow all"), "malicious payload leaked into singctl.yaml")

	// 5. Apply 失败时事务回滚 singctl.yaml
	forceFailApply.Store(true)
	mustCode(t, s, http.MethodPut, "/api/ntp/config", map[string]any{
		"enabled": true,
		"profile": "strict",
		"servers": []string{"ntp.ntsc.ac.cn", "ntp.aliyun.com", "ntp.tencent.com"},
	}, http.StatusBadRequest)
	forceFailApply.Store(false)
	chk(t, loadCfg(t, cfgPath).NTP.EffectiveProfile() == config.NTPProfileBalanced, "config was not rolled back after Apply failure")

	// 6. POST /api/ntp/sync 与 POST /api/ntp/probe
	syncResp := doMap(t, s, http.MethodPost, "/api/ntp/sync", map[string]any{})
	chk(t, syncResp["ok"] == true, "POST /api/ntp/sync failed: ", syncResp)
	probeResp := doMap(t, s, http.MethodPost, "/api/ntp/probe", map[string]any{})
	chk(t, probeResp["ok"] == true && probeCalls.Load() == 1, "POST /api/ntp/probe failed: ", probeResp)

	// 7. 并发读安全 (-race)
	raceN(6, func(i int) {
		if i%2 == 0 {
			mustCode(t, s, http.MethodGet, "/api/ntp/status", nil, http.StatusOK)
		} else {
			mustCode(t, s, http.MethodGet, "/api/status", nil, http.StatusOK)
		}
	})

	// 8. 关闭开关并验证原服务恢复、singctl.yaml 清理空 ntp 节
	offResp := doMap(t, s, http.MethodPut, "/api/ntp/config", map[string]any{"enabled": false})
	chk(t, offResp["ok"] == true && !loadCfg(t, cfgPath).NTP.Enabled && mgr.IsActive(t.Context(), "sysntpd"), "disable failed: ", offResp)
}

func TestWebUI_LifecycleBootRestoresNTPRedirect(t *testing.T) {
	t.Parallel()
	tmpRoot := t.TempDir()
	cfgPath := filepath.Join(tmpRoot, "singctl.yaml")
	ok(t, os.WriteFile(cfgPath, []byte("ntp:\n  enabled: true\n  serve_lan: true\n  intercept_lan: true\n"), 0600))

	mgr := servicemgr.NewMock()
	_ = mgr.Start(t.Context(), "chronyd")
	var restored atomic.Bool
	restoredCh := make(chan struct{}, 1)

	ntpSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          filepath.Join(tmpRoot, "ntp-state"),
		ChronyServiceName: "chronyd",
		ServiceMgr:        mgr,
		LookPath: func(file string) (string, error) {
			if file == "nft" {
				return "/usr/sbin/nft", nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "nft" && len(args) >= 2 && args[0] == "list" {
				if restored.Load() {
					return []byte("table inet singctl_ntp_lan {}\n"), nil
				}
				return []byte("not found"), errors.New("exit 1")
			}
			if name == "nft" && len(args) >= 2 && args[0] == "-f" {
				restored.Store(true)
				select {
				case restoredCh <- struct{}{}:
				default:
				}
			}
			return []byte(""), nil
		},
	})

	srv := webui.New(webui.Options{
		ConfigPath:        cfgPath,
		Listen:            "127.0.0.1:0",
		NTPServiceForTest: ntpSvc,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeContext(ctx)
	}()

	select {
	case <-restoredCh:
	case <-time.After(3 * time.Second):
		t.Fatal("WebUI OnPostStart did not restore LAN NTP redirect rule within timeout")
	}
	cancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeContext returned unexpected error: %v", err)
	}
}
