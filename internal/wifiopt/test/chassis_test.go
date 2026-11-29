package wifiopt_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/wifiopt"
)

func TestChassis_RPSConntrackSocketBufferAndReadback(t *testing.T) {
	t.Parallel()
	// 1. RPS + Conntrack idempotent apply
	env1, _, _ := newFakeMTWifiEnv(t, "")
	res1, err := wifiopt.NewService(*env1).ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{EnableRPS: true, TuneConntrack: true})
	if err != nil || !res1.OK || !res1.Chassis.RPSOptimal || !res1.Chassis.ConntrackOptimal || res1.Chassis.ConntrackMax != 32768 {
		t.Fatalf("ApplyChassis failed: %+v err=%v", res1, err)
	}
	if _, err := wifiopt.NewService(*env1).ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{EnableRPS: true, TuneConntrack: true}); err != nil {
		t.Fatal(err)
	}
	rcRaw, _ := os.ReadFile(env1.RCLocalFile)
	sysRaw, _ := os.ReadFile(env1.SysctlFile)
	if strings.Count(string(rcRaw), "singctl-rps-begin") != 1 || !strings.Contains(string(sysRaw), "net.netfilter.nf_conntrack_max=32768") {
		t.Fatalf("idempotent persistence mismatch:\n%s\n%s", string(rcRaw), string(sysRaw))
	}

	// 2. SocketBuffer side-router support (no eth* RPS) + TuneSocketBuffer only + ErrInvalidRequest
	tmp := t.TempDir()
	quicFile, sysctlFile, modDir := filepath.Join(tmp, "99-quic-buffer.conf"), filepath.Join(tmp, "sysctl.conf"), filepath.Join(tmp, "modules.d")
	_ = os.WriteFile(sysctlFile, []byte("# sysctl\n"), 0644)
	_ = os.MkdirAll(modDir, 0755)
	var mu sync.Mutex
	files := map[string][]byte{
		"/proc/meminfo": []byte("MemTotal: 1843200 kB\n"), "/proc/sys/net/netfilter/nf_conntrack_max": []byte("131072\n"),
		"/proc/sys/net/netfilter/nf_conntrack_count": []byte("1024\n"), "/proc/sys/net/core/rmem_max": []byte("212992\n"),
		"/proc/sys/net/core/wmem_max": []byte("212992\n"), "/proc/sys/net/core/rmem_default": []byte("67108864\n"),
		"/proc/sys/net/core/wmem_default": []byte("67108864\n"), "/proc/sys/net/core/default_qdisc": []byte("fq_codel\n"),
		"/proc/sys/net/ipv4/tcp_congestion_control": []byte("cubic\n"), "/proc/sys/net/ipv4/tcp_available_congestion_control": []byte("reno cubic bbr\n"),
		"/proc/net/snmp": []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 10000 0 0 8000 256 0\n"),
	}
	sbSvc := wifiopt.NewService(wifiopt.Env{
		GOOS: "linux", SysctlFile: sysctlFile, QuicSysctlFile: quicFile, ModulesDir: modDir, CPUCount: 4,
		ReadFile: func(p string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if b, ok := files[p]; ok {
				return slices.Clone(b), nil
			}
			return os.ReadFile(p)
		},
		WriteFile0600: func(p string, d []byte) error {
			mu.Lock()
			defer mu.Unlock()
			if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
				files[p] = slices.Clone(d)
				return nil
			}
			return os.WriteFile(p, d, 0644)
		},
		Glob: func(string) ([]string, error) { return nil, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "sysctl" && len(args) >= 2 && args[0] == "-p" {
				raw, _ := os.ReadFile(args[1])
				for line := range strings.SplitSeq(string(raw), "\n") {
					if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
						files["/proc/sys/"+strings.ReplaceAll(strings.TrimSpace(k), ".", "/")] = []byte(strings.TrimSpace(v) + "\n")
					}
				}
			}
			return nil, nil
		},
	})
	if st := sbSvc.InspectChassis(t.Context()); !st.Supported || st.Optimal || st.SocketBuffer == nil || !st.SocketBuffer.Supported || !st.SocketBuffer.ExcessiveDefault {
		t.Fatalf("InspectChassis socket buffer mismatch: %+v", st)
	}
	if res, err := sbSvc.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{TuneSocketBuffer: true}); err != nil || !res.OK || !res.RestartSingBoxRecommended || !res.Chassis.Optimal || res.Chassis.SocketBuffer.RmemDefault != 262144 || strings.TrimSpace(string(files["/proc/sys/net/core/rmem_max"])) != "16777216" {
		t.Fatalf("ApplyChassis TuneSocketBuffer mismatch: %+v err=%v", res, err)
	}
	if _, err := sbSvc.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{}); !errors.Is(err, wifiopt.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest, got %v", err)
	}

	// 3. Lowmem conntrack conflict stripping, 0644 sysctl & 0755 rc.local preservation, comma-cpumask, and kernel readback verification
	t3 := t.TempDir()
	sf3, lm3, rc3 := filepath.Join(t3, "sysctl.conf"), filepath.Join(t3, "99-singctl-lowmem.conf"), filepath.Join(t3, "rc.local")
	_ = os.WriteFile(sf3, []byte("net.ipv4.tcp_congestion_control=bbr\n"), 0644)
	_ = os.WriteFile(lm3, []byte("# Managed by singctl\nnet.netfilter.nf_conntrack_max = 32768\nvm.vfs_cache_pressure = 125\n"), 0644)
	_ = os.WriteFile(rc3, []byte("#!/bin/sh\nexit 0\n"), 0755)
	rpsPath := "/sys/class/net/eth0/queues/rx-0/rps_cpus"
	f3 := map[string][]byte{"/proc/meminfo": []byte("MemTotal: 491040 kB\n"), "/proc/sys/net/netfilter/nf_conntrack_max": []byte("32768\n"), "/proc/sys/net/netfilter/nf_conntrack_count": []byte("420\n"), rpsPath: []byte("00000000,0000000f\n")}
	svc3 := wifiopt.NewService(wifiopt.Env{
		SysctlFile: sf3, LowMemSysctlFile: lm3, RCLocalFile: rc3, CPUCount: 4,
		ReadFile: func(p string) ([]byte, error) {
			if p == sf3 || p == lm3 || p == rc3 {
				return os.ReadFile(p)
			}
			if b, ok := f3[p]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		Glob:   func(string) ([]string, error) { return []string{rpsPath}, nil },
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) { if n == "sysctl" && len(a) >= 2 && a[0] == "-w" { f3["/proc/sys/net/netfilter/nf_conntrack_max"] = []byte(strings.TrimPrefix(a[1], "net.netfilter.nf_conntrack_max=") + "\n") }; return nil, nil },
	})
	if st := svc3.InspectChassis(t.Context()); !st.RPSOptimal || st.ConntrackOptimal || st.RecommendedConntrack != 65536 {
		t.Fatalf("lowmem/cpumask inspect mismatch: %+v", st)
	}
	if r, err := svc3.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{TuneConntrack: true}); err != nil || !r.OK || !r.Chassis.Optimal || r.Chassis.ConntrackMax != 65536 {
		t.Fatalf("lowmem TuneConntrack failed: %+v err=%v", r, err)
	}
	if lowRaw, _ := os.ReadFile(lm3); strings.Contains(string(lowRaw), "nf_conntrack_max") || !strings.Contains(string(lowRaw), "vm.vfs_cache_pressure = 125") {
		t.Fatalf("unexpected 99-singctl-lowmem.conf:\n%s", string(lowRaw))
	}
	if fi, _ := os.Stat(sf3); fi.Mode().Perm() != 0644 {
		t.Fatalf("sysctl.conf mode=%o", fi.Mode().Perm())
	}

	// Readback mismatch errors & 0755 rc.local
	rpsVal := "1\n"
	rbSvc := wifiopt.NewService(wifiopt.Env{
		SysctlFile: sf3, RCLocalFile: rc3, CPUCount: 4,
		ReadFile: func(p string) ([]byte, error) {
			switch p {
			case sf3, rc3:
				return os.ReadFile(p)
			case "/proc/meminfo":
				return []byte("MemTotal: 491040 kB\n"), nil
			case "/proc/sys/net/netfilter/nf_conntrack_max":
				return []byte("32768\n"), nil
			case rpsPath:
				return []byte("1\n"), nil
			}
			return nil, os.ErrNotExist
		},
		WriteFile0600: func(p string, d []byte) error { if p == sf3 || p == rc3 { return os.WriteFile(p, d, 0644) }; return nil },
		Glob:          func(string) ([]string, error) { return []string{rpsPath}, nil },
		RunCmd:        func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
	})
	if _, err := rbSvc.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{EnableRPS: true}); err == nil {
		t.Fatal("expected RPS readback error")
	}
	if _, err := rbSvc.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{TuneConntrack: true}); err == nil {
		t.Fatal("expected conntrack readback error")
	}

	rcExecSvc := wifiopt.NewService(wifiopt.Env{
		RCLocalFile: rc3, CPUCount: 4,
		ReadFile:   func(p string) ([]byte, error) { if p == rc3 { return os.ReadFile(p) }; if p == rpsPath { return []byte(rpsVal), nil }; return nil, os.ErrNotExist },
		WriteSysfs: func(p string, d []byte) error { if p == rpsPath { rpsVal = string(d) }; return nil },
		Glob:       func(string) ([]string, error) { return []string{rpsPath}, nil },
	})
	if _, err := rcExecSvc.ApplyChassis(t.Context(), wifiopt.ChassisApplyRequest{EnableRPS: true}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(rc3); fi.Mode().Perm() != 0755 {
		t.Fatalf("rc.local mode=%o want 0755", fi.Mode().Perm())
	}
}
