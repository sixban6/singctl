// 文件职责：验证 memlimit 守护角色零分配识别、超小内存自适应 GOMEMLIMIT 软上限与 GOGC 阶梯及显式环境变量优先级。
package memlimit_test

import (
	"math"
	"sync"
	"testing"

	"singctl/internal/common/memlimit"
)

func TestMemLimit_RolesTiersAndEnvOverrides(t *testing.T) {
	const mib = 1024 * 1024
	for _, tc := range []struct {
		args []string
		want memlimit.Role
	}{
		{nil, memlimit.RoleNone}, {[]string{"singctl"}, memlimit.RoleNone}, {[]string{"singctl", "version"}, memlimit.RoleNone}, {[]string{"singctl", "dm", "status"}, memlimit.RoleNone},
		{[]string{"singctl", "web", "stop"}, memlimit.RoleNone}, {[]string{"singctl", "-c", "/etc/singctl/singctl.yaml", "dm", "start"}, memlimit.RoleDaemonOrWeb},
		{[]string{"singctl", "web", "start", "-l", ":8090"}, memlimit.RoleDaemonOrWeb}, {[]string{"singctl", "sr", "ui"}, memlimit.RoleDaemonOrWeb}, {[]string{"singctl", "sr", "sub"}, memlimit.RoleSubHub},
	} {
		if got := memlimit.DetectDaemonRole(tc.args); got != tc.want {
			t.Fatalf("DetectDaemonRole(%v)=%v", tc.args, got)
		}
	}
	if memlimit.ParseMeminfoTotalBytes("MemTotal:         491040 kB\n") != 491040*1024 || memlimit.ComputeSoftMemoryLimit(memlimit.RoleNone, 512*mib) != 0 || memlimit.ComputeGCPercent(memlimit.RoleNone, 512*mib) != 0 {
		t.Fatal("meminfo/RoleNone failed")
	}
	for _, tc := range []struct {
		ram            uint64
		subMiB, webMiB int64
		gc             int
	}{
		{0, 48, 64, 100}, {128 * mib, 14, 14, 25}, {224 * mib, 14, 14, 25}, {256 * mib, 14, 14, 25}, {288 * mib, 14, 14, 25},
		{288*mib + 1, 24, 28, 50}, {384 * mib, 24, 28, 50}, {491040 * 1024, 24, 28, 50}, {512 * mib, 24, 28, 50}, {513 * mib, 32, 48, 100},
		{1024 * mib, 32, 48, 100}, {2048 * mib, 48, 64, 100}, {4096 * mib, 64, 96, 100}, {math.MaxUint64, 64, 96, 100},
	} {
		if memlimit.ComputeSoftMemoryLimit(memlimit.RoleSubHub, tc.ram) != tc.subMiB*mib || memlimit.ComputeSoftMemoryLimit(memlimit.RoleDaemonOrWeb, tc.ram) != tc.webMiB*mib || memlimit.ComputeGCPercent(memlimit.RoleSubHub, tc.ram) != tc.gc || memlimit.ComputeGCPercent(memlimit.RoleDaemonOrWeb, tc.ram) != tc.gc {
			t.Fatalf("tier mismatch ram=%d", tc.ram)
		}
	}
	noEnv := func(string) string { return "" }
	for _, tc := range []struct {
		args              []string
		getenv            func(string) string
		ram               uint64
		wantLim, wantSetL int64
		wantGC, wantSetGC int
	}{
		{[]string{"singctl", "dm", "start"}, noEnv, 224 * mib, 14 * mib, 14 * mib, 25, 25}, {[]string{"singctl", "dm", "start"}, noEnv, 491040 * 1024, 28 * mib, 28 * mib, 50, 50},
		{[]string{"singctl", "dm", "start"}, func(k string) string { return map[string]string{"GOMEMLIMIT": "128MiB"}[k] }, 224 * mib, 0, 0, 25, 25},
		{[]string{"singctl", "sr", "sub"}, func(k string) string { return map[string]string{"GOGC": "off"}[k] }, 512 * mib, 24 * mib, 24 * mib, 0, 0},
	} {
		var setMem, setGC = int64(0), 0
		lim, gc := memlimit.ApplyRuntimeLimits(tc.args, tc.getenv, func() uint64 { return tc.ram }, func(v int64) int64 { setMem = v; return -1 }, func(v int) int { setGC = v; return 100 })
		if lim != tc.wantLim || setMem != tc.wantSetL || gc != tc.wantGC || setGC != tc.wantSetGC {
			t.Fatalf("%v: (%d,%d) set=(%d,%d)", tc.args, lim, gc, setMem, setGC)
		}
	}
	if memlimit.ApplyForArgs([]string{"singctl", "dm", "start"}, nil, nil, nil) != 0 {
		t.Fatal("nil callbacks must return 0")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			var applied int64
			if got := memlimit.ApplyForArgs([]string{"singctl", "dm", "start"}, noEnv, func() uint64 { return 512 * mib }, func(v int64) int64 { applied = v; return -1 }); got != 28*mib || applied != 28*mib {
				t.Errorf("ApplyForArgs=(%d,%d)", got, applied)
			}
		})
	}
	wg.Wait()
	_ = memlimit.ApplyDefault([]string{"singctl", "version"})
}
