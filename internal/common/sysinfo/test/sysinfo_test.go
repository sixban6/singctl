// 文件职责：合并验证 sysinfo 发行版/低内存/小闪存/时区/格式化、宿主机遥测解析、CPUSampler 及 CollectHostTelemetryWithDeps。
package sysinfo_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
)

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}

func TestDistroStatfsLowMemLowFlashTimezoneAndFormat(t *testing.T) {
	mkTree := func(kv ...string) string {
		root := t.TempDir()
		for i := 0; i < len(kv); i += 2 {
			full := filepath.Join(root, filepath.FromSlash(kv[i]))
			_ = os.MkdirAll(filepath.Dir(full), 0755)
			_ = os.WriteFile(full, []byte(kv[i+1]), 0644)
		}
		return root
	}
	owrtRoot, debRoot := mkTree("etc/openwrt_release", "DISTRIB_ID='ImmortalWrt'\n"), mkTree("etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")
	chk(t, sysinfo.IsOpenWrtAt(owrtRoot) && !sysinfo.IsDebianAt(owrtRoot) && sysinfo.IsDebianAt(debRoot) && !sysinfo.IsOpenWrtAt(debRoot), "distro")
	_, _, _ = sysinfo.IsOpenWrt(), sysinfo.IsDebian(), sysinfo.IsRHELFamily()
	for _, tc := range []struct {
		want bool
		kv   []string
	}{
		{true, []string{"etc/os-release", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", "etc/rocky-release", "Rocky Linux 9.5\n"}},
		{true, []string{"etc/os-release", "ID=\"almalinux\"\nID_LIKE=\"rhel\"\n"}}, {true, []string{"etc/redhat-release", "RHEL 9.4\n"}},
		{true, []string{"etc/os-release", "ID=fedora\n"}}, {false, []string{"etc/os-release", "ID=debian\n", "etc/debian_version", "12.7\n"}},
		{false, []string{"etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n", "etc/os-release", "ID=\"openwrt\"\n"}},
	} {
		chk(t, sysinfo.IsRHELFamilyAt(mkTree(tc.kv...)) == tc.want, tc.kv)
	}
	const mib, gib uint64 = 1024 * 1024, 1024 * 1024 * 1024
	ds, err := sysinfo.Statfs(filepath.Join(t.TempDir(), "not", "created", "yet"))
	mi := sysinfo.ParseMemInfo("MemTotal: 2048000 kB\nMemFree: 256000 kB\nBuffers: 64000 kB\nCached: 512000 kB\nSwapTotal: 1024000 kB\nSwapFree: 512000 kB\n")
	n60 := sysinfo.ParseMemInfo("MemTotal: 491040 kB\nMemFree: 68400 kB\nMemAvailable: 210260 kB\n")
	_, _ = sysinfo.ReadMemInfo()
	chk(t, ((runtime.GOOS == "windows") == errors.Is(err, errors.ErrUnsupported)) && (runtime.GOOS == "windows" || (err == nil && ds.TotalBytes > 0 && ds.AvailBytes > 0)) &&
		mi.TotalBytes == 2048000*1024 && mi.AvailableBytes == uint64(256000+64000+512000)*1024 && mi.SwapFreeBytes == 512000*1024 &&
		sysinfo.ParseMemInfo("MemTotal: 1000 kB\nMemAvailable: 600 kB\n").AvailableBytes == 600*1024 &&
		sysinfo.LowMemoryThresholdBytes == 512*mib && sysinfo.UltraLowMemoryThresholdBytes == 288*mib && sysinfo.LowMemoryAvailableThresholdBytes == 256*mib &&
		sysinfo.LowFlashTotalThresholdBytes == 160*mib && sysinfo.LowFlashAvailThresholdBytes == 64*mib &&
		sysinfo.IsLowMemoryMemInfo(n60) && sysinfo.IsLowMemoryMemInfo(sysinfo.MemInfo{TotalBytes: 768 * mib, AvailableBytes: 256 * mib}) && !sysinfo.IsLowMemoryMemInfo(sysinfo.MemInfo{TotalBytes: 1024 * mib}), ds, err, mi)
	for _, tc := range []struct {
		ram        uint64
		low, ultra bool
	}{{0, false, false}, {1, true, true}, {288 * mib, true, true}, {288*mib + 1, true, false}, {491040 * 1024, true, false}, {512 * mib, true, false}, {512*mib + 1, false, false}, {math.MaxUint64, false, false}} {
		chk(t, sysinfo.IsLowMemoryRAM(tc.ram) == tc.low && sysinfo.IsUltraLowMemoryRAM(tc.ram) == tc.ultra, tc)
	}
	for _, tc := range [][3]uint64{{0, 0, 0}, {1, 0, 1}, {83 * mib, 40 * mib, 1}, {160 * mib, 120 * mib, 1}, {160*mib + 1, 64*mib + 1, 0}, {160*mib + 1, 64 * mib, 1}, {0, 64 * mib, 1}, {20 * gib, 50 * mib, 1}, {math.MaxUint64, math.MaxUint64, 0}} {
		chk(t, sysinfo.IsLowFlashSpace(sysinfo.DiskSpace{TotalBytes: tc[0], AvailBytes: tc[1]}) == (tc[2] == 1), tc)
	}
	for _, tc := range []struct {
		owrt, want bool
		first      string
		ov, rt     sysinfo.DiskSpace
		oE, rE     error
	}{
		{true, true, "/overlay", sysinfo.DiskSpace{TotalBytes: 83 * mib, AvailBytes: 40 * mib}, sysinfo.DiskSpace{TotalBytes: 16 * gib, AvailBytes: 12 * gib}, nil, nil},
		{true, true, "/overlay", sysinfo.DiskSpace{}, sysinfo.DiskSpace{TotalBytes: 96 * mib, AvailBytes: 42 * mib}, os.ErrNotExist, nil},
		{true, false, "/overlay", sysinfo.DiskSpace{TotalBytes: 16 * gib, AvailBytes: 12 * gib}, sysinfo.DiskSpace{TotalBytes: 16 * gib, AvailBytes: 12 * gib}, nil, nil},
		{false, false, "/", sysinfo.DiskSpace{}, sysinfo.DiskSpace{TotalBytes: 20 * gib, AvailBytes: 50 * mib}, os.ErrNotExist, nil},
		{false, true, "/", sysinfo.DiskSpace{}, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 80 * mib}, os.ErrNotExist, nil},
		{false, false, "/", sysinfo.DiskSpace{}, sysinfo.DiskSpace{}, errors.ErrUnsupported, errors.ErrUnsupported},
	} {
		var queried []string
		got := sysinfo.IsLowFlashHostWithDeps(func() bool { return tc.owrt }, func(p string) (sysinfo.DiskSpace, error) {
			queried = append(queried, p)
			return map[string]sysinfo.DiskSpace{"/overlay": tc.ov, "/": tc.rt}[p], map[string]error{"/overlay": tc.oE, "/": tc.rE}[p]
		})
		chk(t, got == tc.want && queried[0] == tc.first, queried)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got := sysinfo.TotalRAMBytes()
			_ = sysinfo.IsLowMemoryHost()
			if (runtime.GOOS != "linux" && got != 0) || (runtime.GOOS == "linux" && got == 0) {
				t.Errorf("ram=%d", got)
			}
			_ = sysinfo.IsLowFlashHostWithDeps(nil, func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 20 * gib, AvailBytes: 10 * gib}, nil
			})
		})
	}
	wg.Wait()
	t.Setenv("TZ", "")
	for _, tc := range []struct {
		spec    string
		off     int
		wantNil bool
	}{
		{"CST-8", 8 * 3600, false}, {"<+08>-8", 8 * 3600, false}, {"IST-5:30", 5*3600 + 30*60, false},
		{"EST5EDT,M3.2.0,M11.1.0", -5 * 3600, false}, {"Asia/Shanghai", 8 * 3600, false}, {"UTC", 0, false}, {"", 0, true}, {"<>invalid", 0, true},
	} {
		loc := sysinfo.ParsePOSIXTZLocation(tc.spec)
		chk(t, (loc == nil) == tc.wantNil, tc.spec, loc)
		if loc != nil {
			_, off := time.Date(2026, 1, 15, 12, 0, 0, 0, loc).Zone()
			chk(t, off == tc.off, tc.spec, off)
		}
	}
	uciDir := mkTree("system", "config system\n\toption zonename 'Asia/Tokyo'\n\toption timezone 'JST-9'\n")
	_, off := time.Date(2026, 6, 1, 0, 0, 0, 0, sysinfo.ResolveLocalLocationFromFiles(filepath.Join(uciDir, "TZ"), filepath.Join(uciDir, "system"))).Zone()
	sysinfo.InitLocalTimezone()
	chk(t, off == 9*3600 && sysinfo.FormatBytes(512) == "512 B" && sysinfo.FormatBytes(2*1024*1024) == "2.0 MB" && sysinfo.FormatDiskBytes(25*gib) == "25G" && sysinfo.FormatRate(125_000_000) == "1.00 Gbps", off)
}

func TestTelemetryParsers_CPUSampler_And_CollectHostTelemetry(t *testing.T) {
	chkErr := func(fn func(string) error, bads ...string) {
		for _, b := range bads {
			chk(t, fn(b) != nil, b)
		}
	}
	for raw, want := range map[string]int64{"123456.78 234567.89\n": 123456, "0.00 0.00": 0, "  86400 \n": 86400, "315360000.5 100.0": 315360000} {
		g, e := sysinfo.ParseUptime(raw)
		chk(t, e == nil && g == want, raw, g, e)
	}
	chkErr(func(s string) error { _, e := sysinfo.ParseUptime(s); return e }, "", "abc 123.4", "-12.5 10.0", "NaN 10.0", "+Inf 10.0")
	for raw, want := range map[string][3]float64{"0.15 0.22 0.18 1/123 4567\n": {0.15, 0.22, 0.18}, "0.00 0.00 0.00 1/64 99": {}} {
		g, e := sysinfo.ParseLoadAvg(raw)
		chk(t, e == nil && g == want, raw, g, e)
	}
	chkErr(func(s string) error { _, e := sysinfo.ParseLoadAvg(s); return e }, "", "0.15 0.22", "0.15 bad 0.18", "0.15 -0.1 0.18", "NaN 0.1 0.2")
	for raw, want := range map[string]sysinfo.CPUSample{"cpu  100 20 30 800 50 10 5 5 12 3\n": {Total: 1020, Idle: 850}, "cpu 100 50 50 300\n": {Total: 500, Idle: 300}} {
		g, e := sysinfo.ParseCPUStat(raw)
		chk(t, e == nil && g == want, raw, g, e)
	}
	chkErr(func(s string) error { _, e := sysinfo.ParseCPUStat(s); return e }, "cpu0 10 20 30 40 50\n", "", "cpu 10 20 oops 40 50\n", "cpu 10 -5 30 40 50\n")
	var nilSampler *sysinfo.CPUSampler
	nilSampler.Prime()
	pct0, ok0 := nilSampler.SamplePercent()
	chk(t, !ok0 && pct0 == 0, "nil sampler")
	runSeq := func(s *sysinfo.CPUSampler, wants [][2]any) {
		for i, w := range wants {
			pct, ok := s.SamplePercent()
			chk(t, ok == w[1].(bool) && pct == w[0].(float64), i, pct, ok)
		}
	}
	seq, idx := []string{"cpu 100 0 0 900 0 0 0 0 0 0\n", "cpu 225 0 25 1150 0 0 0 0 0 0\n", "cpu 225 0 25 1150 0 0 0 0 0 0\n", "cpu 525 0 25 1150 0 0 0 0 0 0\n", "cpu 525 0 25 1250 0 0 0 0 0 0\n", "cpu 10 0 0 90 0 0 0 0 0 0\n", "cpu 43 0 0 157 0 0 0 0 0 0\n"}, 0
	runSeq(sysinfo.NewCPUSamplerWithReader(func() (string, error) { v := seq[idx]; idx++; return v, nil }), [][2]any{{0.0, false}, {37.5, true}, {0.0, false}, {100.0, true}, {0.0, true}, {0.0, false}, {33.0, true}})
	pSeq, pIdx := []string{"cpu 100 0 0 900 0\n", "cpu 100 0 0 900 0\n", "cpu 133 0 0 967 0\n", "cpu 134 0 0 969 0\n"}, 0
	ps := sysinfo.NewCPUSamplerWithReader(func() (string, error) { v := pSeq[pIdx]; pIdx++; return v, nil })
	ps.Prime()
	ps.Prime()
	pIdx = 2
	runSeq(ps, [][2]any{{33.0, true}, {33.3, true}})
	call := 0
	runSeq(sysinfo.NewCPUSamplerWithReader(func() (string, error) {
		call++
		return map[int]string{2: "cpu 100 0 0 500 0\n", 3: "cpu 100 0 0 700 0\n", 4: "cpu 500 0 0 600 0\n", 5: "bad"}[call], map[int]error{1: errors.New("io")}[call]
	}), [][2]any{{0.0, false}, {0.0, false}, {0.0, true}, {100.0, true}, {0.0, false}})
	var tick atomic.Uint64
	cs := sysinfo.NewCPUSamplerWithReader(func() (string, error) { n := tick.Add(1); return fmt.Sprintf("cpu %d 0 0 %d 0\n", n*25, n*75), nil })
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			cs.Prime()
			for range 20 {
				if pct, ok := cs.SamplePercent(); ok && (pct < 0 || pct > 100 || math.IsNaN(pct)) {
					t.Errorf("pct=%v", pct)
				}
			}
		})
	}
	wg.Wait()
	const mib = 1024 * 1024
	fixedTime, reads := time.Unix(1760000000, 0), 0
	sampler := sysinfo.NewCPUSamplerWithReader(func() (string, error) {
		reads++
		return map[bool]string{true: "cpu 100 0 0 900 0\n", false: "cpu 120 0 5 975 0\n"}[reads == 1], nil
	})
	sampler.Prime()
	mkDeps := func(up int64, load [3]float64, mem sysinfo.MemInfo, memE error, fs map[string]sysinfo.DiskSpace, fsE error, owrt bool, cpus int) sysinfo.TelemetryDeps {
		return sysinfo.TelemetryDeps{
			ReadUptimeSec: func() int64 { return up }, ReadLoadAvg: func() [3]float64 { return load }, ReadMemInfo: func() (sysinfo.MemInfo, error) { return mem, memE },
			Statfs: func(p string) (sysinfo.DiskSpace, error) {
				if ds, ok := fs[p]; ok {
					return ds, nil
				}
				return sysinfo.DiskSpace{}, fsE
			},
			IsOpenWrt: func() bool { return owrt }, NumCPU: func() int { return cpus }, Now: func() time.Time { return fixedTime },
		}
	}
	got := sysinfo.CollectHostTelemetryWithDeps(sampler, mkDeps(98765, [3]float64{0.42, 0.35, 0.28},
		sysinfo.MemInfo{TotalBytes: 512 * mib, FreeBytes: 64 * mib, AvailableBytes: 300 * mib, CachedBytes: 200 * mib, SwapTotalBytes: 64 * mib, SwapFreeBytes: 48 * mib}, nil,
		map[string]sysinfo.DiskSpace{"/overlay": {TotalBytes: 64 * mib, UsedBytes: 16 * mib, AvailBytes: 48 * mib, UsedPercent: 25}, "/tmp": {TotalBytes: 256 * mib, UsedBytes: 12 * mib, AvailBytes: 244 * mib, UsedPercent: 5}}, errors.ErrUnsupported, true, 4))
	rawJSON, _ := json.Marshal(got)
	var m map[string]any
	_ = json.Unmarshal(rawJSON, &m)
	fb := sysinfo.CollectHostTelemetryWithDeps(nil, mkDeps(60, [3]float64{0.1, 0.2, 0.3}, sysinfo.MemInfo{TotalBytes: 2048 * mib, AvailableBytes: 4096 * mib, SwapTotalBytes: 100, SwapFreeBytes: 200}, nil, map[string]sysinfo.DiskSpace{"/": {TotalBytes: 10 * 1024 * mib, UsedBytes: 2 * 1024 * mib, AvailBytes: 8 * 1024 * mib, UsedPercent: 20}}, errors.ErrUnsupported, true, 2))
	errTel := sysinfo.CollectHostTelemetryWithDeps(nil, mkDeps(0, [3]float64{}, sysinfo.MemInfo{}, errors.New("err"), nil, errors.New("err"), false, 1))
	hs := sysinfo.NewCPUSampler()
	hs.Prime()
	_, _ = sysinfo.ReadUptimeSec(), sysinfo.ReadLoadAvg()
	_, cpuErr := sysinfo.ReadCPUStat()
	chk(t, got.CPUReady && got.CPUPercent == 25.0 && got.Mem.UsedBytes == 212*mib && got.Mem.LowMemory && got.Disk.MountPath == "/overlay" && got.TmpDisk != nil && m["collectedAt"] != nil &&
		(runtime.GOOS == "linux" || cpuErr != nil) && !fb.CPUReady && fb.Mem.UsedBytes == 0 && fb.Disk.MountPath == "/" && errTel.Mem.TotalBytes == 0 && sysinfo.CollectHostTelemetry(hs).CPUCores > 0, got, fb, errTel)
}
