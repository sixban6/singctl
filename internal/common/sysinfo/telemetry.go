// 文件职责：提供零 fork、零阻塞的宿主机实时资源遥测（CPU 差值采样器、内存/交换分区、挂载点磁盘、Uptime 与负载解析）。
package sysinfo

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type CPUSample struct{ Total, Idle uint64 }

type CPUSampler struct {
	mu           sync.Mutex
	prev         CPUSample
	hasPrev      bool
	readProcStat func() (string, error)
}

type MemTelemetry struct {
	TotalBytes     uint64 `json:"totalBytes"`
	UsedBytes      uint64 `json:"usedBytes"`
	AvailBytes     uint64 `json:"availBytes"`
	SwapTotalBytes uint64 `json:"swapTotalBytes"`
	SwapUsedBytes  uint64 `json:"swapUsedBytes"`
	UsedPercent    int    `json:"usedPercent"`
	LowMemory      bool   `json:"lowMemory"`
}

type DiskTelemetry struct {
	MountPath   string `json:"mountPath"`
	Label       string `json:"label"`
	TotalBytes  uint64 `json:"totalBytes"`
	UsedBytes   uint64 `json:"usedBytes"`
	AvailBytes  uint64 `json:"availBytes"`
	UsedPercent int    `json:"usedPercent"`
}

type HostTelemetry struct {
	UptimeSec   int64          `json:"uptimeSec"`
	CPUCores    int            `json:"cpuCores"`
	CPUPercent  float64        `json:"cpuPercent"`
	CPUReady    bool           `json:"cpuReady"`
	LoadAvg     [3]float64     `json:"loadAvg"`
	Mem         MemTelemetry   `json:"mem"`
	Disk        DiskTelemetry  `json:"disk"`
	TmpDisk     *DiskTelemetry `json:"tmpDisk,omitempty"`
	IsOpenWrt   bool           `json:"isOpenWrt"`
	CollectedAt int64          `json:"collectedAt"`
}

type TelemetryDeps struct {
	ReadUptimeSec func() int64
	ReadLoadAvg   func() [3]float64
	ReadMemInfo   func() (MemInfo, error)
	Statfs        func(path string) (DiskSpace, error)
	IsOpenWrt     func() bool
	NumCPU        func() int
	Now           func() time.Time
}

func NewCPUSampler() *CPUSampler { return &CPUSampler{} }
func NewCPUSamplerWithReader(fn func() (string, error)) *CPUSampler {
	return &CPUSampler{readProcStat: fn}
}

func (s *CPUSampler) readSample() (CPUSample, error) {
	fn := s.readProcStat
	if fn == nil {
		fn = readProcStatRaw
	}
	raw, err := fn()
	if err != nil {
		return CPUSample{}, err
	}
	return ParseCPUStat(raw)
}

func (s *CPUSampler) Prime() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasPrev {
		if sample, err := s.readSample(); err == nil {
			s.prev, s.hasPrev = sample, true
		}
	}
}

func (s *CPUSampler) SamplePercent() (float64, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.readSample()
	if err != nil {
		return 0, false
	}
	if !s.hasPrev {
		s.prev, s.hasPrev = cur, true
		return 0, false
	}
	prev := s.prev
	s.prev = cur
	if cur.Total <= prev.Total {
		return 0, false
	}
	deltaTotal := cur.Total - prev.Total
	var deltaIdle, deltaBusy uint64
	if cur.Idle > prev.Idle {
		deltaIdle = cur.Idle - prev.Idle
	}
	if deltaTotal > deltaIdle {
		deltaBusy = deltaTotal - deltaIdle
	}
	return math.Round(max(0.0, min(100.0, float64(deltaBusy)/float64(deltaTotal)*100.0))*10) / 10, true
}

func parseNonNegFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err == nil && (math.IsNaN(v) || math.IsInf(v, 0) || v < 0) {
		err = fmt.Errorf("invalid value %q", s)
	}
	return v, err
}

func ParseUptime(raw string) (int64, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty uptime input")
	}
	secs, err := parseNonNegFloat(fields[0])
	if err != nil {
		return 0, fmt.Errorf("parse uptime %q: %w", fields[0], err)
	}
	return int64(secs), nil
}

func ParseLoadAvg(raw string) ([3]float64, error) {
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return [3]float64{}, fmt.Errorf("loadavg requires at least 3 fields, got %d", len(fields))
	}
	var out [3]float64
	for i := range 3 {
		v, err := parseNonNegFloat(fields[i])
		if err != nil {
			return [3]float64{}, fmt.Errorf("parse loadavg[%d] %q: %w", i, fields[i], err)
		}
		out[i] = v
	}
	return out, nil
}

func ParseCPUStat(raw string) (CPUSample, error) {
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return CPUSample{}, fmt.Errorf("cpu stat line requires at least 4 counters, got %d", len(fields)-1)
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return CPUSample{}, fmt.Errorf("parse cpu stat field[%d] %q: %w", i, fields[i], err)
			}
			if i <= 8 {
				total += v
			}
			if i == 4 || i == 5 {
				idle += v
			}
		}
		return CPUSample{Total: total, Idle: idle}, nil
	}
	return CPUSample{}, fmt.Errorf("aggregate cpu line not found in /proc/stat")
}

func readProcFile(p string) (string, error) {
	if runtime.GOOS != "linux" {
		return "", os.ErrNotExist
	}
	raw, err := os.ReadFile(p)
	return string(raw), err
}

func readProcStatRaw() (string, error) { return readProcFile("/proc/stat") }

func ReadUptimeSec() int64 {
	raw, err := readProcFile("/proc/uptime")
	if err != nil {
		return 0
	}
	secs, _ := ParseUptime(raw)
	return secs
}

func ReadLoadAvg() [3]float64 {
	raw, err := readProcFile("/proc/loadavg")
	if err != nil {
		return [3]float64{}
	}
	load, _ := ParseLoadAvg(raw)
	return load
}

func ReadCPUStat() (CPUSample, error) {
	raw, err := readProcStatRaw()
	if err != nil {
		return CPUSample{}, err
	}
	return ParseCPUStat(raw)
}

func CollectHostTelemetry(sampler *CPUSampler) HostTelemetry {
	return CollectHostTelemetryWithDeps(sampler, TelemetryDeps{})
}

func CollectHostTelemetryWithDeps(sampler *CPUSampler, deps TelemetryDeps) HostTelemetry {
	if deps.ReadUptimeSec == nil {
		deps.ReadUptimeSec = ReadUptimeSec
	}
	if deps.ReadLoadAvg == nil {
		deps.ReadLoadAvg = ReadLoadAvg
	}
	if deps.ReadMemInfo == nil {
		deps.ReadMemInfo = ReadMemInfo
	}
	if deps.Statfs == nil {
		deps.Statfs = Statfs
	}
	if deps.IsOpenWrt == nil {
		deps.IsOpenWrt = IsOpenWrt
	}
	if deps.NumCPU == nil {
		deps.NumCPU = runtime.NumCPU
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}

	isOpenWrt := deps.IsOpenWrt()
	out := HostTelemetry{UptimeSec: deps.ReadUptimeSec(), CPUCores: deps.NumCPU(), LoadAvg: deps.ReadLoadAvg(), IsOpenWrt: isOpenWrt, CollectedAt: deps.Now().Unix()}
	if sampler != nil {
		out.CPUPercent, out.CPUReady = sampler.SamplePercent()
	}
	if mi, err := deps.ReadMemInfo(); err == nil && mi.TotalBytes > 0 {
		avail := min(mi.AvailableBytes, mi.TotalBytes)
		used := mi.TotalBytes - avail
		var swapUsed uint64
		if mi.SwapTotalBytes > mi.SwapFreeBytes {
			swapUsed = mi.SwapTotalBytes - mi.SwapFreeBytes
		}
		out.Mem = MemTelemetry{
			TotalBytes: mi.TotalBytes, UsedBytes: used, AvailBytes: avail, SwapTotalBytes: mi.SwapTotalBytes, SwapUsedBytes: swapUsed,
			UsedPercent: max(0, min(100, int(math.Round(float64(used)*100.0/float64(mi.TotalBytes))))), LowMemory: IsLowMemoryMemInfo(mi),
		}
	}
	probeDisk := func(mount, label string) (DiskTelemetry, bool) {
		ds, err := deps.Statfs(mount)
		if err != nil || ds.TotalBytes == 0 {
			return DiskTelemetry{}, false
		}
		return DiskTelemetry{MountPath: mount, Label: label, TotalBytes: ds.TotalBytes, UsedBytes: ds.UsedBytes, AvailBytes: ds.AvailBytes, UsedPercent: max(0, min(100, ds.UsedPercent))}, true
	}
	if isOpenWrt {
		if d, ok := probeDisk("/overlay", "闪存 (/overlay)"); ok {
			out.Disk = d
		} else if d, ok := probeDisk("/", "根分区 (/)"); ok {
			out.Disk = d
		}
	} else if d, ok := probeDisk("/", "根分区 (/)"); ok {
		out.Disk = d
	}
	if d, ok := probeDisk("/tmp", "内存盘 (/tmp)"); ok {
		out.TmpDisk = &d
	}
	return out
}
