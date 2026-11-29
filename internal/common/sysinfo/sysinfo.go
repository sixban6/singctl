// 文件职责：提供宿主机发行版识别（OpenWrt/Debian）、/proc/meminfo 内存解析、低内存判定及字节速率格式化函数。
package sysinfo

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	LowMemoryThresholdBytes          = 512 * 1024 * 1024
	UltraLowMemoryThresholdBytes     = 288 * 1024 * 1024
	LowMemoryAvailableThresholdBytes = 256 * 1024 * 1024
	LowFlashTotalThresholdBytes      = uint64(160 * 1024 * 1024)
	LowFlashAvailThresholdBytes      = uint64(64 * 1024 * 1024)
)

type DiskSpace struct {
	TotalBytes, FreeBytes, AvailBytes, UsedBytes uint64
	UsedPercent                                  int
}

type MemInfo struct {
	TotalBytes, FreeBytes, AvailableBytes, BuffersBytes, CachedBytes, SwapTotalBytes, SwapFreeBytes uint64
}

func IsLowMemoryRAM(totalBytes uint64) bool {
	return totalBytes > 0 && totalBytes <= LowMemoryThresholdBytes
}
func IsUltraLowMemoryRAM(totalBytes uint64) bool {
	return totalBytes > 0 && totalBytes <= UltraLowMemoryThresholdBytes
}
func IsLowMemoryMemInfo(mi MemInfo) bool {
	return IsLowMemoryRAM(mi.TotalBytes) || (mi.AvailableBytes > 0 && mi.AvailableBytes <= LowMemoryAvailableThresholdBytes)
}
func IsLowMemoryHost() bool {
	mi, err := ReadMemInfo()
	return err == nil && IsLowMemoryMemInfo(mi)
}
func IsLowFlashSpace(ds DiskSpace) bool {
	return (ds.TotalBytes > 0 && ds.TotalBytes <= LowFlashTotalThresholdBytes) || (ds.AvailBytes > 0 && ds.AvailBytes <= LowFlashAvailThresholdBytes)
}

func IsLowFlashHostWithDeps(isOpenWrt func() bool, statfs func(string) (DiskSpace, error)) bool {
	if isOpenWrt == nil {
		isOpenWrt = IsOpenWrt
	}
	if statfs == nil {
		statfs = Statfs
	}
	if isOpenWrt() {
		ds, err := statfs("/overlay")
		if err != nil || (ds.TotalBytes == 0 && ds.AvailBytes == 0) {
			if ds, err = statfs("/"); err != nil {
				return false
			}
		}
		return IsLowFlashSpace(ds)
	}
	ds, err := statfs("/")
	return err == nil && ds.TotalBytes > 0 && ds.TotalBytes <= LowFlashTotalThresholdBytes
}

func IsLowFlashHost() bool {
	return runtime.GOOS == "linux" && IsLowFlashHostWithDeps(IsOpenWrt, Statfs)
}

func TotalRAMBytes() uint64 {
	mi, err := ReadMemInfo()
	if err != nil {
		return 0
	}
	return mi.TotalBytes
}

var isOpenWrtOnce = sync.OnceValue(func() bool { return runtime.GOOS == "linux" && IsOpenWrtAt("/") })

func IsOpenWrt() bool    { return isOpenWrtOnce() }
func IsDebian() bool     { return runtime.GOOS == "linux" && IsDebianAt("/") }
func IsRHELFamily() bool { return runtime.GOOS == "linux" && IsRHELFamilyAt("/") }

func matchDistroAt(root string, markers, keywords []string) bool {
	if root == "" {
		root = "/"
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(root, "etc", m)); err == nil {
			return true
		}
	}
	if raw, err := os.ReadFile(filepath.Join(root, "etc", "os-release")); err == nil {
		lower := strings.ToLower(string(raw))
		return slices.ContainsFunc(keywords, func(kw string) bool { return strings.Contains(lower, kw) })
	}
	return false
}

func IsOpenWrtAt(root string) bool {
	return matchDistroAt(root, []string{"openwrt_release", "openwrt_version"}, []string{"openwrt"})
}
func IsDebianAt(root string) bool {
	return matchDistroAt(root, []string{"debian_version"}, []string{"debian", "ubuntu"})
}
func IsRHELFamilyAt(root string) bool {
	return !IsOpenWrtAt(root) && matchDistroAt(root,
		[]string{"rocky-release", "redhat-release", "almalinux-release", "centos-release", "fedora-release"},
		[]string{"rocky", "rhel", "almalinux", "centos", "fedora"})
}

func ReadMemInfo() (MemInfo, error) {
	if runtime.GOOS != "linux" {
		return MemInfo{}, os.ErrNotExist
	}
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return MemInfo{}, err
	}
	return ParseMemInfo(string(raw)), nil
}

func ParseMemInfo(raw string) MemInfo {
	var m MemInfo
	var hasAvail bool
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		v := kb * 1024
		switch fields[0] {
		case "MemTotal:":
			m.TotalBytes = v
		case "MemFree:":
			m.FreeBytes = v
		case "MemAvailable:":
			m.AvailableBytes, hasAvail = v, true
		case "Buffers:":
			m.BuffersBytes = v
		case "Cached:":
			m.CachedBytes = v
		case "SwapTotal:":
			m.SwapTotalBytes = v
		case "SwapFree:":
			m.SwapFreeBytes = v
		}
	}
	if !hasAvail {
		m.AvailableBytes = m.FreeBytes + m.BuffersBytes + m.CachedBytes
	}
	return m
}

func FormatBytes(b int64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
		TB = 1024 * GB
	)
	switch {
	case b >= TB:
		return fmt.Sprintf("%.2f TB", float64(b)/float64(TB))
	case b >= GB:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(KB))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func FormatDiskBytes(b uint64) string {
	const (
		KB = 1024.0
		MB = 1024.0 * KB
		GB = 1024.0 * MB
		TB = 1024.0 * GB
	)
	fb := float64(b)
	switch {
	case fb >= TB:
		return fmt.Sprintf("%.1fT", fb/TB)
	case fb >= 10*GB:
		return fmt.Sprintf("%.0fG", fb/GB)
	case fb >= GB:
		return fmt.Sprintf("%.1fG", fb/GB)
	case fb >= MB:
		return fmt.Sprintf("%.0fM", fb/MB)
	default:
		return fmt.Sprintf("%.0fK", fb/KB)
	}
}

func FormatRate(bps int64) string {
	bits := float64(bps) * 8
	switch {
	case bits >= 1_000_000_000:
		return fmt.Sprintf("%.2f Gbps", bits/1_000_000_000)
	case bits >= 1_000_000:
		return fmt.Sprintf("%.2f Mbps", bits/1_000_000)
	case bits >= 1_000:
		return fmt.Sprintf("%.1f Kbps", bits/1_000)
	default:
		return fmt.Sprintf("%d bps", int64(bits))
	}
}
