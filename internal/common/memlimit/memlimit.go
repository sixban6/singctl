// 文件职责：识别常驻守护进程角色并依据宿主机总物理内存自适应设置 Go 软内存上限（GOMEMLIMIT）与垃圾回收步调（GOGC）。
package memlimit

import (
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"singctl/internal/common/sysinfo"
)

const mib = 1024 * 1024

type Role uint8

const (
	RoleNone Role = iota
	RoleSubHub
	RoleDaemonOrWeb
)

var valueFlags = []string{"-c", "--config", "-l", "--listen", "-p", "--password", "-u", "--username", "--user", "--dir", "--host"}

func DetectDaemonRole(args []string) Role {
	if len(args) <= 1 {
		return RoleNone
	}
	var pos [3]string
	var nPos int
	skipNext := false
	for _, arg := range args[1:] {
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "" || arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			skipNext = !strings.Contains(arg, "=") && slices.Contains(valueFlags, arg)
			continue
		}
		if nPos < len(pos) {
			pos[nPos] = arg
		}
		nPos++
	}
	if nPos == 0 {
		return RoleNone
	}
	switch pos[0] {
	case "dm", "daemon":
		if nPos >= 2 && pos[1] == "start" {
			return RoleDaemonOrWeb
		}
	case "web", "w":
		if nPos == 1 || (nPos >= 2 && pos[1] == "start") {
			return RoleDaemonOrWeb
		}
	case "sr", "server":
		if nPos == 2 {
			if pos[1] == "sub" {
				return RoleSubHub
			}
			if pos[1] == "ui" || pos[1] == "web" || pos[1] == "w" {
				return RoleDaemonOrWeb
			}
		}
	}
	return RoleNone
}

func ParseMeminfoTotalBytes(raw string) uint64 { return sysinfo.ParseMemInfo(raw).TotalBytes }

var memLimitTiers = []struct {
	maxRAM             uint64
	subHubMB, daemonMB int64
}{
	{sysinfo.UltraLowMemoryThresholdBytes, 14, 14},
	{sysinfo.LowMemoryThresholdBytes, 24, 28},
	{1024 * mib, 32, 48},
	{2048 * mib, 48, 64},
}

func ComputeSoftMemoryLimit(role Role, totalRAMBytes uint64) int64 {
	if role == RoleNone {
		return 0
	}
	pick := func(subMB, dmMB int64) int64 {
		if role == RoleSubHub {
			return subMB * mib
		}
		return dmMB * mib
	}
	if totalRAMBytes == 0 {
		return pick(48, 64)
	}
	for _, t := range memLimitTiers {
		if totalRAMBytes <= t.maxRAM {
			return pick(t.subHubMB, t.daemonMB)
		}
	}
	return pick(64, 96)
}

func ComputeGCPercent(role Role, totalRAMBytes uint64) int {
	if role == RoleNone {
		return 0
	}
	if totalRAMBytes > 0 && totalRAMBytes <= sysinfo.UltraLowMemoryThresholdBytes {
		return 25
	}
	if totalRAMBytes > 0 && totalRAMBytes <= sysinfo.LowMemoryThresholdBytes {
		return 50
	}
	return 100
}

func ApplyRuntimeLimits(args []string, getenv func(string) string, readMemTotal func() uint64, setLimit func(int64) int64, setGCPercent func(int) int) (appliedLimit int64, appliedGC int) {
	if getenv == nil {
		return 0, 0
	}
	role := DetectDaemonRole(args)
	if role == RoleNone && getenv("SINGCTL_WEB_BACKGROUND") == "1" {
		role = RoleDaemonOrWeb
	}
	if role == RoleNone {
		return 0, 0
	}
	hasMem, hasGC := strings.TrimSpace(getenv("GOMEMLIMIT")) != "", strings.TrimSpace(getenv("GOGC")) != ""
	if (hasMem || setLimit == nil) && (hasGC || setGCPercent == nil) {
		return 0, 0
	}
	var totalRAM uint64
	if readMemTotal != nil {
		totalRAM = readMemTotal()
	}
	if !hasMem && setLimit != nil {
		if limit := ComputeSoftMemoryLimit(role, totalRAM); limit > 0 {
			setLimit(limit)
			appliedLimit = limit
		}
	}
	if !hasGC && setGCPercent != nil {
		if gc := ComputeGCPercent(role, totalRAM); gc > 0 {
			setGCPercent(gc)
			appliedGC = gc
		}
	}
	return appliedLimit, appliedGC
}

func ApplyForArgs(args []string, getenv func(string) string, readMemTotal func() uint64, setLimit func(int64) int64) int64 {
	limit, _ := ApplyRuntimeLimits(args, getenv, readMemTotal, setLimit, nil)
	return limit
}

func ApplyDefault(args []string) int64 {
	limit, _ := ApplyRuntimeLimits(args, os.Getenv, sysinfo.TotalRAMBytes, debug.SetMemoryLimit, debug.SetGCPercent)
	return limit
}
