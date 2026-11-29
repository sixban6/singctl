// 文件职责：提供 Linux QUIC/UDP Socket 缓冲区、队列调度与 BBR 状态零子进程探测、内存分档推荐与纯数据模型。
package socktune

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
)

type Profile string

const (
	ProfileClient Profile = "client"
	ProfileServer Profile = "server"

	defaultQuicSysctlFile = "/etc/sysctl.d/99-quic-buffer.conf"
	defaultModulesDir     = "/etc/modules.d"
	procRmemMax           = "/proc/sys/net/core/rmem_max"
	procWmemMax           = "/proc/sys/net/core/wmem_max"
	procRmemDefault       = "/proc/sys/net/core/rmem_default"
	procWmemDefault       = "/proc/sys/net/core/wmem_default"
	procDefaultQdisc      = "/proc/sys/net/core/default_qdisc"
	procTCPCC             = "/proc/sys/net/ipv4/tcp_congestion_control"
	procTCPAvailCC        = "/proc/sys/net/ipv4/tcp_available_congestion_control"
	procNetSnmp           = "/proc/net/snmp"
	procMemInfo           = "/proc/meminfo"

	kb                      = 1024
	mb                      = 1024 * kb
	minBufferBytes          = 212992
	maxAllowedBufferBytes   = 32 * mb
	maxClientDefaultBytes   = 1 * mb
	maxServerDefaultBytes   = 16 * mb
	clientHighDefaultBytes  = 256 * kb
	serverHighDefaultBytes  = 8 * mb
	serverMidDefaultBytes   = 4 * mb
	serverSmallDefaultBytes = 2 * mb
)

var (
	defaultConflictSysctlFiles = []string{"/etc/sysctl.conf", "/etc/sysctl.d/99-custom.conf", "/etc/sysctl.d/99-singctl-bbr.conf"}
	ErrUnsupported             = errors.New("当前系统不支持 Linux Socket 缓冲调优")
	ErrInvalidRequest          = errors.New("Socket 缓冲调优参数不合法")
	ErrReadOnlyKernel          = errors.New("当前内核网络参数处于只读隔离环境（容器虚拟化），无法修改 sysctl")
)

type Env struct {
	GOOS                string
	ReadFile            func(path string) ([]byte, error)
	WriteFile           func(path string, data []byte, perm os.FileMode) error
	WriteProc           func(path string, data []byte) error
	Stat                func(path string) (os.FileInfo, error)
	RunCmd              func(ctx context.Context, name string, args ...string) ([]byte, error)
	QuicSysctlFile      string
	ConflictSysctlFiles []string
	ModulesDir          string
}

type Status struct {
	Supported              bool    `json:"supported"`
	Profile                Profile `json:"profile"`
	TotalMemMB             int     `json:"totalMemMb"`
	RmemMax                int     `json:"rmemMax"`
	WmemMax                int     `json:"wmemMax"`
	RmemDefault            int     `json:"rmemDefault"`
	WmemDefault            int     `json:"wmemDefault"`
	RecommendedRmemMax     int     `json:"recommendedRmemMax"`
	RecommendedWmemMax     int     `json:"recommendedWmemMax"`
	RecommendedRmemDefault int     `json:"recommendedRmemDefault"`
	RecommendedWmemDefault int     `json:"recommendedWmemDefault"`
	DefaultQdisc           string  `json:"defaultQdisc"`
	RecommendedQdisc       string  `json:"recommendedQdisc"`
	TCPCongestion          string  `json:"tcpCongestion"`
	BBRAvailable           bool    `json:"bbrAvailable"`
	BBREnabled             bool    `json:"bbrEnabled"`
	UDPRcvbufErrors        uint64  `json:"udpRcvbufErrors"`
	UDPSndbufErrors        uint64  `json:"udpSndbufErrors"`
	MaxBufferOptimal       bool    `json:"maxBufferOptimal"`
	DefaultBufferOptimal   bool    `json:"defaultBufferOptimal"`
	ExcessiveDefault       bool    `json:"excessiveDefault"`
	DefaultBottleneck      bool    `json:"defaultBottleneck"`
	QdiscOptimal           bool    `json:"qdiscOptimal"`
	Optimal                bool    `json:"optimal"`
	Summary                string  `json:"summary"`
}

type ApplyRequest struct {
	DefaultPreset string `json:"defaultPreset,omitempty"`
	RmemMax       int    `json:"rmemMax,omitempty"`
	WmemMax       int    `json:"wmemMax,omitempty"`
	RmemDefault   int    `json:"rmemDefault,omitempty"`
	WmemDefault   int    `json:"wmemDefault,omitempty"`
	EnableBBR     *bool  `json:"enableBbr,omitempty"`
}

type ApplyResult struct {
	OK                   bool     `json:"ok"`
	Actions              []string `json:"actions"`
	Warnings             []string `json:"warnings,omitzero"`
	DefaultBufferChanged bool     `json:"defaultBufferChanged"`
	RestartRecommended   bool     `json:"restartRecommended"`
	Status               Status   `json:"status"`
}

func normalizeProfile(p Profile) Profile {
	return Profile(cmp.Or(strings.TrimSpace(string(p)), string(ProfileClient)))
}
func (e Env) goos() string { return cmp.Or(strings.TrimSpace(e.GOOS), runtime.GOOS) }
func (e Env) quicSysctlFile() string {
	return cmp.Or(strings.TrimSpace(e.QuicSysctlFile), defaultQuicSysctlFile)
}
func (e Env) modulesDir() string { return cmp.Or(strings.TrimSpace(e.ModulesDir), defaultModulesDir) }

func (e Env) conflictSysctlFiles() []string {
	if e.ConflictSysctlFiles != nil {
		return e.ConflictSysctlFiles
	}
	return defaultConflictSysctlFiles
}

func (e Env) readFile(path string) ([]byte, error) {
	if e.ReadFile != nil {
		return e.ReadFile(path)
	}
	return os.ReadFile(path)
}

func (e Env) writeFile(path string, data []byte, perm os.FileMode) error {
	if e.WriteFile != nil {
		return e.WriteFile(path, data, perm)
	}
	return fsx.WriteAtomic(path, data, perm)
}

func (e Env) readProcInt(path string) (int, bool) {
	raw, err := e.readFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return v, err == nil
}

func (e Env) readProcString(path string) string {
	raw, _ := e.readFile(path)
	return strings.TrimSpace(string(raw))
}

func Inspect(profile Profile, env Env) Status {
	profile = normalizeProfile(profile)
	st := Status{Profile: profile}
	if env.goos() != "linux" {
		return st
	}
	rmemMax, ok := env.readProcInt(procRmemMax)
	if !ok {
		return st
	}
	st.Supported, st.RmemMax = true, rmemMax
	st.WmemMax, _ = env.readProcInt(procWmemMax)
	st.RmemDefault, _ = env.readProcInt(procRmemDefault)
	st.WmemDefault, _ = env.readProcInt(procWmemDefault)
	st.DefaultQdisc, st.TCPCongestion = env.readProcString(procDefaultQdisc), env.readProcString(procTCPCC)
	st.BBRAvailable = containsWord(env.readProcString(procTCPAvailCC), "bbr") || st.TCPCongestion == "bbr"
	st.BBREnabled = st.TCPCongestion == "bbr"
	if memRaw, err := env.readFile(procMemInfo); err == nil {
		st.TotalMemMB = int(sysinfo.ParseMemInfo(string(memRaw)).TotalBytes / uint64(mb))
	}
	if snmpRaw, err := env.readFile(procNetSnmp); err == nil {
		st.UDPRcvbufErrors, st.UDPSndbufErrors = parseUDPSnmpErrors(string(snmpRaw))
	}
	applyProfileAssessment(&st)
	return st
}

func applyProfileAssessment(st *Status) {
	st.RecommendedQdisc = "fq"
	if st.Profile == ProfileServer {
		recMax := 8 * mb
		if st.TotalMemMB == 0 || st.TotalMemMB >= 512 {
			recMax = 16 * mb
		}
		recDef, minAcc := serverSmallDefaultBytes, serverSmallDefaultBytes
		if st.TotalMemMB == 0 || st.TotalMemMB >= 900 {
			recDef, minAcc = serverHighDefaultBytes, serverMidDefaultBytes
		} else if st.TotalMemMB >= 512 {
			recDef, minAcc = serverMidDefaultBytes, serverMidDefaultBytes
		}
		st.RecommendedRmemMax, st.RecommendedWmemMax, st.RecommendedRmemDefault, st.RecommendedWmemDefault = recMax, recMax, recDef, recDef
		st.MaxBufferOptimal = st.RmemMax >= recMax && st.WmemMax >= recMax
		st.DefaultBottleneck = st.RmemDefault < minAcc || st.WmemDefault < minAcc
		st.DefaultBufferOptimal = !st.DefaultBottleneck
		st.QdiscOptimal = st.DefaultQdisc == "fq"
		st.Optimal = st.MaxBufferOptimal && st.DefaultBufferOptimal && st.QdiscOptimal && (!st.BBRAvailable || st.BBREnabled)
		switch {
		case st.Optimal:
			st.Summary = fmt.Sprintf("QUIC/UDP 缓冲与 %s+%s 已优化（Caddy 默认 %s，上限 %s）", cmp.Or(st.DefaultQdisc, "fq"), cmp.Or(st.TCPCongestion, "bbr"), formatBufferSize(st.RmemDefault), formatBufferSize(st.RmemMax))
		case st.DefaultBottleneck:
			st.Summary = fmt.Sprintf("检测到 Caddy Layer4 默认 UDP 缓冲偏小（当前 %s），突发流量易丢包，建议提升至 %s", formatBufferSize(st.RmemDefault), formatBufferSize(recDef))
		case !st.MaxBufferOptimal:
			st.Summary = fmt.Sprintf("内核 UDP 缓冲上限偏小（当前 %s），建议调整至 %s", formatBufferSize(st.RmemMax), formatBufferSize(recMax))
		case st.BBRAvailable && !st.BBREnabled:
			st.Summary = "Socket 缓冲已达标，建议开启 fq + BBR 拥塞控制以进一步降低弱网重传"
		default:
			st.Summary = "部分内核队列参数尚未达最优，建议一键应用优化"
		}
		return
	}

	recMax, recDef := 2*mb, minBufferBytes
	if st.TotalMemMB >= 1024 {
		recMax, recDef = 16*mb, clientHighDefaultBytes
	} else if st.TotalMemMB == 0 || st.TotalMemMB >= 400 {
		recMax = 4 * mb
	}
	st.RecommendedRmemMax, st.RecommendedWmemMax, st.RecommendedRmemDefault, st.RecommendedWmemDefault = recMax, recMax, recDef, recDef
	st.MaxBufferOptimal = st.RmemMax >= recMax && st.WmemMax >= recMax
	st.ExcessiveDefault = st.RmemDefault > maxClientDefaultBytes || st.WmemDefault > maxClientDefaultBytes
	st.DefaultBufferOptimal = st.RmemDefault >= minBufferBytes && st.WmemDefault >= minBufferBytes && !st.ExcessiveDefault
	st.QdiscOptimal = st.DefaultQdisc == "fq" || st.DefaultQdisc == "fq_codel"
	st.Optimal = st.MaxBufferOptimal && st.DefaultBufferOptimal && st.QdiscOptimal && (!st.BBRAvailable || st.BBREnabled)
	switch {
	case st.Optimal:
		st.Summary = fmt.Sprintf("QUIC/UDP Socket 缓冲已达最优（上限 %s，默认 %s）", formatBufferSize(st.RmemMax), formatBufferSize(st.RmemDefault))
	case st.ExcessiveDefault:
		st.Summary = fmt.Sprintf("检测到默认 Socket 缓冲过大（%s），高并发下易膨胀内存占用，建议收敛至 %s", formatBufferSize(max(st.RmemDefault, st.WmemDefault)), formatBufferSize(recDef))
	case !st.MaxBufferOptimal:
		st.Summary = fmt.Sprintf("UDP 缓冲上限偏小（当前 %s），建议按本机内存调整至 %s 以提升 Hysteria2 吞吐", formatBufferSize(st.RmemMax), formatBufferSize(recMax))
	case st.BBRAvailable && !st.BBREnabled:
		st.Summary = "缓冲上限已达标，建议开启 BBR 与 FQ 队列加速"
	default:
		st.Summary = "建议应用推荐的 QUIC/UDP 缓冲参数"
	}
}

func formatBufferSize(bytes int) string {
	switch {
	case bytes >= mb && bytes%mb == 0:
		return fmt.Sprintf("%d MB", bytes/mb)
	case bytes >= mb:
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(mb))
	case bytes >= kb:
		return fmt.Sprintf("%d KB", bytes/kb)
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

func containsWord(s, target string) bool {
	for w := range strings.FieldsSeq(s) {
		if w == target {
			return true
		}
	}
	return false
}

func parseUDPSnmpErrors(raw string) (rcvErr, sndErr uint64) {
	var headers []string
	for line := range strings.SplitSeq(raw, "\n") {
		if !strings.HasPrefix(line, "Udp:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if headers == nil {
			headers = fields[1:]
			continue
		}
		for i, h := range headers {
			if i+1 >= len(fields) {
				break
			}
			if h == "RcvbufErrors" {
				rcvErr, _ = strconv.ParseUint(fields[i+1], 10, 64)
			} else if h == "SndbufErrors" {
				sndErr, _ = strconv.ParseUint(fields[i+1], 10, 64)
			}
		}
		headers = nil
	}
	return rcvErr, sndErr
}
