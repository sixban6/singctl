// 文件职责：嵌入并按目标操作系统、Linux 发行版及 OpenWrt 防火墙后端声明式装配与分发 sing-box 客户端启停脚本。
package scripts

import (
	"cmp"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

//go:embed openwrt_common.sh
var openWrtCommon string

//go:embed openwrt_fw_nftables.sh
var openWrtFWNFTables string

//go:embed openwrt_fw_iptables.sh
var openWrtFWIPTables string

//go:embed openwrt_start_main.sh
var openWrtStartMain string

//go:embed openwrt_stop_main.sh
var openWrtStopMain string

//go:embed start_singbox_debian.sh
var startScriptDebian string

//go:embed stop_singbox_debian.sh
var stopScriptDebian string

//go:embed start_singbox_rocky.sh
var startScriptRocky string

//go:embed stop_singbox_rocky.sh
var stopScriptRocky string

//go:embed start_singbox_darwin.sh
var startScriptDarwin string

//go:embed stop_singbox_darwin.sh
var stopScriptDarwin string

//go:embed start_singbox_windows.bat
var startScriptWindows string

//go:embed stop_singbox_windows.bat
var stopScriptWindows string

// LinuxScriptDistro 表示通用或嵌入式 Linux 发行版脚本家族。
type LinuxScriptDistro string

const (
	LinuxDistroOpenWrt LinuxScriptDistro = "openwrt"
	LinuxDistroDebian  LinuxScriptDistro = "debian"
	LinuxDistroRocky   LinuxScriptDistro = "rocky"
)

type linuxDistroScriptProvider struct {
	start func() string
	stop  func() string
}

// linuxScriptRegistry 以声明式注册表映射 Linux 发行版启停脚本策略（OCP：新增发行版仅需注册一行，不改动既有分支）。
var linuxScriptRegistry = map[LinuxScriptDistro]linuxDistroScriptProvider{
	LinuxDistroDebian: {
		start: func() string { return startScriptDebian },
		stop:  func() string { return stopScriptDebian },
	},
	LinuxDistroRocky: {
		start: func() string { return startScriptRocky },
		stop:  func() string { return stopScriptRocky },
	},
	LinuxDistroOpenWrt: {
		start: func() string { return GetOpenWrtStartScript(DetectOpenWrtFirewallBackend()) },
		stop:  func() string { return GetOpenWrtStopScript(DetectOpenWrtFirewallBackend()) },
	},
}

// OpenWrtFirewallBackend 表示 OpenWrt 透明代理防火墙后端策略。
type OpenWrtFirewallBackend string

const (
	BackendNFTables OpenWrtFirewallBackend = "nftables"
	BackendIPTables OpenWrtFirewallBackend = "iptables"
)

// openWrtFWBackends 以声明式注册表映射防火墙后端片段（OCP：新增后端仅需新增脚本文件并注册一行）。
var openWrtFWBackends = map[OpenWrtFirewallBackend]string{
	BackendNFTables: openWrtFWNFTables,
	BackendIPTables: openWrtFWIPTables,
}

// DetectOpenWrtFirewallBackend 探测当前 OpenWrt 宿主应使用的防火墙后端：
// 优先检查 nft 可执行且非 OpenWrt <= 22 纯 iptables 固件，否则返回 BackendIPTables。
func DetectOpenWrtFirewallBackend() OpenWrtFirewallBackend {
	osRelease, _ := os.ReadFile("/etc/os-release")
	openwrtRelease, _ := os.ReadFile("/etc/openwrt_release")
	return ResolveOpenWrtFirewallBackend(string(osRelease), string(openwrtRelease), hasNFTBinary())
}

// ResolveOpenWrtFirewallBackend 根据 os-release、openwrt_release 内容与 nft 可执行状态纯函数推导后端策略。
func ResolveOpenWrtFirewallBackend(osRelease, openwrtRelease string, hasNFT bool) OpenWrtFirewallBackend {
	if !hasNFT {
		return BackendIPTables
	}
	major := parseOpenWrtMajorVersion(osRelease, openwrtRelease)
	if major > 0 && major <= 22 {
		return BackendIPTables
	}
	return BackendNFTables
}

func hasNFTBinary() bool {
	if _, err := exec.LookPath("nft"); err == nil {
		return true
	}
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			return true
		}
	}
	return false
}

func parseOpenWrtMajorVersion(osRelease, openwrtRelease string) int {
	if v := parseKeyMajorVersion(osRelease, "VERSION"); v > 0 {
		return v
	}
	if v := parseKeyMajorVersion(osRelease, "VERSION_ID"); v > 0 {
		return v
	}
	return parseKeyMajorVersion(openwrtRelease, "DISTRIB_RELEASE")
}

func parseKeyMajorVersion(raw, key string) int {
	prefix := key + "="
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		val, ok := strings.CutPrefix(trimmed, prefix)
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if val == "" {
			continue
		}
		// 兼容 R21.10 / v23.05 等自定义固件版本前缀，仅当后跟数字时剥离前缀
		if len(val) >= 2 && (val[0] == 'R' || val[0] == 'r' || val[0] == 'v' || val[0] == 'V') && val[1] >= '0' && val[1] <= '9' {
			val = val[1:]
		}
		end := 0
		for end < len(val) && val[end] >= '0' && val[end] <= '9' {
			end++
		}
		if end == 0 {
			continue
		}
		major, err := strconv.Atoi(val[:end])
		if err == nil && major > 0 {
			return major
		}
	}
	return 0
}

func resolveOpenWrtBackend(backend OpenWrtFirewallBackend) (OpenWrtFirewallBackend, string) {
	if snippet, ok := openWrtFWBackends[backend]; ok {
		return backend, snippet
	}
	return BackendNFTables, openWrtFWBackends[BackendNFTables]
}

func assembleOpenWrtScript(title, purpose string, backend OpenWrtFirewallBackend, mainSnippet string) string {
	resolvedBackend, fwSnippet := resolveOpenWrtBackend(backend)
	var b strings.Builder
	b.WriteString("#!/bin/sh\n\n")
	b.WriteString("#################################################\n")
	b.WriteString("# 描述: " + title + " (" + string(resolvedBackend) + ")\n")
	b.WriteString("# 用途: " + purpose + "\n")
	b.WriteString("#################################################\n\n")
	b.WriteString(strings.TrimSpace(openWrtCommon))
	b.WriteString("\n\n")
	b.WriteString(strings.TrimSpace(fwSnippet))
	b.WriteString("\n\n")
	b.WriteString(strings.TrimSpace(mainSnippet))
	b.WriteByte('\n')
	return b.String()
}

// GetOpenWrtStartScript 按指定防火墙后端在内存中装配完整的单文件 OpenWrt 启动脚本。
func GetOpenWrtStartScript(backend OpenWrtFirewallBackend) string {
	return assembleOpenWrtScript(
		"OpenWrt sing-box TProxy模式 配置脚本",
		"配置和启动 sing-box TProxy模式 代理服务",
		backend,
		openWrtStartMain,
	)
}

// GetOpenWrtStopScript 按指定防火墙后端在内存中装配完整的单文件 OpenWrt 停止脚本。
func GetOpenWrtStopScript(backend OpenWrtFirewallBackend) string {
	return assembleOpenWrtScript(
		"OpenWrt sing-box TProxy模式 停止脚本",
		"停止 sing-box 服务并清理防火墙规则与策略路由",
		backend,
		openWrtStopMain,
	)
}

// WriteStartScript 将当前系统匹配的启动脚本以可执行权限写入指定路径。
func WriteStartScript(path string) error {
	return writeScriptFile(path, GetStartScript())
}

// WriteStopScript 将当前系统匹配的停止脚本以可执行权限写入指定路径。
func WriteStopScript(path string) error {
	return writeScriptFile(path, GetStopScript())
}

// GetStartScript 返回当前操作系统对应的启动脚本内容。
func GetStartScript() string {
	return GetStartScriptForDistro(runtime.GOOS, DetectLinuxScriptDistro())
}

// GetStartScriptForTarget 按指定操作系统与是否为 Debian 系发行版返回对应启动脚本内容（保持既有向后兼容签名）。
func GetStartScriptForTarget(goos string, debian bool) string {
	distro := LinuxDistroOpenWrt
	if debian {
		distro = LinuxDistroDebian
	}
	return GetStartScriptForDistro(goos, distro)
}

// GetStartScriptForDistro 按指定操作系统与声明式 Linux 发行版返回对应启动脚本内容。
func GetStartScriptForDistro(goos string, distro LinuxScriptDistro) string {
	switch cmp.Or(goos, runtime.GOOS) {
	case "darwin":
		return startScriptDarwin
	case "windows":
		return startScriptWindows
	case "linux":
		if p, ok := linuxScriptRegistry[distro]; ok {
			return p.start()
		}
		return linuxScriptRegistry[LinuxDistroOpenWrt].start()
	default:
		return linuxScriptRegistry[LinuxDistroOpenWrt].start()
	}
}

// GetStopScript 返回当前操作系统对应的停止脚本内容。
func GetStopScript() string {
	return GetStopScriptForDistro(runtime.GOOS, DetectLinuxScriptDistro())
}

// GetStopScriptForDistro 按指定操作系统与声明式 Linux 发行版返回对应停止脚本内容。
func GetStopScriptForDistro(goos string, distro LinuxScriptDistro) string {
	switch cmp.Or(goos, runtime.GOOS) {
	case "darwin":
		return stopScriptDarwin
	case "windows":
		return stopScriptWindows
	case "linux":
		if p, ok := linuxScriptRegistry[distro]; ok {
			return p.stop()
		}
		return linuxScriptRegistry[LinuxDistroOpenWrt].stop()
	default:
		return linuxScriptRegistry[LinuxDistroOpenWrt].stop()
	}
}

// ResolveLinuxScriptDistro 根据 os-release 与发行版标记文件纯函数推导 Linux 脚本家族。
func ResolveLinuxScriptDistro(osRelease string, hasOpenWrtRelease, hasDebianMarker, hasRHELMarker bool) LinuxScriptDistro {
	lower := strings.ToLower(osRelease)
	if hasOpenWrtRelease || strings.Contains(lower, "openwrt") {
		return LinuxDistroOpenWrt
	}
	for _, token := range []string{"rocky", "almalinux", "rhel", "centos", "fedora"} {
		if strings.Contains(lower, token) {
			return LinuxDistroRocky
		}
	}
	if strings.Contains(lower, "debian") || strings.Contains(lower, "ubuntu") {
		return LinuxDistroDebian
	}
	if hasRHELMarker {
		return LinuxDistroRocky
	}
	if hasDebianMarker {
		return LinuxDistroDebian
	}
	return LinuxDistroOpenWrt
}

// DetectLinuxScriptDistro 探测当前宿主的 Linux 脚本家族（OpenWrt / Debian / Rocky）。
func DetectLinuxScriptDistro() LinuxScriptDistro {
	anyExists := func(paths ...string) bool {
		for _, p := range paths {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
		return false
	}
	hasOpenWrt := anyExists("/etc/openwrt_release", "/etc/openwrt_version")
	hasDebian := anyExists("/etc/debian_version", "/etc/apt/sources.list")
	hasRHEL := anyExists("/etc/rocky-release", "/etc/redhat-release", "/etc/almalinux-release")
	osRelease, _ := os.ReadFile("/etc/os-release")
	return ResolveLinuxScriptDistro(string(osRelease), hasOpenWrt, hasDebian, hasRHEL)
}

func writeScriptFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0755)
}
