// 文件职责：定义并执行 Linux/OpenWrt 客户端安装前置依赖（kmod-nft-tproxy/socket/inet-diag、ip-full、kmod-tun 及发行版等效组件）检测与优先安装。
package singbox

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"singctl/internal/logger"
	"slices"
	"strings"
	"time"
)

// SkipClientPrereqsEnv 用于避免 install.sh 已预检安装前置依赖后，紧接着调用 `singctl sb install` 重复探测与更新软件源。
const SkipClientPrereqsEnv = "SINGCTL_CLIENT_PREREQS_CHECKED"

// ClientPrereqSpec 描述单个客户端前置依赖项及其本地兜底探测锚点。
type ClientPrereqSpec struct {
	Name         string
	KernelModule string
	BinaryPath   string
	DevicePath   string
	Required     bool
}

// FailedClientPrereq 记录单项安装或内核模块加载失败的详情。
type FailedClientPrereq struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitzero"`
}

// ClientPrereqReport 汇总前置依赖探测、安装与内核模块加载结果。
type ClientPrereqReport struct {
	Skipped          bool                 `json:"skipped,omitzero"`
	SkipReason       string               `json:"skipReason,omitzero"`
	Platform         string               `json:"platform,omitzero"`
	PackageManager   string               `json:"packageManager,omitzero"`
	AlreadyInstalled []string             `json:"alreadyInstalled,omitzero"`
	Installed        []string             `json:"installed,omitzero"`
	Failed           []FailedClientPrereq `json:"failed,omitzero"`
	KernelModulesOK  []string             `json:"kernelModulesOk,omitzero"`
	KernelModulesErr []FailedClientPrereq `json:"kernelModulesErr,omitzero"`
}

// ClientPrereqDeps 为客户端前置依赖检测与安装提供显式可注入依赖（零值自动回退生产默认实现）。
type ClientPrereqDeps struct {
	GOOS      string
	Geteuid   func() int
	Getenv    func(string) string
	IsOpenWrt func() bool
	LookPath  func(string) (string, error)
	StatPath  func(string) bool
	ReadFile  func(string) ([]byte, error)
	RunCmd    func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

var (
	openWrtClientPrereqs = []ClientPrereqSpec{
		{Name: "kmod-nft-tproxy", KernelModule: "nft_tproxy", Required: true},
		{Name: "kmod-nft-socket", KernelModule: "nft_socket"},
		{Name: "kmod-inet-diag", KernelModule: "inet_diag"},
		{Name: "ip-full", BinaryPath: "/usr/libexec/ip-full"},
		{Name: "kmod-tun", KernelModule: "tun", DevicePath: "/dev/net/tun"},
	}
	linuxClientKernelModules = []string{"nft_tproxy", "nft_socket", "inet_diag", "tun"}
)

type clientPMProfile struct {
	bin         string
	openWrtOnly bool
	stdOnly     bool
	checkArgs   func(pkg string) []string
	checkOK     func(out []byte, err error) bool
	updateArgs  []string
	installArgs func(pkg string) []string
	installEnv  []string
	specs       []ClientPrereqSpec
}

var clientPMProfiles = []clientPMProfile{
	{
		bin:         "apk",
		openWrtOnly: true,
		checkArgs:   func(pkg string) []string { return []string{"info", "-e", pkg} },
		checkOK:     func(_ []byte, err error) bool { return err == nil },
		updateArgs:  []string{"update"},
		installArgs: func(pkg string) []string { return []string{"add", "--no-cache", pkg} },
	},
	{
		bin:         "opkg",
		openWrtOnly: true,
		checkArgs:   func(pkg string) []string { return []string{"status", pkg} },
		checkOK:     isOpkgStatusInstalled,
		updateArgs:  []string{"update"},
		installArgs: func(pkg string) []string { return []string{"install", pkg} },
	},
	{
		bin:         "apt-get",
		stdOnly:     true,
		checkArgs:   func(pkg string) []string { return []string{"dpkg-query", "-W", "-f=${Status}", pkg} },
		checkOK:     func(out []byte, err error) bool { return err == nil && strings.Contains(string(out), "install ok installed") },
		updateArgs:  []string{"update", "-qq"},
		installArgs: func(pkg string) []string { return []string{"install", "-y", "--no-install-recommends", pkg} },
		installEnv:  []string{"DEBIAN_FRONTEND=noninteractive"},
		specs:       []ClientPrereqSpec{{Name: "iproute2", Required: true}, {Name: "nftables", Required: true}},
	},
	{
		bin:         "dnf",
		stdOnly:     true,
		checkArgs:   func(pkg string) []string { return []string{"rpm", "-q", pkg} },
		checkOK:     func(_ []byte, err error) bool { return err == nil },
		installArgs: func(pkg string) []string { return []string{"install", "-y", pkg} },
		specs:       []ClientPrereqSpec{{Name: "iproute", Required: true}, {Name: "nftables", Required: true}},
	},
	{
		bin:         "yum",
		stdOnly:     true,
		checkArgs:   func(pkg string) []string { return []string{"rpm", "-q", pkg} },
		checkOK:     func(_ []byte, err error) bool { return err == nil },
		installArgs: func(pkg string) []string { return []string{"install", "-y", pkg} },
		specs:       []ClientPrereqSpec{{Name: "iproute", Required: true}, {Name: "nftables", Required: true}},
	},
	{
		bin:         "apk",
		stdOnly:     true,
		checkArgs:   func(pkg string) []string { return []string{"info", "-e", pkg} },
		checkOK:     func(_ []byte, err error) bool { return err == nil },
		updateArgs:  []string{"update"},
		installArgs: func(pkg string) []string { return []string{"add", "--no-cache", pkg} },
		specs:       []ClientPrereqSpec{{Name: "iproute2", Required: true}, {Name: "nftables", Required: true}},
	},
}

// OpenWrtClientPrereqSpecs 返回 OpenWrt 客户端前置依赖的有序副本（按优先级排列）。
func OpenWrtClientPrereqSpecs() []ClientPrereqSpec {
	return slices.Clone(openWrtClientPrereqs)
}

func isOpkgStatusInstalled(out []byte, err error) bool {
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		trim := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trim, "Status:"); ok {
			if slices.Contains(strings.Fields(rest), "installed") {
				return true
			}
		}
	}
	return false
}

func (d ClientPrereqDeps) resolvedGOOS() string {
	return cmp.Or(strings.TrimSpace(d.GOOS), runtime.GOOS)
}

func (d ClientPrereqDeps) getenv(k string) string {
	if d.Getenv != nil {
		return d.Getenv(k)
	}
	return os.Getenv(k)
}

func (d ClientPrereqDeps) geteuid() int {
	if d.Geteuid != nil {
		return d.Geteuid()
	}
	return os.Geteuid()
}

func (d ClientPrereqDeps) isOpenWrt() bool {
	if d.IsOpenWrt != nil {
		return d.IsOpenWrt()
	}
	return isOpenWrtHost()
}

func (d ClientPrereqDeps) hasCmd(bin string) bool {
	lp := d.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	_, err := lp(bin)
	return err == nil
}

func (d ClientPrereqDeps) statPath(p string) bool {
	if d.StatPath != nil {
		return d.StatPath(p)
	}
	_, err := os.Stat(p)
	return err == nil
}

func (d ClientPrereqDeps) readFile(p string) ([]byte, error) {
	if d.ReadFile != nil {
		return d.ReadFile(p)
	}
	return os.ReadFile(p)
}

func (d ClientPrereqDeps) run(ctx context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) ([]byte, error) {
	if d.RunCmd != nil {
		return d.RunCmd(ctx, extraEnv, name, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

func (d ClientPrereqDeps) isKernelModulePresent(mod string) bool {
	if mod == "" {
		return false
	}
	if d.statPath("/sys/module/" + mod) {
		return true
	}
	raw, err := d.readFile("/proc/modules")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == mod {
			return true
		}
	}
	return false
}

func (d ClientPrereqDeps) isSpecSatisfiedLocally(spec ClientPrereqSpec, isOW bool) bool {
	if spec.DevicePath != "" {
		if d.statPath(spec.DevicePath) || (spec.DevicePath == "/dev/net/tun" && d.statPath("/sys/class/misc/tun")) {
			return true
		}
	}
	if spec.BinaryPath != "" && d.statPath(spec.BinaryPath) {
		return true
	}
	if spec.KernelModule != "" && d.isKernelModulePresent(spec.KernelModule) {
		return true
	}
	if !isOW {
		switch spec.Name {
		case "iproute2", "iproute":
			return d.hasCmd("ip")
		case "nftables":
			return d.hasCmd("nft")
		}
	}
	return false
}

func selectClientPMProfile(deps ClientPrereqDeps, isOW bool) *clientPMProfile {
	for i := range clientPMProfiles {
		p := &clientPMProfiles[i]
		if isOW && !p.openWrtOnly {
			continue
		}
		if !isOW && !p.stdOnly {
			continue
		}
		if deps.hasCmd(p.bin) {
			return p
		}
	}
	return nil
}

func formatManualInstallCmd(pm *clientPMProfile, isOW bool, names []string) string {
	joined := strings.Join(names, " ")
	if pm == nil {
		if isOW {
			return "opkg install " + joined + "（或 apk add --no-cache " + joined + "）"
		}
		return "请通过系统包管理器安装: " + joined
	}
	switch pm.bin {
	case "opkg":
		return "opkg install " + joined
	case "apk":
		return "apk add --no-cache " + joined
	case "apt-get":
		return "apt-get install -y --no-install-recommends " + joined
	case "dnf", "yum":
		return pm.bin + " install -y " + joined
	default:
		return pm.bin + " install " + joined
	}
}

func buildPrereqFailureError(pm *clientPMProfile, isOW bool, failed []FailedClientPrereq) error {
	names := make([]string, len(failed))
	hasKmod := false
	for i, f := range failed {
		names[i] = f.Name
		if strings.HasPrefix(f.Name, "kmod-") {
			hasKmod = true
		}
	}
	msg := fmt.Sprintf("部分客户端前置依赖安装失败 (%s)。请手动执行: %s", strings.Join(names, ", "), formatManualInstallCmd(pm, isOW, names))
	if hasKmod {
		msg += "；若为定制 OpenWrt 固件，请确认源内内核模块 vermagic 与当前固件内核版本一致"
	}
	return fmt.Errorf("%s", msg)
}

func isPkgInstalledByPM(ctx context.Context, deps ClientPrereqDeps, pm *clientPMProfile, pkg string) bool {
	if pm == nil {
		return false
	}
	args := pm.checkArgs(pkg)
	cmdName, cmdArgs := pm.bin, args
	if pm.bin == "apt-get" || pm.bin == "dnf" || pm.bin == "yum" {
		cmdName, cmdArgs = args[0], args[1:]
	}
	out, err := deps.run(ctx, 5*time.Second, nil, cmdName, cmdArgs...)
	return pm.checkOK(out, err)
}

func ensureStdLinuxKernelModules(ctx context.Context, deps ClientPrereqDeps, report *ClientPrereqReport) {
	hasModprobe := deps.hasCmd("modprobe")
	for _, mod := range linuxClientKernelModules {
		if deps.isKernelModulePresent(mod) {
			report.KernelModulesOK = append(report.KernelModulesOK, mod)
			continue
		}
		if !hasModprobe {
			report.KernelModulesErr = append(report.KernelModulesErr, FailedClientPrereq{Name: mod, Detail: "modprobe 不可用"})
			continue
		}
		if out, err := deps.run(ctx, 5*time.Second, nil, "modprobe", mod); err == nil {
			report.KernelModulesOK = append(report.KernelModulesOK, mod)
		} else {
			report.KernelModulesErr = append(report.KernelModulesErr, FailedClientPrereq{Name: mod, Detail: strings.TrimSpace(string(out))})
		}
	}
}

// EnsureClientLinuxPrereqs 在 Linux/OpenWrt 客户端安装时优先检测并补齐前置依赖。
func EnsureClientLinuxPrereqs(ctx context.Context, deps ClientPrereqDeps) (ClientPrereqReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var report ClientPrereqReport
	if deps.resolvedGOOS() != "linux" {
		report.Skipped, report.SkipReason = true, "non-linux"
		return report, nil
	}
	switch strings.ToLower(strings.TrimSpace(deps.getenv(SkipClientPrereqsEnv))) {
	case "1", "true", "yes":
		report.Skipped, report.SkipReason = true, "already-checked"
		return report, nil
	}

	isOW := deps.isOpenWrt()
	report.Platform = "linux"
	if isOW {
		report.Platform = "openwrt"
	}
	pm := selectClientPMProfile(deps, isOW)
	if pm != nil {
		report.PackageManager = pm.bin
	}
	specs := OpenWrtClientPrereqSpecs()
	if !isOW {
		if pm != nil {
			specs = slices.Clone(pm.specs)
		} else {
			specs = []ClientPrereqSpec{{Name: "iproute2", Required: true}, {Name: "nftables", Required: true}}
		}
	}

	var missing []ClientPrereqSpec
	for _, spec := range specs {
		if isPkgInstalledByPM(ctx, deps, pm, spec.Name) || deps.isSpecSatisfiedLocally(spec, isOW) {
			report.AlreadyInstalled = append(report.AlreadyInstalled, spec.Name)
			continue
		}
		missing = append(missing, spec)
	}

	if len(missing) > 0 {
		if deps.geteuid() != 0 {
			names := make([]string, len(missing))
			for i, m := range missing {
				names[i] = m.Name
			}
			return report, fmt.Errorf("检测到缺少客户端前置依赖 (%s)，需要 root 权限执行安装: %s", strings.Join(names, ", "), formatManualInstallCmd(pm, isOW, names))
		}
		if pm == nil {
			names := make([]string, len(missing))
			for i, m := range missing {
				names[i] = m.Name
			}
			return report, fmt.Errorf("未检测到可用包管理器，缺少客户端前置依赖: %s", strings.Join(names, ", "))
		}
		logger.Info("检测到缺少 %d 个客户端前置依赖，正在优先安装 (%s)...", len(missing), pm.bin)
		if len(pm.updateArgs) > 0 {
			if out, err := deps.run(ctx, 60*time.Second, pm.installEnv, pm.bin, pm.updateArgs...); err != nil {
				logger.Warn("刷新软件源索引失败 (%v: %s)，仍将继续尝试安装前置依赖", err, strings.TrimSpace(string(out)))
			}
		}
		for _, spec := range missing {
			out, err := deps.run(ctx, 90*time.Second, pm.installEnv, pm.bin, pm.installArgs(spec.Name)...)
			if err != nil {
				detail := strings.TrimSpace(string(out))
				if detail == "" {
					detail = err.Error()
				}
				report.Failed = append(report.Failed, FailedClientPrereq{Name: spec.Name, Detail: detail})
				logger.Warn("安装前置依赖 %s 失败: %s", spec.Name, detail)
				continue
			}
			report.Installed = append(report.Installed, spec.Name)
			logger.Success("已安装前置依赖: %s", spec.Name)
			if isOW && spec.KernelModule == "tun" && deps.hasCmd("modprobe") {
				_, _ = deps.run(ctx, 5*time.Second, nil, "modprobe", "tun")
			}
		}
	}

	if !isOW {
		ensureStdLinuxKernelModules(ctx, deps, &report)
	}
	if len(report.Failed) > 0 {
		return report, buildPrereqFailureError(pm, isOW, report.Failed)
	}
	return report, nil
}
