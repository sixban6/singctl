// 文件职责：实现宿主机维度的深度体检算子（硬件资源与低内存档位、tailscaled 远程运维生命线 OOM 免疫、ujail 沙盒与 sing-box 配置合规）。
package doctor

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"singctl/internal/common/sysinfo"
	"singctl/internal/safecommit"
	"strconv"
	"strings"
)

const (
	mibBytes           uint64 = 1024 * 1024
	diskFailAvailBytes        = 8 * mibBytes
	diskWarnAvailBytes        = 15 * mibBytes
	diskFailUsedPct           = 92
	diskWarnUsedPct           = 85
	memFailAvailBytes         = 48 * mibBytes
	memWarnAvailBytes         = 96 * mibBytes
)

type hardwareResourcesChecker struct{}

func (hardwareResourcesChecker) ID() string { return "hardware_resources" }
func (hardwareResourcesChecker) Run(_ context.Context, env *Env) CheckResult {
	acc := newCheckAcc("hardware_resources", "host", "硬件资源与内存档位")
	primaryPath := "/"
	if env.IsOpenWrt() {
		primaryPath = "/overlay"
	}
	measured := 0
	if ds, err := env.Statfs(primaryPath); err == nil && ds.TotalBytes > 0 {
		measured++
		acc.note(fmt.Sprintf("%s 剩余 %s (已用 %d%%)", primaryPath, formatMiB(ds.AvailBytes), ds.UsedPercent))
		if ds.AvailBytes < diskFailAvailBytes || ds.UsedPercent >= diskFailUsedPct {
			acc.issue(StatusFail, "", fmt.Sprintf("%s 剩余空间极度紧张（<8MB 或 >=92%%），请立即清理冗余文件或规则集缓存", primaryPath))
		} else if ds.AvailBytes < diskWarnAvailBytes || ds.UsedPercent >= diskWarnUsedPct {
			acc.issue(StatusWarn, "", fmt.Sprintf("%s 空间偏紧（<15MB 或 >=85%%），建议预留足够闪存用于安全升级", primaryPath))
		}
	} else if err != nil && !errors.Is(err, errors.ErrUnsupported) {
		acc.note(fmt.Sprintf("%s 探测失败: %v", primaryPath, err))
	}
	if tmpDS, err := env.Statfs("/tmp"); err == nil && tmpDS.TotalBytes > 0 {
		measured++
		acc.note(fmt.Sprintf("/tmp 已用 %d%% (剩余 %s)", tmpDS.UsedPercent, formatMiB(tmpDS.AvailBytes)))
		if tmpDS.UsedPercent >= diskFailUsedPct {
			acc.issue(StatusFail, "", "/tmp 内存盘使用率 >=92%，可能导致 Safe Commit 快照与日志落盘失败")
		} else if tmpDS.UsedPercent >= diskWarnUsedPct {
			acc.issue(StatusWarn, "", "/tmp 内存盘使用率 >=85%，建议检查临时日志与规则集缓存")
		}
	}
	if mi, err := env.ReadMemInfo(); err == nil && mi.TotalBytes > 0 {
		measured++
		tier := "标准内存档位"
		if sysinfo.IsUltraLowMemoryRAM(mi.TotalBytes) {
			tier = "超低内存档位 (<=288MB)"
		} else if sysinfo.IsLowMemoryMemInfo(mi) {
			tier = "低内存档位 (<=512MB)"
		}
		acc.note(fmt.Sprintf("MemAvailable %s / %s | %s (low_memory=%v)",
			formatMiB(mi.AvailableBytes), formatMiB(mi.TotalBytes), tier, env.Config.EffectiveLowMemory(mi.TotalBytes)))
		if mi.AvailableBytes < memFailAvailBytes {
			acc.issue(StatusFail, "", "可用内存低于 48MB，极易触发 OOM Killer，请启用低内存模式并精简规则集")
		} else if mi.AvailableBytes < memWarnAvailBytes {
			acc.issue(StatusWarn, "", "可用内存低于 96MB，建议开启低内存模式并启用 SmartDNS 轻量引擎")
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		acc.note(fmt.Sprintf("内存探测失败: %v", err))
	}
	if measured == 0 {
		return CheckResult{ID: "hardware_resources", Category: "host", Title: "硬件资源与内存档位", Status: StatusSkip,
			Summary: "当前平台不支持 /proc/meminfo 或 Statfs 硬件资源探测", Detail: strings.Join(acc.details, " | ")}
	}
	return acc.finish("存储空间与可用内存均处于健康区间", "存储或内存余量偏紧，建议开启低内存优化", "存储或内存资源告急，存在 OOM 或写入失败风险")
}

type remoteLifelineChecker struct{}

func (remoteLifelineChecker) ID() string { return "remote_lifeline" }
func (remoteLifelineChecker) Run(_ context.Context, env *Env) CheckResult {
	res := CheckResult{ID: "remote_lifeline", Category: "host", Title: "远程运维生命线 (Tailscale OOM 免疫)"}
	st := safecommit.InspectTailscaledOOM(env.ProcRoot)
	if !st.Found {
		if env.Config != nil && (strings.TrimSpace(env.Config.Tailscale.AuthKey) != "" ||
			strings.TrimSpace(env.Config.Tailscale.Subnets) != "" || env.Config.Tailscale.P2PAssist.Enabled) {
			res.Status, res.Summary, res.Detail = StatusWarn, "已配置 Tailscale，但未检测到运行中的 tailscaled 进程", st.Message
			res.Advice = "请检查 tailscale 服务状态以保障远程失联兜底通道在线"
			return res
		}
		res.Status, res.Summary, res.Detail = StatusSkip, "未检测到运行中的 tailscaled 进程", st.Message
		return res
	}
	if st.Protected {
		res.Status, res.Summary, res.Detail = StatusPass, "tailscaled 已开启 OOM 免疫保护", st.Message
		return res
	}
	res.Status, res.Summary = StatusWarn, "tailscaled 未开启 OOM 免疫保护"
	res.Detail, res.Advice = "低内存设备出现内存波动时，系统可能终止 tailscaled 导致远程失联", "建议一键开启 tailscaled OOM 免疫保护"
	res.FixAction, res.FixLabel = "protect-tailscale-oom", "一键加 OOM 免疫"
	return res
}

type sandboxAndConfigChecker struct{}

func (sandboxAndConfigChecker) ID() string { return "sandbox_and_config" }
func (sandboxAndConfigChecker) Run(ctx context.Context, env *Env) CheckResult {
	fail := func(summary, detail, advice string) CheckResult {
		return CheckResult{ID: "sandbox_and_config", Category: "host", Title: "沙盒隔离与 sing-box 配置合规", Status: StatusFail, Summary: summary, Detail: detail, Advice: advice}
	}
	acc := newCheckAcc("sandbox_and_config", "host", "沙盒隔离与 sing-box 配置合规")
	sbRunning, ujailActive := inspectSingBoxProcess(ctx, env)
	legacyUjail := env.IsOpenWrt() && sysinfo.IsLegacyOpenWrtUjailMajor(env.OpenWrtMajorVersion())
	switch {
	case sbRunning && ujailActive && legacyUjail:
		acc.issue(StatusWarn, "进程模式: ujail 沙盒（OpenWrt <= 21 存在 FS#3943 24.855 天溢出缺陷）", "旧版 libubox/ujail 在运行满 24.855 天后会导致进程挂死，建议升级固件至 OpenWrt 22.03+ 或卸载 procd-ujail")
	case sbRunning && ujailActive:
		acc.note("进程模式: ujail 最小权限沙盒")
	case sbRunning && legacyUjail:
		acc.note("进程模式: 普通模式（OpenWrt <= 21 因 FS#3943 缺陷自动豁免 ujail 沙盒）")
	case sbRunning && env.IsOpenWrt():
		acc.issue(StatusWarn, "进程模式: 普通模式（未进入 ujail 沙盒）", "建议在 OpenWrt 22.03+ 固件预置 procd-ujail 后重启 sing-box 启用沙盒隔离")
	case sbRunning:
		acc.note("进程模式: 常规运行")
	default:
		acc.note("进程状态: sing-box 当前未运行")
	}
	rawCfg, err := env.ReadFile(env.SingBoxConfigPath)
	if err != nil {
		return fail("无法读取 sing-box 配置文件", fmt.Sprintf("%s: %v", env.SingBoxConfigPath, err), "请执行 'singctl sb generate' 重新生成 sing-box 配置")
	}
	var parsed struct {
		DNS *struct {
			DisableCache *bool `json:"disable_cache"`
			Optimistic   *bool `json:"optimistic"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		return fail("sing-box 配置文件 JSON 语法损坏", fmt.Sprintf("%s: %v", env.SingBoxConfigPath, err), "请重新生成或通过 Safe Commit 回滚配置")
	}
	needSyncDNSLocal := false
	if parsed.DNS == nil {
		acc.issue(StatusWarn, "dns 段落缺失", "建议同步生成完整的 sing-box DNS 配置")
		needSyncDNSLocal = true
	} else {
		if parsed.DNS.DisableCache == nil || !*parsed.DNS.DisableCache {
			acc.issue(StatusWarn, "dns.disable_cache 未设为 true", "建议强制关闭 sing-box 内置 DNS 缓存（disable_cache: true），避免双层缓存陈旧")
			needSyncDNSLocal = true
		}
		if parsed.DNS.Optimistic == nil || *parsed.DNS.Optimistic {
			acc.issue(StatusWarn, "dns.optimistic 未设为 false", "建议显式关闭乐观解析（optimistic: false），避免返回过期 DNS 记录")
			needSyncDNSLocal = true
		}
		if !needSyncDNSLocal {
			acc.note("DNS 缓存合规: disable_cache=true, optimistic=false")
		}
	}
	if env.lookPathOK("sing-box") {
		if out, checkErr := env.RunCmd(ctx, "sing-box", "check", "-c", env.SingBoxConfigPath); checkErr != nil {
			return fail("sing-box check 配置语法校验失败", strings.TrimSpace(cmp.Or(string(out), checkErr.Error())), "请修复配置错误或回滚至上一份已知有效配置")
		}
		acc.note("sing-box check: 通过")
	}
	if needSyncDNSLocal {
		acc.fix("sync-dns-local", "一键修正 sing-box DNS 配置")
	}
	return acc.finish("sing-box 沙盒状态、DNS 缓存策略与配置语法均合规", "sing-box 沙盒隔离或 DNS 合规项存在警告", "")
}

type procEntry struct {
	pid           int
	comm, cmdline string
}

func scanProcesses(procRoot string) ([]procEntry, bool) {
	if procRoot == "" && runtime.GOOS != "linux" {
		return nil, false
	}
	root := cmp.Or(procRoot, "/proc")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, false
	}
	var out []procEntry
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		pidDir := filepath.Join(root, entry.Name())
		rawComm, _ := os.ReadFile(filepath.Join(pidDir, "comm"))
		rawCmd, _ := os.ReadFile(filepath.Join(pidDir, "cmdline"))
		out = append(out, procEntry{pid: pid, comm: strings.TrimSpace(string(rawComm)), cmdline: strings.TrimSpace(strings.ReplaceAll(string(rawCmd), "\x00", " "))})
	}
	return out, true
}
func isUjailSingBoxProcess(p procEntry) bool {
	if !strings.Contains(p.cmdline, "sing-box") {
		return false
	}
	if p.comm == "ujail" {
		return true
	}
	fields := strings.Fields(p.cmdline)
	return len(fields) > 0 && filepath.Base(fields[0]) == "ujail"
}
func inspectSingBoxProcess(ctx context.Context, env *Env) (running, inUjail bool) {
	if procs, ok := scanProcesses(env.ProcRoot); ok {
		for _, p := range procs {
			if isUjailSingBoxProcess(p) {
				inUjail = true
			} else if p.comm == "sing-box" {
				running = true
			}
		}
		return running, inUjail
	}
	if env.ProcRoot == "" && env.lookPathOK("pgrep") {
		if out, err := env.RunCmd(ctx, "pgrep", "sing-box"); err == nil && strings.TrimSpace(string(out)) != "" {
			running = true
		}
	}
	return running, inUjail
}
