// 文件职责：实现 QUIC/UDP Socket 缓冲区与 BBR/FQ 的安全校验、冲突清理、持久化落盘、内核应用与写后回读校验。
package socktune

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type resolvedTarget struct {
	rmemMax, wmemMax, rmemDefault, wmemDefault int
	wantBBR                                    bool
}

func runCmd(ctx context.Context, env Env, name string, args ...string) ([]byte, error) {
	if env.RunCmd != nil {
		return env.RunCmd(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func Apply(ctx context.Context, profile Profile, req ApplyRequest, env Env) (*ApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if profile = normalizeProfile(profile); profile != ProfileClient && profile != ProfileServer {
		return nil, fmt.Errorf("%w: 不支持的角色 %q", ErrInvalidRequest, profile)
	}
	cur := Inspect(profile, env)
	if !cur.Supported {
		return nil, ErrUnsupported
	}
	target, err := resolveApplyTarget(profile, req, cur)
	if err != nil {
		return nil, err
	}

	var warnings []string
	targetQdisc, bbrOK := cur.RecommendedQdisc, false
	if target.wantBBR {
		if bbrOK = ensureBBRModule(ctx, env); !bbrOK {
			warnings = append(warnings, "当前内核未提供 tcp_bbr 模块，已跳过 BBR 仅应用 UDP 缓冲区优化")
		}
	}
	if targetQdisc == "fq" {
		if _, err := runCmd(ctx, env, "modprobe", "sch_fq"); err != nil && cur.DefaultQdisc == "fq_codel" && profile == ProfileClient {
			targetQdisc = "fq_codel"
			warnings = append(warnings, "当前内核缺少 sch_fq 模块，已保留内置 fq_codel 队列调度")
		}
	}

	sysctlContent, sysctlPairs := renderSysctlFile(profile, target, targetQdisc, bbrOK)
	targetKeys := make([]string, len(sysctlPairs))
	for i, kv := range sysctlPairs {
		targetKeys[i] = kv.key
	}
	for _, p := range env.conflictSysctlFiles() {
		if p != "" && p != env.quicSysctlFile() {
			if err := stripConflictSysctlKeys(env, p, targetKeys); err != nil {
				warnings = append(warnings, fmt.Sprintf("清理旧配置 %s 冲突键警告: %v", p, err))
			}
		}
	}
	if err := env.writeFile(env.quicSysctlFile(), []byte(sysctlContent), 0644); err != nil {
		return nil, fmt.Errorf("写入 %s 失败: %w", env.quicSysctlFile(), err)
	}
	if err := applySysctlToKernel(ctx, env, env.quicSysctlFile(), sysctlPairs); err != nil {
		return nil, err
	}
	if err := verifyKernelReadback(env, target); err != nil {
		return nil, err
	}
	persistOpenWrtModules(env, bbrOK, targetQdisc == "fq")

	after := Inspect(profile, env)
	actions := []string{
		fmt.Sprintf("rmem_max/wmem_max: %s -> %s", formatBufferSize(cur.RmemMax), formatBufferSize(after.RmemMax)),
		fmt.Sprintf("rmem_default/wmem_default: %s -> %s", formatBufferSize(cur.RmemDefault), formatBufferSize(after.RmemDefault)),
	}
	if targetQdisc != "" {
		actions = append(actions, fmt.Sprintf("default_qdisc: %s -> %s", cur.DefaultQdisc, after.DefaultQdisc))
	}
	if bbrOK {
		actions = append(actions, fmt.Sprintf("tcp_congestion_control: %s -> %s", cur.TCPCongestion, after.TCPCongestion))
	}
	defaultChanged := cur.RmemDefault != after.RmemDefault || cur.WmemDefault != after.WmemDefault
	return &ApplyResult{
		OK: true, Actions: actions, Warnings: warnings, DefaultBufferChanged: defaultChanged,
		RestartRecommended: defaultChanged || cur.RmemMax != after.RmemMax || cur.WmemMax != after.WmemMax, Status: after,
	}, nil
}

func resolveApplyTarget(profile Profile, req ApplyRequest, cur Status) (resolvedTarget, error) {
	presetBytes := 0
	switch preset := strings.ToLower(strings.TrimSpace(req.DefaultPreset)); preset {
	case "", "auto":
	case "2m", "4m", "8m":
		if profile != ProfileServer {
			return resolvedTarget{}, fmt.Errorf("%w: 客户端模式不支持 defaultPreset=%q", ErrInvalidRequest, req.DefaultPreset)
		}
		presetBytes = map[string]int{"2m": 2 * mb, "4m": 4 * mb, "8m": 8 * mb}[preset]
	default:
		return resolvedTarget{}, fmt.Errorf("%w: 不支持的 defaultPreset %q（仅允许 auto / 2m / 4m / 8m）", ErrInvalidRequest, req.DefaultPreset)
	}
	t := resolvedTarget{
		rmemMax: cmp.Or(req.RmemMax, cur.RecommendedRmemMax), wmemMax: cmp.Or(req.WmemMax, cur.RecommendedWmemMax),
		rmemDefault: cmp.Or(req.RmemDefault, presetBytes, cur.RecommendedRmemDefault),
		wmemDefault: cmp.Or(req.WmemDefault, presetBytes, cur.RecommendedWmemDefault),
		wantBBR:     req.EnableBBR == nil || *req.EnableBBR,
	}
	maxDef := maxClientDefaultBytes
	if profile == ProfileServer {
		maxDef = maxServerDefaultBytes
	}
	for _, c := range []struct {
		name      string
		val, high int
	}{
		{"rmemMax", t.rmemMax, maxAllowedBufferBytes}, {"wmemMax", t.wmemMax, maxAllowedBufferBytes},
		{"rmemDefault", t.rmemDefault, maxDef}, {"wmemDefault", t.wmemDefault, maxDef},
	} {
		if c.val < minBufferBytes || c.val > c.high {
			return resolvedTarget{}, fmt.Errorf("%w: %s 必须在 %d~%d 之间", ErrInvalidRequest, c.name, minBufferBytes, c.high)
		}
	}
	return t, nil
}

func ensureBBRModule(ctx context.Context, env Env) bool {
	if containsWord(env.readProcString(procTCPAvailCC), "bbr") || env.readProcString(procTCPCC) == "bbr" {
		return true
	}
	if _, err := runCmd(ctx, env, "modprobe", "tcp_bbr"); err != nil {
		return containsWord(env.readProcString(procTCPAvailCC), "bbr")
	}
	avail := env.readProcString(procTCPAvailCC)
	return avail == "" || containsWord(avail, "bbr")
}

type sysctlKV struct{ key, val, procPath string }

func renderSysctlFile(profile Profile, t resolvedTarget, qdisc string, bbrOK bool) (string, []sysctlKV) {
	pairs := []sysctlKV{
		{"net.core.rmem_max", strconv.Itoa(t.rmemMax), procRmemMax},
		{"net.core.wmem_max", strconv.Itoa(t.wmemMax), procWmemMax},
		{"net.core.rmem_default", strconv.Itoa(t.rmemDefault), procRmemDefault},
		{"net.core.wmem_default", strconv.Itoa(t.wmemDefault), procWmemDefault},
	}
	if qdisc != "" {
		pairs = append(pairs, sysctlKV{"net.core.default_qdisc", qdisc, procDefaultQdisc})
	}
	if bbrOK {
		pairs = append(pairs, sysctlKV{"net.ipv4.tcp_congestion_control", "bbr", procTCPCC})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by singctl socktune (profile=%s) - do not edit manually\n", profile)
	for _, kv := range pairs {
		fmt.Fprintf(&b, "%s=%s\n", kv.key, kv.val)
	}
	return b.String(), pairs
}

func stripConflictSysctlKeys(env Env, path string, keys []string) error {
	raw, err := env.readFile(path)
	if err != nil {
		return nil
	}
	keySet := make(map[string]bool, len(keys))
	for _, k := range keys {
		keySet[k] = true
	}
	var kept []string
	changed := false
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if k, _, ok := strings.Cut(trimmed, "="); ok && keySet[strings.TrimSpace(k)] {
				changed = true
				continue
			}
		}
		kept = append(kept, line)
	}
	if !changed {
		return nil
	}
	if _, err := env.readFile(path + ".bak"); err != nil {
		_ = env.writeFile(path+".bak", raw, 0644)
	}
	return env.writeFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0644)
}

func applySysctlToKernel(ctx context.Context, env Env, sysctlPath string, pairs []sysctlKV) error {
	out, err := runCmd(ctx, env, "sysctl", "-p", sysctlPath)
	if err == nil {
		return nil
	}
	if isReadOnlyKernelErr(err, out) {
		return fmt.Errorf("%w: %s", ErrReadOnlyKernel, strings.TrimSpace(string(out)))
	}
	for _, kv := range pairs {
		var wErr error
		if env.WriteProc != nil {
			wErr = env.WriteProc(kv.procPath, []byte(kv.val+"\n"))
		} else {
			wErr = os.WriteFile(kv.procPath, []byte(kv.val+"\n"), 0644)
		}
		if wErr != nil {
			if isReadOnlyKernelErr(wErr, nil) {
				return fmt.Errorf("%w: %v", ErrReadOnlyKernel, wErr)
			}
			return fmt.Errorf("应用 %s=%s 失败: %w", kv.key, kv.val, wErr)
		}
	}
	return nil
}

func isReadOnlyKernelErr(err error, output []byte) bool {
	if errors.Is(err, syscall.EROFS) || errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error() + " " + string(output))
	return strings.Contains(msg, "read-only file system") || strings.Contains(msg, "erofs") || strings.Contains(msg, "operation not permitted")
}

func verifyKernelReadback(env Env, target resolvedTarget) error {
	for _, c := range []struct {
		name, path string
		want       int
	}{
		{"rmem_max", procRmemMax, target.rmemMax}, {"wmem_max", procWmemMax, target.wmemMax},
		{"rmem_default", procRmemDefault, target.rmemDefault}, {"wmem_default", procWmemDefault, target.wmemDefault},
	} {
		actual, ok := env.readProcInt(c.path)
		if !ok {
			return fmt.Errorf("回读校验 %s 失败：无法读取内核值", c.name)
		}
		if actual != c.want {
			return fmt.Errorf("回读校验失败：内核未接受 %s=%d（当前回读仍为 %d）", c.name, c.want, actual)
		}
	}
	return nil
}

func persistOpenWrtModules(env Env, withBBR, withFQ bool) {
	if !withBBR && !withFQ {
		return
	}
	modDir := env.modulesDir()
	statFn := os.Stat
	if env.Stat != nil {
		statFn = env.Stat
	}
	if fi, err := statFn(modDir); err != nil || !fi.IsDir() {
		return
	}
	var lines []string
	if withBBR {
		lines = append(lines, "tcp_bbr")
	}
	if withFQ {
		lines = append(lines, "sch_fq")
	}
	_ = env.writeFile(filepath.Join(modDir, "99-singctl-bbr-fq"), []byte(strings.Join(lines, "\n")+"\n"), 0644)
}
