// 文件职责：实现 OCP 声明式深度体检调度器（Runner），支持并发执行、5 秒单项超时、顺序输出、评分汇总与一键修复派发。
package doctor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"singctl/internal/gateway"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"slices"
	"strings"
	"sync"
	"time"
)

const DefaultCheckTimeout, failPenalty, warnPenalty = 5 * time.Second, 20, 8

type Runner struct {
	mu           sync.RWMutex
	checkers     []Checker
	checkTimeout time.Duration
}

func NewRunner(checkers ...Checker) *Runner {
	r := &Runner{checkTimeout: DefaultCheckTimeout}
	r.Register(checkers...)
	return r
}
func DefaultCheckers() []Checker {
	return []Checker{hardwareResourcesChecker{}, remoteLifelineChecker{}, firewallBackendChecker{}, policyRoutingChecker{}, hwOffloadConflictChecker{}, sandboxAndConfigChecker{}, dnsAntiHijackChecker{}, dualStackConnectivityChecker{}, clockSkewChecker{}}
}
func NewDefaultRunner() *Runner { return NewRunner(DefaultCheckers()...) }
func (r *Runner) Register(checkers ...Checker) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range checkers {
		if c != nil {
			r.checkers = append(r.checkers, c)
		}
	}
}
func (r *Runner) Checkers() []Checker {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.checkers)
}
func (r *Runner) SetCheckTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checkTimeout = d
}
func (r *Runner) Run(ctx context.Context, env *Env) Report {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.RLock()
	snapshot, timeout := slices.Clone(r.checkers), cmp.Or(r.checkTimeout, DefaultCheckTimeout)
	r.mu.RUnlock()
	resolved := env.withDefaults()
	wallStart := time.Now()
	results := make([]CheckResult, len(snapshot))
	var wg sync.WaitGroup
	for i, chk := range snapshot {
		wg.Go(func() { results[i] = runSingleChecker(ctx, chk, resolved, timeout) })
	}
	wg.Wait()
	rep := Report{Score: 100, Overall: StatusPass, DurationMs: time.Since(wallStart).Milliseconds(), CheckedAt: resolved.NowFunc().Format("2006-01-02 15:04:05"), Checks: results}
	for _, res := range results {
		switch res.Status {
		case StatusPass:
			rep.Passed++
		case StatusWarn:
			rep.Warnings++
		case StatusFail:
			rep.Failed++
		case StatusSkip:
			rep.Skipped++
		}
	}
	rep.Score = max(0, min(100, 100-(rep.Failed*failPenalty)-(rep.Warnings*warnPenalty)))
	switch {
	case rep.Failed > 0:
		rep.Overall = StatusFail
	case rep.Warnings > 0:
		rep.Overall = StatusWarn
	case rep.Passed > 0 || len(results) == 0:
		rep.Overall = StatusPass
	default:
		rep.Overall = StatusSkip
	}
	return rep
}
func (r *Runner) Fix(ctx context.Context, env *Env, action string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	act := strings.TrimSpace(action)
	if act == "" {
		return "", errors.New("quick-fix action must not be empty")
	}
	resolved := env.withDefaults()
	if fn, ok := resolved.QuickFixHandlers[act]; ok && fn != nil {
		return fn(ctx)
	}
	switch act {
	case "protect-tailscale-oom":
		st, err := safecommit.ProtectTailscaledOOM(resolved.ProcRoot)
		if err != nil {
			return "", err
		}
		return cmp.Or(st.Message, "已为 tailscaled 开启 OOM 免疫保护"), nil
	case "disable-flow-offload":
		return disableFlowOffloadFix(ctx, resolved)
	default:
		return "", fmt.Errorf("unsupported quick-fix action: %q", act)
	}
}
func runCmdFail(ctx context.Context, env *Env, name string, args ...string) error {
	if out, err := env.RunCmd(ctx, name, args...); err != nil {
		if detail := strings.TrimSpace(string(out)); detail != "" {
			return fmt.Errorf("%s %s 失败: %w (%s)", name, strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("%s %s 失败: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
func disableFlowOffloadFix(ctx context.Context, env *Env) (string, error) {
	if !env.lookPathOK("uci") {
		return "", errors.New("未找到 uci 命令，仅支持 OpenWrt / ImmortalWrt 宿主机关闭 UCI 流量卸载")
	}
	commitUCI := func(pkg string, sets ...string) error {
		for _, kv := range sets {
			if err := runCmdFail(ctx, env, "uci", "set", kv); err != nil {
				return err
			}
		}
		return runCmdFail(ctx, env, "uci", "commit", pkg)
	}
	if err := commitUCI("firewall", "firewall.@defaults[0].flow_offloading=0", "firewall.@defaults[0].flow_offloading_hw=0"); err != nil {
		return "", err
	}
	pPath := func(rel, def string) string {
		if env.ProcRoot != "" {
			return filepath.Join(env.ProcRoot, rel)
		}
		return def
	}
	turboPath, hookPath, modulesPath, sfeTogglePath := pPath("etc/config/turboacc", "/etc/config/turboacc"), pPath("sys/kernel/debug/hnat/hook_toggle", "/sys/kernel/debug/hnat/hook_toggle"), pPath("modules", "/proc/modules"), pPath("sys/fast_classifier/skip_to_bridge_ingress", "/sys/fast_classifier/skip_to_bridge_ingress")
	if _, err := env.ReadFile(turboPath); err == nil {
		if err := commitUCI("turboacc", "turboacc.config.fastpath=none", "turboacc.config.fastpath_mh_eth_hnat=0"); err != nil {
			return "", err
		}
	}
	writeFn := env.WriteFile
	if writeFn == nil {
		writeFn = func(p string, d []byte) error { return os.WriteFile(p, d, 0644) }
	}
	if _, err := env.ReadFile(hookPath); err == nil {
		_ = writeFn(hookPath, []byte("0\n"))
	}
	if rawMods, err := env.ReadFile(modulesPath); err == nil {
		if sfeMods := gateway.DetectLoadedSFEModules(rawMods); len(sfeMods) > 0 {
			if _, fcErr := env.ReadFile(sfeTogglePath); fcErr == nil {
				_ = writeFn(sfeTogglePath, []byte("0\n"))
			}
			if env.lookPathOK("rmmod") {
				for _, mod := range sfeMods {
					_, _ = env.RunCmd(ctx, "rmmod", mod)
				}
			}
		}
	}
	if env.lookPathOK("fw4") {
		if err := runCmdFail(ctx, env, "fw4", "reload"); err != nil {
			return "", err
		}
		return "已关闭 OpenWrt UCI 软/硬件流量卸载并通过 fw4 reload 平滑生效（sing-box 透明代理表零中断）", nil
	}
	mgr := env.ServiceManager
	if mgr == nil {
		mgr = servicemgr.Detect(nil)
	}
	if err := mgr.Reload(ctx, "firewall"); err != nil {
		return "", fmt.Errorf("重载 firewall 服务失败: %w", err)
	}
	return "已关闭 OpenWrt UCI 软/硬件流量卸载并重载 firewall 服务生效", nil
}
func runSingleChecker(parentCtx context.Context, chk Checker, env *Env, timeout time.Duration) CheckResult {
	cCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	start := time.Now()
	resCh := make(chan CheckResult, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				resCh <- CheckResult{ID: chk.ID(), Title: chk.ID(), Status: StatusFail, Summary: "体检算子发生内部异常", Detail: fmt.Sprintf("panic: %v", rec)}
			}
		}()
		resCh <- chk.Run(cCtx, env)
	}()
	var res CheckResult
	select {
	case res = <-resCh:
	case <-cCtx.Done():
		status, summary := StatusWarn, fmt.Sprintf("检查超时（超过 %s）", timeout)
		if errors.Is(parentCtx.Err(), context.Canceled) {
			status, summary = StatusSkip, "检查已取消"
		}
		res = CheckResult{ID: chk.ID(), Title: chk.ID(), Status: status, Summary: summary, Detail: cCtx.Err().Error()}
	}
	res.ID = cmp.Or(res.ID, chk.ID())
	res.Status = cmp.Or(res.Status, StatusSkip)
	if res.DurationMs <= 0 {
		res.DurationMs = time.Since(start).Milliseconds()
	}
	return res
}
