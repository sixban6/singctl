package ssh

import (
	"cmp"
	"fmt"
	"regexp"
	"singctl/internal/common/table"
	"singctl/internal/logger"
	"slices"
	"strconv"
	"sync"
	"time"
)

type RunnerDeps struct {
	CreateExecutor func(h *Host, port int, usePrivateKey bool) (Executor, error)
	ProbeKey       func(h *Host, port int, timeout time.Duration) (bool, error)
}

type Runner struct {
	deps RunnerDeps
}

func NewRunner() *Runner {
	return &Runner{}
}

func NewRunnerWithDeps(deps RunnerDeps) *Runner {
	return &Runner{deps: deps}
}

func (r *Runner) createExecutor(h *Host, port int, usePrivateKey bool) (Executor, error) {
	if r != nil && r.deps.CreateExecutor != nil {
		return r.deps.CreateExecutor(h, port, usePrivateKey)
	}
	return CreateExecutor(h, port, usePrivateKey)
}

func (r *Runner) probeHostKey(h *Host, port int) (bool, error) {
	if r != nil && r.deps.ProbeKey != nil {
		return r.deps.ProbeKey(h, port, h.Timeout)
	}
	return probeHostKey(h, port)
}

var proxyCmdPortRe = regexp.MustCompile(`(?:stdio://)?(?:127\.0\.0\.1|localhost):(\d{1,5})`)

// ExtractProxyCommandPort 从 ProxyCommand（如 wstunnel stdio://127.0.0.1:2222）提取目标转发端口。
func ExtractProxyCommandPort(proxyCmd string) int {
	if m := proxyCmdPortRe.FindStringSubmatch(proxyCmd); len(m) == 2 {
		if p, err := strconv.Atoi(m[1]); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

// ResolveEffectiveHardenTargetPort 在别名模式下优先使用远端 sshd -T 实际端口，防止 ssh -G 默认回落 22。
func ResolveEffectiveHardenTargetPort(h *Host, overridePort int, remoteInfo *RemoteSshdInfo) (targetPort int, currentPorts []int, err error) {
	if remoteInfo != nil && len(remoteInfo.Ports) > 0 {
		currentPorts = slices.Clone(remoteInfo.Ports)
	}
	if overridePort > 0 {
		if err := validateTCPPort(overridePort); err != nil {
			return 0, currentPorts, err
		}
		return overridePort, currentPorts, nil
	}
	if h != nil && h.IsAliasMode && !h.HasExplicitTargetPort {
		if len(currentPorts) > 0 {
			for _, p := range currentPorts {
				if p != 22 {
					return p, currentPorts, nil
				}
			}
			return currentPorts[0], currentPorts, nil
		}
		if p := ExtractProxyCommandPort(h.ProxyCommand); p > 0 {
			return p, currentPorts, nil
		}
	}
	if h == nil {
		return 0, currentPorts, fmt.Errorf("nil host")
	}
	return h.TargetPort, currentPorts, nil
}
func runWorkerPool[R any](hosts []*Host, concurrency int, fn func(*Host) R) []R {
	if concurrency <= 0 {
		concurrency = 5
	}
	results := make([]R, len(hosts))
	jobs := make(chan int, len(hosts))
	var wg sync.WaitGroup
	for range concurrency {
		wg.Go(func() {
			for idx := range jobs {
				results[idx] = fn(hosts[idx])
			}
		})
	}
	for i := range hosts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}
func probeHostKey(h *Host, port int) (bool, error) {
	if h.IsAliasMode {
		return ProbeAliasLogin(h, h.Timeout), nil
	}
	return ProbeKeyLogin(h, port, h.Timeout)
}
func syncSuccessConfigs(results []*HostResult, logResult bool) {
	var successHosts []*Host
	for _, res := range results {
		if res.Status == StatusSuccess && !res.Host.IsAliasMode {
			successHosts = append(successHosts, res.Host)
		}
	}
	if len(successHosts) == 0 {
		return
	}
	cfgMgr := NewLocalConfigManager("")
	if err := cfgMgr.SyncHosts(successHosts); err != nil {
		if logResult {
			logger.Error("回写本地 ~/.ssh/config 失败: %v", err)
		}
		return
	}
	for _, res := range results {
		if res.Status == StatusSuccess && !res.Host.IsAliasMode {
			res.ConfigUpdated = true
		}
	}
	if logResult {
		logger.Success("已增量同步 %d 台主机配置至本地 %s", len(successHosts), cfgMgr.GetConfigPath())
	}
}
func (r *Runner) RunInit(hosts []*Host, concurrency int, dryRun, skipConfig bool) []*HostResult {
	logger.Info("🚀 开始执行 SSH 批量初始化与安全加固 (主机数: %d, 并发: %d)...", len(hosts), cmp.Or(max(concurrency, 0), 5))
	if dryRun {
		logger.Warn("⚠️ 处于 DRY-RUN 演练模式：仅检测连通性与配置，不下发破坏性变更。")
	}
	results := runWorkerPool(hosts, concurrency, func(h *Host) *HostResult {
		return r.executeInitHost(h, dryRun)
	})
	if !skipConfig && !dryRun {
		syncSuccessConfigs(results, true)
	}
	return results
}
func tryDualPortSwitch(fw *FirewallManager, harden *SshdHarden, h *Host, res *HostResult, start time.Time) bool {
	if h.TargetPort == h.CurrentPort {
		return true
	}
	if h.ManageFirewall {
		_ = fw.AllowPort(h.TargetPort)
		res.FirewallConfigured = true
	}
	if err := harden.EnableDualPort(h.CurrentPort, h.TargetPort); err != nil {
		res.Error, res.Duration = fmt.Errorf("enable dual-port failed: %w", err), time.Since(start)
		logger.Error("[%s] ❌ 启用双端口失败: %v", h.Name, err)
		return false
	}
	time.Sleep(time.Second)
	if ok, targetErr := ProbeKeyLogin(h, h.TargetPort, h.Timeout); !ok {
		logger.Warn("[%s] 🚨 熔断保护触发: 目标端口 %d 外部拨测失败 (错误: %v)，正在自动回滚至 %d", h.Name, h.TargetPort, targetErr, h.CurrentPort)
		_ = harden.RollbackToPort(h.CurrentPort)
		res.Status, res.FinalPort, res.Duration = StatusWarning, h.CurrentPort, time.Since(start)
		res.WarningMsg = fmt.Sprintf("Target port %d is unreachable (check cloud security group/firewall). Rolled back to port %d safely.", h.TargetPort, h.CurrentPort)
		return false
	}
	return true
}
func (r *Runner) executeInitHost(h *Host, dryRun bool) *HostResult {
	start := time.Now()
	res := &HostResult{
		Host: h, InitialPort: h.CurrentPort, FinalPort: h.CurrentPort, Status: StatusFailed}
	fail := func(err error, msg string, args ...any) *HostResult {
		res.Error, res.Duration = err, time.Since(start)
		logger.Error(msg, args...)
		return res
	}
	if h.IsAliasMode {
		logger.Info("[%s] 🌐 检测到 ~/.ssh/config 中已配置的主机 (别名: %s)", h.Name, h.Alias)
		executor, err := r.createExecutor(h, h.CurrentPort, false)
		if err != nil {
			res.Error, res.Duration = fmt.Errorf("alias client init failed: %w", err), time.Since(start)
			return res
		}
		defer executor.Close()
		if dryRun {
			if ok, _ := r.probeHostKey(h, h.CurrentPort); !ok {
				return fail(fmt.Errorf("alias '%s' connection probe failed", h.Alias), "[%s] ❌ [DRY-RUN] 连接失败", h.Name)
			}
			res.Status, res.KeyPushed, res.KeyVerified, res.Duration = StatusSuccess, true, true, time.Since(start)
			logger.Success("[%s] ✅ [DRY-RUN] ~/.ssh/config 主机通道畅通", h.Name)
			return res
		}
		if err := executor.InjectPublicKey(h.IdentityFile); err != nil {
			return fail(fmt.Errorf("inject public key failed: %w", err), "[%s] ❌ 公钥注入失败: %v", h.Name, err)
		}
		res.KeyPushed = true
		time.Sleep(500 * time.Millisecond)
		if ok, _ := r.probeHostKey(h, h.CurrentPort); !ok {
			return fail(fmt.Errorf("verification of key login via alias '%s' failed", h.Alias), "[%s] ❌ 免密登录验证失败 (中止加固以防失联)", h.Name)
		}
		res.KeyVerified = true
		remoteInfo, _ := InspectRemoteSshd(executor)
		targetPort, _, tErr := ResolveEffectiveHardenTargetPort(h, 0, remoteInfo)
		if tErr != nil {
			return fail(tErr, "[%s] ❌ 无法解析目标 SSH 端口: %v", h.Name, tErr)
		}
		h.TargetPort = targetPort
		fw, harden := NewFirewallManager(executor), NewSshdHarden(executor)
		_ = harden.ArmDeadManRollback(30)
		if h.ManageFirewall {
			_ = fw.AllowPort(h.TargetPort)
			res.FirewallConfigured = true
		}
		if err := harden.FinalizeHardening(h.TargetPort, h.DisablePasswordAuth); err != nil {
			_ = harden.TriggerImmediateRollback()
			return fail(fmt.Errorf("finalize hardening failed: %w", err), "[%s] ❌ 安全加固失败 (已自动回滚): %v", h.Name, err)
		}
		time.Sleep(500 * time.Millisecond)
		if ok, _ := r.probeHostKey(h, h.TargetPort); !ok {
			_ = harden.TriggerImmediateRollback()
			res.Error, res.Status, res.WarningMsg, res.Duration = fmt.Errorf("post-hardening key login verification via alias '%s' failed", h.Alias), StatusWarning, "Post verification failed in alias mode; automatic rollback triggered.", time.Since(start)
			return res
		}
		_ = harden.DisarmDeadManRollback()
		_ = harden.SyncDownstream(h.TargetPort)
		res.FinalPort, res.PasswordDisabled, res.Status, res.Duration = h.TargetPort, h.DisablePasswordAuth, StatusSuccess, time.Since(start)
		logger.Success("[%s] 🎉 ~/.ssh/config 已配置主机加固完成！", h.Name)
		return res
	}
	client, err := DialHost(h, h.CurrentPort, false)
	if err != nil {
		return fail(fmt.Errorf("initial connection failed on %s:%d: %w", cmp.Or(h.Host, h.IP), h.CurrentPort, err), "[%s] ❌ 初始连接失败: %v", h.Name, err)
	}
	defer client.Close()
	if dryRun {
		res.Status, res.KeyPushed, res.KeyVerified, res.FinalPort, res.Duration = StatusSuccess, true, true, h.TargetPort, time.Since(start)
		logger.Success("[%s] ✅ [DRY-RUN] 初始通道连通性正常", h.Name)
		return res
	}
	if err := client.InjectPublicKey(h.IdentityFile); err != nil {
		return fail(fmt.Errorf("failed to inject public key: %w", err), "[%s] ❌ 公钥注入失败: %v", h.Name, err)
	}
	res.KeyPushed = true
	time.Sleep(500 * time.Millisecond)
	if ok, err := ProbeKeyLogin(h, h.CurrentPort, h.Timeout); !ok || err != nil {
		return fail(fmt.Errorf("verification of newly injected key on port %d failed: %v", h.CurrentPort, err), "[%s] ❌ 新密钥首验失败 (中止加固以防失联): %v", h.Name, err)
	}
	res.KeyVerified = true
	fw, harden := NewFirewallManager(client), NewSshdHarden(client)
	if !tryDualPortSwitch(fw, harden, h, res, start) {
		return res
	}
	if err := harden.FinalizeHardening(h.TargetPort, h.DisablePasswordAuth); err != nil {
		return fail(fmt.Errorf("finalize hardening failed: %w", err), "[%s] ❌ 收敛加固失败: %v", h.Name, err)
	}
	if h.TargetPort != h.CurrentPort && h.ManageFirewall {
		_ = fw.DisallowPort(h.CurrentPort)
	}
	_ = harden.SyncDownstream(h.TargetPort)
	res.FinalPort, res.PasswordDisabled, res.Status, res.Duration = h.TargetPort, h.DisablePasswordAuth, StatusSuccess, time.Since(start)
	logger.Success("[%s] 🎉 该节点全流程加固完成！", h.Name)
	return res
}
func (r *Runner) RunTest(hosts []*Host, concurrency int) []*TestResult {
	logger.Info("🩺 正在对 %d 台主机进行连通性与合规性体检 (并发: %d)...", len(hosts), cmp.Or(max(concurrency, 0), 5))
	return runWorkerPool(hosts, concurrency, func(h *Host) *TestResult {
		start := time.Now()
		tr := &TestResult{Host: h}
		fillSshdInfo := func(exec Executor) bool {
			info, err := InspectRemoteSshd(exec)
			if err != nil {
				return false
			}
			tr.Port22Open, tr.CurrentPortOpen, tr.TargetPortOpen, tr.PasswordAuthWork = slices.Contains(info.Ports, 22), slices.Contains(info.Ports, h.CurrentPort), slices.Contains(info.Ports, h.TargetPort), info.PasswordAuth
			return true
		}
		if h.IsAliasMode {
			tr.KeyAuthWork = ProbeAliasLogin(h, h.Timeout)
			if tr.KeyAuthWork && !fillSshdInfo(NewAliasClient(h)) {
				tr.CurrentPortOpen, tr.TargetPortOpen, tr.Port22Open = true, true, h.CurrentPort == 22
			}
		} else {
			hostTarget := cmp.Or(h.Host, h.IP)
			tr.CurrentPortOpen, tr.Port22Open = TestTCPPort(hostTarget, h.CurrentPort, h.Timeout), TestTCPPort(hostTarget, 22, h.Timeout)
			tr.TargetPortOpen = tr.CurrentPortOpen
			if h.TargetPort != h.CurrentPort {
				tr.TargetPortOpen = TestTCPPort(hostTarget, h.TargetPort, h.Timeout)
			}
			activePort := h.CurrentPort
			if tr.TargetPortOpen {
				activePort = h.TargetPort
			}
			tr.KeyAuthWork, _ = ProbeKeyLogin(h, activePort, h.Timeout)
			if tr.KeyAuthWork {
				if executor, err := CreateExecutor(h, activePort, true); err == nil {
					fillSshdInfo(executor)
					_ = executor.Close()
				}
			} else {
				tr.PasswordAuthWork, _ = ProbePasswordLogin(h, activePort, "", h.Timeout)
			}
		}
		tr.Duration = time.Since(start)
		return tr
	})
}
func (r *Runner) RunPushKey(hosts []*Host, concurrency int) []*HostResult {
	logger.Info("🔑 开始批量分发公钥至 %d 台主机 (并发: %d)...", len(hosts), cmp.Or(max(concurrency, 0), 5))
	return runWorkerPool(hosts, concurrency, func(h *Host) *HostResult {
		start := time.Now()
		res := &HostResult{
			Host: h, InitialPort: h.CurrentPort, FinalPort: h.CurrentPort, Status: StatusFailed}
		executor, err := CreateExecutor(h, h.CurrentPort, false)
		if err != nil {
			res.Error, res.Duration = fmt.Errorf("connect failed: %w", err), time.Since(start)
			return res
		}
		if err := executor.InjectPublicKey(h.IdentityFile); err != nil {
			_ = executor.Close()
			res.Error, res.Duration = fmt.Errorf("inject key failed: %w", err), time.Since(start)
			return res
		}
		_ = executor.Close()
		res.KeyPushed = true
		ok, _ := probeHostKey(h, h.CurrentPort)
		res.KeyVerified = ok
		if ok {
			res.Status = StatusSuccess
			logger.Success("[%s] 🔑 公钥注入与免密验证通过", h.Name)
		} else {
			res.Status, res.WarningMsg = StatusWarning, "Public key injected but external key probe failed"
			logger.Warn("[%s] ⚠️ 公钥已注入，但外部免密探测未通过", h.Name)
		}
		res.Duration = time.Since(start)
		return res
	})
}
func (r *Runner) RunHarden(hosts []*Host, concurrency, overridePort int, disablePassword, skipConfig bool) []*HostResult {
	logger.Info("🔒 开始批量执行 SSH 端口切换与密码禁用安全加固 (主机数: %d)...", len(hosts))
	results := runWorkerPool(hosts, concurrency, func(h *Host) *HostResult {
		start := time.Now()
		if overridePort > 0 {
			h.TargetPort = overridePort
		}
		if disablePassword {
			h.DisablePasswordAuth = true
		}
		res := &HostResult{
			Host: h, InitialPort: h.CurrentPort, FinalPort: h.CurrentPort, Status: StatusFailed}
		executor, err := r.createExecutor(h, h.CurrentPort, true)
		if err != nil && !h.IsAliasMode && h.TargetPort != h.CurrentPort {
			if alt, altErr := r.createExecutor(h, h.TargetPort, true); altErr == nil {
				executor, h.CurrentPort = alt, h.TargetPort
			}
		}
		if executor == nil {
			res.Error, res.Duration = fmt.Errorf("connect on port %d failed: %w", h.CurrentPort, err), time.Since(start)
			return res
		}
		defer executor.Close()
		if err := executor.InjectPublicKey(h.IdentityFile); err != nil {
			logger.Warn("[%s] 注入公钥提示: %v", h.Name, err)
		}
		if ok, _ := r.probeHostKey(h, h.CurrentPort); !ok {
			res.Error, res.Duration = fmt.Errorf("pre-check key authentication failed on port %d, aborting hardening to prevent lockout", h.CurrentPort), time.Since(start)
			return res
		}
		res.KeyVerified = true
		fw, harden := NewFirewallManager(executor), NewSshdHarden(executor)
		if h.IsAliasMode {
			remoteInfo, _ := InspectRemoteSshd(executor)
			targetPort, curPorts, tErr := ResolveEffectiveHardenTargetPort(h, overridePort, remoteInfo)
			if tErr != nil {
				res.Error, res.Duration = tErr, time.Since(start)
				return res
			}
			h.TargetPort = targetPort
			if len(curPorts) > 0 && !slices.Contains(curPorts, h.CurrentPort) {
				h.CurrentPort, res.InitialPort = curPorts[0], curPorts[0]
			}
			_ = harden.ArmDeadManRollback(30)
			if h.ManageFirewall {
				_ = fw.AllowPort(h.TargetPort)
				res.FirewallConfigured = true
			}
		} else if !tryDualPortSwitch(fw, harden, h, res, start) {
			return res
		}
		if err := harden.FinalizeHardening(h.TargetPort, h.DisablePasswordAuth); err != nil {
			if h.IsAliasMode {
				_ = harden.TriggerImmediateRollback()
			}
			res.Error, res.Duration = fmt.Errorf("finalize hardening failed: %w", err), time.Since(start)
			return res
		}
		time.Sleep(500 * time.Millisecond)
		if ok, _ := r.probeHostKey(h, h.TargetPort); !ok {
			if h.IsAliasMode {
				_ = harden.TriggerImmediateRollback()
				res.Error, res.Status, res.WarningMsg, res.Duration = fmt.Errorf("post-hardening key login verification failed on port %d", h.TargetPort), StatusWarning, "Post verification failed in alias mode; automatic rollback triggered.", time.Since(start)
				return res
			}
			if h.TargetPort != h.CurrentPort {
				_ = harden.EnableDualPort(h.CurrentPort, h.TargetPort)
			}
			res.Error, res.Status, res.WarningMsg, res.Duration = fmt.Errorf("post-hardening key login verification failed on port %d", h.TargetPort), StatusWarning, "Post verification failed; dual-port safely maintained to prevent lockout.", time.Since(start)
			return res
		}
		if h.IsAliasMode {
			_ = harden.DisarmDeadManRollback()
		} else if h.TargetPort != h.CurrentPort && h.ManageFirewall {
			_ = fw.DisallowPort(h.CurrentPort)
		}
		_ = harden.SyncDownstream(h.TargetPort)
		res.FinalPort, res.PasswordDisabled, res.Status, res.Duration = h.TargetPort, h.DisablePasswordAuth, StatusSuccess, time.Since(start)
		return res
	})
	if !skipConfig {
		syncSuccessConfigs(results, false)
	}
	return results
}
func setTableAligns(tbl *table.Table, aligns ...table.Alignment) {
	for i, a := range aligns {
		tbl.SetAlign(i, a)
	}
}
func formatTargetAddr(h *Host) string {
	if h.IsAliasMode {
		return fmt.Sprintf("alias(%s)", h.Alias)
	}
	return cmp.Or(h.Host, h.IP)
}
func boolLabel(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}
func PrintExecutionReport(results []*HostResult) {
	fmt.Println()
	logger.Success("📊 SSH 批量操作与加固执行报告\n")
	tbl := table.New("主机别名", "目标地址", "端口变更", "公钥分发", "密钥登录", "密码登录", "配置托管", "执行状态", "耗时")
	setTableAligns(tbl, table.AlignLeft, table.AlignLeft, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignRight)
	statusMap := map[ExecutionStatus]string{
		StatusSuccess: "🟢 成功", StatusWarning: "🟡 警告", StatusFailed: "❌ 失败"}
	for _, r := range results {
		portStr := fmt.Sprintf("%d", r.FinalPort)
		if r.InitialPort != r.FinalPort {
			portStr = fmt.Sprintf("%d ➔ %d", r.InitialPort, r.FinalPort)
		}
		cfgStr := boolLabel(r.ConfigUpdated, "✅ 已写入", "➖")
		if r.Host.IsAliasMode {
			cfgStr = "已存在"
		}
		tbl.AddRow(r.Host.Name, formatTargetAddr(r.Host), portStr, boolLabel(r.KeyPushed, "✅ 已写入", "➖"), boolLabel(r.KeyVerified, "🟢 成功", "❌ 失败"), boolLabel(r.PasswordDisabled, "🔒 已禁用", "保持原样"), cfgStr, cmp.Or(statusMap[r.Status], string(r.Status)), fmt.Sprintf("%.1fs", r.Duration.Seconds()))
	}
	fmt.Print(tbl.Render())
	hasErrors := false
	for _, r := range results {
		if r.Error != nil {
			hasErrors = true
			logger.Error("[%s] 异常信息: %v", r.Host.Name, r.Error)
		}
		if r.WarningMsg != "" {
			logger.Warn("[%s] 提示: %s", r.Host.Name, r.WarningMsg)
		}
	}
	if !hasErrors {
		logger.Success("\n🎉 所有目标主机均已完成验证！您可直接使用标准别名秒级连接：")
		for _, r := range results {
			if r.Status == StatusSuccess {
				fmt.Printf("   ssh %s\n", r.Host.Name)
			}
		}
		fmt.Println()
	}
}
func PrintTestReport(results []*TestResult) {
	fmt.Println()
	logger.Success("🩺 SSH 主机连通性与合规诊断\n")
	tbl := table.New("主机别名", "目标地址", "当前端口", "目标端口", "密钥登录", "密码登录", "安全评级", "耗时")
	setTableAligns(tbl, table.AlignLeft, table.AlignLeft, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignCenter, table.AlignRight)
	for _, r := range results {
		curPortStr := fmt.Sprintf("%d ❌", r.Host.CurrentPort)
		if r.CurrentPortOpen {
			curPortStr = fmt.Sprintf("%d 🟢", r.Host.CurrentPort)
		} else if r.Host.CurrentPort == 22 && r.Host.TargetPort != 22 && r.TargetPortOpen {
			curPortStr = fmt.Sprintf("%d 🔒 已收敛", r.Host.CurrentPort)
		}
		compliance := "✅ 达标"
		if !r.KeyAuthWork {
			compliance = "❌ 密钥未通"
		} else if r.PasswordAuthWork || (r.Port22Open && r.Host.TargetPort != 22) {
			compliance = "🟡 待加固"
		}
		tbl.AddRow(r.Host.Name, formatTargetAddr(r.Host), curPortStr, fmt.Sprintf("%d %s", r.Host.TargetPort, boolLabel(r.TargetPortOpen, "🟢", "❌")), boolLabel(r.KeyAuthWork, "🟢 畅通", "❌ 失败"), boolLabel(r.PasswordAuthWork, "🔓 仍开启", "🔒 已关闭"), compliance, fmt.Sprintf("%.1fs", r.Duration.Seconds()))
	}
	fmt.Print(tbl.Render() + "\n")
}
func PrintManagedHosts(hosts []ManagedHost, configPath string) {
	fmt.Println()
	logger.Info("📋 ~/.ssh/config 中由 singctl 托管的主机清单")
	logger.Info("📍 配置文件路径: %s\n", configPath)
	if len(hosts) == 0 {
		logger.Warn("当前 ~/.ssh/config 中没有任何由 singctl 托管的主机。\n")
		return
	}
	tbl := table.New("Host 别名", "HostName", "User", "Port", "IdentityFile")
	setTableAligns(tbl, table.AlignLeft, table.AlignLeft, table.AlignCenter, table.AlignCenter, table.AlignLeft)
	for _, h := range hosts {
		tbl.AddRow(h.Name, h.HostName, h.User, fmt.Sprintf("%d", h.Port), h.IdentityFile)
	}
	fmt.Print(tbl.Render())
	fmt.Printf("\n总计: %d 台主机\n\n", len(hosts))
}
