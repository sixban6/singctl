// 文件职责：负责 fail2ban sshd 监狱端口/防自锁白名单同步、systemd 排序依赖、内核态规则校验与金丝雀自检回滚。
package firewall

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
)

type Fail2banConfig struct {
	Ports       []int
	BanAction   string
	BackendName string
	UseSystemd  bool
	Whitelist   []string
	PeerIPs     []string
	CallerIPs   []string
	Policy      *Fail2banPolicy
	RecidiveLog RecidiveLogSource
}

type Fail2banStatus struct {
	Supported        bool     `json:"supported"`
	Installed        bool     `json:"installed"`
	ServiceActive    bool     `json:"serviceActive"`
	JailActive       bool     `json:"jailActive"`
	Backend          string   `json:"backend,omitempty"`
	ConfiguredPort   string   `json:"configuredPort,omitempty"`
	EffectivePorts   []int    `json:"effectivePorts,omitempty"`
	KernelVerified   bool     `json:"kernelVerified"`
	Drifted          bool     `json:"drifted"`
	DriftReason      string   `json:"driftReason,omitempty"`
	Mode             string   `json:"mode,omitempty"`
	FindTime         string   `json:"findTime,omitempty"`
	MaxRetry         int      `json:"maxRetry,omitempty"`
	BanTime          string   `json:"banTime,omitempty"`
	IncrementEnabled bool     `json:"incrementEnabled,omitempty"`
	RecidiveActive   bool     `json:"recidiveActive,omitempty"`
	DBPurgeAge       string   `json:"dbPurgeAge,omitempty"`
	WeakPolicy       bool     `json:"weakPolicy,omitempty"`
	PolicyIssues     []string `json:"policyIssues,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

type Fail2banSyncOptions struct {
	Whitelist []string
	PeerIPs   []string
	CallerIPs []string
	Policy    *Fail2banPolicy
}

type Fail2banSyncResult struct {
	Updated             bool     `json:"updated"`
	Skipped             bool     `json:"skipped"`
	CanaryVerified      bool     `json:"canaryVerified"`
	Backend             string   `json:"backend,omitempty"`
	Ports               []int    `json:"ports,omitempty"`
	RecidiveEnabled     bool     `json:"recidiveEnabled,omitempty"`
	IncrementDowngraded bool     `json:"incrementDowngraded,omitempty"`
	Warnings            []string `json:"warnings,omitempty"`
}

type Fail2banFirewallBackend interface {
	Name() string
	BanAction() string
	VerifyKernel(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), ports []int, bannedCount int) (bool, string)
}

type nftablesFail2banBackend struct{}

func (nftablesFail2banBackend) Name() string { return "nftables" }
func (nftablesFail2banBackend) BanAction() string {
	return "nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]"
}
func (nftablesFail2banBackend) VerifyKernel(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), ports []int, bannedCount int) (bool, string) {
	out, err := runCmd(ctx, "nft", "list", "table", "inet", "f2b-table")
	if err != nil {
		return false, fmt.Sprintf("nft table inet f2b-table missing: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "chain f2b-chain") {
		return false, "inet f2b-table missing f2b-chain"
	}
	if bannedCount > 0 {
		if !strings.Contains(text, "addr-set-sshd") && !strings.Contains(text, "addr6-set-sshd") {
			return false, "inet f2b-table missing sshd address set despite active bans"
		}
		if !nftTableHasAllPorts(text, ports) {
			return false, fmt.Sprintf("inet f2b-table sshd dport rule does not cover ports %v", ports)
		}
	}
	return true, "ok"
}

type iptablesFail2banBackend struct{}

func (iptablesFail2banBackend) Name() string      { return "iptables" }
func (iptablesFail2banBackend) BanAction() string { return "iptables-multiport" }
func (iptablesFail2banBackend) VerifyKernel(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), ports []int, _ int) (bool, string) {
	inOut, err := runCmd(ctx, "iptables", "-S", "INPUT")
	if err != nil {
		return false, fmt.Sprintf("iptables -S INPUT failed: %v", err)
	}
	matchedJump := false
	for line := range strings.SplitSeq(string(inOut), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "-j f2b-sshd") {
			continue
		}
		if iptablesRuleCoversPorts(trimmed, ports) {
			matchedJump = true
			break
		}
	}
	if !matchedJump {
		return false, fmt.Sprintf("INPUT chain missing jump to f2b-sshd covering ports %v", ports)
	}
	if _, err := runCmd(ctx, "iptables", "-S", "f2b-sshd"); err != nil {
		return false, fmt.Sprintf("f2b-sshd chain missing: %v", err)
	}
	return true, "ok"
}

type Fail2banDeps struct {
	ServiceMgr        servicemgr.Manager
	RunCmd            func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath          func(string) (string, error)
	Stat              func(string) (os.FileInfo, error)
	ReadFile          func(string) ([]byte, error)
	WriteFile         func(string, []byte, os.FileMode) error
	DetectSSHPorts    func(context.Context) []int
	IsOpenWrt         func() bool
	JailDropinPath    string
	DBDropinPath      string
	SystemdDropinPath string
	SocketPath        string
	ActionNFTPath     string
	Fail2banLogPath   string
	Backend           Fail2banFirewallBackend
	ReadyWaitTimeout  time.Duration
	ReadyPollInterval time.Duration
}

func (d *Fail2banDeps) fillDefaults() {
	if d.ReadyWaitTimeout <= 0 {
		d.ReadyWaitTimeout = 6 * time.Second
	}
	if d.ReadyPollInterval <= 0 {
		d.ReadyPollInterval = 200 * time.Millisecond
	}
	if d.ServiceMgr == nil && runtime.GOOS == "linux" && !d.openWrt() {
		d.ServiceMgr = servicemgr.NewSystemd(nil)
	}
	if d.RunCmd == nil {
		d.RunCmd = defaultSSHDConfigRunner
	}
	if d.LookPath == nil {
		d.LookPath = exec.LookPath
	}
	if d.Stat == nil {
		d.Stat = os.Stat
	}
	if d.ReadFile == nil {
		d.ReadFile = os.ReadFile
	}
	if d.WriteFile == nil {
		d.WriteFile = fsx.WriteAtomic
	}
	if d.DetectSSHPorts == nil {
		d.DetectSSHPorts = func(ctx context.Context) []int { return DetectEffectiveSSHPorts(ctx, nil) }
	}
	defaultJailDropin := cmp.Or(constant.Fail2banJailDropinPath, "/etc/fail2ban/jail.d/99-singctl-sshd.local")
	if d.JailDropinPath == "" {
		d.JailDropinPath = defaultJailDropin
	}
	if d.DBDropinPath == "" {
		if d.JailDropinPath != defaultJailDropin {
			d.DBDropinPath = filepath.Join(filepath.Dir(filepath.Dir(d.JailDropinPath)), "fail2ban.d", "99-singctl-db.local")
		} else {
			d.DBDropinPath = DefaultFail2banDBDropinPath
		}
	}
	if d.SystemdDropinPath == "" {
		d.SystemdDropinPath = cmp.Or(constant.Fail2banSystemdDropinPath, "/etc/systemd/system/fail2ban.service.d/10-singctl-ordering.conf")
	}
	if d.ActionNFTPath == "" {
		d.ActionNFTPath = "/etc/fail2ban/action.d/nftables.conf"
	}
	if d.Fail2banLogPath == "" {
		d.Fail2banLogPath = DefaultFail2banLogPath
	}
}
func (d *Fail2banDeps) openWrt() bool {
	if d.IsOpenWrt != nil {
		return d.IsOpenWrt()
	}
	return servicemgr.IsOpenWrt()
}
func (d *Fail2banDeps) selectBackend() Fail2banFirewallBackend {
	if d.Backend != nil {
		return d.Backend
	}
	if _, nftErr := d.LookPath("nft"); nftErr == nil {
		if _, actErr := d.Stat(d.ActionNFTPath); actErr == nil {
			return nftablesFail2banBackend{}
		}
		if _, ipErr := d.LookPath("iptables"); ipErr != nil {
			return nftablesFail2banBackend{}
		}
	}
	return iptablesFail2banBackend{}
}

// IsFail2banSocketPresent 在调用 fail2ban-client 前执行 0ms Unix Socket 快路径探测（规则 05）。
func IsFail2banSocketPresent(customPath string) bool {
	return isFail2banSocketPresentWithStat(customPath, os.Stat)
}

func isFail2banSocketPresentWithStat(customPath string, statFn func(string) (os.FileInfo, error)) bool {
	if statFn == nil {
		statFn = os.Stat
	}
	candidates := []string{"/run/fail2ban/fail2ban.sock", "/var/run/fail2ban/fail2ban.sock"}
	if strings.TrimSpace(customPath) != "" {
		candidates = []string{strings.TrimSpace(customPath)}
	}
	for _, p := range candidates {
		if _, err := statFn(p); err == nil {
			return true
		}
	}
	return false
}

func VerifyFail2banKernel(ctx context.Context, backendName string, ports []int, bannedCount int, runCmd func(context.Context, string, ...string) ([]byte, error)) (bool, string) {
	if runCmd == nil {
		runCmd = defaultSSHDConfigRunner
	}
	if strings.EqualFold(strings.TrimSpace(backendName), "nftables") {
		return nftablesFail2banBackend{}.VerifyKernel(ctx, runCmd, ports, bannedCount)
	}
	return iptablesFail2banBackend{}.VerifyKernel(ctx, runCmd, ports, bannedCount)
}

func RenderFail2banJailLocal(cfg Fail2banConfig) string {
	policy := DefaultFail2banPolicy()
	if cfg.Policy != nil {
		policy = NormalizeFail2banPolicy(*cfg.Policy)
	}
	ignoreIPs := []string{"127.0.0.1/8", "::1", "100.64.0.0/10", constant.Fail2banCanaryIP}
	for _, raw := range slices.Concat(cfg.Whitelist, cfg.PeerIPs, cfg.CallerIPs) {
		if norm, _, err := ValidateWhitelistTarget(raw); err == nil && !slices.Contains(ignoreIPs, norm) {
			ignoreIPs = append(ignoreIPs, norm)
		}
	}
	portTokens := make([]string, 0, len(cfg.Ports))
	for _, p := range cfg.Ports {
		if p > 0 && p <= 65535 {
			s := strconv.Itoa(p)
			if !slices.Contains(portTokens, s) {
				portTokens = append(portTokens, s)
			}
		}
	}
	if len(portTokens) == 0 {
		portTokens = []string{"22"}
	}
	banAction := cmp.Or(strings.TrimSpace(cfg.BanAction), "iptables-multiport")
	backendName := strings.TrimSpace(cfg.BackendName)
	if backendName == "" {
		if strings.Contains(banAction, "nftables") {
			backendName = "nftables"
		} else {
			backendName = "iptables"
		}
	}
	portList := strings.Join(portTokens, ",")
	var sb strings.Builder
	sb.WriteString("# Managed by SingCtl — DO NOT EDIT MANUALLY\n[DEFAULT]\n")
	fmt.Fprintf(&sb, "ignoreip = %s\n\n", strings.Join(ignoreIPs, " "))
	sb.WriteString("[sshd]\nenabled = true\n")
	fmt.Fprintf(&sb, "port = %s\n", portList)
	fmt.Fprintf(&sb, "mode = %s\n", policy.Mode)
	fmt.Fprintf(&sb, "findtime = %s\n", policy.FindTime)
	fmt.Fprintf(&sb, "maxretry = %d\n", policy.MaxRetry)
	fmt.Fprintf(&sb, "bantime = %s\n", policy.BanTime)
	if policy.Increment {
		sb.WriteString("bantime.increment = true\n")
		sb.WriteString("bantime.factor = 1\n")
		fmt.Fprintf(&sb, "bantime.maxtime = %s\n", policy.MaxTime)
	}
	fmt.Fprintf(&sb, "banaction = %s\n", banAction)
	if cfg.UseSystemd {
		sb.WriteString("backend = systemd\n")
	}
	if policy.Recidive && cfg.RecidiveLog.Available {
		sb.WriteString("\n[recidive]\nenabled = true\nfilter = recidive\n")
		if cfg.RecidiveLog.UseSystemd {
			sb.WriteString("backend = systemd\n")
			fmt.Fprintf(&sb, "journalmatch = %s\n", cmp.Or(cfg.RecidiveLog.JournalMatch, "_SYSTEMD_UNIT=fail2ban.service"))
		} else {
			fmt.Fprintf(&sb, "logpath = %s\n", cfg.RecidiveLog.LogPath)
		}
		if !policy.RecidiveAllPorts {
			fmt.Fprintf(&sb, "port = %s\n", portList)
		}
		fmt.Fprintf(&sb, "banaction = %s\n", RecidiveBanAction(backendName, policy.RecidiveAllPorts))
		fmt.Fprintf(&sb, "findtime = %s\n", policy.RecidiveFindTime)
		fmt.Fprintf(&sb, "maxretry = %d\n", policy.RecidiveMaxRetry)
		fmt.Fprintf(&sb, "bantime = %s\n", policy.RecidiveBanTime)
	}
	return sb.String()
}

func renderFail2banSystemdOrdering() string {
	return "# Managed by SingCtl — ensure fail2ban starts after firewall services\n[Unit]\nAfter=network-online.target nftables.service ufw.service firewalld.service singctl-firewall.service\n"
}

func InspectFail2ban(ctx context.Context, deps Fail2banDeps) Fail2banStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	deps.fillDefaults()
	st := Fail2banStatus{Supported: !deps.openWrt()}
	if !st.Supported {
		return st
	}
	if _, err := deps.LookPath("fail2ban-client"); err != nil {
		return st
	}
	st.Installed = true
	st.EffectivePorts = deps.DetectSSHPorts(ctx)
	backend := deps.selectBackend()
	st.Backend = backend.Name()
	if deps.ServiceMgr != nil {
		st.ServiceActive = deps.ServiceMgr.IsActive(ctx, "fail2ban")
	}
	if !st.ServiceActive && !isFail2banSocketPresentWithStat(deps.SocketPath, deps.Stat) {
		st.Drifted = true
		st.DriftReason = "fail2ban service is inactive"
		return st
	}
	statusOut, err := deps.RunCmd(ctx, "fail2ban-client", "status", "sshd")
	if err != nil {
		st.Drifted = true
		st.DriftReason = "sshd jail is not active"
		return st
	}
	st.JailActive = true
	bannedCount := parseFail2banBannedCount(string(statusOut))
	if dumpOut, dErr := deps.RunCmd(ctx, "fail2ban-client", "-d"); dErr == nil {
		dumpText := string(dumpOut)
		st.ConfiguredPort = parseFail2banDumpSSHDPorts(dumpText)
		if actualAction := parseFail2banDumpBanAction(dumpText); actualAction != "" && strings.Contains(actualAction, "nftables") {
			backend = nftablesFail2banBackend{}
			st.Backend = backend.Name()
		}
		populateFail2banPolicyFromDump(&st, dumpText)
	}
	if st.DBPurgeAge == "" {
		if dbRaw, dbErr := deps.ReadFile(deps.DBDropinPath); dbErr == nil {
			st.DBPurgeAge = parseDBPurgeAgeFromFile(dbRaw)
		}
	}
	if st.Mode == "" {
		if jailRaw, jErr := deps.ReadFile(deps.JailDropinPath); jErr == nil {
			st.Mode = parseSSHDModeFromDropin(jailRaw)
		}
	}
	if !st.RecidiveActive {
		if _, rErr := deps.RunCmd(ctx, "fail2ban-client", "status", "recidive"); rErr == nil {
			st.RecidiveActive = true
		}
	}
	st.WeakPolicy, st.PolicyIssues = EvaluateFail2banPolicyStrength(st)
	if !fail2banPortsMatch(st.ConfiguredPort, st.EffectivePorts) {
		st.Drifted = true
		st.DriftReason = fmt.Sprintf("sshd jail port %q != active sshd ports %v", st.ConfiguredPort, st.EffectivePorts)
		return st
	}
	ok, detail := backend.VerifyKernel(ctx, deps.RunCmd, st.EffectivePorts, bannedCount)
	st.KernelVerified = ok
	if !ok {
		st.Drifted = true
		st.DriftReason = detail
	}
	return st
}

func SyncFail2ban(ctx context.Context, opts Fail2banSyncOptions, deps Fail2banDeps) (Fail2banSyncResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	deps.fillDefaults()
	if deps.openWrt() {
		return Fail2banSyncResult{Skipped: true}, nil
	}
	if _, err := deps.LookPath("fail2ban-client"); err != nil {
		return Fail2banSyncResult{Skipped: true}, nil
	}
	ports := deps.DetectSSHPorts(ctx)
	if len(ports) == 0 {
		ports = []int{22}
	}
	backend := deps.selectBackend()
	_, authLogErr := deps.Stat("/var/log/auth.log")
	_, journalErr := deps.LookPath("journalctl")
	useSystemd := authLogErr != nil && journalErr == nil

	callerIPs := slices.Clone(opts.CallerIPs)
	if fields := strings.Fields(strings.TrimSpace(os.Getenv("SSH_CONNECTION"))); len(fields) >= 1 {
		if _, err := netip.ParseAddr(fields[0]); err == nil && !slices.Contains(callerIPs, fields[0]) {
			callerIPs = append(callerIPs, fields[0])
		}
	}

	policy := DefaultFail2banPolicy()
	if opts.Policy != nil {
		policy = NormalizeFail2banPolicy(*opts.Policy)
	}
	var warnings []string
	var recidiveLog RecidiveLogSource
	if policy.Recidive {
		logTargetRaw := ""
		if out, ltErr := deps.RunCmd(ctx, "fail2ban-client", "get", "logtarget"); ltErr == nil && len(out) > 0 {
			logTargetRaw = string(out)
		} else {
			for _, confPath := range []string{"/etc/fail2ban/fail2ban.conf", "/etc/fail2ban/fail2ban.local"} {
				if raw, rErr := deps.ReadFile(confPath); rErr == nil {
					if v := extractLogTargetValue(string(raw)); v != "" {
						logTargetRaw = v
					}
				}
			}
			if logTargetRaw == "" {
				logTargetRaw = deps.Fail2banLogPath
			}
		}
		recidiveLog = DetectRecidiveLogSource(logTargetRaw, deps.Stat, deps.LookPath)
		if !recidiveLog.Available && recidiveLog.Warning != "" {
			warnings = append(warnings, recidiveLog.Warning)
		}
	}

	renderJail := func(pol Fail2banPolicy) string {
		return RenderFail2banJailLocal(Fail2banConfig{
			Ports:       ports,
			BanAction:   backend.BanAction(),
			BackendName: backend.Name(),
			UseSystemd:  useSystemd,
			Whitelist:   opts.Whitelist,
			PeerIPs:     opts.PeerIPs,
			CallerIPs:   callerIPs,
			Policy:      &pol,
			RecidiveLog: recidiveLog,
		})
	}
	desiredDropin := renderJail(policy)
	desiredDB := RenderFail2banDBLocal(policy.DBPurgeAge)
	desiredOrdering := renderFail2banSystemdOrdering()

	prevDropin, prevErr := deps.ReadFile(deps.JailDropinPath)
	dropinExisted := prevErr == nil
	prevDB, prevDBErr := deps.ReadFile(deps.DBDropinPath)
	dbExisted := prevDBErr == nil
	curOrdering, _ := deps.ReadFile(deps.SystemdDropinPath)

	mutated := !dropinExisted || string(prevDropin) != desiredDropin ||
		!dbExisted || string(prevDB) != desiredDB ||
		string(curOrdering) != desiredOrdering
	restoreDropin := func() {
		if dropinExisted {
			_ = deps.WriteFile(deps.JailDropinPath, prevDropin, 0644)
		} else {
			_ = os.Remove(deps.JailDropinPath)
		}
		if dbExisted {
			_ = deps.WriteFile(deps.DBDropinPath, prevDB, 0644)
		} else {
			_ = os.Remove(deps.DBDropinPath)
		}
	}

	incrementDowngraded := false
	if mutated {
		if err := os.MkdirAll(filepath.Dir(deps.JailDropinPath), 0755); err != nil {
			return Fail2banSyncResult{}, fmt.Errorf("create fail2ban jail.d dir: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(deps.DBDropinPath), 0755); err != nil {
			return Fail2banSyncResult{}, fmt.Errorf("create fail2ban fail2ban.d dir: %w", err)
		}
		if err := deps.WriteFile(deps.DBDropinPath, []byte(desiredDB), 0644); err != nil {
			return Fail2banSyncResult{}, fmt.Errorf("write %s: %w", deps.DBDropinPath, err)
		}
		if err := deps.WriteFile(deps.JailDropinPath, []byte(desiredDropin), 0644); err != nil {
			restoreDropin()
			return Fail2banSyncResult{}, fmt.Errorf("write %s: %w", deps.JailDropinPath, err)
		}
		if out, err := deps.RunCmd(ctx, "fail2ban-client", "-t"); err != nil {
			lastOut, lastErr := string(out), err
			if policy.Increment && isIncrementConfigError(lastOut) {
				degraded := policy
				degraded.Increment = false
				desiredDropin = renderJail(degraded)
				if wErr := deps.WriteFile(deps.JailDropinPath, []byte(desiredDropin), 0644); wErr != nil {
					restoreDropin()
					return Fail2banSyncResult{}, fmt.Errorf("write degraded %s: %w", deps.JailDropinPath, wErr)
				}
				policy = degraded
				incrementDowngraded = true
				warnings = append(warnings, "检测到旧版 fail2ban (<0.11)，已自动降级关闭 bantime.increment 并保留 aggressive/6h/5/24h")
				out2, err2 := deps.RunCmd(ctx, "fail2ban-client", "-t")
				lastOut, lastErr = string(out2), err2
			}
			if lastErr != nil && policy.Recidive && recidiveLog.Available && isRecidiveOrSystemdConfigError(lastOut) {
				degraded := policy
				degraded.Recidive = false
				prevLog := recidiveLog
				recidiveLog = RecidiveLogSource{}
				desiredDropin = renderJail(degraded)
				if wErr := deps.WriteFile(deps.JailDropinPath, []byte(desiredDropin), 0644); wErr != nil {
					recidiveLog = prevLog
					restoreDropin()
					return Fail2banSyncResult{}, fmt.Errorf("write recidive-degraded %s: %w", deps.JailDropinPath, wErr)
				}
				policy = degraded
				warnings = append(warnings, "已自动降级跳过 [recidive]（fail2ban-client -t 校验 recidive/systemd 失败），已保留 [sshd] 加固基线")
				out3, err3 := deps.RunCmd(ctx, "fail2ban-client", "-t")
				lastOut, lastErr = string(out3), err3
			}
			if lastErr != nil {
				restoreDropin()
				return Fail2banSyncResult{}, fmt.Errorf("fail2ban-client -t failed: %w (%s)", lastErr, strings.TrimSpace(lastOut))
			}
		}
		if string(curOrdering) != desiredOrdering {
			if err := os.MkdirAll(filepath.Dir(deps.SystemdDropinPath), 0755); err == nil {
				_ = deps.WriteFile(deps.SystemdDropinPath, []byte(desiredOrdering), 0644)
				if deps.ServiceMgr != nil {
					_ = deps.ServiceMgr.DaemonReload(ctx)
				}
			}
		}
	}

	// 检查内核状态，若无配置改动但服务异常或内核链路缺失，仍须执行重拉并校验证实。
	curStatus := InspectFail2ban(ctx, deps)
	needRestart := mutated || !curStatus.ServiceActive || !curStatus.JailActive || !curStatus.KernelVerified || curStatus.Drifted
	if needRestart && deps.ServiceMgr != nil {
		if err := deps.ServiceMgr.Restart(ctx, "fail2ban"); err != nil {
			if mutated {
				restoreDropin()
			}
			return Fail2banSyncResult{}, fmt.Errorf("restart fail2ban: %w", err)
		}
	}

	var statusOut []byte
	var err error
	waitTimeout := deps.ReadyWaitTimeout
	if !needRestart {
		waitTimeout = 0
	}
	pollUntil(ctx, waitTimeout, deps.ReadyPollInterval, func() bool {
		statusOut, err = deps.RunCmd(ctx, "fail2ban-client", "status", "sshd")
		return err == nil
	})
	if err != nil {
		if mutated {
			restoreDropin()
			if deps.ServiceMgr != nil {
				_ = deps.ServiceMgr.Restart(ctx, "fail2ban")
			}
		}
		return Fail2banSyncResult{}, fmt.Errorf("fail2ban sshd jail inactive after sync: %w", err)
	}
	bannedCount := parseFail2banBannedCount(string(statusOut))
	if dumpOut, dErr := deps.RunCmd(ctx, "fail2ban-client", "-d"); dErr == nil {
		if confPort := parseFail2banDumpSSHDPorts(string(dumpOut)); !fail2banPortsMatch(confPort, ports) {
			if mutated {
				restoreDropin()
				if deps.ServiceMgr != nil {
					_ = deps.ServiceMgr.Restart(ctx, "fail2ban")
				}
			}
			return Fail2banSyncResult{}, fmt.Errorf("fail2ban sshd effective port %q does not match %v", confPort, ports)
		}
	}

	verifyWait := min(deps.ReadyWaitTimeout, 3*time.Second)
	canaryVerified := false
	if needRestart && bannedCount == 0 {
		if _, bErr := deps.RunCmd(ctx, "fail2ban-client", "set", "sshd", "banip", constant.Fail2banCanaryIP); bErr == nil {
			defer func() {
				_, _ = deps.RunCmd(ctx, "fail2ban-client", "unban", constant.Fail2banCanaryIP)
			}()
			var ok bool
			var detail string
			pollUntil(ctx, verifyWait, deps.ReadyPollInterval, func() bool {
				ok, detail = backend.VerifyKernel(ctx, deps.RunCmd, ports, 1)
				return ok
			})
			if !ok {
				if mutated {
					restoreDropin()
					if deps.ServiceMgr != nil {
						_ = deps.ServiceMgr.Restart(ctx, "fail2ban")
					}
				}
				return Fail2banSyncResult{}, errors.New("fail2ban post-sync kernel canary check failed: " + detail)
			}
			canaryVerified = true
		}
	} else {
		var ok bool
		var detail string
		pollUntil(ctx, verifyWait, deps.ReadyPollInterval, func() bool {
			ok, detail = backend.VerifyKernel(ctx, deps.RunCmd, ports, bannedCount)
			return ok
		})
		if !ok {
			return Fail2banSyncResult{}, errors.New("fail2ban kernel check failed: " + detail)
		}
	}

	return Fail2banSyncResult{
		Updated:             needRestart,
		CanaryVerified:      canaryVerified,
		Backend:             backend.Name(),
		Ports:               ports,
		RecidiveEnabled:     policy.Recidive && recidiveLog.Available,
		IncrementDowngraded: incrementDowngraded,
		Warnings:            warnings,
	}, nil
}

func SyncFail2banIfNeeded(ctx context.Context, cfg *config.Config, callerIPs ...string) (Fail2banSyncResult, error) {
	return SyncFail2banWithPeers(ctx, cfg, nil, callerIPs...)
}

func SyncFail2banWithPeers(ctx context.Context, cfg *config.Config, peerIPs []string, callerIPs ...string) (Fail2banSyncResult, error) {
	var wl []string
	if cfg != nil {
		wl = cfg.Firewall.Whitelist
	}
	pol := Fail2banPolicyFromConfig(cfg)
	return SyncFail2ban(ctx, Fail2banSyncOptions{Whitelist: wl, PeerIPs: peerIPs, CallerIPs: callerIPs, Policy: &pol}, Fail2banDeps{
		DetectSSHPorts: func(c context.Context) []int { return DetectEffectiveSSHPorts(c, cfg) },
	})
}

func parseFail2banBannedCount(raw string) int {
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.Contains(line, "Currently banned:") {
			_, after, _ := strings.Cut(line, ":")
			if n, err := strconv.Atoi(strings.TrimSpace(after)); err == nil {
				return max(0, n)
			}
		}
	}
	return 0
}

var f2bDumpPortRe = regexp.MustCompile(`['"]port['"]\s*,\s*['"]([^'"]+)['"]`)

func pollUntil(ctx context.Context, timeout, interval time.Duration, check func() bool) bool {
	if check() {
		return true
	}
	if timeout <= 0 || interval <= 0 {
		return false
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if check() {
				return true
			}
		}
	}
	return false
}

func parseFail2banDumpSSHDPorts(raw string) string {
	for line := range strings.SplitSeq(raw, "\n") {
		if !strings.Contains(line, "'sshd'") {
			continue
		}
		if m := f2bDumpPortRe.FindStringSubmatch(line); len(m) == 2 {
			return strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "")
		}
		if strings.Contains(line, "'addport'") || strings.Contains(line, "'port'") {
			clean := strings.NewReplacer("[", "", "]", "", "'", "", "\"", "", " ", "").Replace(line)
			parts := strings.Split(clean, ",")
			if len(parts) >= 4 && parts[1] == "sshd" {
				return strings.Join(parts[3:], ",")
			}
		}
	}
	return ""
}

func parseFail2banDumpBanAction(raw string) string {
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.Contains(line, "'sshd'") && (strings.Contains(line, "'banaction'") || strings.Contains(line, "'addaction'")) {
			return line
		}
	}
	return ""
}

func fail2banPortsMatch(configured string, expected []int) bool {
	if len(expected) == 0 {
		return true
	}
	if strings.TrimSpace(configured) == "" {
		return false
	}
	have := make(map[int]bool)
	for tok := range strings.SplitSeq(configured, ",") {
		t := strings.TrimSpace(tok)
		if strings.EqualFold(t, "ssh") {
			have[22] = true
			continue
		}
		if p, err := strconv.Atoi(t); err == nil {
			have[p] = true
		}
	}
	for _, want := range expected {
		if !have[want] {
			return false
		}
	}
	return true
}

func nftTableHasAllPorts(tableText string, ports []int) bool {
	for _, p := range ports {
		ps := strconv.Itoa(p)
		if !strings.Contains(tableText, " "+ps+" ") && !strings.Contains(tableText, " "+ps+",") && !strings.Contains(tableText, ","+ps) && !strings.Contains(tableText, "{ "+ps+" }") && !strings.Contains(tableText, "dport "+ps) {
			return false
		}
	}
	return true
}

func iptablesRuleCoversPorts(ruleLine string, ports []int) bool {
	for _, p := range ports {
		ps := strconv.Itoa(p)
		if strings.Contains(ruleLine, "--dport "+ps) {
			continue
		}
		if _, after, ok := strings.Cut(ruleLine, "--dports "); ok {
			portList, _, _ := strings.Cut(after, " ")
			if slices.Contains(strings.Split(portList, ","), ps) {
				continue
			}
		}
		return false
	}
	return true
}
