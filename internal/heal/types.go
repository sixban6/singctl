// 文件职责：定义三层安全自愈状态报告、策略配置、无副作用态势扫描、执行历史原子持久化及 systemd timer 管理。
package heal

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PostureHealthy        = "healthy"
	PostureUpdatesPending = "updates_pending"
	PostureRebootRequired = "reboot_required"
	healServicePath       = "/etc/systemd/system/singctl-heal.service"
	healTimerPath         = "/etc/systemd/system/singctl-heal.timer"
)

type ComponentCheck struct {
	Name           string `json:"name"`
	DisplayName    string `json:"displayName"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	Installed      bool   `json:"installed"`
	HasUpdate      bool   `json:"hasUpdate"`
}
type CoreLayerStatus struct {
	Components   []ComponentCheck `json:"components"`
	PendingCount int              `json:"pendingCount"`
	Healthy      bool             `json:"healthy"`
}
type OSLayerStatus struct {
	Distro             string   `json:"distro"`
	PackageManager     string   `json:"packageManager"`
	OpenWrtProtected   bool     `json:"openwrtProtected,omitempty"`
	SecurityUpdates    []string `json:"securityUpdates"`
	SecurityCount      int      `json:"securityCount"`
	StaleServices      []string `json:"staleServices"`
	LastAptCacheUpdate string   `json:"lastAptCacheUpdate,omitempty"`
	Healthy            bool     `json:"healthy"`
}
type KernelLayerStatus struct {
	RunningKernel   string   `json:"runningKernel"`
	InstalledKernel string   `json:"installedKernel,omitempty"`
	RebootRequired  bool     `json:"rebootRequired"`
	RebootReason    string   `json:"rebootReason,omitempty"`
	AffectedPkgs    []string `json:"affectedPkgs,omitempty"`
	Healthy         bool     `json:"healthy"`
}
type TimerStatus struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Active    bool   `json:"active"`
	Schedule  string `json:"schedule"`
	NextRun   string `json:"nextRun,omitempty"`
	LastRun   string `json:"lastRun,omitempty"`
}
type HealPolicy struct {
	AutoHealEnabled bool   `json:"autoHealEnabled"`
	Schedule        string `json:"schedule"`
	AutoReboot      bool   `json:"autoReboot"`
}

func DefaultPolicy() HealPolicy {
	return HealPolicy{Schedule: "*-*-* 04:00:00"}
}

type LayerActionDetail struct {
	Layer      string `json:"layer"`
	Target     string `json:"target"`
	Success    bool   `json:"success"`
	Updated    bool   `json:"updated"`
	RolledBack bool   `json:"rolledBack,omitempty"`
	Message    string `json:"message"`
}
type HealHistoryItem struct {
	Timestamp      string              `json:"timestamp"`
	Trigger        string              `json:"trigger"`
	Success        bool                `json:"success"`
	DurationMs     int64               `json:"durationMs"`
	Summary        string              `json:"summary"`
	Actions        []LayerActionDetail `json:"actions"`
	RebootRequired bool                `json:"rebootRequired"`
}
type StatusReport struct {
	CheckedAt    string               `json:"checkedAt"`
	Posture      string               `json:"posture"`
	PostureLabel string               `json:"postureLabel"`
	Core         CoreLayerStatus      `json:"core"`
	OS           OSLayerStatus        `json:"os"`
	Kernel       KernelLayerStatus    `json:"kernel"`
	Firewall     *FirewallLayerStatus `json:"firewall,omitempty"`
	Timer        TimerStatus          `json:"timer"`
	Policy       HealPolicy           `json:"policy"`
	History      []HealHistoryItem    `json:"history"`
}
type RunOptions struct {
	ConfigPath        string
	CurrentSingctlVer string
	CheckOnly         bool
	AllowReboot       bool
	Trigger           string
	AsyncWebRestart   bool
}
type RunResult struct {
	Execution HealHistoryItem `json:"execution"`
	Status    StatusReport    `json:"status"`
}
type PersistedHealState struct {
	Policy     HealPolicy        `json:"policy"`
	LastStatus *StatusReport     `json:"lastStatus,omitempty"`
	History    []HealHistoryItem `json:"history"`
}

var (
	stateMu               sync.Mutex
	validCalendarRe       = regexp.MustCompile(`^[A-Za-z0-9*:,\- /._~]+$`)
	knownCalendarKeywords = map[string]bool{
		"minutely": true, "hourly": true, "daily": true, "monthly": true,
		"weekly": true, "yearly": true, "annually": true, "quarterly": true, "semiannually": true,
	}
	CriticalSecurityPkgPrefixes = []string{
		"openssl", "libssl", "libc6", "glibc", "openssh-", "ca-certificates",
		"curl", "libcurl", "gnutls", "libgnutls", "systemd", "sudo", "linux-image-",
	}
)

// ResolveStateFilePath locates security_heal.json alongside singctl.yaml.
func ResolveStateFilePath(configPath string) string {
	if strings.TrimSpace(configPath) != "" {
		return filepath.Join(filepath.Dir(configPath), "security_heal.json")
	}
	if st, err := os.Stat("/etc/singctl"); err == nil && st.IsDir() {
		return "/etc/singctl/security_heal.json"
	}
	return filepath.Join(os.TempDir(), "singctl-heal", "security_heal.json")
}
func LoadPersistedState(statePath string) PersistedHealState {
	stateMu.Lock()
	defer stateMu.Unlock()
	return readStateUnlocked(statePath)
}
func readStateUnlocked(statePath string) PersistedHealState {
	def := PersistedHealState{
		Policy: DefaultPolicy(), History: []HealHistoryItem{}}
	raw, err := os.ReadFile(statePath)
	if err != nil || len(raw) == 0 {
		return def
	}
	var st PersistedHealState
	if json.Unmarshal(raw, &st) != nil {
		return def
	}
	st.Policy.Schedule = cmp.Or(strings.TrimSpace(st.Policy.Schedule), DefaultPolicy().Schedule)
	if st.History == nil {
		st.History = []HealHistoryItem{}
	}
	return st
}
func updateStateFile(configPath string, mutate func(*PersistedHealState)) error {
	statePath := ResolveStateFilePath(configPath)
	stateMu.Lock()
	defer stateMu.Unlock()
	st := readStateUnlocked(statePath)
	mutate(&st)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(statePath, data)
}

// SavePolicy updates the persisted HealPolicy with 0600 permissions.
func SavePolicy(configPath string, policy HealPolicy) error {
	policy.Schedule = cmp.Or(strings.TrimSpace(policy.Schedule), DefaultPolicy().Schedule)
	return updateStateFile(configPath, func(st *PersistedHealState) {
		st.Policy = policy
	})
}

// RecordExecution appends a HealHistoryItem (retaining the latest 30 entries) and snapshots StatusReport.
func RecordExecution(configPath string, item HealHistoryItem, report *StatusReport) error {
	return updateStateFile(configPath, func(st *PersistedHealState) {
		item.Timestamp = cmp.Or(item.Timestamp, time.Now().Format(time.RFC3339))
		st.History = append([]HealHistoryItem{item}, st.History...)
		if len(st.History) > 30 {
			st.History = st.History[:30]
		}
		if report != nil {
			cp := *report
			cp.History, cp.Policy = st.History, st.Policy
			st.LastStatus = &cp
		}
	})
}

// ValidateSchedule guards against systemd unit injection and malformed OnCalendar strings.
func ValidateSchedule(schedule string) error {
	s := strings.TrimSpace(schedule)
	if s == "" {
		return errors.New("定时调度表达式不能为空")
	}
	if len(s) > 64 || strings.ContainsAny(s, "\r\n\t") || !validCalendarRe.MatchString(s) ||
		(!knownCalendarKeywords[strings.ToLower(s)] && !strings.ContainsAny(s, "0123456789")) {
		return errors.New("无效的 systemd OnCalendar 表达式 (示例: *-*-* 04:00:00)")
	}
	return nil
}

// GetTimerStatus inspects systemd for singctl-heal.timer status without resident memory overhead.
func GetTimerStatus(fallbackSchedule string) TimerStatus {
	st := TimerStatus{
		Supported: runtime.GOOS == "linux" && hasBinary("systemctl") && !isOpenWrtSystem(),
		Schedule:  cmp.Or(strings.TrimSpace(fallbackSchedule), DefaultPolicy().Schedule),
	}
	if !st.Supported {
		return st
	}
	if raw, err := os.ReadFile(healTimerPath); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if after, ok := strings.CutPrefix(strings.TrimSpace(line), "OnCalendar="); ok {
				st.Schedule = strings.TrimSpace(after)
				break
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mgr := servicemgr.NewSystemd(nil)
	st.Enabled, st.Active = mgr.IsEnabled(ctx, "singctl-heal.timer"), mgr.IsActive(ctx, "singctl-heal.timer")
	if props, err := mgr.ShowProperties(ctx, 2*time.Second, "singctl-heal.timer", "NextElapseUSecRealtime", "LastTriggerUSec"); err == nil {
		st.NextRun, st.LastRun = props["NextElapseUSecRealtime"], props["LastTriggerUSec"]
	}
	return st
}

// ApplyPolicy updates security_heal.json and installs/enables or disables singctl-heal.timer accordingly.
func ApplyPolicy(configPath string, policy HealPolicy) (TimerStatus, error) {
	policy.Schedule = cmp.Or(strings.TrimSpace(policy.Schedule), DefaultPolicy().Schedule)
	if err := ValidateSchedule(policy.Schedule); err != nil {
		return TimerStatus{}, err
	}
	if err := SavePolicy(configPath, policy); err != nil {
		return TimerStatus{}, fmt.Errorf("保存安全自愈策略失败: %w", err)
	}
	if runtime.GOOS != "linux" || !hasBinary("systemctl") || isOpenWrtSystem() {
		return GetTimerStatus(policy.Schedule), nil
	}
	var err error
	if policy.AutoHealEnabled {
		err = installAndEnableTimer(configPath, policy)
	} else {
		mgr, ctx := servicemgr.NewSystemd(nil), context.Background()
		_ = mgr.DisableNow(ctx, "singctl-heal.timer")
		_ = os.Remove(healTimerPath)
		_ = os.Remove(healServicePath)
		_ = mgr.DaemonReload(ctx)
	}
	return GetTimerStatus(policy.Schedule), err
}
func installAndEnableTimer(configPath string, policy HealPolicy) error {
	exePath := "/usr/local/bin/singctl"
	if cur, err := updater.ResolveExecutablePath(); err == nil && strings.TrimSpace(cur) != "" {
		if _, sErr := os.Stat(cur); sErr == nil {
			exePath = cur
		}
	}
	rebootFlag := ""
	if policy.AutoReboot {
		rebootFlag = " --reboot-if-needed"
	}
	for _, u := range []struct {
		path, body string
	}{
		{healServicePath, fmt.Sprintf("[Unit]\nDescription=SingCtl 3-Layer Automated Security Self-Healing Task\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nKillMode=process\nExecStart=%s sr heal --trigger timer%s -c %s\nNice=10\nIOSchedulingClass=best-effort\n",
			exePath, rebootFlag, cmp.Or(strings.TrimSpace(configPath), "/etc/singctl/singctl.yaml"))},
		{healTimerPath, fmt.Sprintf("[Unit]\nDescription=Daily Maintenance Schedule for SingCtl Security Self-Healing\n\n[Timer]\nOnCalendar=%s\nRandomizedDelaySec=15m\nPersistent=true\nUnit=singctl-heal.service\n\n[Install]\nWantedBy=timers.target\n", strings.TrimSpace(policy.Schedule))},
	} {
		if err := os.WriteFile(u.path, []byte(u.body), 0644); err != nil {
			return fmt.Errorf("写入 %s 失败: %w", u.path, err)
		}
	}
	mgr, ctx := servicemgr.NewSystemd(nil), context.Background()
	if err := mgr.DaemonReload(ctx); err != nil {
		return fmt.Errorf("systemctl daemon-reload 失败: %w", err)
	}
	if err := mgr.EnableNow(ctx, "singctl-heal.timer"); err != nil {
		return fmt.Errorf("启用 singctl-heal.timer 失败: %w", err)
	}
	return nil
}

// Scan inspects all 3 security layers + systemd timer + persisted policy/history without mutating system state.
func Scan(ctx context.Context, configPath string, currentSingctlVer string) StatusReport {
	var cfg *config.Config
	if strings.TrimSpace(configPath) != "" {
		cfg, _ = config.Load(configPath)
	}
	if cfg == nil {
		cfg, _ = config.Load("/etc/singctl/singctl.yaml")
	}
	persisted := LoadPersistedState(ResolveStateFilePath(configPath))
	var (
		coreStatus   CoreLayerStatus
		osStatus     OSLayerStatus
		kernelStatus KernelLayerStatus
		fwStatus     *FirewallLayerStatus
		timerStatus  TimerStatus
		wg           sync.WaitGroup
	)
	wg.Go(func() { coreStatus = scanCoreLayer(ctx, cfg, currentSingctlVer) })
	wg.Go(func() { osStatus = scanOSLayer(ctx) })
	wg.Go(func() { kernelStatus = scanKernelLayer() })
	wg.Go(func() { fwStatus = scanFirewallLayer(ctx, cfg) })
	wg.Go(func() { timerStatus = GetTimerStatus(persisted.Policy.Schedule) })
	wg.Wait()
	policy := persisted.Policy
	if timerStatus.Supported && timerStatus.Enabled {
		policy.AutoHealEnabled = true
	}
	posture, label := evaluatePostureWithFirewall(coreStatus, osStatus, kernelStatus, fwStatus)
	return StatusReport{CheckedAt: time.Now().Format(time.RFC3339), Posture: posture, PostureLabel: label, Core: coreStatus, OS: osStatus, Kernel: kernelStatus, Firewall: fwStatus, Timer: timerStatus, Policy: policy, History: persisted.History}
}
func evaluatePosture(core CoreLayerStatus, osLayer OSLayerStatus, kernel KernelLayerStatus) (string, string) {
	return evaluatePostureWithFirewall(core, osLayer, kernel, nil)
}
func evaluatePostureWithFirewall(core CoreLayerStatus, osLayer OSLayerStatus, kernel KernelLayerStatus, fw *FirewallLayerStatus) (string, string) {
	if !core.Healthy || !osLayer.Healthy || (fw != nil && !fw.Healthy) {
		return PostureUpdatesPending, "发现待修复更新"
	}
	if !kernel.Healthy || kernel.RebootRequired {
		return PostureRebootRequired, "补丁已装·待重启生效"
	}
	return PostureHealthy, "三层防线已全面免疫"
}
func scanCoreLayer(_ context.Context, cfg *config.Config, currentSingctlVer string) CoreLayerStatus {
	mirror := ""
	if cfg != nil {
		mirror = cfg.GitHub.MirrorURL
	}
	relClient := release.NewClient(mirror)
	if deploy.ReleaseClient != nil {
		relClient.HTTP = deploy.ReleaseClient
	}
	curSingctl := strings.TrimPrefix(strings.TrimSpace(currentSingctlVer), "v")
	if diskVer := querySingctlVersion("/usr/local/bin/singctl", "/usr/bin/singctl"); diskVer != "" &&
		(curSingctl == "" || curSingctl == "dev" || compareVersionTokens(curSingctl, diskVer) < 0) {
		curSingctl = diskVer
	}
	if curSingctl == "" || curSingctl == "dev" {
		curSingctl = cmp.Or(querySingctlVersion("singctl"), curSingctl)
	}
	specs := []struct {
		name, display string
	}{
		{"singctl", "SingCtl 主控/订阅内核"}, {"singbox", "sing-box 代理核心"},
		{"caddy", "Caddy 网关 (TLS/L4)"}, {"warp", "WARP (wireproxy)"},
	}
	checks := make([]ComponentCheck, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Go(func() {
			if sp.name == "singctl" {
				latest := curSingctl
				if tag, err := relClient.FetchLatestTag(context.Background(), constant.GitHubRepo); err == nil && strings.TrimSpace(tag) != "" {
					latest = strings.TrimPrefix(strings.TrimSpace(tag), "v")
				}
				installed := curSingctl != ""
				checks[i] = ComponentCheck{Name: "singctl", DisplayName: sp.display, CurrentVersion: cmp.Or(curSingctl, "dev"), LatestVersion: cmp.Or(latest, curSingctl, "dev"), Installed: installed, HasUpdate: installed && curSingctl != "dev" && compareVersionTokens(curSingctl, latest) < 0}
				return
			}
			res, err := deploy.CheckComponentUpdate(sp.name, cfg)
			if err != nil || res == nil {
				checks[i] = ComponentCheck{Name: sp.name, DisplayName: sp.display, CurrentVersion: "未知", LatestVersion: "未知"}
				return
			}
			installed := res.CurrentVersion != "" && res.CurrentVersion != "未安装"
			checks[i] = ComponentCheck{Name: sp.name, DisplayName: sp.display, CurrentVersion: cmp.Or(res.CurrentVersion, "未安装"), LatestVersion: cmp.Or(res.LatestVersion, res.CurrentVersion), Installed: installed, HasUpdate: installed && res.HasUpdate}
		})
	}
	wg.Wait()
	pending := 0
	for _, c := range checks {
		if c.HasUpdate {
			pending++
		}
	}
	return CoreLayerStatus{Components: checks, PendingCount: pending, Healthy: pending == 0}
}
func scanOSLayer(ctx context.Context) OSLayerStatus {
	distro := runtime.GOOS
	if runtime.GOOS == "linux" {
		distro = "Linux"
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				if after, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
					distro = strings.Trim(after, `"'`)
					break
				}
			}
		}
	}
	st := OSLayerStatus{Distro: distro, PackageManager: "unknown", SecurityUpdates: []string{}, StaleServices: []string{}, Healthy: true}
	if runtime.GOOS != "linux" {
		return st
	}
	if isOpenWrtSystem() {
		st.PackageManager, st.OpenWrtProtected = "opkg", true
		return st
	}
	cCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	runPkgCmd := func(name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(cCtx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		return cmd.CombinedOutput()
	}
	switch {
	case hasBinary("apt-get"):
		st.PackageManager = "apt"
		if fi, err := os.Stat("/var/cache/apt/pkgcache.bin"); err == nil {
			st.LastAptCacheUpdate = fi.ModTime().Format(time.RFC3339)
		}
		if out, err := runPkgCmd("apt-get", "-s", "-o", "Debug::NoLocking=true", "-o", "Dir::Log::Planner=/dev/null", "upgrade"); err == nil {
			st.SecurityUpdates = ParseAptSimulateSecurityUpdates(string(out))
		}
	case hasBinary("dnf"):
		st.PackageManager = "dnf"
		out, _ := runPkgCmd("dnf", "check-update", "--security", "-q")
		st.SecurityUpdates = ParseDnfSecurityCheckUpdate(string(out))
	}
	st.SecurityCount, st.StaleServices = len(st.SecurityUpdates), ScanStaleSharedLibraryServices()
	st.Healthy = st.SecurityCount == 0 && len(st.StaleServices) == 0
	return st
}

// ParseAptSimulateSecurityUpdates extracts security-related package names from `apt-get -s upgrade` output.
func ParseAptSimulateSecurityUpdates(raw string) []string {
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "Inst ") {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) >= 2 {
			lowerPkg := strings.ToLower(fields[1])
			if strings.Contains(strings.ToLower(trimmed), "security") || slices.ContainsFunc(CriticalSecurityPkgPrefixes, func(pfx string) bool {
				return strings.HasPrefix(lowerPkg, pfx)
			}) {
				seen[fields[1]] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// ParseDnfSecurityCheckUpdate extracts package names from `dnf check-update --security -q`.
func ParseDnfSecurityCheckUpdate(raw string) []string {
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Last metadata") || strings.HasPrefix(trimmed, "Obsoleting") {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) >= 3 {
			if idx := strings.LastIndex(fields[0], "."); idx > 0 {
				seen[fields[0][:idx]] = true
			} else {
				seen[fields[0]] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// ScanStaleSharedLibraryServices inspects /proc/[pid]/maps for core services still holding (deleted) .so files in RAM.
func ScanStaleSharedLibraryServices() []string {
	if runtime.GOOS != "linux" {
		return []string{}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []string{}
	}
	staleSet := make(map[string]bool)
	for _, ent := range entries {
		pid := ent.Name()
		if !ent.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		commBytes, err := os.ReadFile(filepath.Join("/proc", pid, "comm"))
		if err != nil {
			continue
		}
		svc := mapProcessToServiceUnit(pid, strings.TrimSpace(string(commBytes)))
		if svc == "" || staleSet[svc] {
			continue
		}
		if exeLink, err := os.Readlink(filepath.Join("/proc", pid, "exe")); err == nil && (strings.Contains(exeLink, "(deleted)") || strings.Contains(exeLink, ".backup")) {
			staleSet[svc] = true
			continue
		}
		if mapsBytes, err := os.ReadFile(filepath.Join("/proc", pid, "maps")); err == nil && HasDeletedSharedLibInMaps(string(mapsBytes)) {
			staleSet[svc] = true
		}
	}
	return slices.Sorted(maps.Keys(staleSet))
}

// HasDeletedSharedLibInMaps returns true if a /proc/<pid>/maps snapshot contains a `(deleted)` .so mapping.
func HasDeletedSharedLibInMaps(mapsContent string) bool {
	for line := range strings.SplitSeq(mapsContent, "\n") {
		if strings.Contains(line, "(deleted)") && strings.Contains(line, ".so") {
			return true
		}
	}
	return false
}
func MapProcessToServiceUnit(pid, comm string) string {
	return mapProcessToServiceUnit(pid, comm)
}
func mapProcessToServiceUnit(pid, comm string) string {
	switch comm {
	case "sing-box", "caddy", "wireproxy", "sshd":
		return comm
	case "fail2ban-server":
		return "fail2ban"
	case "singctl":
		cmdline, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		s := strings.ReplaceAll(string(cmdline), "\x00", " ")
		if strings.Contains(s, " sub") {
			return "singctl-sub"
		}
		if strings.Contains(s, " ui") || strings.Contains(s, " web") {
			return "singctl-ui"
		}
	}
	return ""
}
func scanKernelLayer() KernelLayerStatus {
	st := KernelLayerStatus{Healthy: true}
	uCtx, uCancel := context.WithTimeout(context.Background(), 2*time.Second)
	out, err := exec.CommandContext(uCtx, "uname", "-r").Output()
	uCancel()
	if err == nil {
		st.RunningKernel = strings.TrimSpace(string(out))
	}
	if runtime.GOOS != "linux" || isOpenWrtSystem() {
		return st
	}
	matches, _ := filepath.Glob("/boot/vmlinuz-*")
	for _, m := range matches {
		if base := filepath.Base(m); !strings.Contains(base, "rescue") {
			ver := strings.TrimPrefix(base, "vmlinuz-")
			if st.InstalledKernel == "" || compareVersionTokens(st.InstalledKernel, ver) < 0 {
				st.InstalledKernel = ver
			}
		}
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		st.RebootRequired = true
		if rawPkgs, pErr := os.ReadFile("/var/run/reboot-required.pkgs"); pErr == nil {
			seen := make(map[string]bool)
			for line := range strings.SplitSeq(string(rawPkgs), "\n") {
				if p := strings.TrimSpace(line); p != "" && !seen[p] {
					seen[p] = true
					st.AffectedPkgs = append(st.AffectedPkgs, p)
				}
			}
		}
	}
	if st.RunningKernel != "" && st.InstalledKernel != "" && st.RunningKernel != st.InstalledKernel && compareVersionTokens(st.RunningKernel, st.InstalledKernel) < 0 {
		st.RebootRequired, st.RebootReason = true, "检测到新内核安全补丁待重启加载 ("+st.RunningKernel+" → "+st.InstalledKernel+")"
	} else if st.RebootRequired && st.RebootReason == "" {
		st.RebootReason = "系统标记 /var/run/reboot-required 待重启生效底层安全更新"
	}
	st.Healthy = !st.RebootRequired
	return st
}

// CompareKernelVersions returns -1 if a < b, 0 if a == b, +1 if a > b using natural alphanumeric token ordering.
func CompareKernelVersions(a, b string) int {
	return compareVersionTokens(a, b)
}
func compareVersionTokens(a, b string) int {
	ta, tb := splitAlphaNumTokens(strings.TrimPrefix(strings.TrimSpace(a), "v")), splitAlphaNumTokens(strings.TrimPrefix(strings.TrimSpace(b), "v"))
	for i := range max(len(ta), len(tb)) {
		var sa, sb string
		if i < len(ta) {
			sa = ta[i]
		}
		if i < len(tb) {
			sb = tb[i]
		}
		if sa == sb {
			continue
		}
		na, errA := strconv.Atoi(sa)
		nb, errB := strconv.Atoi(sb)
		if errA == nil && errB == nil {
			if c := cmp.Compare(na, nb); c != 0 {
				return c
			}
			continue
		}
		return cmp.Compare(sa, sb)
	}
	return 0
}
func splitAlphaNumTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	lastDigit := false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			flush()
			continue
		}
		isDigit := r >= '0' && r <= '9'
		if i > 0 && cur.Len() > 0 && isDigit != lastDigit {
			flush()
		}
		cur.WriteRune(r)
		lastDigit = isDigit
	}
	flush()
	return tokens
}
func isOpenWrtSystem() bool      { return sysinfo.IsOpenWrt() }
func hasBinary(name string) bool { _, err := exec.LookPath(name); return err == nil }
func querySingctlVersion(bins ...string) string {
	for _, bin := range bins {
		if strings.HasPrefix(bin, "/") {
			if _, err := os.Stat(bin); err != nil {
				continue
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
		cancel()
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if idx := strings.Index(line, "SingCtl v"); idx != -1 {
				if fields := strings.Fields(line[idx:]); len(fields) >= 2 {
					ver, _, _ := strings.Cut(strings.TrimPrefix(fields[1], "v"), "\x1b")
					return strings.TrimSpace(ver)
				}
			}
		}
	}
	return ""
}
