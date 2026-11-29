// 文件职责：管理守护进程路径、PID 原子锁、进程校验、后台派生、日志轮转、运行态快照（StateStore）与重启限流器（RestartLimiter）。
package daemon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"singctl/internal/common/execx"
	"singctl/internal/common/fsx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	"singctl/internal/homedomain"
	"singctl/internal/logger"
	"singctl/internal/tailscale"
	"singctl/internal/updater"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PidFileName                       = "singctl-daemon.pid"
	logFileName                       = "singctl-daemon.log"
	StateFileName                     = "singctl-daemon.state"
	WebEmbeddedFileName               = "singctl-web.embedded"
	maxRecentWatchdogEvents           = 25
	DefaultMaxRestarts                = 3
	defaultTimeWindow                 = time.Hour
	defaultDaemonCmdTimeout           = execx.DefaultProbeTimeout
	defaultDaemonRunTimeout           = 30 * time.Second
	defaultSubSyncCheckLimit          = 15 * time.Second
	UnifiedDaemonMaxMemBytes   uint64 = sysinfo.LowMemoryThresholdBytes
	UnifiedDaemonMaxAvailBytes uint64 = sysinfo.LowMemoryAvailableThresholdBytes
	EnvUnifiedDaemon                  = "SINGCTL_UNIFIED_DAEMON"
	EnvFromWebUI                      = "SINGCTL_FROM_WEBUI"
	EnvDeferWebHandoff                = "SINGCTL_DEFER_WEB_HANDOFF"
)

var (
	ErrDaemonAlreadyRunning = errors.New("daemon already running")
	PidFilePathOverride     string
	StateFilePathOverride   string
	DaemonLogPathOverride   string
	WebEmbeddedPathOverride string
	ExpectedProcNameFn      = defaultProcName
	defaultStateStore       = &StateStore{}
	watchdogLogLineRe       = regexp.MustCompile(`^\[([0-9-]+ [0-9:]+)\] \[WATCHDOG\] action=([^\s]+) healthy=(true|false) reason=(.*?) detail=(.*?) restart_result=(.*)$`)
	ruleSetLogLineRe        = regexp.MustCompile(`^([0-9/]+ [0-9:]+) \[INFO\] \[RuleSet\] Background silent refresh completed: (.*)$`)
)

type Paths struct{ PidFile, StateFile, LogFile, WebEmbeddedFile, WebLogFile string }

func DefaultPaths() Paths {
	return Paths{
		PidFile: GetPidFilePath(), StateFile: GetStateFilePath(), LogFile: GetDaemonLogPath(),
		WebEmbeddedFile: GetWebEmbeddedPath(), WebLogFile: filepath.Join(defaultTempDir(), "singctl-web.log"),
	}
}
func defaultProcName() string {
	if p, err := os.Executable(); err == nil {
		return SanitizeProcName(p)
	}
	return "singctl"
}
func stripProcSuffixes(s string) string {
	for {
		if t := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, " (deleted)"), ".backup"), ".exe"); t != s {
			s = t
		} else {
			return t
		}
	}
}

// SanitizeProcName 剥离自更新残留后缀提取纯净进程名。
func SanitizeProcName(exePath string) string {
	if p := stripProcSuffixes(strings.TrimSpace(exePath)); p != "" {
		if name := stripProcSuffixes(filepath.Base(p)); name != "" && name != "." && name != "/" {
			return name
		}
	}
	return "singctl"
}
func extractPositionalSubcommands(args []string) []string {
	var out []string
	for i := 1; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" || strings.HasPrefix(a, "-") {
			if a == "-c" || a == "--config" || a == "-l" || a == "--listen" {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}
func IsDaemonStartCmdline(args []string) bool {
	subs := extractPositionalSubcommands(args)
	return len(subs) >= 2 && (subs[0] == "dm" || subs[0] == "daemon") && subs[1] == "start"
}
func IsConflictingSingctlSubcommand(args []string) bool {
	subs := extractPositionalSubcommands(args)
	return len(subs) > 0 && slices.Contains([]string{"web", "w", "sr", "server", "sub", "subhub", "update", "u", "fleet", "fl"}, subs[0])
}
func defaultTempDir() string {
	if runtime.GOOS == "windows" {
		return os.Getenv("TEMP")
	}
	return "/tmp"
}
func GetPidFilePath() string {
	return cmp.Or(PidFilePathOverride, filepath.Join(defaultTempDir(), PidFileName))
}
func GetStateFilePath() string {
	return cmp.Or(StateFilePathOverride, filepath.Join(defaultTempDir(), StateFileName))
}
func GetDaemonLogPath() string {
	return cmp.Or(DaemonLogPathOverride, filepath.Join(defaultTempDir(), logFileName))
}
func GetWebEmbeddedPath() string {
	return cmp.Or(WebEmbeddedPathOverride, filepath.Join(defaultTempDir(), WebEmbeddedFileName))
}
func ProcessExists(pid int) bool                { return proc.IsAlive(pid) }
func WritePidFile() error                       { return WritePidFileAt(GetPidFilePath()) }
func WritePidFileAt(p string) error             { return fsx.WriteAtomic0600(p, []byte(strconv.Itoa(os.Getpid()))) }
func RemovePidFile() error                      { return RemovePidFileAt(GetPidFilePath()) }
func RemovePidFileAt(p string) error            { return removeFileIfExists(p) }
func RemoveWebEmbeddedFileAt(path string) error { return removeFileIfExists(path) }
func removeFileIfExists(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	return os.Remove(path)
}
func AcquirePidLock() error {
	err := proc.AcquireLinkLock(GetPidFilePath(), []byte(strconv.Itoa(os.Getpid())), func() bool {
		oldPid, rerr := ReadDaemonPid()
		return rerr == nil && DaemonProcessMatches(oldPid)
	})
	if errors.Is(err, proc.ErrLockHeld) {
		return ErrDaemonAlreadyRunning
	}
	return err
}
func ReadDaemonPid() (int, error) {
	return readDaemonPidInternal(GetPidFilePath(), PidFilePathOverride == "")
}
func ReadDaemonPidAt(pidFile string) (int, error) { return readDaemonPidInternal(pidFile, false) }
func readDaemonPidInternal(pidFile string, allowProcFallback bool) (int, error) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		if allowProcFallback && runtime.GOOS == "linux" {
			if orphanPid := findOrphanDaemonPid(); orphanPid > 0 {
				return orphanPid, nil
			}
		}
		return 0, fmt.Errorf("failed to read pid file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("invalid pid in file: %w", err)
	}
	return pid, nil
}
func findOrphanDaemonPid() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	selfPid := os.Getpid()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if pid, err := strconv.Atoi(entry.Name()); err == nil && pid > 0 && pid != selfPid {
			if rawCmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && len(rawCmd) > 0 &&
				IsDaemonStartCmdline(strings.Split(strings.TrimRight(string(rawCmd), "\x00"), "\x00")) && DaemonProcessMatches(pid) {
				return pid
			}
		}
	}
	return 0
}
func IsDaemonRunning() bool {
	pid, err := ReadDaemonPid()
	return err == nil && DaemonProcessMatches(pid)
}
func DaemonProcessMatches(pid int) bool {
	if !ProcessExists(pid) {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	expected := ExpectedProcNameFn()
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		comm := strings.TrimSpace(string(b))
		if comm != expected && !(len(expected) > 15 && comm == expected[:15]) {
			return false
		}
		if rawCmd, cErr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); cErr == nil && len(rawCmd) > 0 {
			return !IsConflictingSingctlSubcommand(strings.Split(strings.TrimRight(string(rawCmd), "\x00"), "\x00"))
		}
		return true
	}
	out, err := OutputCmdTimeout(context.Background(), defaultDaemonCmdTimeout, "ps", "-p", strconv.Itoa(pid), "-o", "comm=")
	if err != nil {
		return true
	}
	if name := filepath.Base(strings.TrimSpace(string(out))); name != expected && !strings.HasPrefix(name, expected) {
		return false
	}
	if cmdOut, cErr := OutputCmdTimeout(context.Background(), defaultDaemonCmdTimeout, "ps", "-p", strconv.Itoa(pid), "-o", "command="); cErr == nil {
		return !IsConflictingSingctlSubcommand(strings.Fields(string(cmdOut)))
	}
	return true
}
func StopDaemon() error {
	pid, err := ReadDaemonPid()
	if err != nil {
		_ = RemoveWebEmbeddedFileAt(GetWebEmbeddedPath())
		return nil
	}
	if DaemonProcessMatches(pid) {
		_ = proc.TerminateGracefully(pid, 5*time.Second, 3*time.Second)
	}
	_ = RemovePidFile()
	_ = RemoveWebEmbeddedFileAt(GetWebEmbeddedPath())
	return nil
}
func IsDaemonBinaryStale() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	pid, err := ReadDaemonPid()
	if err != nil || !DaemonProcessMatches(pid) {
		return false
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && (strings.HasSuffix(link, " (deleted)") || strings.HasSuffix(link, ".backup"))
}
func NotifyReload() bool {
	pid, err := ReadDaemonPid()
	return err == nil && DaemonProcessMatches(pid) && notifyPidReload(pid)
}
func RestartDaemon(configPath string) error {
	if IsDaemonRunning() {
		if err := StopDaemon(); err != nil {
			return err
		}
	}
	exe, err := updater.ResolveExecutablePath()
	if err != nil {
		return err
	}
	var args []string
	if strings.TrimSpace(configPath) != "" {
		args = append(args, "--config", configPath)
	}
	args = append(args, "dm", "start")
	env := BuildCleanSubprocessEnv(os.Environ(), "LC_ALL=C")
	if nFile, nErr := os.OpenFile(os.DevNull, os.O_RDWR, 0); nErr == nil {
		defer nFile.Close()
		return execx.RunIO(context.Background(), defaultDaemonRunTimeout, env, nFile, os.Stdout, os.Stderr, exe, args...)
	}
	return execx.RunIO(context.Background(), defaultDaemonRunTimeout, env, nil, os.Stdout, os.Stderr, exe, args...)
}
func IsSingBoxRunning() bool {
	if runtime.GOOS == "windows" {
		out, err := OutputCmdTimeout(context.Background(), defaultDaemonCmdTimeout, "tasklist", "/FI", "IMAGENAME eq sing-box.exe", "/NH")
		return err == nil && bytes.Contains(out, []byte("sing-box.exe"))
	}
	return proc.PgrepMatch("sing-box")
}

// WebEmbeddedState 持久化在 /tmp/singctl-web.embedded 中的内嵌 WebUI 运行状态（0600 权限）。
type WebEmbeddedState struct {
	Pid        int    `json:"pid"`
	Listen     string `json:"listen"`
	ConfigPath string `json:"config_path,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
}

func IsLowMemoryMemInfo(mi sysinfo.MemInfo) bool { return sysinfo.IsLowMemoryMemInfo(mi) }
func ShouldEnableUnifiedDaemon(mi sysinfo.MemInfo, envVal string) bool {
	switch strings.ToLower(strings.TrimSpace(envVal)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return IsLowMemoryMemInfo(mi)
	}
}
func IsLowMemoryDevice() bool {
	mi, _ := sysinfo.ReadMemInfo()
	return ShouldEnableUnifiedDaemon(mi, os.Getenv(EnvUnifiedDaemon))
}
func WriteWebEmbeddedStateAt(path string, st WebEmbeddedState) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(path, b)
}
func ReadWebEmbeddedStateAt(embeddedPath, statePath, pidPath string, pidAlive func(int) bool) (WebEmbeddedState, bool) {
	if pidAlive == nil {
		pidAlive = DaemonProcessMatches
	}
	if strings.TrimSpace(embeddedPath) != "" {
		if raw, err := os.ReadFile(embeddedPath); err == nil && len(raw) > 0 {
			var st WebEmbeddedState
			if json.Unmarshal(raw, &st) == nil && st.Pid > 0 && strings.TrimSpace(st.Listen) != "" {
				if pidAlive(st.Pid) {
					return st, true
				}
				return WebEmbeddedState{}, false
			}
		}
	}
	if strings.TrimSpace(statePath) == "" || strings.TrimSpace(pidPath) == "" {
		return WebEmbeddedState{}, false
	}
	pid, err := ReadDaemonPidAt(pidPath)
	if err != nil && pidPath == GetPidFilePath() {
		pid, err = ReadDaemonPid()
	}
	if err != nil || pid <= 0 || !pidAlive(pid) {
		return WebEmbeddedState{}, false
	}
	snap := NewStateStore(Paths{PidFile: pidPath, StateFile: statePath}).Load()
	if !snap.WebEmbedded || strings.TrimSpace(snap.WebEmbeddedListen) == "" {
		return WebEmbeddedState{}, false
	}
	return WebEmbeddedState{Pid: pid, Listen: snap.WebEmbeddedListen, StartedAt: snap.StartedAt}, true
}
func ReadWebEmbeddedState() (WebEmbeddedState, bool) {
	return ReadWebEmbeddedStateAt(GetWebEmbeddedPath(), GetStateFilePath(), GetPidFilePath(), DaemonProcessMatches)
}
func BuildDaemonSpawnEnv(parentEnv []string) []string {
	var extra []string
	for _, kv := range parentEnv {
		if (kv == EnvFromWebUI+"=1" || kv == EnvDeferWebHandoff+"=1") && len(extra) == 0 {
			extra = append(extra, EnvDeferWebHandoff+"=1")
		}
	}
	out := BuildCleanSubprocessEnv(parentEnv, extra...)
	return append(out, EnvDaemonized+"=1")
}
func BuildCleanSubprocessEnv(parentEnv []string, extra ...string) []string {
	if parentEnv == nil {
		parentEnv = os.Environ()
	}
	drop := map[string]struct{}{EnvDaemonized: {}}
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
			drop[k] = struct{}{}
		}
	}
	out := make([]string, 0, len(parentEnv)+len(extra))
	for _, kv := range parentEnv {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, shouldDrop := drop[k]; !shouldDrop {
				out = append(out, kv)
			}
		}
	}
	for _, kv := range extra {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" && k != EnvDaemonized && v != "" {
			out = append(out, kv)
		}
	}
	return out
}
func (d *Daemon) spawn() error {
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Env = BuildDaemonSpawnEnv(os.Environ())
	proc.SetDetachedAttr(cmd)
	devNull := "/dev/null"
	if runtime.GOOS == "windows" {
		devNull = "NUL"
	}
	nullFile, err := os.OpenFile(devNull, os.O_RDWR, 0)
	if err != nil {
		_ = RemovePidFile()
		return err
	}
	defer nullFile.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nullFile, nullFile, nullFile
	var readyR *os.File
	if runtime.GOOS != "windows" {
		if r, w, pErr := os.Pipe(); pErr == nil {
			readyR, cmd.ExtraFiles = r, []*os.File{w}
		}
	}
	if err := cmd.Start(); err != nil {
		logger.Error("failed to daemonize: %v", err)
		_ = RemovePidFile()
		return fmt.Errorf("failed to daemonize: %w", err)
	}
	if readyR == nil {
		logger.Success("Daemon started in background (pid=%d)", cmd.Process.Pid)
		return nil
	}
	if len(cmd.ExtraFiles) > 0 {
		_ = cmd.ExtraFiles[0].Close()
	}
	err = proc.WaitReadyPipe(readyR, 10*time.Second)
	_ = readyR.Close()
	switch {
	case err == nil:
		logger.Success("Daemon started in background (pid=%d)", cmd.Process.Pid)
		return nil
	case errors.Is(err, proc.ErrChildExited):
		_ = RemovePidFile()
		logger.Error("daemon child exited during startup")
		return err
	default:
		logger.Warn("daemon startup not confirmed within timeout; check %s", GetDaemonLogPath())
		return nil
	}
}
func notifyParentReady(ok bool) { proc.NotifyReadyPipeResult(readyFd, ok) }
func (d *Daemon) effectiveMaxDaemonLogBytes() int64 {
	if d != nil && d.lowMemory {
		return MaxLowMemDaemonLogBytes
	}
	return MaxDaemonLogBytes
}
func (d *Daemon) effectiveWebLogPath() string {
	if d != nil && d.webLogOverride != "" {
		return d.webLogOverride
	}
	if d != nil && d.logPathOverride != "" {
		return ""
	}
	return filepath.Join(defaultTempDir(), "singctl-web.log")
}
func openAppendLog0600(logPath string) (*os.File, error) {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0600)
	return f, nil
}
func (d *Daemon) setupLogFile() error {
	logPath := cmp.Or(d.logPathOverride, GetDaemonLogPath())
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}
	_, _ = CleanAndTrimDaemonLog(logPath, d.effectiveMaxDaemonLogBytes())
	if d.lowMemory {
		if webLog := d.effectiveWebLogPath(); webLog != "" {
			_, _ = TrimLogInPlace(webLog, MaxLowMemDaemonLogBytes)
		}
	}
	logFile, err := openAppendLog0600(logPath)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}
	d.logMu.Lock()
	d.logFile = logFile
	if d.logPathOverride == "" {
		logger.SetOutput(logFile)
		logger.SetColor(false)
	}
	d.logMu.Unlock()
	return nil
}
func (d *Daemon) maybeRotateLogFile() {
	for _, sbLog := range []string{constant.SingBoxBasicLogFile, constant.SingBoxSimpleLogFile} {
		if sbLog != "" {
			_, _ = TrimLogInPlace(sbLog, MaxSingBoxLogBytes)
		}
	}
	if d.lowMemory {
		if webLog := d.effectiveWebLogPath(); webLog != "" {
			_, _ = TrimLogInPlace(webLog, MaxLowMemDaemonLogBytes)
		}
	}
	logPath := cmp.Or(d.logPathOverride, GetDaemonLogPath())
	if trimmed, err := CleanAndTrimDaemonLog(logPath, d.effectiveMaxDaemonLogBytes()); err != nil || !trimmed {
		return
	}
	d.logMu.Lock()
	defer d.logMu.Unlock()
	newFile, err := openAppendLog0600(logPath)
	if err != nil {
		return
	}
	if d.logPathOverride == "" {
		logger.SetOutput(newFile)
	}
	if d.logFile != nil {
		_ = d.logFile.Close()
	}
	d.logFile = newFile
}
func OutputCmdTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	return execx.Output(ctx, timeout, name, args...)
}
func CombinedOutputCmdTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	return execx.CombinedOutput(ctx, timeout, name, args...)
}
func RunCmdTimeoutIO(ctx context.Context, timeout time.Duration, stdin, stdout, stderr *os.File, name string, args ...string) error {
	return execx.RunIO(ctx, timeout, nil, stdin, stdout, stderr, name, args...)
}
func (d *Daemon) PreValidateSubSyncConfig(cfgPath, candidateJSON string) (string, []byte, error) {
	tmpFile, err := os.CreateTemp(filepath.Dir(cfgPath), "."+filepath.Base(cfgPath)+".subsync-*")
	if err != nil {
		return "", nil, err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Chmod(0600)
	if _, err := tmpFile.WriteString(candidateJSON); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", nil, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", nil, err
	}
	sbBin, checkTimeout := constant.SingBoxInstallDir, defaultSubSyncCheckLimit
	var baseCtx context.Context
	if d != nil {
		sbBin, baseCtx = cmp.Or(strings.TrimSpace(d.subSyncBinOverride), constant.SingBoxInstallDir), d.ctx
		if d.subSyncCheckTimeout > 0 {
			checkTimeout = d.subSyncCheckTimeout
		}
	}
	out, err := CombinedOutputCmdTimeout(baseCtx, checkTimeout, sbBin, "check", "-c", tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", out, err
	}
	return tmpPath, out, nil
}

type FailoverActiveItem struct {
	Group     string `json:"group"`
	Origin    string `json:"origin"`
	Current   string `json:"current"`
	Since     string `json:"since"`
	LastDelay int    `json:"lastDelayMs,omitempty"`
}
type WatchdogEventRecord struct {
	Time    string `json:"time"`
	Action  string `json:"action"`
	Healthy bool   `json:"healthy"`
	Summary string `json:"summary"`
}
type DaemonRuntimeSnapshot struct {
	Total             int64                               `json:"total"`
	Times             []int64                             `json:"times"`
	DaemonVersion     string                              `json:"daemonVersion,omitempty"`
	StartedAt         string                              `json:"startedAt,omitempty"`
	LastHealthAt      string                              `json:"lastHealthAt,omitempty"`
	LastHealthOK      bool                                `json:"lastHealthOK"`
	LastHealthDetail  string                              `json:"lastHealthDetail,omitempty"`
	LastHealthDelayMs int                                 `json:"lastHealthDelayMs,omitempty"`
	LastSubSyncAt     string                              `json:"lastSubSyncAt,omitempty"`
	LastSubSyncNodeCt int                                 `json:"lastSubSyncNodeCount,omitempty"`
	LastSubSyncResult string                              `json:"lastSubSyncResult,omitempty"`
	LastRuleSetAt     string                              `json:"lastRuleSetAt,omitempty"`
	LastRuleSetResult string                              `json:"lastRuleSetResult,omitempty"`
	LastFailoverAt    string                              `json:"lastFailoverAt,omitempty"`
	ActiveFailovers   []FailoverActiveItem                `json:"activeFailovers,omitempty"`
	TailscaleP2P      *tailscale.P2PRuntimeSnapshot       `json:"tailscaleP2P,omitempty"`
	HomeDomainDNS     *homedomain.ResponderStatus         `json:"homeDomainDns,omitempty"`
	WebEmbedded       bool                                `json:"webEmbedded,omitempty"`
	WebEmbeddedListen string                              `json:"webEmbeddedListen,omitempty"`
	AutoUpdate        map[string]AutoUpdateComponentState `json:"autoUpdate,omitempty"`
	RecentEvents      []WatchdogEventRecord               `json:"recentEvents,omitempty"`
}
type StateStore struct {
	paths Paths
	mu    sync.Mutex
}

func NewStateStore(paths Paths) *StateStore { return &StateStore{paths: paths} }
func (s *StateStore) effectivePaths() Paths {
	def := DefaultPaths()
	if s == nil {
		return def
	}
	return Paths{PidFile: cmp.Or(strings.TrimSpace(s.paths.PidFile), def.PidFile), StateFile: cmp.Or(strings.TrimSpace(s.paths.StateFile), def.StateFile), LogFile: cmp.Or(strings.TrimSpace(s.paths.LogFile), def.LogFile)}
}
func (s *StateStore) Load() DaemonRuntimeSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadUnlocked()
}
func (s *StateStore) loadUnlocked() DaemonRuntimeSnapshot {
	p := s.effectivePaths()
	var snap DaemonRuntimeSnapshot
	if data, err := os.ReadFile(p.StateFile); err == nil && len(data) > 0 {
		var legacy []int64
		if json.Unmarshal(data, &legacy) == nil {
			snap.Times = legacy
		} else {
			_ = json.Unmarshal(data, &snap)
		}
	}
	if len(snap.RecentEvents) == 0 {
		snap.RecentEvents = backfillRecentEventsFromDaemonLog(p.LogFile, maxRecentWatchdogEvents)
	}
	return snap
}
func (s *StateStore) Update(mutator func(*DaemonRuntimeSnapshot)) {
	if mutator == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.effectivePaths()
	snap := s.loadUnlocked()
	mutator(&snap)
	if len(snap.RecentEvents) > maxRecentWatchdogEvents {
		snap.RecentEvents = snap.RecentEvents[len(snap.RecentEvents)-maxRecentWatchdogEvents:]
	}
	if b, err := json.Marshal(snap); err == nil {
		_ = fsx.WriteAtomic0600(p.StateFile, b)
	}
}
func (s *StateStore) AppendEvent(ev WatchdogEventRecord) {
	ev.Time = cmp.Or(ev.Time, time.Now().Format(time.DateTime))
	s.Update(func(snap *DaemonRuntimeSnapshot) { snap.RecentEvents = append(snap.RecentEvents, ev) })
}
func LoadRuntimeSnapshot() DaemonRuntimeSnapshot              { return defaultStateStore.Load() }
func UpdateRuntimeState(mutator func(*DaemonRuntimeSnapshot)) { defaultStateStore.Update(mutator) }
func AppendRuntimeEvent(ev WatchdogEventRecord)               { defaultStateStore.AppendEvent(ev) }
func backfillRecentEventsFromDaemonLog(logPath string, limit int) []WatchdogEventRecord {
	data, err := os.ReadFile(logPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	if len(data) > 128*1024 {
		data = data[len(data)-128*1024:]
	}
	var out []WatchdogEventRecord
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := watchdogLogLineRe.FindStringSubmatch(line); len(m) == 7 {
			ts, action, healthyStr, reason, detail, res := m[1], m[2], m[3], strings.TrimSpace(m[4]), strings.TrimSpace(m[5]), strings.TrimSpace(m[6])
			healthy := healthyStr == "true" || action == "GROUP_FAILBACK" || (action == "SUB_SYNC" && !strings.Contains(res, "rolled back"))
			if res == "" || res == "-" {
				res = cmp.Or(detail, reason)
			}
			out = append(out, WatchdogEventRecord{Time: ts, Action: action, Healthy: healthy, Summary: res})
		} else if m := ruleSetLogLineRe.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, WatchdogEventRecord{Time: strings.ReplaceAll(m[1], "/", "-"), Action: "RULESET_REFRESH", Healthy: true, Summary: strings.TrimSpace(m[2])})
		}
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

type RestartLimiter struct {
	maxRestarts   int
	timeWindow    time.Duration
	restartTimes  []time.Time
	totalRestarts int64
	store         *StateStore
	mu            sync.Mutex
}

func NewRestartLimiter() *RestartLimiter {
	return &RestartLimiter{maxRestarts: DefaultMaxRestarts, timeWindow: defaultTimeWindow, store: defaultStateStore}
}
func NewRestartLimiterWithMax(maxR int) *RestartLimiter {
	rl := NewRestartLimiter()
	if maxR > 0 {
		rl.maxRestarts = maxR
	}
	return rl
}
func NewRestartLimiterFromState(maxR int) *RestartLimiter {
	return NewRestartLimiterFromStore(maxR, defaultStateStore)
}
func NewRestartLimiterFromStore(maxR int, store *StateStore) *RestartLimiter {
	if store == nil {
		store = defaultStateStore
	}
	rl := NewRestartLimiterWithMax(maxR)
	rl.store = store
	if data, err := os.ReadFile(store.effectivePaths().StateFile); err == nil {
		var legacy []int64
		if json.Unmarshal(data, &legacy) == nil {
			rl.loadTimes(legacy)
			return rl
		}
		var st struct {
			Total int64   `json:"total"`
			Times []int64 `json:"times"`
		}
		if json.Unmarshal(data, &st) == nil {
			rl.totalRestarts = st.Total
			rl.loadTimes(st.Times)
		}
	}
	return rl
}
func (rl *RestartLimiter) loadTimes(ts []int64) {
	cutoff := time.Now().Add(-rl.timeWindow)
	for _, v := range ts {
		if t := time.Unix(v, 0); t.After(cutoff) {
			rl.restartTimes = append(rl.restartTimes, t)
		}
	}
}
func (rl *RestartLimiter) SetMaxRestarts(maxR int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.maxRestarts = cmp.Or(max(maxR, 0), DefaultMaxRestarts)
}
func (rl *RestartLimiter) pruneLocked() {
	cutoff, valid := time.Now().Add(-rl.timeWindow), rl.restartTimes[:0]
	for _, t := range rl.restartTimes {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	rl.restartTimes = valid
}
func (rl *RestartLimiter) CanRestart() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.pruneLocked()
	return len(rl.restartTimes) < rl.maxRestarts
}
func (rl *RestartLimiter) RecordRestart() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.restartTimes = append(rl.restartTimes, time.Now())
	rl.totalRestarts++
	ts := make([]int64, len(rl.restartTimes))
	for i, t := range rl.restartTimes {
		ts[i] = t.Unix()
	}
	total, store := rl.totalRestarts, cmp.Or(rl.store, defaultStateStore)
	store.Update(func(snap *DaemonRuntimeSnapshot) { snap.Total, snap.Times = total, ts })
}
func (rl *RestartLimiter) GetTotalRestarts() int64 {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.totalRestarts
}
func (rl *RestartLimiter) GetMaxRestarts() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.maxRestarts
}
func (rl *RestartLimiter) GetRestartCount() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.pruneLocked()
	return len(rl.restartTimes)
}
func (rl *RestartLimiter) GetRestartDelay() time.Duration {
	delays := []time.Duration{0, 30 * time.Second, 2 * time.Minute}
	if n := rl.GetRestartCount(); n < len(delays) {
		return delays[n]
	}
	return 5 * time.Minute
}
