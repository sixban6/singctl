// 文件职责：提供远端安全回滚保险丝（Safe Commit）状态机、0600 内存盘快照、脱离进程组看门狗与幂等原子回滚。
package safecommit

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/proc"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultStateDir      = "/tmp/singctl-safecommit"
	DefaultTTLSec        = 180
	MinTTLSec            = 60
	MaxTTLSec            = 600
	stateFileName        = "state.json"
	lastRollbackFileName = "last_rollback.json"
	watchLogFileName     = "watch.log"
	snapshotsDirName     = "snapshots"
)

var (
	ErrInvalidTTL    = errors.New("safecommit TTL must be between 60 and 600 seconds")
	ErrTokenMismatch = errors.New("safecommit token mismatch")
)

type State struct {
	Token             string            `json:"token"`
	Reason            string            `json:"reason,omitzero"`
	ArmedAt           int64             `json:"armedAt"`
	DeadlineUnix      int64             `json:"deadlineUnix"`
	TTLSec            int               `json:"ttlSec"`
	WatcherPID        int               `json:"watcherPid,omitzero"`
	SingBoxWasRunning bool              `json:"singBoxWasRunning"`
	FirewallWasActive bool              `json:"firewallWasActive"`
	DNSEngine         string            `json:"dnsEngine,omitzero"`
	Snapshots         map[string]string `json:"snapshots,omitzero"`
}
type RollbackRecord struct {
	Token        string   `json:"token,omitzero"`
	Reason       string   `json:"reason,omitzero"`
	RolledBackAt int64    `json:"rolledBackAt"`
	Trigger      string   `json:"trigger"`
	Success      bool     `json:"success"`
	Actions      []string `json:"actions,omitzero"`
	Error        string   `json:"error,omitzero"`
}
type StatusReport struct {
	Active       bool            `json:"active"`
	State        *State          `json:"state,omitzero"`
	RemainingSec int64           `json:"remainingSec"`
	LastRollback *RollbackRecord `json:"lastRollback,omitzero"`
	TailscaleOOM OOMShieldStatus `json:"tailscaleOom"`
}
type ArmRequest struct {
	TTLSec            int               `json:"ttlSec"`
	Reason            string            `json:"reason"`
	SingBoxWasRunning bool              `json:"singBoxWasRunning"`
	FirewallWasActive bool              `json:"firewallWasActive"`
	DNSEngine         string            `json:"dnsEngine"`
	SnapshotFiles     map[string]string `json:"snapshotFiles"`
}
type RollbackOps struct {
	StopSingBox           func(ctx context.Context) error
	StartOrReloadSingBox  func(ctx context.Context) error
	DisableFirewall       func(ctx context.Context) error
	ReloadFirewall        func(ctx context.Context) error
	ReloadDNS             func(ctx context.Context, engine string) error
	ReloadOpenWrtNetwork  func(ctx context.Context) error
	ReloadOpenWrtWireless func(ctx context.Context) error
	OnRolledBack          func(rec RollbackRecord)
}
type ManagerOptions struct {
	StateDir, ProcRoot string
	NowFunc            func() time.Time
	SpawnWatcher       func(token string) (int, error)
	KillWatcher        func(pid int) error
	WatchInterval      time.Duration
	RollbackOps        RollbackOps
}
type Manager struct {
	mu                 sync.Mutex
	stateDir, procRoot string
	now                func() time.Time
	spawnWatcher       func(token string) (int, error)
	killWatcher        func(pid int) error
	watchInterval      time.Duration
	ops                RollbackOps
}

func NewManager(opts ManagerOptions) *Manager {
	m := &Manager{
		stateDir: cmp.Or(strings.TrimSpace(opts.StateDir), DefaultStateDir), procRoot: strings.TrimSpace(opts.ProcRoot),
		now: opts.NowFunc, spawnWatcher: opts.SpawnWatcher, killWatcher: opts.KillWatcher, watchInterval: opts.WatchInterval, ops: opts.RollbackOps,
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.watchInterval <= 0 {
		m.watchInterval = time.Second
	}
	if m.spawnWatcher == nil {
		m.spawnWatcher = m.spawnDefaultWatcher
	}
	if m.killWatcher == nil {
		m.killWatcher = defaultKillWatcher
	}
	return m
}
func (m *Manager) Arm(ctx context.Context, req ArmRequest) (*State, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	ttl := cmp.Or(req.TTLSec, DefaultTTLSec)
	if ttl < MinTTLSec || ttl > MaxTTLSec {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidTTL, req.TTLSec)
	}
	sortedNames := slices.Sorted(maps.Keys(req.SnapshotFiles))
	for _, name := range sortedNames {
		if err := validateSnapshotName(name); err != nil {
			return nil, err
		}
		if err := validateSnapshotPath(req.SnapshotFiles[name]); err != nil {
			return nil, fmt.Errorf("snapshot %q: %w", name, err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureStateDir(); err != nil {
		return nil, err
	}
	prevState, _ := readJSONFile[State](m.statePath())
	nowUnix := m.now().Unix()
	token, err := generateRandomToken()
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}
	snapDir := filepath.Join(m.stateDir, snapshotsDirName, token)
	snapshots, err := m.stageSnapshots(sortedNames, req.SnapshotFiles, snapDir, prevState, prevState != nil && prevState.Token != "" && nowUnix < prevState.DeadlineUnix)
	if err != nil {
		_ = os.RemoveAll(snapDir)
		return nil, err
	}
	st := State{
		Token: token, Reason: strings.TrimSpace(req.Reason), ArmedAt: nowUnix, DeadlineUnix: nowUnix + int64(ttl),
		TTLSec: ttl, SingBoxWasRunning: req.SingBoxWasRunning, FirewallWasActive: req.FirewallWasActive,
		DNSEngine: strings.TrimSpace(req.DNSEngine), Snapshots: snapshots,
	}
	if err := writeJSONAtomic0600(m.statePath(), st); err != nil {
		_ = os.RemoveAll(snapDir)
		return nil, fmt.Errorf("write state: %w", err)
	}
	watcherPID, err := m.spawnWatcher(token)
	if err != nil {
		if m.stateTokenMatches(token) {
			_ = os.Remove(m.statePath())
		}
		_ = os.RemoveAll(snapDir)
		return nil, fmt.Errorf("spawn watcher: %w", err)
	}
	st.WatcherPID = watcherPID
	if m.stateTokenMatches(token) {
		if err := writeJSONAtomic0600(m.statePath(), st); err != nil {
			_ = m.killWatcher(watcherPID)
			_ = os.Remove(m.statePath())
			_ = os.RemoveAll(snapDir)
			return nil, fmt.Errorf("persist watcher pid: %w", err)
		}
	} else {
		_ = m.killWatcher(watcherPID)
	}
	if prevState != nil {
		if prevState.WatcherPID > 0 && prevState.WatcherPID != watcherPID {
			_ = m.killWatcher(prevState.WatcherPID)
		}
		if prevState.Token != "" && prevState.Token != token {
			_ = os.RemoveAll(filepath.Join(m.stateDir, snapshotsDirName, prevState.Token))
		}
	}
	out := cloneState(st)
	return &out, nil
}
func (m *Manager) stateTokenMatches(token string) bool {
	cur, err := readJSONFile[State](m.statePath())
	return err == nil && cur.Token == token
}
func (m *Manager) stageSnapshots(names []string, files map[string]string, snapDir string, prev *State, inheritPrev bool) (map[string]string, error) {
	snapshots := make(map[string]string, len(names))
	for _, name := range names {
		srcPath := filepath.Clean(strings.TrimSpace(files[name]))
		var raw []byte
		var inherited bool
		if inheritPrev && prev.Snapshots[name] == srcPath {
			if prevRaw, err := os.ReadFile(filepath.Join(m.stateDir, snapshotsDirName, prev.Token, name)); err == nil {
				raw, inherited = prevRaw, true
			}
		}
		if !inherited {
			info, err := os.Stat(srcPath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("stat snapshot source %s: %w", srcPath, err)
			}
			if info.IsDir() {
				return nil, fmt.Errorf("snapshot source %s is a directory", srcPath)
			}
			if raw, err = os.ReadFile(srcPath); err != nil {
				return nil, fmt.Errorf("read snapshot source %s: %w", srcPath, err)
			}
		}
		if err := ensurePrivateDir(snapDir); err != nil {
			return nil, fmt.Errorf("mkdir snapshot dir: %w", err)
		}
		if err := fsx.WriteAtomic0600(filepath.Join(snapDir, name), raw); err != nil {
			return nil, fmt.Errorf("write snapshot %s: %w", name, err)
		}
		snapshots[name] = srcPath
	}
	return snapshots, nil
}
func (m *Manager) Confirm(token string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := readJSONFile[State](m.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if want := strings.TrimSpace(token); want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(st.Token)) != 1 {
		return false, ErrTokenMismatch
	}
	claimed, claimedPath, err := m.claimStateFile("confirm")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	_ = os.Remove(claimedPath)
	m.cleanupSnapshots(claimed.Token)
	m.stopWatcherIfOther(claimed.WatcherPID)
	return true, nil
}
func (m *Manager) Rollback(ctx context.Context, trigger string) (*RollbackRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trigger = cmp.Or(strings.TrimSpace(trigger), "manual")
	m.mu.Lock()
	st, claimedPath, claimErr := m.claimStateFile("rollback")
	if claimErr != nil {
		m.mu.Unlock()
		if errors.Is(claimErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, claimErr
	}
	_ = os.Remove(claimedPath)
	var actions []string
	var errs []error
	allRestored, restoredNonWirelessUCI, restoredWirelessUCI := true, false, false
	for _, name := range slices.Sorted(maps.Keys(st.Snapshots)) {
		origPath := st.Snapshots[name]
		if err := validateSnapshotName(name); err != nil {
			allRestored, errs = false, append(errs, err)
			continue
		}
		if err := validateSnapshotPath(origPath); err != nil {
			allRestored, errs = false, append(errs, fmt.Errorf("restore %q: %w", name, err))
			continue
		}
		snapFile := filepath.Join(m.stateDir, snapshotsDirName, st.Token, name)
		if _, err := os.Stat(snapFile); err != nil {
			snapFile = filepath.Join(m.stateDir, snapshotsDirName, name)
		}
		data, readErr := os.ReadFile(snapFile)
		if readErr != nil {
			allRestored, errs = false, append(errs, fmt.Errorf("read snapshot %s: %w", name, readErr))
			continue
		}
		if wErr := fsx.WriteAtomic0600(origPath, data); wErr != nil {
			allRestored, errs = false, append(errs, fmt.Errorf("restore %s -> %s: %w", name, origPath, wErr))
			continue
		}
		if name == "uci_wireless" || origPath == "/etc/config/wireless" {
			restoredWirelessUCI = true
		} else if strings.HasPrefix(name, "uci_") || strings.HasPrefix(origPath, "/etc/config/") {
			restoredNonWirelessUCI = true
		}
		actions = append(actions, fmt.Sprintf("restore:%s->%s", name, origPath))
	}
	if allRestored {
		m.cleanupSnapshots(st.Token)
	}
	m.stopWatcherIfOther(st.WatcherPID)
	runStep := func(action, errPrefix string, fn func(context.Context) error) {
		if fn == nil {
			return
		}
		if err := fn(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", errPrefix, err))
		}
		actions = append(actions, action)
	}
	if restoredNonWirelessUCI || (restoredWirelessUCI && m.ops.ReloadOpenWrtWireless == nil) {
		runStep("openwrt_network:reload", "reload openwrt network", m.ops.ReloadOpenWrtNetwork)
	} else if restoredWirelessUCI {
		runStep("openwrt_wireless:reload", "reload openwrt wireless", m.ops.ReloadOpenWrtWireless)
	}
	if st.SingBoxWasRunning {
		runStep("sing-box:start_or_reload", "start/reload sing-box", m.ops.StartOrReloadSingBox)
	} else {
		runStep("sing-box:stop", "stop sing-box", m.ops.StopSingBox)
	}
	if st.FirewallWasActive {
		runStep("firewall:reload", "reload firewall", m.ops.ReloadFirewall)
	} else {
		runStep("firewall:disable", "disable firewall", m.ops.DisableFirewall)
	}
	if engine := strings.TrimSpace(st.DNSEngine); engine != "" && m.ops.ReloadDNS != nil {
		runStep("dns:reload:"+engine, fmt.Sprintf("reload dns (%s)", engine), func(c context.Context) error { return m.ops.ReloadDNS(c, engine) })
	}
	joinedErr := errors.Join(errs...)
	rec := RollbackRecord{Token: st.Token, Reason: st.Reason, RolledBackAt: m.now().Unix(), Trigger: trigger, Success: joinedErr == nil, Actions: actions}
	if joinedErr != nil {
		rec.Error = joinedErr.Error()
	}
	if err := m.ensureStateDir(); err != nil {
		joinedErr = errors.Join(joinedErr, fmt.Errorf("persist last_rollback: %w", err))
	} else if wErr := writeJSONAtomic0600(m.lastRollbackPath(), rec); wErr != nil {
		joinedErr = errors.Join(joinedErr, fmt.Errorf("persist last_rollback: %w", wErr))
	}
	onRolledBack := m.ops.OnRolledBack
	m.mu.Unlock()
	if onRolledBack != nil {
		onRolledBack(rec)
	}
	return &rec, joinedErr
}
func (m *Manager) stopWatcherIfOther(pid int) {
	if pid > 0 && pid != os.Getpid() {
		_ = m.killWatcher(pid)
	}
}
func (m *Manager) Watch(ctx context.Context, token string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return errors.New("watch token must not be empty")
	}
	checkOnce := func() (bool, error) {
		st, err := readJSONFile[State](m.statePath())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return true, nil
			}
			return true, err
		}
		if st.Token != trimmed {
			return true, nil
		}
		if m.now().Unix() >= st.DeadlineUnix {
			_, rbErr := m.Rollback(ctx, "timeout")
			return true, rbErr
		}
		return false, nil
	}
	if done, err := checkOnce(); done {
		return err
	}
	ticker := time.NewTicker(m.watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if done, err := checkOnce(); done {
				return err
			}
		}
	}
}
func (m *Manager) Status() StatusReport {
	rep := StatusReport{TailscaleOOM: InspectTailscaledOOM(m.procRoot)}
	if st, err := readJSONFile[State](m.statePath()); err == nil && st != nil {
		cp := cloneState(*st)
		rep.Active, rep.State, rep.RemainingSec = true, &cp, max(0, st.DeadlineUnix-m.now().Unix())
	}
	if rec, err := readJSONFile[RollbackRecord](m.lastRollbackPath()); err == nil && rec != nil {
		rep.LastRollback = rec
	}
	return rep
}
func (m *Manager) statePath() string        { return filepath.Join(m.stateDir, stateFileName) }
func (m *Manager) lastRollbackPath() string { return filepath.Join(m.stateDir, lastRollbackFileName) }
func (m *Manager) ensureStateDir() error {
	if err := ensurePrivateDir(m.stateDir); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", m.stateDir, err)
	}
	return nil
}
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return os.Chmod(dir, 0700)
}
func readJSONFile[T any](path string) (*T, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	return &out, nil
}
func writeJSONAtomic0600(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(path, append(raw, '\n'))
}
func (m *Manager) claimStateFile(op string) (*State, string, error) {
	suffix, err := generateRandomToken()
	if err != nil {
		return nil, "", err
	}
	claimPath := filepath.Join(m.stateDir, fmt.Sprintf(".%s.%s-%s", stateFileName, op, suffix[:12]))
	if err := os.Rename(m.statePath(), claimPath); err != nil {
		return nil, "", err
	}
	st, err := readJSONFile[State](claimPath)
	if err != nil {
		_ = os.Remove(claimPath)
		return nil, "", err
	}
	return st, claimPath, nil
}
func (m *Manager) cleanupSnapshots(token string) {
	if token != "" {
		_ = os.RemoveAll(filepath.Join(m.stateDir, snapshotsDirName, token))
	}
	snapsRoot := filepath.Join(m.stateDir, snapshotsDirName)
	if entries, err := os.ReadDir(snapsRoot); err == nil && len(entries) == 0 {
		_ = os.Remove(snapsRoot)
	}
}
func generateRandomToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
func validateSnapshotName(name string) error {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid snapshot logical name %q", name)
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fmt.Errorf("snapshot logical name %q contains control characters", name)
		}
	}
	return nil
}
func validateSnapshotPath(p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return errors.New("empty or invalid snapshot file path")
	}
	if !filepath.IsAbs(trimmed) {
		return fmt.Errorf("snapshot file path %q must be absolute", p)
	}
	return nil
}
func cloneState(st State) State {
	st.Snapshots = maps.Clone(st.Snapshots)
	return st
}
func (m *Manager) spawnDefaultWatcher(token string) (int, error) {
	if err := validateTokenFormat(token); err != nil {
		return 0, err
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("resolve executable: %w", err)
	}
	if err := m.ensureStateDir(); err != nil {
		return 0, err
	}
	logPath := filepath.Join(m.stateDir, watchLogFileName)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return 0, fmt.Errorf("open watcher log: %w", err)
	}
	_ = os.Chmod(logPath, 0600)
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		_ = logFile.Close()
		return 0, fmt.Errorf("open devnull: %w", err)
	}
	cmd := exec.Command(exe, "safe-commit", "_watch", "--token", token)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devNull, logFile, logFile
	setWatcherDetached(cmd)
	startErr := cmd.Start()
	_ = devNull.Close()
	_ = logFile.Close()
	if startErr != nil {
		return 0, fmt.Errorf("start watcher process: %w", startErr)
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }()
	return pid, nil
}
func defaultKillWatcher(pid int) error {
	if pid <= 0 || pid == os.Getpid() || !proc.IsAlive(pid) {
		return nil
	}
	cmdline := proc.ReadCmdline(pid)
	if !slices.Contains(cmdline, "safe-commit") || !slices.Contains(cmdline, "_watch") {
		return nil
	}
	return proc.TerminateGracefully(pid, 2*time.Second, time.Second)
}
func validateTokenFormat(token string) error {
	if token == "" || len(token) > 128 {
		return errors.New("invalid watcher token length")
	}
	for i := range len(token) {
		if c := token[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return fmt.Errorf("invalid character in watcher token")
		}
	}
	return nil
}

const (
	tailscaledCommName = "tailscaled"
	oomImmuneScoreAdj  = -1000
)

var ErrTailscaledNotFound = errors.New("tailscaled process not found")

type OOMShieldStatus struct {
	Found     bool   `json:"found"`
	PID       int    `json:"pid,omitzero"`
	ScoreAdj  int    `json:"scoreAdj"`
	Protected bool   `json:"protected"`
	Message   string `json:"message,omitzero"`
}

// InspectTailscaledOOM 扫描 procRoot（空值在 Linux 默认 /proc）检测 tailscaled 进程及其 oom_score_adj。
func InspectTailscaledOOM(procRoot string) OOMShieldStatus {
	trimmed := strings.TrimSpace(procRoot)
	if trimmed == "" && runtime.GOOS != "linux" {
		return OOMShieldStatus{Message: "当前系统平台不支持 OOM 免疫探测"}
	}
	root := cmp.Or(trimmed, "/proc")
	entries, err := os.ReadDir(root)
	if err != nil {
		return OOMShieldStatus{Message: "无法读取系统进程信息"}
	}
	pids := make([]int, 0, 32)
	for _, entry := range entries {
		if entry.IsDir() {
			if pid, convErr := strconv.Atoi(entry.Name()); convErr == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
	}
	slices.Sort(pids)
	for _, pid := range pids {
		pidDir := filepath.Join(root, strconv.Itoa(pid))
		rawComm, readErr := os.ReadFile(filepath.Join(pidDir, "comm"))
		if readErr != nil || strings.TrimSpace(string(rawComm)) != tailscaledCommName {
			continue
		}
		rawAdj, adjErr := os.ReadFile(filepath.Join(pidDir, "oom_score_adj"))
		if adjErr != nil {
			return OOMShieldStatus{Found: true, PID: pid, Message: "已检测到 tailscaled，暂无法读取其内存保护状态"}
		}
		score, parseErr := strconv.Atoi(strings.TrimSpace(string(rawAdj)))
		if parseErr != nil {
			return OOMShieldStatus{Found: true, PID: pid, Message: "已检测到 tailscaled，内存保护状态异常"}
		}
		protected := score <= oomImmuneScoreAdj
		msg := "tailscaled 尚未开启内存防误杀保护"
		if protected {
			msg = "tailscaled 已开启内存防误杀保护"
		}
		return OOMShieldStatus{Found: true, PID: pid, ScoreAdj: score, Protected: protected, Message: msg}
	}
	return OOMShieldStatus{Message: "未检测到运行中的 tailscaled 进程"}
}

// ProtectTailscaledOOM 为运行中的 tailscaled 写入 oom_score_adj=-1000（已受保护时幂等返回）。
func ProtectTailscaledOOM(procRoot string) (OOMShieldStatus, error) {
	status := InspectTailscaledOOM(procRoot)
	if !status.Found {
		return status, ErrTailscaledNotFound
	}
	if status.Protected {
		return status, nil
	}
	adjPath := filepath.Join(cmp.Or(strings.TrimSpace(procRoot), "/proc"), strconv.Itoa(status.PID), "oom_score_adj")
	if err := os.WriteFile(adjPath, []byte(strconv.Itoa(oomImmuneScoreAdj)), 0644); err != nil {
		return status, fmt.Errorf("write %s: %w", adjPath, err)
	}
	updated := InspectTailscaledOOM(procRoot)
	if !updated.Found || !updated.Protected {
		return updated, fmt.Errorf("oom_score_adj verification failed for tailscaled pid %d (got %d)", status.PID, updated.ScoreAdj)
	}
	return updated, nil
}
