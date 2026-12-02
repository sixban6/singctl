// 文件职责：提供客户端 WebUI 后台守护进程启停、硬链接状态锁、fd3 安全就绪握手与异步热重启编排。
package webui

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/fsx"
	"singctl/internal/common/proc"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
)

const (
	envWebBackground     = "SINGCTL_WEB_BACKGROUND"
	envWebReadyFd        = "SINGCTL_WEB_READY_FD"
	webReadyFd           = 3
	WebStateName         = "singctl-web.pid"
	webLogName           = "singctl-web.log"
	MaxWebLogBytes       = 512 * 1024
	MaxLowMemWebLogBytes = 256 * 1024
)

type WebState struct {
	Pid        int    `json:"pid"`
	Listen     string `json:"listen"`
	ConfigPath string `json:"config_path,omitempty"`
	Password   string `json:"password,omitempty"`
	Embedded   bool   `json:"embedded,omitempty"`
	ManagedBy  string `json:"managed_by,omitempty"`
}

type BackgroundDeps struct {
	EmbeddedStatus      func() (WebState, bool)
	RestartDaemon       func(configPath string) error
	ServiceMgr          servicemgr.Manager
	PasswordFilePath    string
	ExecutablePath      string
	HasLegacyStandalone func() (WebState, bool)
	StopStandalone      func() (bool, error)
	StartStandalone     func(Options) error
	WaitManagedReady    func(ctx context.Context, mgr servicemgr.Manager) (WebState, bool)
}

func effectiveBackgroundDeps(deps BackgroundDeps) BackgroundDeps {
	if deps.EmbeddedStatus == nil {
		deps.EmbeddedStatus = EmbeddedWebStatus
	}
	if deps.RestartDaemon == nil {
		deps.RestartDaemon = daemon.RestartDaemon
	}
	if deps.HasLegacyStandalone == nil {
		deps.HasLegacyStandalone = defaultHasLegacyStandalone
	}
	if deps.StopStandalone == nil {
		deps.StopStandalone = stopStandaloneProcess
	}
	if deps.StartStandalone == nil {
		deps.StartStandalone = startStandaloneBackground
	}
	if deps.WaitManagedReady == nil {
		deps.WaitManagedReady = defaultWaitManagedReady
	}
	return deps
}

func defaultHasLegacyStandalone() (WebState, bool) {
	st, err := ReadWebState()
	if err != nil || !WebProcMatches(st.Pid) {
		return WebState{}, false
	}
	return st, true
}

func EmbeddedWebStatus() (WebState, bool) {
	if WebStatePathOverride != "" && daemon.WebEmbeddedPathOverride == "" {
		return WebState{}, false
	}
	emb, ok := daemon.ReadWebEmbeddedState()
	if !ok {
		return WebState{}, false
	}
	return WebState{Pid: emb.Pid, Listen: emb.Listen, ConfigPath: emb.ConfigPath, Embedded: true}, true
}

func WebStatusWithDeps(deps BackgroundDeps) (WebState, bool) {
	eff := effectiveBackgroundDeps(deps)
	mgr := resolveServiceMgrForControl(eff)
	if st, err := ReadWebState(); err == nil && WebProcMatches(st.Pid) {
		if st.ManagedBy == "" && mgr != nil && mgr.IsActive(context.Background(), WebServiceName) {
			st.ManagedBy = string(mgr.Kind())
		}
		return st, true
	}
	if emb, ok := eff.EmbeddedStatus(); ok {
		emb.Embedded = true
		return emb, true
	}
	if mgr != nil && mgr.IsActive(context.Background(), WebServiceName) {
		return WebState{Listen: ":8090", ManagedBy: string(mgr.Kind())}, true
	}
	return WebState{}, false
}

func IsWebRunningOrManagedWithDeps(deps BackgroundDeps) bool {
	if _, running := WebStatusWithDeps(deps); running {
		return true
	}
	return isProcdManagedWeb() || isSystemdManagedWeb()
}

func StartBackgroundWithDeps(opts Options, deps BackgroundDeps) error {
	eff := effectiveBackgroundDeps(deps)
	if emb, ok := eff.EmbeddedStatus(); ok {
		logger.Success("WebUI 运行中 (内嵌于守护进程 pid=%d, 低内存单进程合体模式)", emb.Pid)
		for _, u := range FormatListenURLs(emb.Listen) {
			logger.Info("  ➜  http://%s", u)
		}
		return nil
	}
	if mgr, ok := shouldUseSystemService(opts, eff); ok {
		return startManagedService(opts, mgr, eff)
	}
	return eff.StartStandalone(opts)
}

func RestartWebWithDeps(configPath string, deps BackgroundDeps) error {
	eff := effectiveBackgroundDeps(deps)
	if emb, ok := eff.EmbeddedStatus(); ok {
		return eff.RestartDaemon(cmp.Or(strings.TrimSpace(configPath), strings.TrimSpace(emb.ConfigPath)))
	}
	return restartStandaloneOrManagedWebWithDeps(configPath, eff)
}

func TrimWebLog(logPath string, maxBytes int64) (bool, error) {
	if maxBytes <= 0 {
		maxBytes = MaxWebLogBytes
	}
	return daemon.TrimLogInPlace(logPath, maxBytes)
}

var (
	ErrWebAlreadyRunning   = errors.New("webui already running")
	WebStatePathOverride   string
	WebLogPathOverride     string
	ExecutablePathOverride string
)

func resolveRuntimePath(override, envName, fileName string) string {
	if override != "" {
		return override
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("TEMP"), fileName)
	}
	return filepath.Join("/tmp", fileName)
}

func WebStatePath() string {
	return resolveRuntimePath(WebStatePathOverride, "SINGCTL_WEB_STATE_PATH", WebStateName)
}
func WebLogPath() string {
	return resolveRuntimePath(WebLogPathOverride, "SINGCTL_WEB_LOG_PATH", webLogName)
}

func IsBackgroundChild() bool {
	if os.Getenv(envWebBackground) != "1" {
		return false
	}
	if strings.TrimSpace(os.Getenv(envWebReadyFd)) == "" {
		_ = os.Unsetenv(envWebBackground)
		return false
	}
	return true
}

func NormalizeLegacyWildcardListen(listen string) string {
	s := strings.TrimSpace(listen)
	if strings.HasPrefix(s, "[::]:") {
		return ":" + strings.TrimPrefix(s, "[::]:")
	}
	return s
}

func BuildCleanSubprocessEnv(extra ...string) []string {
	return execx.CleanEnv([]string{
		envWebBackground, envWebReadyFd, daemon.EnvDaemonized, daemon.EnvFromWebUI, daemon.EnvDeferWebHandoff,
	}, extra...)
}

func IsStandaloneWebRunning() bool {
	st, err := ReadWebState()
	return err == nil && WebProcMatches(st.Pid)
}

func removeOwnWebStateFile() {
	if st, err := ReadWebState(); err == nil && st.Pid == os.Getpid() {
		_ = os.Remove(WebStatePath())
	}
}

func buildRestartEnv(password string) []string {
	if password != "" {
		return BuildCleanSubprocessEnv("SINGCTL_WEB_PASSWORD=" + password)
	}
	return BuildCleanSubprocessEnv("SINGCTL_WEB_PASSWORD=")
}

func ReadWebState() (WebState, error) {
	data, err := os.ReadFile(WebStatePath())
	if err != nil {
		return WebState{}, err
	}
	var st WebState
	return st, json.Unmarshal(data, &st)
}

func WriteWebStateAtomic(st WebState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(WebStatePath(), b)
}

func AcquireWebLock(st WebState) error {
	b, _ := json.Marshal(st)
	err := proc.AcquireLinkLock(WebStatePath(), b, func() bool {
		old, rerr := ReadWebState()
		return rerr == nil && WebProcMatches(old.Pid)
	})
	if errors.Is(err, proc.ErrLockHeld) {
		return ErrWebAlreadyRunning
	}
	return err
}

func WebProcMatches(pid int) bool {
	if !ProcessAlive(pid) {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	for _, a := range proc.ReadCmdline(pid) {
		if a == "web" || a == "w" {
			return true
		}
	}
	return false
}

func ProcessAlive(pid int) bool { return proc.IsAlive(pid) }

func ChildReadyWithOptions(opts Options, actualListen string) {
	listen := strings.TrimSpace(opts.Listen)
	if listen == "" || strings.HasSuffix(listen, ":0") {
		listen = actualListen
	}
	_ = WriteWebStateAtomic(WebState{Pid: os.Getpid(), Listen: listen, ConfigPath: opts.ConfigPath, Password: opts.Password})
	_ = os.Unsetenv(envWebBackground)
	_ = os.Unsetenv(envWebReadyFd)
	if runtime.GOOS != "windows" {
		proc.NotifyReadyPipe(webReadyFd)
	}
}

func InstallChildSignalCleanup() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-ch; _ = os.Remove(WebStatePath()); os.Exit(0) }()
}

func StartBackground(opts Options) error { return StartBackgroundWithDeps(opts, BackgroundDeps{}) }

func startStandaloneBackground(opts Options) error {
	opts.Listen = NormalizeLegacyWildcardListen(opts.Listen)
	if err := AcquireWebLock(WebState{Pid: os.Getpid(), Listen: opts.Listen, ConfigPath: opts.ConfigPath, Password: opts.Password}); err != nil {
		if errors.Is(err, ErrWebAlreadyRunning) {
			if st, rerr := ReadWebState(); rerr == nil {
				logger.Error("WebUI 已在后台运行 (pid=%d, %s)", st.Pid, st.Listen)
			} else {
				logger.Error("WebUI 已在后台运行")
			}
		}
		return err
	}
	_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	extraEnv := []string{envWebBackground + "=1", envWebReadyFd + "=" + strconv.Itoa(webReadyFd)}
	if opts.Password != "" {
		extraEnv = append(extraEnv, "SINGCTL_WEB_PASSWORD="+opts.Password)
	}
	cmd.Env = BuildCleanSubprocessEnv(extraEnv...)
	proc.SetDetachedAttr(cmd)

	maxLogBytes := int64(MaxWebLogBytes)
	if (opts.LowMemoryMode != nil && *opts.LowMemoryMode) || (opts.LowMemoryMode == nil && daemon.IsLowMemoryDevice()) {
		maxLogBytes = MaxLowMemWebLogBytes
	}
	logFile, err := fsx.OpenCappedAppendFile(WebLogPath(), maxLogBytes, 0600)
	if err != nil {
		_ = os.Remove(WebStatePath())
		return fmt.Errorf("failed to open webui log: %w", err)
	}
	defer logFile.Close()

	devNull := os.DevNull
	if runtime.GOOS == "windows" {
		devNull = "NUL"
	}
	if nullFile, err := os.OpenFile(devNull, os.O_RDWR, 0); err == nil {
		cmd.Stdin = nullFile
		defer nullFile.Close()
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile

	var readyR *os.File
	if runtime.GOOS != "windows" {
		if r, w, perr := os.Pipe(); perr == nil {
			readyR, cmd.ExtraFiles = r, []*os.File{w}
		}
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(WebStatePath())
		logger.Error("后台启动失败: %v", err)
		return fmt.Errorf("failed to start background webui: %w", err)
	}
	if readyR == nil {
		logger.Success("WebUI 已在后台启动 (pid=%d)", cmd.Process.Pid)
		return nil
	}
	_ = cmd.ExtraFiles[0].Close()
	rerr := proc.WaitReadyPipe(readyR, 15*time.Second)
	_ = readyR.Close()
	if rerr != nil {
		_ = cmd.Process.Kill()
		_ = os.Remove(WebStatePath())
		logger.Error("WebUI 后台启动失败,详见日志: %s (%v)", WebLogPath(), rerr)
		return fmt.Errorf("webui background start failed: %w", rerr)
	}
	st, serr := ReadWebState()
	if serr != nil {
		logger.Success("WebUI 已在后台启动 (pid=%d)", cmd.Process.Pid)
		return nil
	}
	logger.Success("WebUI 已在后台启动 (pid=%d)", st.Pid)
	for _, u := range FormatListenURLs(st.Listen) {
		logger.Info("  ➜  http://%s", u)
	}
	if opts.Password == "" {
		logger.Warn("  ⚠  未设置访问口令,请确保仅暴露在可信内网(建议 --password 或 SINGCTL_WEB_PASSWORD)")
	}
	logger.Info("停止: singctl web stop   日志: %s", WebLogPath())
	return nil
}

func ListenURLs(listen string) []string { return FormatListenURLs(listen) }

func FormatListenURLs(listen string) []string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return []string{listen}
	}
	if host != "" && host != "0.0.0.0" && host != "::" && host != "[::]" {
		return []string{net.JoinHostPort(host, port)}
	}
	var out []string
	if lan := lanIPv4(); lan != "" {
		out = append(out, lan+":"+port)
	}
	return append(out, "127.0.0.1:"+port)
}

func stopStandaloneProcess() (bool, error) {
	st, err := ReadWebState()
	if err != nil {
		return false, nil
	}
	if !WebProcMatches(st.Pid) {
		_ = os.Remove(WebStatePath())
		return false, nil
	}
	_ = proc.TerminateGracefully(st.Pid, 5*time.Second, 3*time.Second)
	_ = os.Remove(WebStatePath())
	return true, nil
}

func StopWebWithDeps(deps BackgroundDeps) (bool, error) {
	eff := effectiveBackgroundDeps(deps)
	managedStopped := false
	if mgr := resolveServiceMgrForControl(eff); mgr != nil {
		ctx, cancel := context.WithTimeout(context.Background(), defaultWebServiceTimeout)
		defer cancel()
		st, stErr := ReadWebState()
		if mgr.IsActive(ctx, WebServiceName) || (stErr == nil && st.ManagedBy != "") {
			if err := mgr.Stop(ctx, WebServiceName); err != nil {
				return false, err
			}
			managedStopped = true
		}
	}
	standaloneStopped, err := eff.StopStandalone()
	if err != nil {
		return managedStopped, err
	}
	return managedStopped || standaloneStopped, nil
}

func StopWeb() (bool, error)             { return StopWebWithDeps(BackgroundDeps{}) }
func WebStatus() (WebState, bool)        { return WebStatusWithDeps(BackgroundDeps{}) }
func IsWebRunningOrManaged() bool        { return IsWebRunningOrManagedWithDeps(BackgroundDeps{}) }
func RestartWeb(configPath string) error { return RestartWebWithDeps(configPath, BackgroundDeps{}) }

func isProcdManagedWeb() bool {
	if runtime.GOOS != "linux" || WebStatePathOverride != "" {
		return false
	}
	if fi, err := os.Stat("/etc/init.d/singctl-web"); err != nil || fi.IsDir() {
		return false
	}
	return servicemgr.NewProcd(nil, "").IsActive(context.Background(), WebServiceName) ||
		runWebCmdTimeout(defaultWebProbeTimeout, nil, nil, nil, "/etc/init.d/singctl-web", "running") == nil
}

func isSystemdManagedWeb() bool {
	if runtime.GOOS != "linux" || WebStatePathOverride != "" {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return servicemgr.NewSystemd(nil).IsActive(context.Background(), WebServiceName)
}

func resolveOnDiskExecutable() (string, error) {
	if ExecutablePathOverride != "" {
		return ExecutablePathOverride, nil
	}
	return updater.ResolveExecutablePath()
}

func buildRestartArgs(st WebState, configPath, preferredListen string) []string {
	listen := cmp.Or(strings.TrimSpace(preferredListen), strings.TrimSpace(st.Listen), ":8090")
	cfgPath := cmp.Or(strings.TrimSpace(configPath), strings.TrimSpace(st.ConfigPath))
	args := make([]string, 0, 6)
	if cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	return append(args, "web", "start", "-l", listen)
}

func restartStandaloneOrManagedWebWithDeps(configPath string, eff BackgroundDeps) error {
	if mgr := resolveServiceMgrForControl(eff); mgr != nil {
		ctx, cancel := context.WithTimeout(context.Background(), defaultWebServiceTimeout)
		defer cancel()
		if mgr.IsActive(ctx, WebServiceName) {
			return mgr.Restart(ctx, WebServiceName)
		}
	}
	st, hasLegacy := eff.HasLegacyStandalone()
	if !hasLegacy {
		return nil
	}
	if mgr, ok := shouldUseSystemService(Options{}, eff); ok {
		return startManagedService(Options{
			ConfigPath: cmp.Or(strings.TrimSpace(configPath), strings.TrimSpace(st.ConfigPath)),
			Listen:     cmp.Or(strings.TrimSpace(st.Listen), ":8090"), Password: st.Password,
		}, mgr, eff)
	}
	exe, err := resolveOnDiskExecutable()
	if err != nil {
		return err
	}
	if _, err := eff.StopStandalone(); err != nil {
		return err
	}
	return runWebCmdTimeout(defaultWebRestartTimeout, buildRestartEnv(st.Password), os.Stdout, os.Stderr, exe, buildRestartArgs(st, configPath, st.Listen)...)
}

func attachDetachedStdio(cmd *exec.Cmd) func() {
	var closers []*os.File
	devNull := os.DevNull
	if runtime.GOOS == "windows" {
		devNull = "NUL"
	}
	if nf, err := os.OpenFile(devNull, os.O_RDWR, 0); err == nil {
		cmd.Stdin = nf
		closers = append(closers, nf)
	}
	if lf, err := os.OpenFile(WebLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
		cmd.Stdout, cmd.Stderr = lf, lf
		closers = append(closers, lf)
	}
	return func() {
		for _, f := range closers {
			_ = f.Close()
		}
	}
}

func ScheduleDetachedRestart(configPath, listen, password string) {
	st, _ := WebStatus()
	effectiveCfg := cmp.Or(strings.TrimSpace(configPath), strings.TrimSpace(st.ConfigPath))
	effectiveListen := cmp.Or(strings.TrimSpace(listen), strings.TrimSpace(st.Listen), ":8090")
	effectivePassword := cmp.Or(password, st.Password)
	if runtime.GOOS == "windows" {
		exe, err := resolveOnDiskExecutable()
		if err != nil || exe == "" {
			return
		}
		cmd := exec.Command("cmd.exe", "/C", `ping -n 2 127.0.0.1 >NUL 2>&1 & "%SINGCTL_RESTART_EXE%" web stop >NUL 2>&1 & taskkill /PID %SINGCTL_RESTART_OLDPID% /F >NUL 2>&1 & if defined SINGCTL_RESTART_CFG ("%SINGCTL_RESTART_EXE%" --config "%SINGCTL_RESTART_CFG%" web start -l "%SINGCTL_RESTART_LISTEN%") else ("%SINGCTL_RESTART_EXE%" web start -l "%SINGCTL_RESTART_LISTEN%")`)
		cmd.Env = append(buildRestartEnv(effectivePassword), "SINGCTL_RESTART_EXE="+exe, "SINGCTL_RESTART_OLDPID="+strconv.Itoa(os.Getpid()), "SINGCTL_RESTART_CFG="+effectiveCfg, "SINGCTL_RESTART_LISTEN="+effectiveListen)
		proc.SetDetachedAttr(cmd)
		cleanup := attachDetachedStdio(cmd)
		defer cleanup()
		_ = cmd.Start()
		return
	}
	var cmd *exec.Cmd
	switch {
	case st.Embedded:
		exe, err := resolveOnDiskExecutable()
		if err != nil || exe == "" {
			return
		}
		cmd = exec.Command("/bin/sh", "-c", `exe="$1"; cfg="$2"; sleep 1; if [ -n "$cfg" ]; then exec "$exe" --config "$cfg" dm restart; else exec "$exe" dm restart; fi`, "--", exe, effectiveCfg)
		cmd.Env = buildRestartEnv(effectivePassword)
	case isProcdManagedWeb():
		cmd = exec.Command("/bin/sh", "-c", "sleep 1; exec /etc/init.d/singctl-web restart")
		cmd.Env = BuildCleanSubprocessEnv()
	case isSystemdManagedWeb():
		cmd = exec.Command("/bin/sh", "-c", "sleep 1; exec systemctl restart singctl-web")
		cmd.Env = BuildCleanSubprocessEnv()
	default:
		exe, err := resolveOnDiskExecutable()
		if err != nil || exe == "" {
			return
		}
		startArgs := buildRestartArgs(st, effectiveCfg, effectiveListen)
		shArgs := append([]string{"-c", `exe="$1"; oldpid="$2"; shift 2; sleep 1; "$exe" web stop >/dev/null 2>&1 || true; if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then kill "$oldpid" 2>/dev/null || true; i=0; while [ "$i" -lt 30 ] && kill -0 "$oldpid" 2>/dev/null; do sleep 0.1 2>/dev/null || sleep 1; i=$((i + 1)); done; fi; exec "$@"`, "--", exe, strconv.Itoa(os.Getpid()), exe}, startArgs...)
		cmd = exec.Command("/bin/sh", shArgs...)
		cmd.Env = buildRestartEnv(effectivePassword)
	}
	proc.SetDetachedAttr(cmd)
	cleanup := attachDetachedStdio(cmd)
	defer cleanup()
	_ = cmd.Start()
}
