// 文件职责：提供客户端 WebUI 跨平台原生服务（OpenWrt procd / Linux systemd）自动安装、平滑接管、0600 口令持久化与 OOM 保护。
package webui

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/proc"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const (
	WebServiceName           = "singctl-web"
	WebPasswordFileName      = "web.password"
	defaultWebServiceTimeout = 25 * time.Second
	unsafeUnitChars          = " \t\r\n\x00;|&$`'\"\\<>(){}*?!"
)

func validateUnitArg(label, value string, allowEmpty bool) error {
	if value == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%s 不能为空", label)
	}
	if strings.ContainsAny(value, unsafeUnitChars) {
		return fmt.Errorf("%s 包含非法空白或控制/注入字符: %q", label, value)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return fmt.Errorf("%s 包含非法控制字符", label)
		}
	}
	return nil
}

func WebPasswordFilePath(cfgPath string) string {
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		if abs, err := filepath.Abs(trimmed); err == nil {
			return filepath.Join(filepath.Dir(abs), WebPasswordFileName)
		}
		return filepath.Join(filepath.Dir(trimmed), WebPasswordFileName)
	}
	return filepath.Join(filepath.Dir(WebStatePath()), WebPasswordFileName)
}

func WriteWebPasswordFile(path, password string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return fmt.Errorf("web password file path must not be empty")
	}
	if password == "" {
		if err := os.Remove(cleanPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if dir := filepath.Dir(cleanPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create password dir %s: %w", dir, err)
		}
	}
	return fsx.WriteAtomic0600(cleanPath, []byte(password))
}

func ReadWebPasswordFile(path string) (string, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

func ResolveWebPasswordWithFile(flagVal, cfgPath, overridePath string) string {
	if flagVal != "" {
		return flagVal
	}
	env := os.Environ()
	for i := len(env) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(env[i], "="); ok && k == "SINGCTL_WEB_PASSWORD" && v != "" {
			return v
		}
	}
	if v := os.Getenv("SINGCTL_WEB_PASSWORD"); v != "" {
		return v
	}
	pwPath := cmp.Or(strings.TrimSpace(overridePath), WebPasswordFilePath(cfgPath))
	if pw, err := ReadWebPasswordFile(pwPath); err == nil && pw != "" {
		return pw
	}
	return ""
}

func ResolveWebPassword(flagVal, cfgPath string) string {
	return ResolveWebPasswordWithFile(flagVal, cfgPath, "")
}

func BuildWebUnitSpec(exePath, cfgPath, listen string) (servicemgr.UnitSpec, error) {
	exe, cfg := strings.TrimSpace(exePath), strings.TrimSpace(cfgPath)
	if err := validateUnitArg("executable path", exe, false); err != nil {
		return servicemgr.UnitSpec{}, err
	}
	if err := validateUnitArg("config path", cfg, true); err != nil {
		return servicemgr.UnitSpec{}, err
	}
	normListen := cmp.Or(NormalizeLegacyWildcardListen(listen), ":8090")
	if err := validateUnitArg("listen address", normListen, false); err != nil {
		return servicemgr.UnitSpec{}, err
	}
	if _, _, err := net.SplitHostPort(normListen); err != nil {
		return servicemgr.UnitSpec{}, fmt.Errorf("listen address 格式非法 %q: %w", normListen, err)
	}
	args := []string{exe}
	if cfg != "" {
		args = append(args, "--config", cfg)
	}
	cmdLine := strings.Join(append(args, "web", "--managed", "-l", normListen), " ")
	procdBody := fmt.Sprintf("#!/bin/sh /etc/rc.common\n\nSTART=95\nSTOP=10\nUSE_PROCD=1\n\nstart_service() {\n    procd_open_instance \"%s\"\n    procd_set_param command %s\n    procd_set_param respawn 3600 5 0\n    procd_set_param limits nofile=\"65536 65536\"\n    procd_set_param stdout 1\n    procd_set_param stderr 1\n    procd_close_instance\n}\n\nstatus_service() {\n    if ubus call service list '{\"name\":\"%s\"}' 2>/dev/null | grep -q '\"running\":[[:space:]]*true'; then\n        echo \"running\"\n        return 0\n    fi\n    echo \"stopped\"\n    return 3\n}\n", WebServiceName, cmdLine, WebServiceName)
	systemdBody := fmt.Sprintf("[Unit]\nDescription=SingCtl Web Management UI\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=always\nRestartSec=3\nOOMScoreAdjust=-500\nLimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n", cmdLine)
	return servicemgr.UnitSpec{
		Name: WebServiceName, ProcdPath: "/etc/init.d/" + WebServiceName, ProcdBody: procdBody,
		SystemdPath: "/etc/systemd/system/" + WebServiceName + ".service", SystemdBody: systemdBody,
	}, nil
}

func SetupManagedRuntime(opts Options) (func(), string) {
	maxLogBytes := int64(MaxWebLogBytes)
	if (opts.LowMemoryMode != nil && *opts.LowMemoryMode) || (opts.LowMemoryMode == nil && daemon.IsLowMemoryDevice()) {
		maxLogBytes = MaxLowMemWebLogBytes
	}
	var logFile *os.File
	if f, err := fsx.OpenCappedAppendFile(WebLogPath(), maxLogBytes, 0600); err == nil {
		logFile = f
		logger.SetColor(false)
		logger.SetOutput(f)
	}
	if runtime.GOOS == "linux" {
		_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-500\n"), 0644)
	}
	_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
	managedBy := "service"
	if k := servicemgr.DetectHost().Kind; k == servicemgr.InitProcd || k == servicemgr.InitSystemd {
		managedBy = string(k)
	}
	return func() {
		removeOwnWebStateFile()
		if logFile != nil {
			_ = logFile.Close()
		}
	}, managedBy
}

func WriteManagedReadyState(opts Options, actualListen, managedBy string) {
	listen := strings.TrimSpace(opts.Listen)
	if listen == "" || strings.HasSuffix(listen, ":0") {
		listen = actualListen
	}
	_ = WriteWebStateAtomic(WebState{Pid: os.Getpid(), Listen: listen, ConfigPath: opts.ConfigPath, ManagedBy: managedBy})
}

func resolveServiceMgrForControl(deps BackgroundDeps) servicemgr.Manager {
	if deps.ServiceMgr != nil {
		if k := deps.ServiceMgr.Kind(); k == servicemgr.InitProcd || k == servicemgr.InitSystemd {
			return deps.ServiceMgr
		}
		return nil
	}
	if runtime.GOOS != "linux" || WebStatePathOverride != "" || strings.TrimSpace(os.Getenv("SINGCTL_WEB_STATE_PATH")) != "" {
		return nil
	}
	if k := servicemgr.DetectHost().Kind; k != servicemgr.InitProcd && k != servicemgr.InitSystemd {
		return nil
	}
	return servicemgr.Detect(nil)
}

func shouldUseSystemService(opts Options, deps BackgroundDeps) (servicemgr.Manager, bool) {
	if opts.NoService {
		return nil, false
	}
	if deps.ServiceMgr != nil {
		k := deps.ServiceMgr.Kind()
		return deps.ServiceMgr, k == servicemgr.InitProcd || k == servicemgr.InitSystemd
	}
	if os.Geteuid() != 0 {
		return nil, false
	}
	mgr := resolveServiceMgrForControl(deps)
	return mgr, mgr != nil
}

func defaultWaitManagedReady(ctx context.Context, mgr servicemgr.Manager) (WebState, bool) {
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		if st, err := ReadWebState(); err == nil && WebProcMatches(st.Pid) {
			st.ManagedBy = cmp.Or(st.ManagedBy, string(mgr.Kind()))
			return st, true
		}
		select {
		case <-ctx.Done():
			return WebState{}, false
		case <-time.After(150 * time.Millisecond):
		}
	}
	if mgr.IsActive(ctx, WebServiceName) {
		return WebState{ManagedBy: string(mgr.Kind())}, true
	}
	return WebState{}, false
}

func startManagedService(opts Options, mgr servicemgr.Manager, eff BackgroundDeps) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultWebServiceTimeout)
	defer cancel()
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath != "" {
		if abs, err := filepath.Abs(cfgPath); err == nil {
			cfgPath = abs
		}
	}
	exePath := strings.TrimSpace(eff.ExecutablePath)
	if exePath == "" {
		var err error
		if exePath, err = resolveOnDiskExecutable(); err != nil {
			return fmt.Errorf("resolve singctl executable: %w", err)
		}
	}
	spec, err := BuildWebUnitSpec(exePath, cfgPath, opts.Listen)
	if err != nil {
		return err
	}
	legacySt, hasLegacy := eff.HasLegacyStandalone()
	pwPath := cmp.Or(strings.TrimSpace(eff.PasswordFilePath), WebPasswordFilePath(cfgPath))
	effectivePassword := opts.Password
	if !opts.ClearPassword && effectivePassword == "" && hasLegacy && legacySt.Password != "" {
		effectivePassword = legacySt.Password
	}
	if opts.ClearPassword {
		if err := WriteWebPasswordFile(pwPath, ""); err != nil {
			return fmt.Errorf("clear web password file: %w", err)
		}
	} else if effectivePassword != "" {
		if err := WriteWebPasswordFile(pwPath, effectivePassword); err != nil {
			return fmt.Errorf("write web password file: %w", err)
		}
	}
	if hasLegacy && !mgr.IsActive(ctx, WebServiceName) {
		if _, err := eff.StopStandalone(); err != nil {
			return fmt.Errorf("stop legacy standalone webui: %w", err)
		}
	}
	if err := mgr.InstallUnit(ctx, spec); err != nil {
		return fmt.Errorf("install %s service (%s): %w", WebServiceName, mgr.Kind(), err)
	}
	st, ok := eff.WaitManagedReady(ctx, mgr)
	listenDisplay := cmp.Or(strings.TrimSpace(st.Listen), NormalizeLegacyWildcardListen(opts.Listen), ":8090")
	if ok && st.Pid > 0 {
		logger.Success("WebUI 已通过系统服务启动并设置开机自启 (%s 托管, pid=%d)", mgr.Kind(), st.Pid)
	} else {
		logger.Success("WebUI 已通过系统服务启动并设置开机自启 (%s 托管)", mgr.Kind())
	}
	for _, u := range FormatListenURLs(listenDisplay) {
		logger.Info("  ➜  http://%s", u)
	}
	if effectivePassword == "" {
		if existing, rerr := ReadWebPasswordFile(pwPath); rerr != nil || existing == "" {
			logger.Warn("  ⚠  未设置访问口令,请确保仅暴露在可信内网(建议 --password 或 SINGCTL_WEB_PASSWORD)")
		}
	}
	logger.Info("停止: singctl web stop   日志: %s", WebLogPath())
	return nil
}
