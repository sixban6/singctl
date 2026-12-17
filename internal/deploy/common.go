// 文件职责：承载部署公共嵌入式脚本/模板资源、文件原子临时写入、权限校验、Caddy 属主与 systemd 服务启停辅助函数。
package deploy

import (
	"context"
	"crypto/rand"
	"embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"strconv"
)

//go:embed scripts/*.sh
var scriptFiles embed.FS

//go:embed templates/*
var TemplateFiles embed.FS

func serviceMgr() servicemgr.Manager { return servicemgr.NewSystemd(nil) }
func servicemgrUnitSpec(name, unitPath string) servicemgr.UnitSpec {
	return servicemgr.UnitSpec{Name: name, SystemdPath: unitPath}
}
func DeployCommonWithConfig(cfg *config.Config) error { return DeployCommonWithOutput(cfg, nil) }
func restartUnit(unit string, daemonReload, enable bool) error {
	ctx, mgr := context.Background(), serviceMgr()
	if daemonReload {
		_ = mgr.DaemonReload(ctx)
	}
	if enable {
		if err := mgr.Enable(ctx, unit); err != nil {
			return err
		}
	}
	return mgr.Restart(ctx, unit)
}
type CommonDeployDeps struct {
	RunScript         func(scriptName string, env []string) error
	ReconcileFirewall func(ctx context.Context, cfg *config.Config) error
	SyncFail2ban      func(ctx context.Context, cfg *config.Config) error
}

func DeployCommonWithOutput(cfg *config.Config, out io.Writer) error {
	return DeployCommonWithDeps(cfg, out, CommonDeployDeps{})
}

func DeployCommonWithDeps(cfg *config.Config, out io.Writer, deps CommonDeployDeps) error {
	logger.Info("Running common deployment script (Firewall, Sysctl BBR, SSH hardening)...")
	var env []string
	if cfg != nil {
		if p := cfg.Server.WebTerminal.SSHPort; p > 0 {
			env = append(env, fmt.Sprintf("SSH_PORT=%d", p))
			if p == 22 {
				env = append(env, "SKIP_SSH_PORT_CHANGE=true")
			}
		}
		if p := cfg.Server.GetHy2Port(); p > 0 && p != 443 {
			env = append(env, fmt.Sprintf("HY2_PORT=%d", p))
		}
		if p := cfg.Server.GetVlessPort(); p > 0 && p != 443 {
			env = append(env, fmt.Sprintf("VLESS_PORT=%d", p))
		}
	}
	runFn := deps.RunScript
	if runFn == nil {
		runFn = func(name string, e []string) error {
			return runEmbeddedScriptWithIO(name, e, out)
		}
	}
	if err := runFn("deploy_common.sh", env); err != nil {
		return err
	}
	ctx := context.Background()
	if deps.ReconcileFirewall != nil {
		if err := deps.ReconcileFirewall(ctx, cfg); err != nil {
			logger.Warn("Post-deploy firewall reconcile warning: %v", err)
		}
	} else {
		if _, err := firewall.Reconcile(ctx, firewall.ReconcileOptions{OnlyIfManaged: true, PersistWhitelist: true}); err != nil {
			logger.Warn("Post-deploy firewall reconcile warning: %v", err)
		}
	}
	if deps.SyncFail2ban != nil {
		if err := deps.SyncFail2ban(ctx, cfg); err != nil {
			logger.Warn("Post-deploy fail2ban sync warning: %v", err)
		}
	} else {
		if _, err := firewall.SyncFail2banIfNeeded(ctx, cfg); err != nil {
			logger.Warn("Post-deploy fail2ban sync warning: %v", err)
		}
	}
	logger.Success("Common deployment script finished.")
	return nil
}
func runCmd(name string, arg ...string) error {
	if out, err := exec.Command(name, arg...).CombinedOutput(); err != nil {
		return fmt.Errorf("command execution failed (%s %v): %v, output: %s", name, arg, err, string(out))
	}
	return nil
}
func ensureFilePermissions(path string, perm os.FileMode) error {
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("chmod %s to %o failed: %w", path, perm, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s failed: %w", path, err)
	}
	if info.Mode().Perm() != perm {
		return fmt.Errorf("permission verify failed for %s: got %o, want %o", path, info.Mode().Perm(), perm)
	}
	return nil
}
func writeTempFile(dir, pattern string, perm os.FileMode, content string) (string, func(), error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", nil, err
	}
	p := f.Name()
	cleanup := func() { _ = os.Remove(p) }
	_ = f.Chmod(perm)
	_, wErr := f.WriteString(content)
	if cErr := f.Close(); wErr != nil || cErr != nil {
		cleanup()
		if wErr != nil {
			return "", nil, wErr
		}
		return "", nil, cErr
	}
	return p, cleanup, nil
}
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}
func runEmbeddedScript(scriptName string, args ...string) error {
	return runEmbeddedScriptWithIO(scriptName, nil, nil, args...)
}
func runEmbeddedScriptWithIO(scriptName string, env []string, out io.Writer, args ...string) error {
	content, err := scriptFiles.ReadFile("scripts/" + scriptName)
	if err != nil {
		return fmt.Errorf("read embedded script %s failed: %w", scriptName, err)
	}
	tmpPath, cleanup, err := writeTempFile("", scriptName+"-*", 0755, string(content))
	if err != nil {
		return fmt.Errorf("write temp script failed: %w", err)
	}
	defer cleanup()
	cmd := exec.Command("bash", append([]string{tmpPath}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if out != nil {
		cmd.Stdout, cmd.Stderr = out, out
	}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("script execution failed (%s): %w", scriptName, err)
	}
	return nil
}
func lookupCaddyGID() (int, error) {
	if u, err := user.Lookup("caddy"); err == nil {
		if gid, cErr := strconv.Atoi(u.Gid); cErr == nil {
			return gid, nil
		}
	}
	g, err := user.LookupGroup("caddy")
	if err != nil {
		return 0, fmt.Errorf("lookup caddy user/group failed: %w", err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, fmt.Errorf("parse caddy gid %q failed: %w", g.Gid, err)
	}
	return gid, nil
}
func chownCaddyGroup(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if gid, err := lookupCaddyGID(); err == nil {
		if err := os.Chown(path, 0, gid); err != nil {
			return fmt.Errorf("set ownership root:caddy for %s failed: %w", path, err)
		}
		return nil
	}
	return os.ErrNotExist
}
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return fsx.WriteAtomic(path, data, perm)
}
