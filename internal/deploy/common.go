package deploy

import (
	"fmt"
	"io"
	"os"
	"os/exec"

	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

func serviceMgr() servicemgr.Manager {
	return servicemgr.NewSystemd(nil)
}

func servicemgrUnitSpec(name, unitPath string) servicemgr.UnitSpec {
	return servicemgr.UnitSpec{
		Name:        name,
		SystemdPath: unitPath,
	}
}

// DeployCommonWithConfig initializes base environment with SSH port from config if provided
func DeployCommonWithConfig(cfg *config.Config) error {
	return DeployCommonWithOutput(cfg, nil)
}

// DeployCommonWithOutput initializes base environment and routes script output to out when non-nil.
func DeployCommonWithOutput(cfg *config.Config, out io.Writer) error {
	logger.Info("Running common deployment script (Firewall, Sysctl BBR, SSH hardening)...")
	var env []string
	if cfg != nil {
		sshPort := cfg.Server.WebTerminal.SSHPort
		if sshPort > 0 {
			env = append(env, fmt.Sprintf("SSH_PORT=%d", sshPort))
			if sshPort == 22 {
				env = append(env, "SKIP_SSH_PORT_CHANGE=true")
			}
		}
		hy2Port := cfg.Server.GetHy2Port()
		if hy2Port > 0 && hy2Port != 443 {
			env = append(env, fmt.Sprintf("HY2_PORT=%d", hy2Port))
		}
		vlessPort := cfg.Server.GetVlessPort()
		if vlessPort > 0 && vlessPort != 443 {
			env = append(env, fmt.Sprintf("VLESS_PORT=%d", vlessPort))
		}
	}
	if err := runEmbeddedScriptWithIO("deploy_common.sh", env, out); err != nil {
		return err
	}
	logger.Success("Common deployment script finished.")
	return nil
}

// runCmd wrapper to run command and pipe standard outputs
func runCmd(name string, arg ...string) error {
	cmd := exec.Command(name, arg...)
	// For production, we might want to suppress some outputs, but for transparency we can pipe them.
	// We'll capture output in case of error.
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("command execution failed (%s %v): %v, output: %s", name, arg, err, string(out))
	}
	return nil
}

// ensureFilePermissions applies and verifies the file mode.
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
