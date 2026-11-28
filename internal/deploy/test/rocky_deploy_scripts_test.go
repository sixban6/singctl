// 文件职责：校验部署脚本在 Rocky Linux / RHEL 系环境下的语法、防火墙（firewalld/SELinux）与包管理器（dnf/yum）适配。
package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeployScripts_RockyLinuxAndRHELCompatibility(t *testing.T) {
	scriptsDir := filepath.Join("..", "scripts")

	for _, name := range []string{"deploy_common.sh", "install_caddy.sh", "uninstall_caddy.sh"} {
		p := filepath.Join(scriptsDir, name)
		if bashPath, err := exec.LookPath("bash"); err == nil {
			if out, runErr := exec.CommandContext(t.Context(), bashPath, "-n", p).CombinedOutput(); runErr != nil {
				t.Fatalf("bash -n %s failed: %v\n%s", p, runErr, string(out))
			}
		}
	}

	deployCommon, err := os.ReadFile(filepath.Join(scriptsDir, "deploy_common.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dc := string(deployCommon)
	for _, want := range []string{
		"rocky|rhel|almalinux|centos|fedora",
		`echo "rhel"`,
		"configure_firewall_rhel",
		"configure_ssh_rhel",
		"firewall-cmd --permanent --add-port=",
		"semanage port",
		"ssh_port_t",
		"restorecon",
	} {
		if !strings.Contains(dc, want) {
			t.Fatalf("deploy_common.sh missing Rocky/RHEL support token %q", want)
		}
	}
	if !strings.Contains(dc, "rhel)\n            configure_ssh_rhel") {
		t.Fatalf("deploy_common.sh harden_ssh_access must dispatch rhel to dedicated configure_ssh_rhel()")
	}
	debStart := strings.Index(dc, "configure_ssh_debian_like()")
	debEnd := strings.Index(dc, "configure_ssh_rhel()")
	if debStart < 0 || debEnd <= debStart {
		t.Fatalf("failed to locate configure_ssh_debian_like() bounds")
	}
	debBody := dc[debStart:debEnd]
	if strings.Contains(debBody, "semanage") || strings.Contains(debBody, "ssh_port_t") {
		t.Fatalf("OCP violation: configure_ssh_debian_like() must remain untouched without RHEL SELinux logic")
	}

	installCaddy, err := os.ReadFile(filepath.Join(scriptsDir, "install_caddy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	ic := string(installCaddy)
	for _, want := range []string{
		"command -v dnf",
		"dnf install -y",
		"command -v yum",
		"restorecon",
	} {
		if !strings.Contains(ic, want) {
			t.Fatalf("install_caddy.sh missing Rocky/RHEL support token %q", want)
		}
	}

	uninstallCaddy, err := os.ReadFile(filepath.Join(scriptsDir, "uninstall_caddy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	uc := string(uninstallCaddy)
	if !strings.Contains(uc, "command -v apt-get") || !strings.Contains(uc, "command -v dnf") {
		t.Fatalf("uninstall_caddy.sh must guard apt-get and handle dnf on Rocky/RHEL")
	}
}
