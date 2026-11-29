// 文件职责：验证远端 SSH 双端口安全过渡加固、防火墙端口边界校验与本地 ~/.ssh/config 强制 0600 收紧。
package ssh_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/ssh"
	"singctl/internal/testkit"
)

type recordingExecutor struct {
	cmds    []string
	handler func(string) (string, error)
}

func (r *recordingExecutor) Run(cmd string) (string, error) {
	r.cmds = append(r.cmds, cmd)
	if r.handler != nil {
		return r.handler(cmd)
	}
	return "", nil
}
func (r *recordingExecutor) InjectPublicKey(string) error { return nil }
func (r *recordingExecutor) Close() error                 { return nil }

func TestSshdHarden_Firewall_And_LocalConfig0600(t *testing.T) {
	exec := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T"):
				return "port 22\nport 2222\npasswordauthentication no\npubkeyauthentication yes\n", nil
			case strings.Contains(cmd, "getenforce"):
				return "Enforcing\n", nil
			case strings.Contains(cmd, "ufw status"):
				return "active\n", nil
			case strings.Contains(cmd, "firewall-cmd --state"):
				return "running\n", nil
			case strings.Contains(cmd, "iptables -S"):
				return "drop_policy\n", nil
			}
			return "", nil
		},
	}

	info, err := ssh.InspectRemoteSshd(exec)
	if err != nil || !slices.Equal(info.Ports, []int{22, 2222}) || info.PasswordAuth || !info.PubkeyAuth {
		t.Fatalf("InspectRemoteSshd: %+v err=%v", info, err)
	}

	harden := ssh.NewSshdHarden(exec)
	if harden.EnableDualPort(22, 70000) == nil || harden.FinalizeHardening(70000, true) == nil {
		t.Fatal("port > 65535 must fail")
	}
	if err := harden.EnableDualPort(22, 2222); err != nil {
		t.Fatal(err)
	}
	if err := harden.FinalizeHardening(2222, true); err != nil {
		t.Fatal(err)
	}
	if err := harden.RollbackToPort(99999); err != nil {
		t.Fatal(err)
	}
	var lastWrite string
	for _, c := range exec.cmds {
		if strings.Contains(c, ssh.HardeningConfPath) {
			lastWrite = c
		}
	}
	if !strings.Contains(lastWrite, "Port 22\n") {
		t.Fatalf("RollbackToPort fallback:\n%s", lastWrite)
	}

	fw := ssh.NewFirewallManager(exec)
	if fw.AllowPort(0) == nil || fw.AllowPort(70000) == nil || fw.DisallowPort(-1) == nil || fw.AllowPort(2222) != nil || fw.DisallowPort(22) != nil {
		t.Fatal("FirewallManager port validation failed")
	}

	cfgPath := filepath.Join(t.TempDir(), ".ssh", "config")
	_ = os.MkdirAll(filepath.Dir(cfgPath), 0755)
	_ = os.WriteFile(cfgPath, []byte("Host personal-box\n    HostName 192.0.2.10\n    User dev\n"), 0644)
	mgr := ssh.NewLocalConfigManager(cfgPath)
	if err := mgr.SyncHosts([]*ssh.Host{{Name: "edge-01", Host: "node1.example.com", User: "root", TargetPort: 2222, PrivateKey: "/tmp/test_ed25519"}, {Name: "skip-alias", IsAliasMode: true}}); err != nil {
		t.Fatal(err)
	}
	testkit.AssertPerm0600(t, cfgPath)
	if managed, err := mgr.ListManagedHosts(); err != nil || len(managed) != 1 || managed[0].Name != "edge-01" || managed[0].Port != 2222 {
		t.Fatalf("ListManagedHosts: %+v err=%v", managed, err)
	}
	if removed, err := mgr.CleanManagedHosts("edge-01"); err != nil || removed != 1 {
		t.Fatalf("CleanManagedHosts: %d err=%v", removed, err)
	}
	if raw, _ := os.ReadFile(cfgPath); !strings.Contains(string(raw), "Host personal-box") || strings.Contains(string(raw), "edge-01") {
		t.Fatalf("after clean:\n%s", string(raw))
	}
}
