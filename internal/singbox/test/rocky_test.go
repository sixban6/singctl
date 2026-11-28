// 文件职责：验证 Rocky Linux / RHEL 系通过独立声明式注册表脚本与孤立 firewalld 钩子进行扩展（严守开闭原则，不扰动 Debian/OpenWrt 既有逻辑）。
package singbox_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/singbox"
	"singctl/internal/singbox/scripts"
)

func TestScripts_RockyLinuxDistroRegistryAndScripts(t *testing.T) {
	cases := []struct {
		name              string
		osRelease         string
		hasOpenWrtRelease bool
		hasDebianMarker   bool
		hasRHELMarker     bool
		want              scripts.LinuxScriptDistro
	}{
		{
			name:      "rocky_linux_9",
			osRelease: "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
			want:      scripts.LinuxDistroRocky,
		},
		{
			name:      "almalinux_9",
			osRelease: "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
			want:      scripts.LinuxDistroRocky,
		},
		{
			name:      "rhel_9",
			osRelease: "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\n",
			want:      scripts.LinuxDistroRocky,
		},
		{
			name:      "centos_stream_9",
			osRelease: "NAME=\"CentOS Stream\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\n",
			want:      scripts.LinuxDistroRocky,
		},
		{
			name:      "fedora_41",
			osRelease: "NAME=\"Fedora Linux\"\nID=fedora\n",
			want:      scripts.LinuxDistroRocky,
		},
		{
			name:          "rhel_marker_only",
			hasRHELMarker: true,
			want:          scripts.LinuxDistroRocky,
		},
		{
			name:      "debian_12",
			osRelease: "NAME=\"Debian GNU/Linux\"\nID=debian\n",
			want:      scripts.LinuxDistroDebian,
		},
		{
			name:      "ubuntu_24_04",
			osRelease: "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n",
			want:      scripts.LinuxDistroDebian,
		},
		{
			name:            "debian_marker_only",
			hasDebianMarker: true,
			want:            scripts.LinuxDistroDebian,
		},
		{
			name:              "openwrt_24",
			osRelease:         "NAME=\"OpenWrt\"\nID=\"openwrt\"\n",
			hasOpenWrtRelease: true,
			want:              scripts.LinuxDistroOpenWrt,
		},
		{
			name:      "immortalwrt",
			osRelease: "NAME=\"ImmortalWrt\"\nID=\"openwrt\"\n",
			want:      scripts.LinuxDistroOpenWrt,
		},
		{
			name: "unknown_minimal_linux",
			want: scripts.LinuxDistroOpenWrt,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scripts.ResolveLinuxScriptDistro(tc.osRelease, tc.hasOpenWrtRelease, tc.hasDebianMarker, tc.hasRHELMarker)
			if got != tc.want {
				t.Fatalf("ResolveLinuxScriptDistro(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}

	// 启动与停止脚本必须走独立 Rocky 专用实现，且具备 Minimal 容错与防火墙/SELinux 适配
	startScript := scripts.GetStartScriptForDistro("linux", scripts.LinuxDistroRocky)
	for _, want := range []string{
		"Rocky/RHEL sing-box TProxy模式",
		"dnf",
		"restorecon",
		"singctl-tproxy",
		"firewalld",
		`State:/`,
	} {
		if !strings.Contains(startScript, want) {
			t.Fatalf("Rocky start script missing %q", want)
		}
	}
	if strings.Contains(startScript, `check_command "ping"`) {
		t.Fatalf("Rocky start script must NOT make ping a fatal prerequisite")
	}
	if strings.Contains(startScript, `pkill -f "sing-box"`) || strings.Contains(startScript, `pkill -9 -f "sing-box"`) {
		t.Fatalf("Rocky start script must NOT use bare pkill -f \"sing-box\"; use -x \"sing-box\" / -f \"sing-box run\" instead")
	}

	stopScript := scripts.GetStopScriptForDistro("linux", scripts.LinuxDistroRocky)
	for _, want := range []string{
		"Rocky/RHEL sing-box TProxy",
		"singctl-tproxy",
		"firewalld",
		"cleanup_firewall",
		"sing-box",
		`State:/`,
	} {
		if !strings.Contains(stopScript, want) {
			t.Fatalf("Rocky stop script missing %q", want)
		}
	}
	if strings.Contains(stopScript, `pkill -f "sing-box"`) || strings.Contains(stopScript, `pkill -9 -f "sing-box"`) {
		t.Fatalf("Rocky stop script must NOT use bare pkill -f \"sing-box\"")
	}

	// 校验 Rocky 启动/停止脚本 bash -n 语法合法性
	if bashPath, err := exec.LookPath("bash"); err == nil {
		tmpDir := t.TempDir()
		for name, content := range map[string]string{
			"start_singbox_rocky.sh": startScript,
			"stop_singbox_rocky.sh":  stopScript,
		} {
			p := filepath.Join(tmpDir, name)
			if writeErr := os.WriteFile(p, []byte(content), 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
			if out, runErr := exec.CommandContext(t.Context(), bashPath, "-n", p).CombinedOutput(); runErr != nil {
				t.Fatalf("bash -n %s failed: %v\n%s", name, runErr, string(out))
			}
		}
	}

	// 向后兼容与 OCP 隔离校验：Debian 脚本与 GetStartScriptForTarget 行为完全保持不变
	debianViaTarget := scripts.GetStartScriptForTarget("linux", true)
	debianViaRegistry := scripts.GetStartScriptForDistro("linux", scripts.LinuxDistroDebian)
	if !strings.Contains(debianViaTarget, "Debian sing-box TProxy模式") || debianViaTarget != debianViaRegistry {
		t.Fatalf("Debian start script backward compatibility broken")
	}
	if got := scripts.GetStopScriptForDistro("darwin", scripts.LinuxDistroRocky); !strings.Contains(got, "macOS") {
		t.Fatalf("darwin stop script dispatch broken")
	}
	if got := scripts.GetStopScriptForDistro("windows", scripts.LinuxDistroRocky); !strings.Contains(strings.ToLower(got), "sing-box") {
		t.Fatalf("windows stop script dispatch broken")
	}
}

func TestDataplane_FirewalldTProxyPassThrough_ApplyAndCleanup(t *testing.T) {
	staleListOutput := `table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		meta mark 0x00000001 accept comment "singctl-tproxy" # handle 42
		ct state { established, related } accept # handle 5
		reject with icmpx admin-prohibited # handle 12
	}
}`
	fwRunner := &mockFWTxRunner{
		fn: func(_ string, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			if cmd == "nft -a list chain inet firewalld filter_INPUT" {
				return []byte(staleListOutput), nil
			}
			return nil, nil
		},
	}

	// 1. Apply 模式：先删除旧 handle 42，再注入 0x1 与 0x2 放行规则
	singbox.SyncFirewalldTProxyPassThrough(t.Context(), fwRunner, true)

	var applyCalls []string
	for _, c := range fwRunner.calls {
		applyCalls = append(applyCalls, c.Name+" "+strings.Join(c.Args, " "))
	}
	joinedApply := strings.Join(applyCalls, "\n")
	for _, want := range []string{
		"nft -a list chain inet firewalld filter_INPUT",
		"nft delete rule inet firewalld filter_INPUT handle 42",
		`nft insert rule inet firewalld filter_INPUT meta mark 0x1 accept comment "singctl-tproxy"`,
		`nft insert rule inet firewalld filter_INPUT meta mark 0x2 accept comment "singctl-tproxy"`,
	} {
		if !strings.Contains(joinedApply, want) {
			t.Fatalf("SyncFirewalldTProxyPassThrough(enable=true) missing call %q, got:\n%s", want, joinedApply)
		}
	}

	// 2. Cleanup 模式：仅清理旧 handle，不再重新插入规则
	fwRunner.calls = nil
	singbox.SyncFirewalldTProxyPassThrough(t.Context(), fwRunner, false)
	var cleanCalls []string
	for _, c := range fwRunner.calls {
		cleanCalls = append(cleanCalls, c.Name+" "+strings.Join(c.Args, " "))
	}
	joinedClean := strings.Join(cleanCalls, "\n")
	if !strings.Contains(joinedClean, "nft delete rule inet firewalld filter_INPUT handle 42") {
		t.Fatalf("SyncFirewalldTProxyPassThrough(enable=false) must delete handle 42, got:\n%s", joinedClean)
	}
	if strings.Contains(joinedClean, "insert rule") {
		t.Fatalf("SyncFirewalldTProxyPassThrough(enable=false) must not insert rules, got:\n%s", joinedClean)
	}

	// 3. 宿主无 firewalld 表时：仅执行 1 次只读探测，绝不触发增删命令
	noFWRunner := &mockFWTxRunner{
		fn: func(_ string, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			if cmd == "nft -a list chain inet firewalld filter_INPUT" {
				return []byte("Error: No such file or directory"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	singbox.SyncFirewalldTProxyPassThrough(t.Context(), noFWRunner, true)
	if len(noFWRunner.calls) != 1 {
		t.Fatalf("absent firewalld should perform only 1 probe call, got %+v", noFWRunner.calls)
	}
}
