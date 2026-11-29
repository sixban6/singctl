// 文件职责：合并验证 install.sh 自提权/macOS 适配/网关拓扑/角色探测/TUI 对齐，以及 GFW TLS/QUIC 探针与 netdiag 路由质量评分测试。
package test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"singctl/configs"
	"singctl/internal/cmd"
	"singctl/internal/common/table"
	"singctl/internal/config"
	"singctl/internal/gfw"
	"singctl/internal/netdiag"
	"singctl/internal/testkit"
)

var testInstallANSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func populateCleanToolDir(t *testing.T, dst string, exclude ...string) {
	t.Helper()
	ok(t, os.MkdirAll(dst, 0755))
	for _, n := range []string{"sh", "id", "cat", "rm", "chmod", "mktemp", "dd", "grep", "sed", "curl", "uname", "date", "tr", "mkdir", "env", "awk", "sleep", "od", "find", "cp", "mv", "ls", "dirname", "basename", "head", "tail", "cut", "sort", "wc", "touch", "tar", "sha256sum", "shasum", "xattr", "sudo", "doas", "su", "chown", "hostname"} {
		if !slices.Contains(exclude, n) {
			if src, err := exec.LookPath(n); err == nil {
				_ = os.Symlink(src, filepath.Join(dst, n))
			}
		}
	}
}

func TestInstallScript_UnifiedBootstrapAndMacOS(t *testing.T) {
	installSh, _ := filepath.Abs("../install.sh")
	dir := t.TempDir()
	cleanBin, mockBin, bootDir, execSudo := filepath.Join(dir, "clean"), filepath.Join(dir, "mockbin"), filepath.Join(dir, "boot"), filepath.Join(dir, "exec_bin")
	_ = os.MkdirAll(bootDir, 0700)
	populateCleanToolDir(t, cleanBin, "sudo", "doas", "su")
	out, err := runInst(t, filepath.Join(cleanBin, "sh"), `PATH="`+cleanBin+`" HOME="`+dir+`" SINGCTL_MOCK_UID=0`, `ensure_root --server -y`)
	chk(t, err == nil && !strings.Contains(out, "正在请求管理员权限"), "root passthrough %v %s", err, out)
	ttyFile, sudoRec, sudoIn := filepath.Join(dir, "mock_tty"), filepath.Join(dir, "sudo.rec"), filepath.Join(dir, "sudo.in")
	testkit.WriteFile0600(t, ttyFile, []byte("hello-from-tty\n"))
	writeExec(t, mockBin, "sudo", "#!/bin/sh\n[ \"${1:-}\" = \"-n\" ] && [ \"${2:-}\" = \"true\" ] && exit 1\n{ printf \"ARGS:%s\\n\" \"$*\"; cat > \""+sudoIn+"\"; } > \""+sudoRec+"\"\n")
	writeExec(t, dir, "local.sh", "#!/bin/sh\nset -e\nexport SINGCTL_INSTALL_LIB_ONLY=1\n. \""+installSh+"\"\nensure_root \"$@\"\necho SHOULD_NOT_CONTINUE\n")
	c2 := exec.CommandContext(t.Context(), "sh", filepath.Join(dir, "local.sh"), "--client", "-y")
	c2.Env = append(os.Environ(), "PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"), "SINGCTL_MOCK_UID=1000", "SINGCTL_INVOKING_USER=alice", "SINGCTL_TTY_PATH="+ttyFile, "SINGCTL_BOOTSTRAP_DIR="+bootDir)
	bOut, err := c2.CombinedOutput()
	rec, _ := os.ReadFile(sudoRec)
	inRaw, _ := os.ReadFile(sudoIn)
	ents, _ := os.ReadDir(bootDir)
	chk(t, err == nil && !strings.Contains(string(bOut), "SHOULD_NOT_CONTINUE") && len(ents) == 0 && strings.Contains(string(rec), "SINGCTL_INVOKING_USER=alice") && strings.Contains(string(inRaw), "hello-from-tty"), "local sudo")
	bootLs, remOK, remBad := filepath.Join(dir, "boot.ls"), filepath.Join(dir, "rem.sh"), filepath.Join(dir, "bad.html")
	writeExec(t, dir, "rem.sh", "#!/bin/sh\nls -l \""+bootDir+"\" > \""+bootLs+"\" 2>&1 || true\necho \"MOCK_BOOT:$*\"\n")
	testkit.WriteFile0600(t, remBad, []byte("<html>404</html>\n"))
	writeExec(t, execSudo, "sudo", "#!/bin/sh\n[ \"${1:-}\" = \"-n\" ] && [ \"${2:-}\" = \"true\" ] && exit 1\nexport SINGCTL_MOCK_UID=0\nexec \"$@\"\n")
	pExec := execSudo + string(os.PathListSeparator) + os.Getenv("PATH")
	out, err = runInst(t, "", `PATH="`+pExec+`" SINGCTL_MOCK_UID=501 SINGCTL_TTY_PATH="`+ttyFile+`" SINGCTL_BOOTSTRAP_DIR="`+bootDir+`" SINGCTL_INSTALL_SCRIPT_URL="file://`+filepath.ToSlash(remOK)+`"`, `ensure_root --client -y`)
	lsB, _ := os.ReadFile(bootLs)
	bEnts, _ := os.ReadDir(bootDir)
	chk(t, err == nil && strings.Contains(out, "MOCK_BOOT:--client -y") && !strings.Contains(out, "sudo sh sh") && strings.Contains(string(lsB), "-rw-------") && len(bEnts) == 0, "piped bootstrap")
	out, err = runInst(t, "", `PATH="`+pExec+`" SINGCTL_MOCK_UID=1000 SINGCTL_TTY_PATH="`+ttyFile+`" SINGCTL_BOOTSTRAP_DIR="`+bootDir+`" SINGCTL_INSTALL_SCRIPT_URL="file://`+filepath.ToSlash(remBad)+`"`, `ensure_root`)
	chk(t, err != nil && strings.Contains(out, "内容校验异常"), "non-shebang reject")
	for _, tc := range [][2]string{{"SINGCTL_ESCALATED=1", "提权后仍非 root"}, {`SINGCTL_TTY_PATH="/nonexistent_tty" SINGCTL_BOOTSTRAP_DIR="` + bootDir + `"`, "| sudo sh"}} {
		fb := t.TempDir()
		writeExec(t, fb, "sudo", "#!/bin/sh\nexit 1\n")
		out, err = runInst(t, "", `PATH="`+fb+string(os.PathListSeparator)+os.Getenv("PATH")+`" SINGCTL_MOCK_UID=1000 `+tc[0], `ensure_root`)
		chk(t, err != nil && strings.Contains(out, tc[1]) && !strings.Contains(out, "sudo sh sh"), "guard %s", tc[1])
	}
	doasBin := t.TempDir()
	populateCleanToolDir(t, doasBin, "sudo", "doas", "su")
	writeExec(t, doasBin, "doas", "#!/bin/sh\nexport SINGCTL_MOCK_UID=0\necho MOCK_DOAS\nexec \"$@\"\n")
	out, err = runInst(t, filepath.Join(doasBin, "sh"), `PATH="`+doasBin+`" HOME="`+dir+`" SINGCTL_MOCK_UID=1000 SINGCTL_TTY_PATH="`+ttyFile+`" SINGCTL_BOOTSTRAP_DIR="`+bootDir+`" SINGCTL_INSTALL_SCRIPT_URL="file://`+filepath.ToSlash(remOK)+`"`, `ensure_root --server`)
	chk(t, err == nil && strings.Contains(out, "MOCK_DOAS"), "doas fallback")
	macDir := t.TempDir()
	macBin, extDir, instDir, cfgDir := filepath.Join(macDir, "bin"), filepath.Join(macDir, "ext"), filepath.Join(macDir, "new/usr/bin"), filepath.Join(macDir, "etc_s")
	realID, _ := exec.LookPath("id")
	chownLog, sudoLog := filepath.Join(macDir, "chown.log"), filepath.Join(macDir, "sudo.log")
	writeExec(t, macBin, "id", "#!/bin/sh\n[ \"${1:-}\" = \"macuser\" ] && { echo \"uid=501(macuser) gid=20(staff)\"; exit 0; }\n[ \"${1:-}\" = \"-u\" ] && { echo \"${SINGCTL_MOCK_UID:-0}\"; exit 0; }\nexec \""+realID+"\" \"$@\"\n")
	writeExec(t, macBin, "chown", "#!/bin/sh\necho \"CHOWN:$*\" >> \""+chownLog+"\"\n")
	writeExec(t, macBin, "hostname", "#!/bin/sh\nexit 1\n")
	writeExec(t, macBin, "sudo", "#!/bin/sh\necho \"SUDO:$*\" >> \""+sudoLog+"\"\n[ \"${1:-}\" = \"-u\" ] && shift 2\nexec \"$@\"\n")
	writeExec(t, extDir, "singctl", "#!/bin/sh\necho ok\n")
	testkit.WriteFile0600(t, filepath.Join(extDir, "configs", "singctl.yaml"), []byte("subs: []\n"))
	macOut, err := runInst(t, "", `PATH="`+macBin+string(os.PathListSeparator)+os.Getenv("PATH")+`"`, `OS=darwin INSTALL_DIR="`+instDir+`" CONFIG_DIR="`+cfgDir+`" CONFIG_FILE="`+cfgDir+`/singctl.yaml" TEMP_DIR="`+extDir+`" SINGCTL_INVOKING_USER=macuser SINGCTL_MOCK_UID=0; install_files; DETECTED_LAN_IP="192.168.1.25"; echo "UL=$(resolve_client_web_fallback_url)"; DETECTED_LAN_IP=""; echo "U0=$(resolve_client_web_fallback_url)"; run_as_client_user echo RUN_DARWIN; OS=linux; run_as_client_user echo RUN_LINUX`)
	ok(t, err)
	dSt, _ := os.Stat(cfgDir)
	testkit.AssertPerm0600(t, filepath.Join(cfgDir, "singctl.yaml"))
	chLog, _ := os.ReadFile(chownLog)
	suLog, _ := os.ReadFile(sudoLog)
	chk(t, dSt.Mode().Perm() == 0700 && strings.Contains(string(chLog), "CHOWN:-R macuser "+cfgDir) && strings.Contains(string(suLog), "SUDO:-u macuser") && !strings.Contains(string(suLog), "RUN_LINUX"), "macOS install_files")
	hasAll(t, macOut, "UL=http://192.168.1.25:8090", "U0=http://127.0.0.1:8090")
}

func TestInstallScript_UnifiedClientTUIAndCardAlignment(t *testing.T) {
	cOut, err := runInst(t, "", "", `echo "W1=$(ui_display_width singctl) W2=$(ui_display_width 本地管理控制台) W3=$(ui_display_width 'http://127.0.0.1:8090 (局域网)')"; ui_summary_card "本地管理控制台 (客户端 Web 入口)" "访问链接|http://127.0.0.1:8090 (局域网: http://192.168.1.25:8090)" "运行形态|macOS 桌面客户端 (SFM.app + 本地控制台)" "配置文件|/etc/singctl/singctl.yaml (权限 0600, 已归属当前用户)" "常用命令|singctl w status / singctl sb gen / singctl u s"; ui_banner "SingCtl 一键安装向导" "测试"`)
	ok(t, err)
	plain := testInstallANSIRegex.ReplaceAllString(cOut, "")
	hasAll(t, plain, "W1=7 W2=14 W3=30", "╭─ SingCtl 一键安装向导")
	var card []string
	for _, l := range strings.Split(strings.TrimSpace(plain), "\n") {
		if strings.HasPrefix(l, "│  ╭─ ") || strings.HasPrefix(l, "│  │  ") || strings.HasPrefix(l, "│  ╰─") {
			card = append(card, l)
		}
	}
	chk(t, len(card) == 6 && strings.HasSuffix(card[0], "╮") && strings.HasSuffix(card[5], "╯"), "card=%v", card)
	for _, l := range card {
		chk(t, table.StringDisplayWidth(l) == table.StringDisplayWidth(card[0]), "width drift: %q", l)
	}
	errLog := filepath.Join(t.TempDir(), "err.log")
	testkit.WriteFile0600(t, errLog, []byte("CURL_ERR\nDOWNLOAD_TIMEOUT_BOOM\n"))
	out, err := runInst(t, "", `SINGCTL_INSTALL_LOG="`+errLog+`"`, `error_exit "下载失败"`)
	chk(t, err != nil && strings.Contains(testInstallANSIRegex.ReplaceAllString(out, ""), "DOWNLOAD_TIMEOUT_BOOM"), "error_exit")
	dir := t.TempDir()
	mockBin, instDir, cfgDir, workDir := filepath.Join(dir, "bin"), filepath.Join(dir, "usr/bin"), filepath.Join(dir, "etc"), filepath.Join(dir, "work")
	_ = os.MkdirAll(cfgDir, 0700)
	seed, cfgFile := "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\n", filepath.Join(cfgDir, "singctl.yaml")
	testkit.WriteFile0600(t, cfgFile, []byte(seed))
	tb := makeArchiveBytes(false, map[string]string{
		"singctl-darwin-arm64/singctl":              "#!/bin/sh\ncase \"${1:-}\" in version) echo v1.14.999;; internal-migrate) echo '2026/11/29 02:10:43 [SUCCESS] Config migration completed successfully.';; web) echo 'WebUI running at http://192.168.1.25:8090';; esac\n",
		"singctl-darwin-arm64/configs/singctl.yaml": seed,
	})
	pkg, chkFile := filepath.Join(dir, "singctl-darwin-arm64.tar.gz"), filepath.Join(dir, "checksums.txt")
	_ = os.WriteFile(pkg, tb, 0644)
	sum := sha256.Sum256(tb)
	_ = os.WriteFile(chkFile, []byte(fmt.Sprintf("%s  singctl-darwin-arm64.tar.gz\n", hex.EncodeToString(sum[:]))), 0644)
	realID, _ := exec.LookPath("id")
	writeExec(t, mockBin, "id", "#!/bin/sh\n[ \"${1:-}\" = \"macuser\" ] && { echo \"uid=501(macuser)\"; exit 0; }\n[ \"${1:-}\" = \"-u\" ] && { echo 0; exit 0; }\nexec \""+realID+"\" \"$@\"\n")
	writeExec(t, mockBin, "chown", "#!/bin/sh\nexit 0\n")
	writeExec(t, mockBin, "sing-box", "#!/bin/sh\necho 'sing-box version 1.14.4'\n")
	writeExec(t, mockBin, "sudo", "#!/bin/sh\n[ \"${1:-}\" = \"-u\" ] && shift 2\nexec \"$@\"\n")
	logF := filepath.Join(dir, "install.log")
	rawOut, err := runInst(t, "", `PATH="`+mockBin+string(os.PathListSeparator)+os.Getenv("PATH")+`" SINGCTL_INSTALL_LOG="`+logF+`" SINGCTL_CHECKSUMS_URL="file://`+filepath.ToSlash(chkFile)+`" SINGCTL_MOCK_UID=0 SINGCTL_ESCALATED=1 SINGCTL_BANNER_SHOWN=1 SINGCTL_INVOKING_USER=macuser`,
		`trap cleanup EXIT; INSTALL_DIR="`+instDir+`" CONFIG_DIR="`+cfgDir+`" CONFIG_FILE="`+cfgFile+`" TEMP_DIR="`+workDir+`" IS_OPENWRT=false IS_FIRST_INSTALL=false; detect_system() { OS=darwin; ARCH=arm64; }; get_latest_version() { LATEST_VERSION=v1.14.999; echo_success "latest:$LATEST_VERSION"; }; set_package_urls() { PACKAGE_FILENAME="$1"; DIRECT_URL="file://`+filepath.ToSlash(pkg)+`"; MIRROR_URL_1="$DIRECT_URL"; MIRROR_URL_2="$DIRECT_URL"; }; detect_lan_ip_and_iface() { DETECTED_LAN_IP=192.168.1.25; DETECTED_LAN_IFACE=en0; DETECTED_MAIN_GW=192.168.1.1; }; main --client -y`)
	ok(t, err)
	sOut := testInstallANSIRegex.ReplaceAllString(rawOut, "")
	noSub(t, sOut, "[INFO]", "[SUCCESS]", "主路由模式", "--side-router", "Config migration completed")
	hasAll(t, sOut, "✓ [1/4]", "✓ [4/4]", "SingCtl 核心组件就绪", "客户端服务部署完成", "100%", "macOS 桌面客户端")
	testkit.AssertPerm0600(t, logF)
	lr, _ := os.ReadFile(logF)
	hasAll(t, string(lr), "Config migration completed", "sha256 校验通过")
}

func TestInstallScript_GatewayPurgeAndSmartTopology(t *testing.T) {
	runGW := func(topo, conf, reach, ttyInput string, args ...string) (*config.Config, string) {
		t.Helper()
		cfgP, ttyF := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML)), filepath.Join(t.TempDir(), "tty")
		testkit.WriteFile0600(t, ttyF, []byte(ttyInput))
		out, err := runInst(t, "", `SINGCTL_MOCK_GW_TOPOLOGY="`+topo+`" SINGCTL_MOCK_GW_CONFIDENCE="`+conf+`"`, `CONFIG_FILE="`+cfgP+`" SINGCTL_TTY_PATH="`+ttyF+`"; detect_lan_ip_and_iface() { DETECTED_LAN_IP=192.168.100.2; DETECTED_LAN_IFACE=eth0; DETECTED_MAIN_GW=192.168.100.1; }; probe_gateway_reachable() { return `+reach+`; }; configure_gateway_mode "$@"`, args...)
		ok(t, err)
		testkit.AssertPerm0600(t, cfgP)
		cfg, err := config.Load(cfgP)
		ok(t, err)
		return cfg, out
	}
	c1, out1 := runGW("main", "ambiguous", "0", "2\n")
	c2, out2 := runGW("main", "ambiguous", "1", "2\n192.168.100.2\n192.168.100.254\n")
	c3, _ := runGW("main", "ambiguous", "0", "\n")
	c4, _ := runGW("main", "ambiguous", "0", "", "--side-router", "--main-router-ip", "192.168.100.1")
	c5, out5 := runGW("side", "", "0", "")
	c6, _ := runGW("side", "", "0", "", "-y")
	chk(t, c1.Gateway.EffectiveMode() == "side" && c1.Gateway.MainRouterIP == "192.168.100.1" && !strings.Contains(out1, "请确认上级主路由(网关) IP") &&
		c2.Gateway.EffectiveMode() == "side" && c2.Gateway.MainRouterIP == "192.168.100.254" && (strings.Contains(out2, "不能等于") || strings.Contains(out2, "死循环")) &&
		c3.Gateway.EffectiveMode() == "main" && c4.Gateway.EffectiveMode() == "side" && c4.Gateway.MainRouterIP == "192.168.100.1" &&
		c5.Gateway.EffectiveMode() == "side" && !strings.Contains(out5, "按 [回车] 确认") && c6.Gateway.EffectiveMode() == "side" && c6.Gateway.MainRouterIP == "192.168.100.1", "gateway topology")
	for _, osName := range []string{"darwin", "linux"} {
		d := t.TempDir()
		binD, rootfs, logF := filepath.Join(d, "bin"), filepath.Join(d, "rootfs"), filepath.Join(d, "calls.log")
		_ = os.MkdirAll(filepath.Join(rootfs, "etc/sing-box"), 0755)
		writeExec(t, binD, "sing-box", "#!/bin/sh\nexit 0\n")
		for _, tool := range []string{"nft", "ip", "iptables", "killall", "systemctl"} {
			writeExec(t, binD, tool, "#!/bin/sh\nprintf '%s %s\\n' \""+tool+"\" \"$*\" >> \""+logF+"\"\n")
		}
		_, err := runInst(t, "", `PATH="`+binD+`:/bin:/usr/bin" SINGCTL_ROOT_PREFIX="`+rootfs+`"`, `OS="`+osName+`" IS_FIRST_INSTALL=true; purge_existing_singbox`)
		ok(t, err)
		_, sbErr := os.Stat(filepath.Join(binD, "sing-box"))
		_, lErr := os.Stat(logF)
		raw, _ := os.ReadFile(logF)
		chk(t, (osName == "darwin" && sbErr == nil && os.IsNotExist(lErr)) || (osName == "linux" && os.IsNotExist(sbErr) && strings.Contains(string(raw), "nft delete table inet sing-box") && strings.Contains(string(raw), "ip rule del fwmark 1 table 100") && strings.Contains(string(raw), "ip route flush table 101")), "purge %s", osName)
	}
	for _, tc := range [][8]string{
		{"openwrt", "linux", "", "", "etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n", "", "client"}, {"darwin", "darwin", "", "", "", "", "", "client"},
		{"armbian", "linux", "", "", "etc/armbian-release", "BOARD=orangepi\n", "", "client"}, {"desktop", "linux", "", ":0", "", "", "", "client"},
		{"qemu-lan", "linux", "192.168.100.2", "", "sys/class/dmi/id/sys_vendor", "QEMU\n", "", "client"}, {"public-vps", "linux", "203.0.113.10", "", "", "", "", "server"},
		{"aws-vpc", "linux", "172.31.10.5", "", "sys/class/dmi/id/sys_vendor", "Amazon EC2\n", "", "server"}, {"oracle-vpc", "linux", "10.0.0.15", "", "sys/class/dmi/id/sys_vendor", "OracleCloud.com\n", "", "server"},
		{"openvz", "linux", "172.16.5.2", "", "proc/vz/keep", "", "", "server"}, {"cfg-server", "linux", "192.168.100.2", "", "", "", "server:\n  node_domain: \"us1.example.com\"\n  cf_dns_key: \"cf-test-token\"\n", "server"},
		{"cfg-client", "linux", "203.0.113.10", "", "", "", "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\n", "client"},
	} {
		d := t.TempDir()
		rootfs, cfg := filepath.Join(d, "rootfs"), filepath.Join(d, "singctl.yaml")
		_ = os.MkdirAll(rootfs, 0755)
		if tc[4] != "" {
			writeExec(t, rootfs, tc[4], tc[5])
		}
		if tc[6] != "" {
			testkit.WriteFile0600(t, cfg, []byte(tc[6]))
		}
		out, err := runInst(t, "", `SINGCTL_ROOT_PREFIX="`+rootfs+`" SINGCTL_MOCK_IPV4_LIST="`+tc[2]+`"`, `unset DISPLAY WAYLAND_DISPLAY; DISPLAY="`+tc[3]+`"; OS="`+tc[1]+`" IS_OPENWRT=false CONFIG_FILE="`+cfg+`"; PRE_EXISTING_ROLE=$(detect_existing_installed_role); detect_runtime_role; printf "ROLE=%s " "$DETECTED_ROLE"`)
		chk(t, err == nil && strings.Contains(out, "ROLE="+tc[7]+" "), "role %s %s", tc[0], out)
	}
	for _, tc := range []struct {
		ips, tty, want string
		args           []string
	}{
		{"203.0.113.10", "", "SELECTED=server ", nil}, {"192.168.100.2", "\n", "SELECTED=client ", nil}, {"192.168.100.2", "s\n", "SELECTED=server ", nil},
		{"192.168.100.2", "", "SELECTED=server ", []string{"--server"}}, {"203.0.113.10", "", "SELECTED=client ", []string{"--client"}}, {"203.0.113.10", "", "SELECTED=server YES=true", []string{"-y"}},
	} {
		d := t.TempDir()
		rootfs, tty := filepath.Join(d, "r"), filepath.Join(d, "tty")
		_ = os.MkdirAll(rootfs, 0755)
		testkit.WriteFile0600(t, tty, []byte(tc.tty))
		out, err := runInst(t, "", `SINGCTL_ROOT_PREFIX="`+rootfs+`" SINGCTL_MOCK_IPV4_LIST="`+tc.ips+`"`, `unset DISPLAY WAYLAND_DISPLAY; OS=linux IS_OPENWRT=false CONFIG_FILE="`+filepath.Join(d, "c.yaml")+`" PRE_EXISTING_ROLE="" SINGCTL_TTY_PATH="`+tty+`"; resolve_install_mode "$@"; printf "SELECTED=%s YES=%s\n" "$SELECTED_INSTALL_MODE" "$AUTO_YES"`, tc.args...)
		chk(t, err == nil && strings.Contains(out, tc.want), "resolve %v %s", tc.args, out)
	}
	installSh, _ := filepath.Abs("../install.sh")
	rawSh, _ := os.ReadFile(installSh)
	hasAll(t, string(rawSh), "sr init", "--deploy")
	noSub(t, string(rawSh), "========================================================")
	ok(t, exec.CommandContext(t.Context(), "sh", "-n", installSh).Run())
	d := t.TempDir()
	ttyR, binD, logF := filepath.Join(d, "r_tty"), filepath.Join(d, "bin"), filepath.Join(d, "inst.log")
	testkit.WriteFile0600(t, ttyR, nil)
	writeExec(t, binD, "singctl", "#!/bin/sh\necho \"MOCK_SINGCTL:$*\"\n")
	so, err := runInst(t, "", `SINGCTL_INSTALL_LOG="`+logF+`"`, `can_open_tty "`+ttyR+`"; ! can_open_tty "/nonexistent_tty"; INSTALL_DIR="`+binD+`" AUTO_YES=false SINGCTL_TTY_PATH="/nonexistent_tty"; detect_runtime_role() { DETECTED_ROLE=server; DETECTED_ROLE_CONFIDENCE=high; }; ( select_mode_and_setup --server ); ui_progress 2 5 "校验"; ui_run_quiet 1 2 "ok" sh -c 'echo QUIET_NOISY_OK'; if ui_run_quiet 2 2 "fail" sh -c 'echo ROOT_BOOM >&2; exit 42'; then exit 1; fi`)
	ok(t, err)
	rl, _ := os.ReadFile(logF)
	hasAll(t, so, "MOCK_SINGCTL:sr init --deploy", "40%", "ROOT_BOOM")
	noSub(t, so, "QUIET_NOISY_OK")
	hasAll(t, string(rl), "QUIET_NOISY_OK")
}

func genSelfCert(t *testing.T, cn, issuerCN string) tls.Certificate {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: issuerCN, Organization: []string{issuerCN}}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &priv.PublicKey, priv)
	ok(t, err)
	parsed, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: parsed}
}

func TestGFW_DetectorHTTPAndLiveTLSQUICProbes(t *testing.T) {
	ts := startSubMockServer(t, "<!DOCTYPE html><html><body><h1>Blog</h1></body></html>", "Server", "Caddy", "Content-Type", "text/html")
	host, portS, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portS)
	rep, err := gfw.NewDetector(gfw.ProbeOptions{IP: host, Ports: []int{port}, Timeout: 2 * time.Second}).Run(t.Context())
	var txtBuf, jsonBuf bytes.Buffer
	chk(t, err == nil && rep.TotalScore >= 0 && rep.TotalScore <= 100 && gfw.PrintReport(&txtBuf, rep, false) == nil && strings.Contains(txtBuf.String(), "判定风险总评分") &&
		gfw.PrintJSONReport(&jsonBuf, rep) == nil && strings.Contains(jsonBuf.String(), `"total_score":`), "Detector/Print")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	defer ln.Close()
	go func() {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			go func(conn net.Conn) {
				defer conn.Close()
				_ = tls.Server(conn, &tls.Config{GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
					cert := genSelfCert(t, cmp.Or(chi.ServerName, "localhost"), "Caddy Local Authority - 2026 ECC Root")
					return &cert, nil
				}}).Handshake()
			}(c)
		}
	}()
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	tlsPort, _ := strconv.Atoi(pStr)
	cat := gfw.ProbeTLS(t.Context(), gfw.ProbeOptions{IP: "127.0.0.1", Ports: []int{tlsPort}, SNI: "swdist.apple.com", Timeout: 2 * time.Second})
	chk(t, len(cat.Items) >= 2 && !cat.Items[0].Passed && cat.Items[0].Score >= 10 && !cat.Items[1].Passed && cat.Items[1].Score >= 10, "TLS on_demand")
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	ok(t, err)
	defer srvConn.Close()
	qCert := genSelfCert(t, "node.example.com", "Caddy Local Authority")
	go func() {
		buf := make([]byte, 4096)
		n, cliAddr, rErr := srvConn.ReadFromUDP(buf)
		if rErr != nil || n < 20 {
			return
		}
		dg := buf[:n]
		dcid := dg[6 : 6+int(dg[5])]
		cInit, _ := gfw.DeriveQUICInitialKeys(dcid, true)
		sInit, _ := gfw.DeriveQUICInitialKeys(dcid, false)
		_, _, scid, plain, _, pErr := gfw.UnpackQUICLongHeaderPacket(dg, cInit, nil)
		chunks, _, cErr := gfw.ExtractQUICFrames(plain)
		if pErr != nil || cErr != nil || len(chunks) == 0 {
			return
		}
		qs := tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{Certificates: []tls.Certificate{qCert}, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
		defer qs.Close()
		qs.SetTransportParameters(gfw.BuildClientTransportParameters([]byte("srv-scid")))
		_ = qs.Start(context.Background())
		_ = qs.HandleData(tls.QUICEncryptionLevelInitial, chunks[0].Data)
		var initC, hsC []byte
		var hsK *gfw.QuicKeys
		for ev := qs.NextEvent(); ev.Kind != tls.QUICNoEvent; ev = qs.NextEvent() {
			if ev.Kind == tls.QUICSetWriteSecret && ev.Level == tls.QUICEncryptionLevelHandshake {
				hk := gfw.DeriveHandshakeKeysForSuite(ev.Suite, ev.Data)
				hsK = &hk
			} else if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
				initC = append(initC, ev.Data...)
			} else if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelHandshake {
				hsC = append(hsC, ev.Data...)
			}
		}
		mkF := func(d []byte) []byte { return append(gfw.AppendQUICVarint([]byte{0x06, 0x00}, uint64(len(d))), d...) }
		p0, _ := gfw.PackQUICLongHeaderPacket(0x00, scid, []byte("srv-scid"), 1, mkF(initC), sInit, 0)
		p1, _ := gfw.PackQUICLongHeaderPacket(0x02, scid, []byte("srv-scid"), 1, mkF(hsC), *hsK, 0)
		_, _ = srvConn.WriteToUDP(append(p0, p1...), cliAddr)
	}()
	certs, alpn, err := gfw.ProbeQUICv1Certificates(t.Context(), "127.0.0.1", srvConn.LocalAddr().(*net.UDPAddr).Port, "node.example.com", 2*time.Second)
	chk(t, err == nil && len(certs) > 0 && certs[0].Subject.CommonName == "node.example.com" && gfw.IsSelfSignedOrInternalCA(certs[0]), "ProbeQUIC alpn=%s len=%d err=%v", alpn, len(certs), err)
}

func TestNet_HopsRoutesPingStatsAndBestISPs(t *testing.T) {
	netCmd := cmd.NewNetCmd("/tmp/singctl.yaml")
	for _, req := range []string{"diag", "ping", "trace", "return", "advice"} {
		chk(t, netCmd.Use == "net" && slices.ContainsFunc(netCmd.Commands(), func(s *cobra.Command) bool { return strings.Fields(s.Use)[0] == req }), "missing %s", req)
	}
	isp, err := netdiag.ParseCipCCOutput("IP\t: 1.2.3.4\n地址\t: 中国 浙江 杭州\n运营商\t: 电信\n")
	chk(t, err == nil && isp.IP == "1.2.3.4" && isp.City == "杭州" && isp.Type == netdiag.ISPTelecom, "ParseCipCCOutput")
	for _, tc := range [][3]any{{"中国电信", "CN", netdiag.ISPTelecom}, {"中国联通", "CN", netdiag.ISPUnicom}, {"中国移动", "CN", netdiag.ISPMobile}, {"CERNET", "CN", netdiag.ISPBroadnet}, {"Comcast", "US", netdiag.ISPOverseas}} {
		chk(t, netdiag.CategorizeISP(tc[0].(string), "", "", tc[1].(string)) == tc[2].(netdiag.ISPType), "ISP(%v)", tc[0])
	}
	for _, tc := range [][3]any{{0.0, 5 * time.Millisecond, netdiag.QualityExcellent}, {1.5, 30 * time.Millisecond, netdiag.QualityGood}, {8.0, 50 * time.Millisecond, netdiag.QualityCongested}, {25.0, 100 * time.Millisecond, netdiag.QualitySevere}} {
		chk(t, netdiag.EvaluateQuality(tc[0].(float64), tc[1].(time.Duration)) == tc[2].(netdiag.RouteQuality), "Quality")
	}
	if !testing.Short() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if pub, e := netdiag.GetPublicISP(ctx); e == nil && pub.IP == "" {
			t.Fatal("empty PublicISP.IP")
		}
	}
	for _, tc := range [][6]string{
		{"59.43.18.1", "", "CN2 (59.43)", "中国电信", "CN2", "AS4809"}, {"202.97.22.1", "", "163 (202.97)", "中国电信", "163", "AS4134"},
		{"218.105.10.1", "", "9929 (CU-Premium)", "中国联通", "9929", "AS9929"}, {"210.51.10.1", "", "9929 (CU-Premium)", "中国联通", "9929", "AS9929"},
		{"219.158.113.1", "", "4837 (CU-169)", "中国联通", "4837", "AS4837"}, {"223.120.22.1", "", "CMIN2 (223.120)", "中国移动", "CMIN2", "AS58807"},
		{"221.183.55.1", "", "CMI (AS9808)", "中国移动", "CMI", "AS9808"}, {"183.91.1.1", "", "CMI (AS9808)", "中国移动", "CMI", "AS9808"},
		{"129.250.0.1", "ae-0.gin.ntt.net", "NTT", "国际中转", "NTT", "AS2914"}, {"154.54.0.1", "be210.ccr41.lax05.atlas.cogentco.com", "Cogent", "国际中转", "Cogent", "AS174"},
		{"210.130.0.1", "iij.net", "IIJ", "日本直连", "IIJ", "AS2497"},
	} {
		tag, c, r, asn := netdiag.InspectHop(tc[0], tc[1])
		chk(t, tag == tc[2] && c == tc[3] && r == tc[4] && asn == tc[5], "InspectHop(%s)", tc[0])
	}
	for want, ips := range map[string][]string{
		"CN2_GIA": {"192.168.1.1", "59.43.18.1", "59.43.247.1", "154.22.1.1"}, "CN2_GT": {"192.168.1.1", "202.97.22.1", "59.43.247.1", "154.22.1.1"},
		"163": {"192.168.1.1", "202.97.22.1", "202.97.55.1", "154.22.1.1"}, "CU4837": {"192.168.1.1", "219.158.113.1", "154.22.1.1"},
		"CU9929": {"192.168.1.1", "218.105.10.1", "154.22.1.1"}, "CMIN2": {"192.168.1.1", "223.120.22.1", "154.22.1.1"}, "CMI": {"192.168.1.1", "221.183.55.1", "154.22.1.1"},
	} {
		hops := make([]netdiag.HopInfo, len(ips))
		for i, ip := range ips {
			hops[i] = netdiag.HopInfo{Hop: i + 1, IP: ip}
		}
		_, got, _ := netdiag.ClassifyRoute(hops)
		chk(t, got == want, "ClassifyRoute(%v)=%s", ips, got)
	}
	pRes, synRes := &netdiag.PingResult{Sent: 2}, &netdiag.PingResult{Sent: 10, IsTCP: true, Protocol: "TCP"}
	netdiag.ParseSystemPingOutput("PING 1.1.1.1 (1.1.1.1): 56 data bytes\n64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=145.201 ms\n64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=148.112 ms\n2 packets transmitted, 2 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 145.201/146.656/148.112/1.455 ms", pRes)
	netdiag.ComputeRTTStats(synRes, []time.Duration{144e6, 150e6, 148e6, 152e6, 1154e6, 149e6, 151e6, 147e6, 153e6, 150e6}, true)
	chk(t, pRes.LossRate == 0 && pRes.Received == 2 && pRes.AvgRTT >= 140*time.Millisecond && pRes.Jitter > 0 && synRes.RetransCount == 1 && synRes.LossCount == 1 && synRes.LossRate == 10.0, "ping/SYN stats")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	ok(t, err)
	defer pc.Close()
	go func() {
		for buf, cnt := make([]byte, 1500), 0; ; {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n >= 1200 && buf[0] == 0xc0 {
				if cnt++; cnt%2 == 1 {
					_, _ = pc.WriteTo([]byte{0xc0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}, addr)
				}
			}
		}
	}()
	udpRes, err := netdiag.RunUDPPing(t.Context(), netdiag.PingOptions{Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port, Count: 4, Timeout: 150 * time.Millisecond, Interval: 20 * time.Millisecond})
	mkPing := func(recv int, loss float64, rtt time.Duration) *netdiag.PingResult {
		return &netdiag.PingResult{Sent: 10, Received: recv, LossCount: 10 - recv, LossRate: loss, MinRTT: rtt, AvgRTT: rtt + 5*time.Millisecond, MaxRTT: rtt + 10*time.Millisecond, RTTs: []time.Duration{rtt}}
	}
	tcp, udp, icmp := mkPing(10, 0, 5*time.Millisecond), mkPing(5, 50, 185*time.Millisecond), mkPing(8, 20, 170*time.Millisecond)
	merged := netdiag.MergeMultiPingResults(netdiag.PingOptions{Host: "198.51.100.10", Port: 443, Count: 10}, tcp, udp, icmp)
	mockHops := []netdiag.ReturnHopResult{{Carrier: netdiag.ISPTelecom, Name: "上海电信", RouteName: "CN2 GIA", AvgRTT: 140 * time.Millisecond}, {Carrier: netdiag.ISPUnicom, Name: "北京联通", RouteName: "AS4837", AvgRTT: 160 * time.Millisecond, LossRate: 1}, {Carrier: netdiag.ISPMobile, Name: "广州移动", RouteName: "CMI", AvgRTT: 180 * time.Millisecond, LossRate: 2}}
	best := netdiag.EvaluateBestISPs(mockHops)
	sum := netdiag.BuildReturnSummaryText(mockHops, best)
	chk(t, err == nil && udpRes.Sent == 4 && udpRes.Received == 2 && udpRes.LossRate == 50.0 && tcp.LocalProxied && merged.LossRate == 50.0 && merged.MinRTT == 185*time.Millisecond && len(best) == 3 && (strings.Contains(sum, "全网优化线路") || strings.Contains(sum, "电信")), "RunUDPPing/Merge/BestISP")
}
