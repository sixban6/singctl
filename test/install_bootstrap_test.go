// 文件职责：验证 install.sh 跨平台统一安装命令（非 root 原地自提权、管道脚本物化、防二进制误执与 macOS 归属权适配）。
package test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"singctl/internal/common/table"
)

var testInstallANSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// populateCleanToolDir 从系统 PATH 复制基础 POSIX 工具软链接，允许按需屏蔽 sudo/doas/su 测试降级路径。
func populateCleanToolDir(t *testing.T, dst string, exclude []string) {
	t.Helper()
	tools := []string{
		"sh", "id", "cat", "rm", "chmod", "mktemp", "dd", "grep", "sed",
		"curl", "uname", "date", "tr", "mkdir", "env", "awk", "sleep", "od",
		"find", "cp", "mv", "ls", "dirname", "basename", "head", "tail",
		"cut", "sort", "wc", "touch", "tar", "sha256sum", "shasum", "xattr",
		"sudo", "doas", "su", "chown", "hostname",
	}
	for _, name := range tools {
		if slices.Contains(exclude, name) {
			continue
		}
		src, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		linkPath := filepath.Join(dst, name)
		_ = os.Symlink(src, linkPath)
	}
}

func TestInstallScript_UnifiedBootstrapAndMacOS(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	installSh := filepath.Join(repoRoot, "install.sh")

	t.Run("root_passthrough_without_sudo", func(t *testing.T) {
		dir := t.TempDir()
		cleanBin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(cleanBin, 0755); err != nil {
			t.Fatal(err)
		}
		populateCleanToolDir(t, cleanBin, []string{"sudo", "doas", "su"})

		cmd := exec.CommandContext(t.Context(), filepath.Join(cleanBin, "sh"), "-c", `. "$1"; ensure_root --server -y`, "sh", installSh)
		cmd.Env = []string{
			"PATH=" + cleanBin,
			"HOME=" + dir,
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=0",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("root passthrough should succeed without sudo: %v\nOutput:\n%s", err, string(out))
		}
		if strings.Contains(string(out), "正在请求管理员权限") || strings.Contains(string(out), "sudo") {
			t.Fatalf("root passthrough must not print escalation prompts, got:\n%s", string(out))
		}
	})

	t.Run("local_script_reexec_via_sudo", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		bootDir := filepath.Join(dir, "boot")
		if err := os.MkdirAll(mockBin, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(bootDir, 0700); err != nil {
			t.Fatal(err)
		}

		ttyFile := filepath.Join(dir, "mock_tty")
		if err := os.WriteFile(ttyFile, []byte("hello-from-tty\n"), 0600); err != nil {
			t.Fatal(err)
		}

		sudoRecord := filepath.Join(dir, "sudo_record.txt")
		sudoStdin := filepath.Join(dir, "sudo_stdin.txt")
		mockSudo := `#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "true" ]; then
    exit 1
fi
{
    printf "ARGS:%s\n" "$*"
    cat > "` + sudoStdin + `"
} > "` + sudoRecord + `"
exit 0
`
		if err := os.WriteFile(filepath.Join(mockBin, "sudo"), []byte(mockSudo), 0755); err != nil {
			t.Fatal(err)
		}

		localWrapper := filepath.Join(dir, "local_install.sh")
		wrapperBody := `#!/bin/sh
set -e
export SINGCTL_INSTALL_LIB_ONLY=1
. "` + installSh + `"
ensure_root "$@"
echo "SHOULD_NOT_CONTINUE_NONROOT"
`
		if err := os.WriteFile(localWrapper, []byte(wrapperBody), 0755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(t.Context(), "sh", localWrapper, "--client", "-y")
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SINGCTL_MOCK_UID=1000",
			"SINGCTL_INVOKING_USER=alice",
			"SINGCTL_TTY_PATH="+ttyFile,
			"SINGCTL_BOOTSTRAP_DIR="+bootDir,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("local script escalation failed: %v\nOutput:\n%s", err, string(out))
		}
		if strings.Contains(string(out), "SHOULD_NOT_CONTINUE_NONROOT") {
			t.Fatalf("parent non-root process must exit after sudo re-exec:\n%s", string(out))
		}

		recRaw, err := os.ReadFile(sudoRecord)
		if err != nil {
			t.Fatalf("expected mock sudo invocation record: %v\nOutput:\n%s", err, string(out))
		}
		rec := string(recRaw)
		for _, want := range []string{"SINGCTL_ESCALATED=1", "SINGCTL_INVOKING_USER=alice", localWrapper, "--client -y"} {
			if !strings.Contains(rec, want) {
				t.Fatalf("sudo invocation missing %q; record:\n%s", want, rec)
			}
		}
		stdinRaw, err := os.ReadFile(sudoStdin)
		if err != nil || !strings.Contains(string(stdinRaw), "hello-from-tty") {
			t.Fatalf("expected sudo to receive /dev/tty stdin (err=%v): %q", err, string(stdinRaw))
		}
		entries, _ := os.ReadDir(bootDir)
		if len(entries) != 0 {
			t.Fatalf("local script path should not materialize bootstrap files, got %d files", len(entries))
		}
	})

	t.Run("piped_stdin_binary_arg0_materializes_script_and_cleans_up", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		bootDir := filepath.Join(dir, "boot")
		if err := os.MkdirAll(mockBin, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(bootDir, 0700); err != nil {
			t.Fatal(err)
		}

		ttyFile := filepath.Join(dir, "mock_tty")
		if err := os.WriteFile(ttyFile, []byte("\n"), 0600); err != nil {
			t.Fatal(err)
		}

		bootLsOut := filepath.Join(dir, "boot_ls.txt")
		remoteScript := filepath.Join(dir, "remote_install.sh")
		remoteBody := `#!/bin/sh
ls -l "` + bootDir + `" > "` + bootLsOut + `" 2>&1 || true
echo "MOCK_BOOTSTRAPPED_RUN:$*"
`
		if err := os.WriteFile(remoteScript, []byte(remoteBody), 0755); err != nil {
			t.Fatal(err)
		}

		mockSudo := `#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "true" ]; then
    exit 1
fi
export SINGCTL_MOCK_UID=0
exec "$@"
`
		if err := os.WriteFile(filepath.Join(mockBin, "sudo"), []byte(mockSudo), 0755); err != nil {
			t.Fatal(err)
		}

		// 以 /bin/sh -c 调用确保 $0 为 shell 二进制名，而非本地脚本路径。
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; ensure_root --client -y`, "/bin/sh", installSh)
		cmd.Stdin = strings.NewReader("")
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=501",
			"SINGCTL_TTY_PATH="+ttyFile,
			"SINGCTL_BOOTSTRAP_DIR="+bootDir,
			"SINGCTL_INSTALL_SCRIPT_URL=file://"+filepath.ToSlash(remoteScript),
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("piped escalation failed: %v\nOutput:\n%s", err, string(out))
		}
		outStr := string(out)
		if !strings.Contains(outStr, "正在请求管理员权限 (sudo)") {
			t.Fatalf("expected interactive sudo prompt banner, got:\n%s", outStr)
		}
		if !strings.Contains(outStr, "MOCK_BOOTSTRAPPED_RUN:--client -y") {
			t.Fatalf("expected materialized bootstrap script execution with forwarded args, got:\n%s", outStr)
		}
		if strings.Contains(outStr, "sudo sh sh") || strings.Contains(outStr, "cannot execute binary file") {
			t.Fatalf("must never fall into 'sudo sh sh' binary error, got:\n%s", outStr)
		}

		lsRaw, err := os.ReadFile(bootLsOut)
		if err != nil || !strings.Contains(string(lsRaw), "-rw-------") {
			t.Fatalf("materialized bootstrap script must enforce 0600 permission (err=%v):\n%s", err, string(lsRaw))
		}
		entries, err := os.ReadDir(bootDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("bootstrap temp dir must be cleaned up after exit, leftover=%d", len(entries))
		}
	})

	t.Run("rejects_non_shebang_download_payload", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		bootDir := filepath.Join(dir, "boot")
		_ = os.MkdirAll(mockBin, 0755)
		_ = os.MkdirAll(bootDir, 0700)

		badPayload := filepath.Join(dir, "error.html")
		_ = os.WriteFile(badPayload, []byte("<html>404 Not Found</html>\n"), 0600)

		sudoMarker := filepath.Join(dir, "sudo_called")
		mockSudo := "#!/bin/sh\nif [ \"${1:-}\" = \"-n\" ] && [ \"${2:-}\" = \"true\" ]; then exit 1; fi\ntouch \"" + sudoMarker + "\"\nexit 0\n"
		_ = os.WriteFile(filepath.Join(mockBin, "sudo"), []byte(mockSudo), 0755)

		ttyFile := filepath.Join(dir, "mock_tty")
		_ = os.WriteFile(ttyFile, []byte("\n"), 0600)

		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; ensure_root`, "/bin/sh", installSh)
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=1000",
			"SINGCTL_TTY_PATH="+ttyFile,
			"SINGCTL_BOOTSTRAP_DIR="+bootDir,
			"SINGCTL_INSTALL_SCRIPT_URL=file://"+filepath.ToSlash(badPayload),
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-shebang payload to be rejected, output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "内容校验异常") {
			t.Fatalf("expected bootstrap validation error message, got:\n%s", string(out))
		}
		if _, statErr := os.Stat(sudoMarker); statErr == nil {
			t.Fatalf("sudo must not be invoked for non-shebang payload")
		}
		entries, _ := os.ReadDir(bootDir)
		if len(entries) != 0 {
			t.Fatalf("failed bootstrap download must clean temp files, leftover=%d", len(entries))
		}
	})

	t.Run("loop_guard_aborts_if_still_non_root_after_escalation", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		_ = os.MkdirAll(mockBin, 0755)
		sudoMarker := filepath.Join(dir, "sudo_called")
		_ = os.WriteFile(filepath.Join(mockBin, "sudo"), []byte("#!/bin/sh\ntouch \""+sudoMarker+"\"\n"), 0755)

		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; ensure_root`, "/bin/sh", installSh)
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=1000",
			"SINGCTL_ESCALATED=1",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected escalation loop guard failure, output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "提权后仍非 root") {
			t.Fatalf("expected loop-guard message, got:\n%s", string(out))
		}
		if _, statErr := os.Stat(sudoMarker); statErr == nil {
			t.Fatalf("loop guard must abort before calling sudo again")
		}
	})

	t.Run("no_tty_and_no_passwordless_sudo_prints_clean_hint_never_sudo_sh_sh", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		_ = os.MkdirAll(mockBin, 0755)
		_ = os.WriteFile(filepath.Join(mockBin, "sudo"), []byte("#!/bin/sh\nexit 1\n"), 0755)

		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; ensure_root`, "/bin/sh", installSh)
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=1000",
			"SINGCTL_TTY_PATH=/nonexistent_singctl_tty",
			"SINGCTL_BOOTSTRAP_DIR="+filepath.Join(dir, "boot"),
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit without tty or nopasswd sudo, output:\n%s", string(out))
		}
		outStr := string(out)
		if !strings.Contains(outStr, "curl -fsSL") || !strings.Contains(outStr, "| sudo sh") {
			t.Fatalf("expected clean 'curl -fsSL ... | sudo sh' hint, got:\n%s", outStr)
		}
		if strings.Contains(outStr, "sudo sh sh") || strings.Contains(outStr, "sudo sh /bin/sh") {
			t.Fatalf("forbidden legacy 'sudo sh $0' hint leaked in output:\n%s", outStr)
		}
	})

	t.Run("doas_fallback_when_sudo_missing", func(t *testing.T) {
		dir := t.TempDir()
		cleanBin := filepath.Join(dir, "cleanbin")
		bootDir := filepath.Join(dir, "boot")
		_ = os.MkdirAll(cleanBin, 0755)
		_ = os.MkdirAll(bootDir, 0700)
		populateCleanToolDir(t, cleanBin, []string{"sudo", "doas", "su"})

		ttyFile := filepath.Join(dir, "mock_tty")
		_ = os.WriteFile(ttyFile, []byte("\n"), 0600)

		remoteScript := filepath.Join(dir, "remote_install.sh")
		_ = os.WriteFile(remoteScript, []byte("#!/bin/sh\necho \"DOAS_RAN:$*\"\n"), 0755)

		mockDoas := `#!/bin/sh
export SINGCTL_MOCK_UID=0
echo "MOCK_DOAS_USED"
exec "$@"
`
		_ = os.WriteFile(filepath.Join(cleanBin, "doas"), []byte(mockDoas), 0755)

		cmd := exec.CommandContext(t.Context(), filepath.Join(cleanBin, "sh"), "-c", `. "$1"; ensure_root --server`, filepath.Join(cleanBin, "sh"), installSh)
		cmd.Env = []string{
			"PATH=" + cleanBin,
			"HOME=" + dir,
			"SINGCTL_INSTALL_LIB_ONLY=1",
			"SINGCTL_MOCK_UID=1000",
			"SINGCTL_TTY_PATH=" + ttyFile,
			"SINGCTL_BOOTSTRAP_DIR=" + bootDir,
			"SINGCTL_INSTALL_SCRIPT_URL=file://" + filepath.ToSlash(remoteScript),
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("doas fallback failed: %v\nOutput:\n%s", err, string(out))
		}
		outStr := string(out)
		if !strings.Contains(outStr, "MOCK_DOAS_USED") || !strings.Contains(outStr, "DOAS_RAN:--server") {
			t.Fatalf("expected doas fallback execution, got:\n%s", outStr)
		}
		entries, _ := os.ReadDir(bootDir)
		if len(entries) != 0 {
			t.Fatalf("doas fallback left temp files behind: %d", len(entries))
		}
	})

	t.Run("macos_install_mkdir_owner_0600_and_web_url_fallback", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		_ = os.MkdirAll(mockBin, 0755)

		realID, err := exec.LookPath("id")
		if err != nil {
			t.Fatalf("lookup id: %v", err)
		}
		mockID := `#!/bin/sh
if [ "${1:-}" = "macuser" ]; then
    echo "uid=501(macuser) gid=20(staff)"
    exit 0
fi
if [ "${1:-}" = "-u" ]; then
    echo "${SINGCTL_MOCK_UID:-0}"
    exit 0
fi
exec "` + realID + `" "$@"
`
		_ = os.WriteFile(filepath.Join(mockBin, "id"), []byte(mockID), 0755)

		chownLog := filepath.Join(dir, "chown.log")
		mockChown := "#!/bin/sh\necho \"CHOWN:$*\" >> \"" + chownLog + "\"\nexit 0\n"
		_ = os.WriteFile(filepath.Join(mockBin, "chown"), []byte(mockChown), 0755)

		mockHostname := "#!/bin/sh\nexit 1\n"
		_ = os.WriteFile(filepath.Join(mockBin, "hostname"), []byte(mockHostname), 0755)

		sudoLog := filepath.Join(dir, "sudo.log")
		mockSudo := `#!/bin/sh
echo "SUDO:$*" >> "` + sudoLog + `"
if [ "${1:-}" = "-u" ]; then
    shift 2
fi
exec "$@"
`
		_ = os.WriteFile(filepath.Join(mockBin, "sudo"), []byte(mockSudo), 0755)

		tempExtractDir := filepath.Join(dir, "extract")
		_ = os.MkdirAll(filepath.Join(tempExtractDir, "configs"), 0755)
		_ = os.WriteFile(filepath.Join(tempExtractDir, "singctl"), []byte("#!/bin/sh\necho \"singctl test\"\n"), 0755)
		_ = os.WriteFile(filepath.Join(tempExtractDir, "configs", "singctl.yaml"), []byte("subs: []\n"), 0600)

		installDir := filepath.Join(dir, "nonexistent", "usr", "local", "bin")
		configDir := filepath.Join(dir, "etc_singctl")
		configFile := filepath.Join(configDir, "singctl.yaml")

		harness := filepath.Join(dir, "macos_check.sh")
		script := `#!/bin/sh
set -e
export SINGCTL_INSTALL_LIB_ONLY=1
. "` + installSh + `"
OS="darwin"
INSTALL_DIR="` + installDir + `"
CONFIG_DIR="` + configDir + `"
CONFIG_FILE="` + configFile + `"
TEMP_DIR="` + tempExtractDir + `"
SINGCTL_INVOKING_USER="macuser"
SINGCTL_MOCK_UID="0"

install_files

DETECTED_LAN_IP="192.168.1.25"
URL_LAN=$(resolve_client_web_fallback_url)
DETECTED_LAN_IP=""
URL_LOCAL=$(resolve_client_web_fallback_url)
echo "URL_LAN=$URL_LAN"
echo "URL_LOCAL=$URL_LOCAL"

run_as_client_user echo "RUN_DARWIN_OK"
OS="linux"
run_as_client_user echo "RUN_LINUX_OK"
`
		_ = os.WriteFile(harness, []byte(script), 0755)

		cmd := exec.CommandContext(t.Context(), "sh", harness)
		cmd.Env = append(os.Environ(),
			"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("macOS adaptation check failed: %v\nOutput:\n%s", err, string(out))
		}
		outStr := string(out)

		if _, err := os.Stat(filepath.Join(installDir, "singctl")); err != nil {
			t.Fatalf("expected install_files to create missing %s and install binary: %v", installDir, err)
		}
		cfgDirStat, err := os.Stat(configDir)
		if err != nil {
			t.Fatalf("stat configDir: %v", err)
		}
		if cfgDirStat.Mode().Perm() != 0700 {
			t.Fatalf("expected CONFIG_DIR perm 0700, got %04o", cfgDirStat.Mode().Perm())
		}
		cfgFileStat, err := os.Stat(configFile)
		if err != nil {
			t.Fatalf("stat configFile: %v", err)
		}
		if cfgFileStat.Mode().Perm() != 0600 {
			t.Fatalf("expected CONFIG_FILE perm 0600, got %04o", cfgFileStat.Mode().Perm())
		}

		chownRaw, err := os.ReadFile(chownLog)
		if err != nil || !strings.Contains(string(chownRaw), "CHOWN:-R macuser "+configDir) {
			t.Fatalf("expected macOS config chown to macuser (err=%v):\n%s", err, string(chownRaw))
		}
		if !strings.Contains(outStr, "URL_LAN=http://192.168.1.25:8090") || !strings.Contains(outStr, "URL_LOCAL=http://127.0.0.1:8090") {
			t.Fatalf("unexpected web fallback URLs:\n%s", outStr)
		}
		if !strings.Contains(outStr, "RUN_DARWIN_OK") || !strings.Contains(outStr, "RUN_LINUX_OK") {
			t.Fatalf("expected run_as_client_user outputs, got:\n%s", outStr)
		}
		sudoRaw, err := os.ReadFile(sudoLog)
		if err != nil {
			t.Fatalf("expected sudo -u log for darwin run_as_client_user: %v", err)
		}
		if !strings.Contains(string(sudoRaw), "SUDO:-u macuser") || !strings.Contains(string(sudoRaw), "RUN_DARWIN_OK") {
			t.Fatalf("expected darwin run_as_client_user to delegate via sudo -u macuser, got:\n%s", string(sudoRaw))
		}
		if strings.Contains(string(sudoRaw), "RUN_LINUX_OK") {
			t.Fatalf("linux run_as_client_user must run directly without sudo -u, got:\n%s", string(sudoRaw))
		}
	})
}

func TestInstallScript_UnifiedClientTUIAndCardAlignment(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	installSh := filepath.Join(repoRoot, "install.sh")

	t.Run("display_width_and_summary_card_right_border_alignment", func(t *testing.T) {
		harness := filepath.Join(t.TempDir(), "card_align.sh")
		script := `#!/bin/sh
set -e
export SINGCTL_INSTALL_LIB_ONLY=1
. "` + installSh + `"
W1=$(ui_display_width "singctl")
W2=$(ui_display_width "本地管理控制台")
W3=$(ui_display_width "http://127.0.0.1:8090 (局域网)")
echo "W1=$W1 W2=$W2 W3=$W3"
ui_summary_card "本地管理控制台 (客户端 Web 入口)" \
  "访问链接|http://127.0.0.1:8090 (局域网: http://192.168.1.25:8090)" \
  "运行形态|macOS 桌面客户端 (SFM.app + 本地控制台)" \
  "配置文件|/etc/singctl/singctl.yaml (权限 0600, 已归属当前用户)" \
  "常用命令|singctl w status / singctl sb gen / singctl u s"
`
		if err := os.WriteFile(harness, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), "sh", harness).CombinedOutput()
		if err != nil {
			t.Fatalf("card alignment harness failed: %v\nOutput:\n%s", err, string(out))
		}
		outStr := testInstallANSIRegex.ReplaceAllString(string(out), "")
		if !strings.Contains(outStr, "W1=7 W2=14 W3=30") {
			t.Fatalf("unexpected CJK display widths: %s", outStr)
		}

		var cardLines []string
		for _, line := range strings.Split(strings.TrimSpace(outStr), "\n") {
			if strings.HasPrefix(line, "│  ") {
				cardLines = append(cardLines, line)
			}
		}
		if len(cardLines) != 6 {
			t.Fatalf("expected 6 summary card lines, got %d:\n%s", len(cardLines), outStr)
		}
		wantW := table.StringDisplayWidth(cardLines[0])
		if !strings.HasPrefix(cardLines[0], "│  ╭─ ") || !strings.HasSuffix(cardLines[0], "╮") {
			t.Fatalf("top border malformed: %q", cardLines[0])
		}
		for i, line := range cardLines {
			w := table.StringDisplayWidth(line)
			if w != wantW {
				t.Fatalf("line %d display width %d != %d:\n%s", i, w, wantW, outStr)
			}
			if i > 0 && i < len(cardLines)-1 {
				if !strings.HasPrefix(line, "│  │  ") || !strings.HasSuffix(line, "│") {
					t.Fatalf("row %d border malformed: %q", i, line)
				}
			}
		}
		last := cardLines[len(cardLines)-1]
		if !strings.HasPrefix(last, "│  ╰─") || !strings.HasSuffix(last, "╯") {
			t.Fatalf("bottom border malformed: %q", last)
		}
	})

	t.Run("end_to_end_macos_client_flow_zero_timestamp_noise_and_clean_outro", func(t *testing.T) {
		dir := t.TempDir()
		mockBin := filepath.Join(dir, "mockbin")
		installDir := filepath.Join(dir, "usr", "local", "bin")
		configDir := filepath.Join(dir, "etc", "singctl")
		tempWork := filepath.Join(dir, "worktmp")
		_ = os.MkdirAll(mockBin, 0755)
		_ = os.MkdirAll(configDir, 0700)

		configFile := filepath.Join(configDir, "singctl.yaml")
		seedCfg := "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\n"
		_ = os.WriteFile(configFile, []byte(seedCfg), 0600)

		mockSingctlBody := `#!/bin/sh
case "${1:-}" in
    version)
        echo "v1.14.999"
        ;;
    internal-migrate)
        echo "2026/11/29 02:10:43 [SUCCESS] Config migration completed successfully."
        ;;
    web)
        if [ "${2:-}" = "status" ]; then
            echo "WebUI running at http://192.168.1.25:8090"
        fi
        ;;
esac
exit 0
`
		var tarBuf bytes.Buffer
		gw := gzip.NewWriter(&tarBuf)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: "singctl-darwin-arm64/singctl", Mode: 0755, Size: int64(len(mockSingctlBody))})
		_, _ = tw.Write([]byte(mockSingctlBody))
		_ = tw.WriteHeader(&tar.Header{Name: "singctl-darwin-arm64/configs/singctl.yaml", Mode: 0600, Size: int64(len(seedCfg))})
		_, _ = tw.Write([]byte(seedCfg))
		_ = tw.Close()
		_ = gw.Close()

		pkgFile := filepath.Join(dir, "singctl-darwin-arm64.tar.gz")
		_ = os.WriteFile(pkgFile, tarBuf.Bytes(), 0644)
		sum := sha256.Sum256(tarBuf.Bytes())
		checksumContent := fmt.Sprintf("%s  singctl-darwin-arm64.tar.gz\n", hex.EncodeToString(sum[:]))
		checksumFile := filepath.Join(dir, "checksums.txt")
		_ = os.WriteFile(checksumFile, []byte(checksumContent), 0644)

		realID, err := exec.LookPath("id")
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(mockBin, "id"), []byte("#!/bin/sh\nif [ \"${1:-}\" = \"macuser\" ]; then echo \"uid=501(macuser)\"; exit 0; fi\nif [ \"${1:-}\" = \"-u\" ]; then echo \"0\"; exit 0; fi\nexec \""+realID+"\" \"$@\"\n"), 0755)
		_ = os.WriteFile(filepath.Join(mockBin, "chown"), []byte("#!/bin/sh\nexit 0\n"), 0755)
		_ = os.WriteFile(filepath.Join(mockBin, "sing-box"), []byte("#!/bin/sh\necho \"sing-box version 1.14.4\"\n"), 0755)
		_ = os.WriteFile(filepath.Join(mockBin, "sudo"), []byte("#!/bin/sh\nif [ \"${1:-}\" = \"-u\" ]; then shift 2; fi\nexec \"$@\"\n"), 0755)

		logFile := filepath.Join(dir, "install.log")
		harness := filepath.Join(dir, "e2e_macos.sh")
		script := `#!/bin/sh
set -e
export SINGCTL_INSTALL_LIB_ONLY=1
export SINGCTL_INSTALL_LOG="` + logFile + `"
export SINGCTL_CHECKSUMS_URL="file://` + filepath.ToSlash(checksumFile) + `"
export SINGCTL_MOCK_UID=0
export SINGCTL_ESCALATED=1
export SINGCTL_BANNER_SHOWN=1
export SINGCTL_INVOKING_USER="macuser"
. "` + installSh + `"
trap cleanup EXIT
INSTALL_DIR="` + installDir + `"
CONFIG_DIR="` + configDir + `"
CONFIG_FILE="` + configFile + `"
TEMP_DIR="` + tempWork + `"
IS_OPENWRT="false"
IS_FIRST_INSTALL="false"
detect_system() { OS="darwin"; ARCH="arm64"; }
get_latest_version() { LATEST_VERSION="v1.14.999"; echo_success "最新版本: $LATEST_VERSION"; }
set_package_urls() {
    PACKAGE_FILENAME="$1"
    DIRECT_URL="file://` + filepath.ToSlash(pkgFile) + `"
    MIRROR_URL_1="$DIRECT_URL"
    MIRROR_URL_2="$DIRECT_URL"
}
detect_lan_ip_and_iface() {
    DETECTED_LAN_IP="192.168.1.25"
    DETECTED_LAN_IFACE="en0"
    DETECTED_MAIN_GW="192.168.1.1"
}
main --client -y
`
		_ = os.WriteFile(harness, []byte(script), 0755)
		cmd := exec.CommandContext(t.Context(), "sh", harness)
		cmd.Env = append(os.Environ(), "PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("end-to-end macOS flow failed: %v\nOutput:\n%s", err, string(out))
		}
		outStr := testInstallANSIRegex.ReplaceAllString(string(out), "")

		for _, forbidden := range []string{
			"[INFO]", "[SUCCESS]", "[WARNING]", "调试 - uname",
			"Config migration completed", "清理临时目录",
			"主路由模式", "--side-router",
			"╭─ SingCtl 一键安装向导",
			"SingCtl 客户端安装总览", "常用运维命令",
		} {
			if strings.Contains(outStr, forbidden) {
				t.Fatalf("stdout must NOT contain legacy noise or router jargon %q, got:\n%s", forbidden, outStr)
			}
		}

		for _, required := range []string{
			"✓ [1/4]", "✓ [2/4]", "✓ [3/4]", "✓ [4/4]",
			"SingCtl 核心组件就绪",
			"客户端服务部署完成",
			"100%",
			"http://127.0.0.1:8090 (局域网: http://192.168.1.25:8090)",
			"macOS 桌面客户端",
		} {
			if !strings.Contains(outStr, required) {
				t.Fatalf("stdout missing expected TUI element %q, got:\n%s", required, outStr)
			}
		}

		var cardLines []string
		var nonEmpty []string
		for _, line := range strings.Split(outStr, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				nonEmpty = append(nonEmpty, line)
			}
			if strings.HasPrefix(line, "│  ╭─ ") || strings.HasPrefix(line, "│  │  ") || strings.HasPrefix(line, "│  ╰─") {
				cardLines = append(cardLines, line)
			}
		}
		if len(cardLines) == 0 {
			t.Fatalf("expected aligned delivery summary card in output:\n%s", outStr)
		}
		wantW := table.StringDisplayWidth(cardLines[0])
		for _, line := range cardLines {
			if w := table.StringDisplayWidth(line); w != wantW {
				t.Fatalf("summary card line width %d != %d:\n%s", w, wantW, line)
			}
		}
		if len(nonEmpty) == 0 || !strings.HasPrefix(nonEmpty[len(nonEmpty)-1], "╰─") {
			t.Fatalf("expected final line to close rail with '╰─', got:\n%s", outStr)
		}

		logStat, err := os.Stat(logFile)
		if err != nil {
			t.Fatalf("expected install log at %s: %v", logFile, err)
		}
		if logStat.Mode().Perm() != 0600 {
			t.Fatalf("expected install log 0600 perm, got %04o", logStat.Mode().Perm())
		}
		logRaw, _ := os.ReadFile(logFile)
		if !strings.Contains(string(logRaw), "Config migration completed") || !strings.Contains(string(logRaw), "sha256 校验通过") {
			t.Fatalf("expected archived migration & sha256 logs in install.log, got:\n%s", string(logRaw))
		}
	})

	t.Run("fresh_banner_and_error_exit_diagnostic_burst", func(t *testing.T) {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "err.log")
		_ = os.WriteFile(logFile, []byte("CURL_ERR_LINE_1\nDOWNLOAD_TIMEOUT_BOOM\n"), 0600)

		bannerCmd := exec.CommandContext(t.Context(), "sh", "-c", `. "$1"; ui_banner "SingCtl 一键安装向导" "测试副标题"`, "sh", installSh)
		bannerCmd.Env = append(os.Environ(), "SINGCTL_INSTALL_LIB_ONLY=1")
		bannerOut, err := bannerCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ui_banner failed: %v\n%s", err, string(bannerOut))
		}
		if !strings.Contains(string(bannerOut), "╭─ SingCtl 一键安装向导") {
			t.Fatalf("expected banner header, got:\n%s", string(bannerOut))
		}

		cmd := exec.CommandContext(t.Context(), "sh", "-c", `. "$1"; error_exit "下载失败：所有下载源均不可达"`, "sh", installSh)
		cmd.Env = append(os.Environ(), "SINGCTL_INSTALL_LIB_ONLY=1", "SINGCTL_INSTALL_LOG="+logFile)
		errOut, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected error_exit to return non-zero exit code")
		}
		errStr := testInstallANSIRegex.ReplaceAllString(string(errOut), "")
		for _, want := range []string{"[高危]", "下载失败：所有下载源均不可达", "DOWNLOAD_TIMEOUT_BOOM"} {
			if !strings.Contains(errStr, want) {
				t.Fatalf("error diagnostic burst missing %q, got:\n%s", want, errStr)
			}
		}
	})
}
