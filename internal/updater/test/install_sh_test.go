// 文件职责：验证 install.sh 在 OpenWrt 低内存/小闪存及 --lite 下的包选择与回退、直连限速熔断/镜像亲和、及 write_gateway_config 缩进自愈。
package updater_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func installShPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func runInstallSh(t *testing.T, script string, args ...string) string {
	t.Helper()
	h := filepath.Join(t.TempDir(), "harness.sh")
	_ = os.WriteFile(h, []byte(script), 0755)
	out, err := exec.CommandContext(t.Context(), "sh", append([]string{h}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("sh harness failed: %v\n%s", err, string(out))
	}
	return string(out)
}

func TestInstallSh_LiteFallbackCircuitBreakerAndGatewayIndent(t *testing.T) {
	t.Parallel()
	shPath := installShPath(t)

	// 1. build_download_url package selection matrix (.tar.xz default)
	for _, tc := range []struct {
		name, osName, arch, openwrt, role, mem, diskKB, want string
		args                                                 []string
	}{
		{"n60pro", "linux", "arm64", "true", "", "MemTotal: 491040 kB\nMemAvailable: 210260 kB\n", "51916", "PKG=singctl-linux-arm64-lite.tar.xz FALLBACK=singctl-linux-arm64.tar.xz", nil},
		{"small_flash", "linux", "amd64", "true", "", "MemTotal: 1048576 kB\nMemAvailable: 800000 kB\n", "65536", "PKG=singctl-linux-amd64-lite.tar.xz FALLBACK=singctl-linux-amd64.tar.xz", nil},
		{"big_router", "linux", "amd64", "true", "", "MemTotal: 2097152 kB\nMemAvailable: 1800000 kB\n", "2097152", "PKG=singctl-linux-amd64.tar.xz FALLBACK=", nil},
		{"explicit_lite", "linux", "amd64", "false", "", "MemTotal: 4194304 kB\nMemAvailable: 3500000 kB\n", "10485760", "PKG=singctl-linux-amd64-lite.tar.xz", []string{"--lite"}},
		{"server_never_lite", "linux", "amd64", "false", "server", "MemTotal: 491040 kB\nMemAvailable: 210260 kB\n", "512000", "PKG=singctl-linux-amd64.tar.xz FALLBACK=", nil},
	} {
		rootfs := t.TempDir()
		_ = os.MkdirAll(filepath.Join(rootfs, "proc"), 0755)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		memPath := filepath.Join(rootfs, "proc/meminfo")
		_ = os.WriteFile(memPath, []byte(tc.mem), 0644)
		if tc.openwrt == "true" {
			_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='ImmortalWrt'\n"), 0644)
		}
		out := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q SINGCTL_MEMINFO_PATH=%q SINGCTL_MOCK_DISK_AVAIL_KB=%q\n. %q\nOS=%q ARCH=%q IS_OPENWRT=%q PRE_EXISTING_ROLE=%q LATEST_VERSION='v1.14.200'\nbuild_download_url \"$@\"\nprintf 'PKG=%%s FALLBACK=%%s\\n' \"$PACKAGE_FILENAME\" \"${FALLBACK_PACKAGE_FILENAME:-}\"\n",
			rootfs, memPath, tc.diskKB, shPath, tc.osName, tc.arch, tc.openwrt, tc.role), tc.args...)
		if !strings.Contains(out, tc.want) {
			t.Fatalf("%s: got:\n%s\nwant %q", tc.name, out, tc.want)
		}
	}

	// 2. Fallback from -lite.tar.xz 404 -> standard.tar.xz + legacy .tar.gz fallback + circuit breaker + mirror affinity
	dir := t.TempDir()
	stdTarXz, stdXzSHA := buildTestTarXz(t, map[string]string{"singctl-linux-arm64/singctl": "#!/bin/sh\necho ok-xz\n"})
	stdTarGz, stdGzSHA := buildTestTarGz(t, map[string]string{"singctl-linux-arm64/singctl": "#!/bin/sh\necho ok-gz\n"})
	stdXzPath, stdGzPath := filepath.Join(dir, "std.tar.xz"), filepath.Join(dir, "std.tar.gz")
	chkPath, tracePath := filepath.Join(dir, "checksums.txt"), filepath.Join(dir, "curl.log")
	_ = os.WriteFile(stdXzPath, stdTarXz, 0644)
	_ = os.WriteFile(stdGzPath, stdTarGz, 0644)
	_ = os.WriteFile(chkPath, fmt.Appendf(nil, "%s  singctl-linux-arm64.tar.xz\n%s  singctl-linux-arm64.tar.gz\n", stdXzSHA, stdGzSHA), 0644)
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	_ = os.WriteFile(filepath.Join(binDir, "curl"), fmt.Appendf(nil, `#!/bin/sh
echo "CALL $*" >> %q
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) shift; out="$1" ;; http*://*) url="$1" ;; esac; shift; done
case "$url" in
  https://ghfast.top/https://api.github.com/*) printf '{"tag_name":"v1.14.234"}\n'; exit 0 ;;
  *singctl-linux-arm64-lite.tar.xz|*singctl-linux-arm64-lite.tar.gz) exit 22 ;;
  */v1.14.190/*singctl-linux-arm64.tar.xz) exit 22 ;;
  https://ghfast.top/https://github.com/*/singctl-linux-arm64.tar.xz) cp %q "$out"; exit 0 ;;
  https://ghfast.top/https://github.com/*/singctl-linux-arm64.tar.gz) cp %q "$out"; exit 0 ;;
  https://ghfast.top/https://github.com/*/checksums.txt) cp %q "$out"; exit 0 ;;
  https://api.github.com/*|https://github.com/*) exit 28 ;;
  *singctl-linux-arm64.tar.xz) cp %q "$out"; exit 0 ;;
  *singctl-linux-arm64.tar.gz) cp %q "$out"; exit 0 ;;
  *checksums.txt) cp %q "$out"; exit 0 ;;
esac
exit 22
`, tracePath, stdXzPath, stdGzPath, chkPath, stdXzPath, stdGzPath, chkPath), 0755)

	// 2a. Fallback from -lite.tar.xz 404 -> standard .tar.xz
	tmpFb := filepath.Join(dir, "tmp-fb")
	outFb := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q:\"$PATH\" SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nOS=linux ARCH=arm64 IS_OPENWRT=true LATEST_VERSION=v1.14.234 TEMP_DIR=%q\nbuild_download_url --lite\ndownload_and_extract\nprintf 'FINAL_PKG=%%s\\n' \"$PACKAGE_FILENAME\"\n", binDir, shPath, tmpFb))
	if !strings.Contains(outFb, "FINAL_PKG=singctl-linux-arm64.tar.xz") {
		t.Fatalf("lite .tar.xz fallback failed:\n%s", outFb)
	}
	if _, err := os.Stat(filepath.Join(tmpFb, "singctl-linux-arm64/singctl")); err != nil {
		t.Fatalf("extracted .tar.xz binary missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpFb, "singctl-linux-arm64.tar.xz")); !os.IsNotExist(err) {
		t.Fatal("archive not removed from TEMP_DIR")
	}

	// 2a-legacy. Fallback from .tar.xz 404 (older tag) -> legacy .tar.gz
	tmpLegacy := filepath.Join(dir, "tmp-legacy")
	outLegacy := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q:\"$PATH\" SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nOS=linux ARCH=arm64 IS_OPENWRT=false LATEST_VERSION=v1.14.190 TEMP_DIR=%q\nbuild_download_url --full\ndownload_and_extract\nprintf 'FINAL_PKG=%%s\\n' \"$PACKAGE_FILENAME\"\n", binDir, shPath, tmpLegacy))
	if !strings.Contains(outLegacy, "FINAL_PKG=singctl-linux-arm64.tar.gz") {
		t.Fatalf("legacy .tar.gz fallback failed:\n%s", outLegacy)
	}
	if _, err := os.Stat(filepath.Join(tmpLegacy, "singctl-linux-arm64/singctl")); err != nil {
		t.Fatalf("extracted legacy .tar.gz binary missing: %v", err)
	}

	// 2b. Mirror affinity from get_latest_version skips direct download/checksums
	_ = os.WriteFile(tracePath, nil, 0644)
	outMir := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q:\"$PATH\" SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nOS=linux ARCH=arm64 IS_OPENWRT=false TEMP_DIR=%q\nget_latest_version\nprintf 'PREFER=%%s\\n' \"${PREFER_MIRROR:-}\"\nbuild_download_url --full\ndownload_and_extract\n", binDir, shPath, filepath.Join(dir, "tmp-a")))
	traceA := string(mustRead(t, tracePath))
	if !strings.Contains(outMir, "PREFER=true") || !strings.Contains(traceA, "https://ghfast.top/https://github.com/sixban6/singctl/releases/download/v1.14.234/singctl-linux-arm64.tar.xz") {
		t.Fatalf("mirror affinity failed: out=%s\ntrace=%s", outMir, traceA)
	}

	// 2c. Direct download speed-limit circuit breaker
	_ = os.WriteFile(tracePath, nil, 0644)
	outCB := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q:\"$PATH\" SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nOS=linux ARCH=arm64 IS_OPENWRT=false LATEST_VERSION=v1.14.234 PREFER_MIRROR=false TEMP_DIR=%q\nbuild_download_url --full\ndownload_and_extract\nprintf 'PREFER=%%s\\n' \"${PREFER_MIRROR:-}\"\n", binDir, shPath, filepath.Join(dir, "tmp-b")))
	traceB := string(mustRead(t, tracePath))
	if !strings.Contains(outCB, "PREFER=true") || !strings.Contains(traceB, "--speed-limit 102400") || !strings.Contains(traceB, "--speed-time 5") {
		t.Fatalf("circuit breaker failed: out=%s\ntrace=%s", outCB, traceB)
	}

	// 3. write_gateway_config indentation preservation & healing + 0600
	for _, tc := range []struct {
		name, initYAML, wantSub string
	}{
		{"4space", "subs:\n    - name: main\n      url: https://sub.example.com/client\ngateway: # comment\n    mode: \"main\"\n    main_router_ip: \"\"\n    ipv6_mode: \"off\"\nwatchdog:\n    interval: 180\n", "\n    mode: \"side\"\n"},
		{"mixed_2_4", "subs:\n    - name: main\n      url: https://sub.example.com/client\ngateway:\n  mode: \"side\"\n  main_router_ip: \"192.168.1.2\"\n    ipv6_mode: \"off\"\nwatchdog:\n    interval: 180\n", ""},
		{"2space", "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/client\"\ngateway:\n  mode: \"main\"\n  main_router_ip: \"\"\n  ipv6_mode: \"off\"\nwatchdog:\n  interval: 180\n  failover:\n    enabled: true\n", "\n  mode: \"side\"\n"},
	} {
		cfgP := filepath.Join(t.TempDir(), "singctl.yaml")
		_ = os.WriteFile(cfgP, []byte(tc.initYAML), 0644)
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nCONFIG_FILE=%q\nwrite_gateway_config side 192.168.1.1\n", shPath, cfgP))
		testkit.AssertPerm0600(t, cfgP)
		raw := mustRead(t, cfgP)
		var parsed config.Config
		if err := yaml.Unmarshal(raw, &parsed); err != nil || parsed.Gateway.Mode != "side" || parsed.Gateway.MainRouterIP != "192.168.1.1" || parsed.Gateway.IPv6Mode != "off" {
			t.Fatalf("%s: unmarshal=%v gw=%+v\n%s", tc.name, err, parsed.Gateway, string(raw))
		}
		if _, err := config.Load(cfgP); err != nil {
			t.Fatalf("%s: config.Load failed: %v", tc.name, err)
		}
		if tc.wantSub != "" && !strings.Contains(string(raw), tc.wantSub) {
			t.Fatalf("%s: missing %q in:\n%s", tc.name, tc.wantSub, string(raw))
		}
	}
}

func makeMockBin(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
}

func makeCleanTestBinDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	baseTools := []string{
		"sh", "awk", "grep", "sed", "cat", "rm", "chmod", "touch", "date", "env",
		"tr", "od", "head", "tail", "mkdir", "cp", "mv", "uname", "id", "dirname",
		"basename", "wc", "cut", "sort", "ls", "sleep", "hostname",
	}
	for _, tool := range baseTools {
		src, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		dst := filepath.Join(dir, tool)
		if _, statErr := os.Lstat(dst); statErr == nil {
			continue
		}
		if err := os.Symlink(src, dst); err != nil {
			t.Fatalf("symlink %s -> %s: %v", dst, src, err)
		}
	}
}

func TestInstallSh_ClientLinuxPrereqs(t *testing.T) {
	t.Parallel()
	shPath := installShPath(t)

	// 1. OpenWrt opkg all 5 missing -> single update, install in exact order, modprobe tun
	t.Run("openwrt_opkg_all_missing", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "root"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q
if [ "${1:-}" = "status" ]; then exit 0; fi
exit 0`, logFile))
		makeMockBin(t, binDir, "modprobe", fmt.Sprintf(`echo "modprobe $*" >> %q; exit 0`, logFile))
		out := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=true\nensure_client_linux_prereqs\nprintf 'INSTALLED=%%s FAILED=%%s\\n' \"$CLIENT_PREREQS_INSTALLED\" \"$CLIENT_PREREQS_FAILED\"\n", binDir, rootfs, shPath))
		raw, _ := os.ReadFile(logFile)
		calls := string(raw)
		if strings.Count(calls, "opkg update\n") != 1 {
			t.Fatalf("expected 1 opkg update, calls:\n%s", calls)
		}
		wantOrder := []string{
			"opkg install kmod-nft-tproxy",
			"opkg install kmod-nft-socket",
			"opkg install kmod-inet-diag",
			"opkg install ip-full",
			"opkg install kmod-tun",
		}
		lastIdx := -1
		for _, want := range wantOrder {
			idx := strings.Index(calls, want)
			if idx < 0 || idx <= lastIdx {
				t.Fatalf("order mismatch for %q in:\n%s", want, calls)
			}
			lastIdx = idx
		}
		if !strings.Contains(calls, "modprobe tun") || !strings.Contains(out, "FAILED=\n") {
			t.Fatalf("missing modprobe tun or unexpected failed: out=%s\ncalls=%s", out, calls)
		}
	})

	// 2. OpenWrt apk partial missing -> only installs missing packages
	t.Run("openwrt_apk_partial_missing", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "root"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		makeMockBin(t, binDir, "apk", fmt.Sprintf(`echo "apk $*" >> %q
if [ "${1:-}" = "info" ] && [ "${2:-}" = "-e" ]; then
  case "$3" in kmod-nft-tproxy|ip-full) exit 0 ;; *) exit 1 ;; esac
fi
exit 0`, logFile))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=true\nensure_client_linux_prereqs\n", binDir, rootfs, shPath))
		raw, _ := os.ReadFile(logFile)
		calls := string(raw)
		for _, want := range []string{"apk update", "apk add --no-cache kmod-nft-socket", "apk add --no-cache kmod-inet-diag", "apk add --no-cache kmod-tun"} {
			if !strings.Contains(calls, want) {
				t.Fatalf("missing %q in:\n%s", want, calls)
			}
		}
		for _, forbid := range []string{"apk add --no-cache kmod-nft-tproxy", "apk add --no-cache ip-full"} {
			if strings.Contains(calls, forbid) {
				t.Fatalf("should not reinstall %q in:\n%s", forbid, calls)
			}
		}
	})

	// 3. OpenWrt all 5 installed -> zero update/install
	t.Run("openwrt_all_installed_idempotent", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "root"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q
if [ "${1:-}" = "status" ]; then printf 'Package: %%s\nStatus: install user installed\n' "$2"; exit 0; fi
exit 0`, logFile))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=true\nensure_client_linux_prereqs\n", binDir, rootfs, shPath))
		raw, _ := os.ReadFile(logFile)
		calls := string(raw)
		if strings.Contains(calls, "opkg update") || strings.Contains(calls, "opkg install") {
			t.Fatalf("must skip update/install when all installed:\n%s", calls)
		}
	})

	// 4. OpenWrt BusyBox ip trap -> ip exists, no /usr/libexec/ip-full -> must still install ip-full
	t.Run("openwrt_busybox_ip_trap", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "root"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		makeMockBin(t, binDir, "ip", "exit 0")
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q
if [ "${1:-}" = "status" ]; then
  if [ "$2" = "ip-full" ]; then exit 0; fi
  printf 'Package: %%s\nStatus: install ok installed\n' "$2"; exit 0
fi
exit 0`, logFile))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=true\nensure_client_linux_prereqs\n", binDir, rootfs, shPath))
		raw, _ := os.ReadFile(logFile)
		if !strings.Contains(string(raw), "opkg install ip-full") {
			t.Fatalf("expected ip-full install despite BusyBox ip:\n%s", string(raw))
		}
	})

	// 5. OpenWrt partial failure continues remaining packages and returns non-zero
	t.Run("openwrt_partial_failure", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "root"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q
if [ "${1:-}" = "status" ]; then exit 0; fi
if [ "${1:-}" = "install" ] && [ "${2:-}" = "kmod-nft-socket" ]; then echo "vermagic mismatch" >&2; exit 255; fi
exit 0`, logFile))
		h := filepath.Join(d, "h.sh")
		_ = os.WriteFile(h, fmt.Appendf(nil, "#!/bin/sh\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=true\nrc=0\nensure_client_linux_prereqs || rc=$?\nprintf 'RC=%%d FAILED=%%s\\n' \"$rc\" \"$CLIENT_PREREQS_FAILED\"\n", binDir, rootfs, shPath), 0755)
		b, err := exec.CommandContext(t.Context(), "sh", h).CombinedOutput()
		if err != nil {
			t.Fatalf("harness failed: %v\n%s", err, string(b))
		}
		out := string(b)
		if !strings.Contains(out, "RC=1") || !strings.Contains(out, "kmod-nft-socket") {
			t.Fatalf("unexpected partial failure output:\n%s", out)
		}
		raw, _ := os.ReadFile(logFile)
		if !strings.Contains(string(raw), "opkg install kmod-tun") {
			t.Fatalf("remaining packages should still install:\n%s", string(raw))
		}
	})

	// 6. Non-OpenWrt Debian (apt-get), set -e partial failure regression, & Alpine (apk)
	t.Run("non_openwrt_debian_and_alpine", func(t *testing.T) {
		t.Parallel()
		// Debian
		dDeb := t.TempDir()
		binDeb, rootDeb, logDeb := filepath.Join(dDeb, "bin"), filepath.Join(dDeb, "root"), filepath.Join(dDeb, "calls.log")
		makeCleanTestBinDir(t, binDeb)
		_ = os.MkdirAll(rootDeb, 0755)
		makeMockBin(t, binDeb, "dpkg-query", `echo "unknown ok not-installed"; exit 1`)
		makeMockBin(t, binDeb, "apt-get", fmt.Sprintf(`echo "apt-get $*" >> %q; exit 0`, logDeb))
		makeMockBin(t, binDeb, "modprobe", fmt.Sprintf(`echo "modprobe $*" >> %q; exit 0`, logDeb))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=false\nensure_client_linux_prereqs\n", binDeb, rootDeb, shPath))
		rawDeb, _ := os.ReadFile(logDeb)
		for _, want := range []string{"apt-get update -qq", "apt-get install -y --no-install-recommends iproute2", "apt-get install -y --no-install-recommends nftables", "modprobe nft_tproxy", "modprobe nft_socket", "modprobe inet_diag", "modprobe tun"} {
			if !strings.Contains(string(rawDeb), want) {
				t.Fatalf("debian missing %q in:\n%s", want, string(rawDeb))
			}
		}

		// Debian set -e partial failure regression: failing iproute2 must NOT abort nftables installation
		dDebFail := t.TempDir()
		binDebFail, rootDebFail, logDebFail := filepath.Join(dDebFail, "bin"), filepath.Join(dDebFail, "root"), filepath.Join(dDebFail, "calls.log")
		makeCleanTestBinDir(t, binDebFail)
		_ = os.MkdirAll(rootDebFail, 0755)
		makeMockBin(t, binDebFail, "dpkg-query", `echo "unknown ok not-installed"; exit 1`)
		makeMockBin(t, binDebFail, "apt-get", fmt.Sprintf(`echo "apt-get $*" >> %q
if [ "${1:-}" = "install" ] && [ "${4:-}" = "iproute2" ]; then exit 100; fi
exit 0`, logDebFail))
		outDebFail := runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=false\nrc=0\nensure_client_linux_prereqs || rc=$?\nprintf 'RC=%%d FAILED=%%s INSTALLED=%%s\\n' \"$rc\" \"$CLIENT_PREREQS_FAILED\" \"$CLIENT_PREREQS_INSTALLED\"\n", binDebFail, rootDebFail, shPath))
		rawDebFail, _ := os.ReadFile(logDebFail)
		if !strings.Contains(outDebFail, "RC=1") || !strings.Contains(outDebFail, "FAILED=iproute2") || !strings.Contains(outDebFail, "INSTALLED=nftables") || !strings.Contains(string(rawDebFail), "apt-get install -y --no-install-recommends nftables") {
			t.Fatalf("debian set -e partial failure regression failed:\nout=%s\ncalls=%s", outDebFail, string(rawDebFail))
		}

		// Alpine (non-OpenWrt apk)
		dAlp := t.TempDir()
		binAlp, rootAlp, logAlp := filepath.Join(dAlp, "bin"), filepath.Join(dAlp, "root"), filepath.Join(dAlp, "calls.log")
		makeCleanTestBinDir(t, binAlp)
		_ = os.MkdirAll(rootAlp, 0755)
		makeMockBin(t, binAlp, "apk", fmt.Sprintf(`echo "apk $*" >> %q
if [ "${1:-}" = "info" ]; then exit 1; fi
exit 0`, logAlp))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q\n. %q\nOS=linux IS_OPENWRT=false\nensure_client_linux_prereqs\n", binAlp, rootAlp, shPath))
		rawAlp, _ := os.ReadFile(logAlp)
		if !strings.Contains(string(rawAlp), "apk add --no-cache iproute2") || strings.Contains(string(rawAlp), "kmod-") {
			t.Fatalf("alpine unexpected calls:\n%s", string(rawAlp))
		}
	})

	// 7. macOS skip
	t.Run("darwin_skip", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, logFile := filepath.Join(d, "bin"), filepath.Join(d, "calls.log")
		makeCleanTestBinDir(t, binDir)
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q`, logFile))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1\n. %q\nOS=darwin\nensure_client_linux_prereqs\n", binDir, shPath))
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Fatalf("darwin must not call opkg")
		}
	})

	// 8. setup_client_mode orders prerequisites BEFORE dns install and sb install, passing SINGCTL_CLIENT_PREREQS_CHECKED=1
	t.Run("setup_client_mode_order_and_skip_env", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		binDir, instDir, rootfs, logFile := filepath.Join(d, "bin"), filepath.Join(d, "inst"), filepath.Join(d, "root"), filepath.Join(d, "events.log")
		makeCleanTestBinDir(t, binDir)
		cfgFile := filepath.Join(d, "singctl.yaml")
		_ = os.MkdirAll(filepath.Join(rootfs, "etc"), 0755)
		_ = os.WriteFile(filepath.Join(rootfs, "etc/openwrt_release"), []byte("DISTRIB_ID='OpenWrt'\n"), 0644)
		_ = os.WriteFile(cfgFile, []byte("subs:\n  - name: main\n    url: https://sub.example.com/client\n"), 0600)
		makeMockBin(t, binDir, "opkg", fmt.Sprintf(`echo "opkg $*" >> %q
if [ "${1:-}" = "status" ]; then exit 0; fi
exit 0`, logFile))
		makeMockBin(t, instDir, "singctl", fmt.Sprintf(`echo "singctl:$*:CHECKED=${SINGCTL_CLIENT_PREREQS_CHECKED:-}" >> %q
if [ "${1:-}" = "web" ] && [ "${2:-}" = "status" ]; then echo "http://192.168.1.1:8090"; fi
exit 0`, logFile))
		_ = runInstallSh(t, fmt.Sprintf("#!/bin/sh\nset -e\nexport PATH=%q SINGCTL_INSTALL_LIB_ONLY=1 SINGCTL_ROOT_PREFIX=%q SINGCTL_INSTALL_LOG=%q\n. %q\nOS=linux IS_OPENWRT=true AUTO_YES=true INSTALL_DIR=%q CONFIG_FILE=%q\nconfigure_gateway_mode() { SELECTED_GW_MODE=main; }\nconfigure_subscription() { :; }\ninit_singbox_config() { :; }\ncheck_singbox_installation() { return 0; }\nsetup_client_mode --client -y\n", binDir, rootfs, filepath.Join(d, "install.log"), shPath, instDir, cfgFile))
		raw, _ := os.ReadFile(logFile)
		ev := string(raw)
		idxPrereq := strings.Index(ev, "opkg install kmod-nft-tproxy")
		idxDNS := strings.Index(ev, "singctl:dns install")
		idxSB := strings.Index(ev, "singctl:sb install")
		if idxPrereq < 0 || idxDNS < 0 || idxSB < 0 || !(idxPrereq < idxDNS && idxDNS < idxSB) {
			t.Fatalf("unexpected ordering (prereq=%d dns=%d sb=%d) in:\n%s", idxPrereq, idxDNS, idxSB, ev)
		}
		if !strings.Contains(ev, "sb install --config "+cfgFile+":CHECKED=1") {
			t.Fatalf("expected SINGCTL_CLIENT_PREREQS_CHECKED=1 passed to sb install, got:\n%s", ev)
		}
	})
}
