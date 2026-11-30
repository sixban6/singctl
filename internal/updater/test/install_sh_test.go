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
