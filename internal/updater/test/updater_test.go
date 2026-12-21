// 文件职责：覆盖 updater 路径清洗、Lite 资产选择、低内存/小闪存自动切换与零 /tmp 流式 SHA256 升级、篡改回滚与客户端/服务端配置迁移测试。
package updater_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/testkit"
	"singctl/internal/updater"

	"github.com/ulikunitz/xz"
)

func buildTestTarXz(t *testing.T, entries map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	xw, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(xw)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func buildTestTarGz(t *testing.T, entries map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

type mockAsset struct {
	name, sha string
	data      []byte
	omitDig   bool
}

func newMockReleaseSrv(t *testing.T, tag string, items []mockAsset, checksumsBody string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var dls []string
	byName := map[string]mockAsset{}
	for _, it := range items {
		byName[it.name] = it
	}
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/test/singctl/releases/latest":
			var assets []release.Asset
			for _, it := range items {
				a := release.Asset{Name: it.name, BrowserDownloadURL: srvURL + "/dl/" + it.name, Size: int64(len(it.data))}
				if !it.omitDig && it.sha != "" {
					a.Digest = "sha256:" + it.sha
				}
				assets = append(assets, a)
			}
			if checksumsBody != "" {
				assets = append(assets, release.Asset{Name: "checksums.txt", BrowserDownloadURL: srvURL + "/dl/checksums.txt"})
			}
			_ = json.NewEncoder(w).Encode(release.Info{TagName: tag, Assets: assets})
		case r.URL.Path == "/dl/checksums.txt" && checksumsBody != "":
			_, _ = w.Write([]byte(checksumsBody))
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			name := strings.TrimPrefix(r.URL.Path, "/dl/")
			if it, ok := byName[name]; ok {
				mu.Lock()
				dls = append(dls, name)
				mu.Unlock()
				_, _ = w.Write(it.data)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	srvURL = srv.URL
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), dls...) }
}

func TestUpdater_PathSanitizeAndAssetSelection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"/usr/bin/singctl (deleted)", "/usr/bin/singctl"},
		{"/usr/local/bin/singctl.backup", "/usr/local/bin/singctl"},
		{"/usr/local/bin/singctl.backup.backup (deleted)", "/usr/local/bin/singctl"},
		{"  /usr/bin/singctl  ", "/usr/bin/singctl"},
	} {
		if got := updater.SanitizeExecutablePath(tc.in); got != tc.want {
			t.Errorf("SanitizeExecutablePath(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
	if _, err := updater.ResolveExecutablePath(); err != nil {
		t.Fatalf("ResolveExecutablePath: %v", err)
	}
	assets := []release.Asset{{Name: "checksums.txt"}, {Name: "singctl-linux-amd64.deb"}, {Name: "singctl-linux-amd64-lite.tar.gz"}, {Name: "singctl-linux-x86_64.tar.gz"}}
	if got := updater.SelectSingCtlAsset(assets, "linux", "amd64", false); got == nil || got.Name != "singctl-linux-x86_64.tar.gz" {
		t.Fatalf("std asset=%+v", got)
	}
	if got := updater.SelectSingCtlAsset(assets, "linux", "amd64", true); got == nil || got.Name != "singctl-linux-amd64-lite.tar.gz" {
		t.Fatalf("lite asset=%+v", got)
	}
	if got := updater.SelectSingCtlAsset(assets[:2], "linux", "amd64", false); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}

	// Prefer .tar.xz over .tar.gz even when .tar.gz appears earlier in asset slice; .zip on windows.
	mixedAssets := []release.Asset{
		{Name: "checksums.txt"},
		{Name: "singctl-linux-amd64-lite.tar.gz"},
		{Name: "singctl-linux-amd64.tar.gz"},
		{Name: "singctl-darwin-arm64.tar.gz"},
		{Name: "singctl-linux-amd64-lite.tar.xz"},
		{Name: "singctl-linux-amd64.tar.xz"},
		{Name: "singctl-darwin-arm64.tar.xz"},
		{Name: "singctl-windows-amd64.zip"},
	}
	if got := updater.SelectSingCtlAsset(mixedAssets, "linux", "amd64", true); got == nil || got.Name != "singctl-linux-amd64-lite.tar.xz" {
		t.Fatalf("expected lite .tar.xz preferred, got %+v", got)
	}
	if got := updater.SelectSingCtlAsset(mixedAssets, "linux", "amd64", false); got == nil || got.Name != "singctl-linux-amd64.tar.xz" {
		t.Fatalf("expected std .tar.xz preferred, got %+v", got)
	}
	if got := updater.SelectSingCtlAsset(mixedAssets, "darwin", "arm64", false); got == nil || got.Name != "singctl-darwin-arm64.tar.xz" {
		t.Fatalf("expected darwin .tar.xz preferred, got %+v", got)
	}
	if got := updater.SelectSingCtlAsset(mixedAssets, "windows", "amd64", false); got == nil || got.Name != "singctl-windows-amd64.zip" {
		t.Fatalf("expected windows .zip, got %+v", got)
	}
}

func TestUpdater_AutoLiteSelectionAndZeroTmpStreaming(t *testing.T) {
	t.Parallel()
	const mib uint64 = 1024 * 1024
	const gib uint64 = 1024 * mib
	stdBin, liteBin := "#!/bin/sh\necho singctl-standard\n", "#!/bin/sh\necho singctl-lite\n"
	stdArm, stdArmSHA := buildTestTarGz(t, map[string]string{"singctl-linux-arm64/singctl": stdBin})
	liteArm, liteArmSHA := buildTestTarGz(t, map[string]string{"singctl-linux-arm64-lite/singctl": liteBin, "singctl-linux-arm64-lite/configs/singctl.yaml": "# trailing\n"})
	stdAmd, stdAmdSHA := buildTestTarGz(t, map[string]string{"singctl-linux-amd64/singctl": stdBin})
	liteAmd, liteAmdSHA := buildTestTarGz(t, map[string]string{"singctl-linux-amd64-lite/singctl": liteBin})
	darwinArm, darwinSHA := buildTestTarGz(t, map[string]string{"singctl-darwin-arm64/singctl": stdBin})
	badArchive, _ := buildTestTarGz(t, map[string]string{"singctl-linux-arm64-lite/singctl": "TAMPERED_PAYLOAD"})

	fullAssets := []mockAsset{
		{name: "singctl-linux-arm64.tar.gz", data: stdArm, sha: stdArmSHA},
		{name: "singctl-linux-amd64.tar.gz", data: stdAmd, sha: stdAmdSHA},
		{name: "singctl-darwin-arm64.tar.gz", data: darwinArm, sha: darwinSHA},
		{name: "singctl-linux-arm64-lite.tar.gz", data: liteArm, sha: liteArmSHA},
		{name: "singctl-linux-amd64-lite.tar.gz", data: liteAmd, sha: liteAmdSHA},
	}

	// 1. Auto-lite matrix (low-flash, low-mem client, server VPS never lite, ample host, no-lite fallback, darwin)
	for _, tc := range []struct {
		name, goos, goarch, cfgYAML, wantAsset, wantBin string
		ram                                             uint64
		lowFlash, includeLite                           bool
		tmpAvail                                        uint64
	}{
		{"low_flash_1gb", "linux", "arm64", "", "singctl-linux-arm64-lite.tar.gz", liteBin, 1 * gib, true, true, 400 * mib},
		{"low_mem_client", "linux", "arm64", "subs:\n  - name: main\n    url: https://example.com/sub\n", "singctl-linux-arm64-lite.tar.gz", liteBin, 479 * mib, false, true, 0},
		{"server_vps_never_lite", "linux", "amd64", "server:\n  node_domain: us1.example.com\n  hy2_port: 8443\n", "singctl-linux-amd64.tar.gz", stdBin, 512 * mib, false, true, 0},
		{"ample_host_stays_std", "linux", "amd64", "", "singctl-linux-amd64.tar.gz", stdBin, 2 * gib, false, true, 1 * gib},
		{"no_lite_fallback_std", "linux", "arm64", "", "singctl-linux-arm64.tar.gz", stdBin, 1 * gib, true, false, 0},
		{"darwin_ignores_low_flash", "darwin", "arm64", "", "singctl-darwin-arm64.tar.gz", stdBin, 256 * mib, true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := fullAssets[:3]
			if tc.includeLite {
				items = fullAssets
			}
			srv, getDls := newMockReleaseSrv(t, "v1.14.210", items, "")
			tmpRoot, installDir := filepath.Join(t.TempDir(), "tmpfs"), filepath.Join(t.TempDir(), "bin")
			_ = os.MkdirAll(tmpRoot, 0755)
			_ = os.MkdirAll(installDir, 0755)
			exePath := filepath.Join(installDir, "singctl")
			_ = os.WriteFile(exePath, []byte("old"), 0755)
			var cfgPath string
			if tc.cfgYAML != "" {
				cfgPath = filepath.Join(t.TempDir(), "singctl.yaml")
				testkit.WriteFile0600(t, cfgPath, []byte(tc.cfgYAML))
			}
			deps := updater.Deps{
				APIBase: srv.URL, DLBase: srv.URL, HTTPClient: srv.Client(), Repo: "test/singctl",
				GOOS: tc.goos, GOARCH: tc.goarch, IsLite: new(false),
				ReadTotalRAMBytes: func() uint64 { return tc.ram }, IsLowFlashHost: func() bool { return tc.lowFlash },
				ResolveExePath: func() (string, error) { return exePath, nil }, TempDir: tmpRoot,
			}
			if tc.tmpAvail > 0 {
				deps.StatTmpSpace = func(string) (sysinfo.DiskSpace, error) {
					return sysinfo.DiskSpace{TotalBytes: 2 * gib, AvailBytes: tc.tmpAvail}, nil
				}
			}
			u := updater.NewWithDeps("", srv.URL, deps)
			if err := u.UpdateSelf(cfgPath, "v1.14.100"); err != nil {
				t.Fatalf("UpdateSelf: %v", err)
			}
			if dls := getDls(); len(dls) != 1 || dls[0] != tc.wantAsset {
				t.Fatalf("downloaded %v want [%s]", dls, tc.wantAsset)
			}
			if data, _ := os.ReadFile(exePath); string(data) != tc.wantBin {
				t.Fatalf("exe=%q want %q", string(data), tc.wantBin)
			}
			if tc.lowFlash && tc.goos == "linux" {
				if entries, _ := os.ReadDir(tmpRoot); len(entries) != 0 {
					t.Fatalf("expected 0 tmp entries, got %v", entries)
				}
			}
		})
	}

	// 2. Low-memory streaming + up-to-date idempotency + tiny /tmp mirror-tamper fallback to checksums.txt + all-tampered rollback
	isLite := true
	srvDig, _ := newMockReleaseSrv(t, "v1.14.200", []mockAsset{{name: "singctl-linux-arm64-lite.tar.gz", data: liteArm, sha: liteArmSHA}}, "")
	tmpR, instDir := filepath.Join(t.TempDir(), "tmpfs"), filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(tmpR, 0755)
	_ = os.MkdirAll(instDir, 0755)
	exe1 := filepath.Join(instDir, "singctl")
	_ = os.WriteFile(exe1, []byte("old"), 0755)
	uDig := updater.NewWithDeps("", srvDig.URL, updater.Deps{
		APIBase: srvDig.URL, DLBase: srvDig.URL, HTTPClient: srvDig.Client(), Repo: "test/singctl", GOOS: "linux", GOARCH: "arm64", IsLite: &isLite,
		ReadTotalRAMBytes: func() uint64 { return 224 * mib }, ResolveExePath: func() (string, error) { return exe1, nil }, TempDir: tmpR,
	})
	if err := uDig.UpdateSelf("", "v1.14.100"); err != nil || string(mustRead(t, exe1)) != liteBin {
		t.Fatalf("streaming digest update failed: %v", err)
	}
	if entries, _ := os.ReadDir(tmpR); len(entries) != 0 {
		t.Fatalf("expected 0 tmp writes, got %v", entries)
	}
	if entries, _ := os.ReadDir(instDir); len(entries) != 1 {
		t.Fatalf("leftover files in installDir: %v", entries)
	}
	if err := uDig.UpdateSelf("", "v1.14.200"); err != nil {
		t.Fatalf("up-to-date idempotency failed: %v", err)
	}

	// Mirror tamper -> fallback to direct stream + checksums.txt
	var mirrorHits atomic.Int32
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mirrorHits.Add(1)
		_, _ = w.Write(badArchive)
	}))
	defer mirrorSrv.Close()
	dirSrv, _ := newMockReleaseSrv(t, "v1.14.200", []mockAsset{{name: "singctl-linux-arm64-lite.tar.gz", data: liteArm, omitDig: true}}, fmt.Sprintf("%s  singctl-linux-arm64-lite.tar.gz\n", liteArmSHA))
	inst2 := filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(inst2, 0755)
	exe2 := filepath.Join(inst2, "singctl")
	_ = os.WriteFile(exe2, []byte("old"), 0755)
	uMir := updater.NewWithDeps(mirrorSrv.URL, dirSrv.URL, updater.Deps{
		APIBase: dirSrv.URL, DLBase: dirSrv.URL, HTTPClient: dirSrv.Client(), Repo: "test/singctl", GOOS: "linux", GOARCH: "arm64", IsLite: &isLite,
		ReadTotalRAMBytes: func() uint64 { return 2048 * mib },
		StatTmpSpace:      func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{TotalBytes: 32 * mib, AvailBytes: 12 * mib}, nil },
		ResolveExePath:    func() (string, error) { return exe2, nil }, TempDir: t.TempDir(),
	})
	if err := uMir.UpdateSelf("", "v1.14.100"); err != nil || mirrorHits.Load() == 0 || string(mustRead(t, exe2)) != liteBin {
		t.Fatalf("mirror tamper fallback failed: err=%v hits=%d", err, mirrorHits.Load())
	}
	if entries, _ := os.ReadDir(inst2); len(entries) != 1 {
		t.Fatalf("leftover files in installDir2: %v", entries)
	}

	// All tampered -> abort cleanly preserving original binary
	badSrv, _ := newMockReleaseSrv(t, "v1.14.200", []mockAsset{{name: "singctl-linux-arm64-lite.tar.gz", data: badArchive, sha: strings.Repeat("a", 64)}}, "")
	inst3 := filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(inst3, 0755)
	exe3 := filepath.Join(inst3, "singctl")
	_ = os.WriteFile(exe3, []byte("trusted-existing-binary"), 0755)
	uBad := updater.NewWithDeps("", badSrv.URL, updater.Deps{
		APIBase: badSrv.URL, DLBase: badSrv.URL, HTTPClient: badSrv.Client(), Repo: "test/singctl", GOOS: "linux", GOARCH: "arm64", IsLite: &isLite,
		ReadTotalRAMBytes: func() uint64 { return 256 * mib }, ResolveExePath: func() (string, error) { return exe3, nil },
	})
	if err := uBad.UpdateSelf("", "v1.14.100"); err == nil || string(mustRead(t, exe3)) != "trusted-existing-binary" {
		t.Fatalf("expected tampered abort preserving binary: err=%v", err)
	}
	if entries, _ := os.ReadDir(inst3); len(entries) != 1 {
		t.Fatalf("temp file not cleaned on tamper: %v", entries)
	}

	// 3. Streaming update migrates client/server YAML preserving notify
	pkgMig, pkgMigSHA := buildTestTarGz(t, map[string]string{"singctl-linux-arm64-lite/singctl": "#!/bin/sh\nexit 1\n"})
	migSrv, _ := newMockReleaseSrv(t, "v1.14.201", []mockAsset{{name: "singctl-linux-arm64-lite.tar.gz", data: pkgMig, sha: pkgMigSHA}}, "")
	for _, tc := range []struct {
		name, yamlBody string
		want, absent   []string
	}{
		{"client", "subs:\n  - name: main\n    url: https://sub.example.com/client?token=test\nnotify:\n  enabled: true\n  channels:\n    telegram:\n      enabled: true\n      bot_token: \"123456:stream_test_token\"\n      chat_id: \"-100999\"\n", []string{"123456:stream_test_token", "-100999"}, []string{"\nserver:\n"}},
		{"server", "server:\n  node_domain: \"node.example.com\"\n  cf_dns_key: \"cf-test-token\"\nnotify:\n  enabled: true\n  channels:\n    telegram:\n      enabled: true\n      bot_token: \"654321:server_stream_token\"\n      chat_id: \"888888\"\n", []string{"node.example.com", "654321:server_stream_token", "888888"}, []string{"\nsubs:\n"}},
	} {
		t.Run("migrate/"+tc.name, func(t *testing.T) {
			wd := t.TempDir()
			exe := filepath.Join(wd, "singctl")
			cfgP := filepath.Join(wd, "singctl.yaml")
			_ = os.WriteFile(exe, []byte("old"), 0755)
			testkit.WriteFile0600(t, cfgP, []byte(tc.yamlBody))
			um := updater.NewWithDeps("", migSrv.URL, updater.Deps{
				APIBase: migSrv.URL, DLBase: migSrv.URL, HTTPClient: migSrv.Client(), Repo: "test/singctl", GOOS: "linux", GOARCH: "arm64", IsLite: &isLite,
				ReadTotalRAMBytes: func() uint64 { return 256 * mib }, ResolveExePath: func() (string, error) { return exe, nil },
			})
			if err := um.UpdateSelf(cfgP, "v1.14.100"); err != nil {
				t.Fatal(err)
			}
			after := string(mustRead(t, cfgP))
			for _, w := range tc.want {
				if !strings.Contains(after, w) {
					t.Fatalf("missing %q in:\n%s", w, after)
				}
			}
			for _, f := range tc.absent {
				if strings.Contains(after, f) {
					t.Fatalf("unexpected %q in:\n%s", f, after)
				}
			}
		})
	}
	// 4. Streaming zero-/tmp self-update with .tar.xz (both lite and low-/tmp standard)
	xzLiteBin, xzStdBin := "#!/bin/sh\necho singctl-lite-xz\n", "#!/bin/sh\necho singctl-std-xz\n"
	xzLite, xzLiteSHA := buildTestTarXz(t, map[string]string{"singctl-linux-arm64-lite/singctl": xzLiteBin, "singctl-linux-arm64-lite/configs/singctl.yaml": "# xz\n"})
	xzStd, xzStdSHA := buildTestTarXz(t, map[string]string{"singctl-linux-amd64/singctl": xzStdBin})
	xzSrv, xzDls := newMockReleaseSrv(t, "v1.14.234", []mockAsset{
		{name: "singctl-linux-arm64-lite.tar.xz", data: xzLite, sha: xzLiteSHA},
		{name: "singctl-linux-amd64.tar.xz", data: xzStd, sha: xzStdSHA},
	}, "")
	for _, tc := range []struct {
		name, goarch, wantAsset, wantBin string
		lite                             bool
	}{
		{"xz_lite_stream", "arm64", "singctl-linux-arm64-lite.tar.xz", xzLiteBin, true},
		{"xz_std_lowtmp_stream", "amd64", "singctl-linux-amd64.tar.xz", xzStdBin, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpXZ, instXZ := filepath.Join(t.TempDir(), "tmpfs"), filepath.Join(t.TempDir(), "bin")
			_ = os.MkdirAll(tmpXZ, 0755)
			_ = os.MkdirAll(instXZ, 0755)
			exeXZ := filepath.Join(instXZ, "singctl")
			_ = os.WriteFile(exeXZ, []byte("old-xz"), 0755)
			liteFlag := tc.lite
			uxz := updater.NewWithDeps("", xzSrv.URL, updater.Deps{
				APIBase: xzSrv.URL, DLBase: xzSrv.URL, HTTPClient: xzSrv.Client(), Repo: "test/singctl",
				GOOS: "linux", GOARCH: tc.goarch, IsLite: &liteFlag,
				ReadTotalRAMBytes: func() uint64 { return 2048 * mib },
				StatTmpSpace:      func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{TotalBytes: 32 * mib, AvailBytes: 12 * mib}, nil },
				ResolveExePath:    func() (string, error) { return exeXZ, nil }, TempDir: tmpXZ,
			})
			if err := uxz.UpdateSelf("", "v1.14.100"); err != nil {
				t.Fatalf("UpdateSelf(.tar.xz): %v", err)
			}
			if got := string(mustRead(t, exeXZ)); got != tc.wantBin {
				t.Fatalf("exe=%q want %q", got, tc.wantBin)
			}
			if entries, _ := os.ReadDir(tmpXZ); len(entries) != 0 {
				t.Fatalf("expected 0 tmp writes for .tar.xz streaming, got %v", entries)
			}
			if entries, _ := os.ReadDir(instXZ); len(entries) != 1 || entries[0].Name() != "singctl" {
				t.Fatalf("expected only singctl in installDir, got %v", entries)
			}
			dls := xzDls()
			if len(dls) == 0 || dls[len(dls)-1] != tc.wantAsset {
				t.Fatalf("downloads=%v want last=%s", dls, tc.wantAsset)
			}
		})
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpdater_SemverCheckLatestAndNoDowngrade(t *testing.T) {
	t.Parallel()
	const gib uint64 = 1 << 30
	newBin := "#!/bin/sh\necho singctl-new\n"
	arc, sha := buildTestTarGz(t, map[string]string{"singctl-linux-arm64/singctl": newBin})
	assets := []mockAsset{{name: "singctl-linux-arm64.tar.gz", data: arc, sha: sha}}

	mkUpdater := func(t *testing.T, srv *httptest.Server, exePath string) *updater.Updater {
		t.Helper()
		return updater.NewWithDeps("", srv.URL, updater.Deps{
			APIBase: srv.URL, DLBase: srv.URL, HTTPClient: srv.Client(), Repo: "test/singctl",
			GOOS: "linux", GOARCH: "arm64", IsLite: new(false),
			ReadTotalRAMBytes: func() uint64 { return 2 * gib },
			IsLowFlashHost:    func() bool { return false },
			ResolveExePath:    func() (string, error) { return exePath, nil },
			TempDir:           t.TempDir(),
		})
	}

	// 1. v1.14.259-local vs v1.14.258 -> upToDate=true (no downgrade)
	srv258, getDls258 := newMockReleaseSrv(t, "v1.14.258", assets, "")
	exe258 := filepath.Join(t.TempDir(), "singctl")
	testkit.AssertNoErr(t, os.WriteFile(exe258, []byte("local-259-build"), 0755))
	u258 := mkUpdater(t, srv258, exe258)
	if lat, up, err := u258.CheckLatest(t.Context(), "v1.14.259-local"); err != nil || lat != "1.14.258" || !up {
		t.Fatalf("CheckLatest(v1.14.259-local vs v1.14.258) = (%q, %v, %v), want (1.14.258, true, nil)", lat, up, err)
	}
	testkit.AssertNoErr(t, u258.UpdateSelf("", "v1.14.259-local"))
	if dls := getDls258(); len(dls) != 0 || string(mustRead(t, exe258)) != "local-259-build" {
		t.Fatalf("expected zero downloads on ahead local build, got dls=%v", dls)
	}

	// 2. v1.14.259-local vs v1.14.259 -> upToDate=false (upgrades) & dev -> upToDate=false
	srv259, getDls259 := newMockReleaseSrv(t, "v1.14.259", assets, "")
	exe259 := filepath.Join(t.TempDir(), "singctl")
	testkit.AssertNoErr(t, os.WriteFile(exe259, []byte("local-259-build"), 0755))
	u259 := mkUpdater(t, srv259, exe259)
	if lat, up, err := u259.CheckLatest(t.Context(), "v1.14.259-local"); err != nil || lat != "1.14.259" || up {
		t.Fatalf("CheckLatest(v1.14.259-local vs v1.14.259) = (%q, %v, %v), want (1.14.259, false, nil)", lat, up, err)
	}
	if lat, up, err := u259.CheckLatest(t.Context(), "dev"); err != nil || lat != "1.14.259" || up {
		t.Fatalf("CheckLatest(dev vs v1.14.259) = (%q, %v, %v), want (1.14.259, false, nil)", lat, up, err)
	}
	testkit.AssertNoErr(t, u259.UpdateSelf("", "v1.14.259-local"))
	if dls := getDls259(); len(dls) != 1 || string(mustRead(t, exe259)) != newBin {
		t.Fatalf("expected upgrade from v1.14.259-local to v1.14.259, got dls=%v", dls)
	}
}
