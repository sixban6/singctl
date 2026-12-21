// 文件职责：合并验证 deploy 版本/伪装站/WireGuard、release 解压与 SHA256 防篡改、WebUI 状态锁与热重启 E2E 以及守护进程 PID 锁/停机生命周期。
package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	htmlpkg "html"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/deploy"
	"singctl/internal/deploy/masksite"
	"singctl/internal/singbox"
	"singctl/internal/singbox/scripts"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeploy_VersionsSubstoreWireguardTemplatesAndMasksite(t *testing.T) {
	for _, tc := range [][2]string{{"v1.14.3", "1.14.3"}, {"  v2.11.7\n", "2.11.7"}, {"", ""}} {
		chk(t, deploy.NormalizeVersion(tc[0]) == tc[1], "NormalizeVersion(%q)", tc[0])
	}
	for _, tc := range [][2]string{{"v2.11.7 h1:x\n", "2.11.7"}, {"caddy v2.9.1 h1:y", "2.9.1"}, {"2.11.7", "2.11.7"}} {
		g, e := deploy.ParseCaddyVersion(tc[0])
		chk(t, e == nil && g == tc[1], "ParseCaddyVersion(%q)", tc[0])
	}
	_, errEmptyCaddy := deploy.ParseCaddyVersion("")
	for _, tc := range [][2]string{{"wireproxy, version 1.1.3\n", "1.1.3"}, {"wireproxy v1.0.8-dev", "1.0.8-dev"}, {"1.1.3", "1.1.3"}} {
		g, e := deploy.ParseWireproxyVersion(tc[0])
		chk(t, e == nil && g == tc[1], "ParseWireproxyVersion(%q)", tc[0])
	}
	srv := startJSONMockServer(t, release.Info{TagName: "v2.11.7"})
	deploy.ReleaseClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		c := r.Clone(r.Context())
		c.URL.Scheme, c.URL.Host = "http", strings.TrimPrefix(srv.URL, "http://")
		return srv.Client().Transport.RoundTrip(c)
	})}
	t.Cleanup(func() { deploy.ReleaseClient = nil })
	info, err := deploy.CheckComponentUpdate("caddy", &config.Config{})
	wDir := t.TempDir()
	chk(t, errEmptyCaddy != nil && deploy.IsNewerVersion("1.14.4", "1.14.5") && !deploy.IsNewerVersion("v1.14.4", "1.14.4") &&
		err == nil && info.Component == "caddy" && info.LatestVersion == "2.11.7" && scripts.GetStartScript() != "" && scripts.GetStopScript() != "" &&
		scripts.WriteStartScript(filepath.Join(wDir, "start.sh")) == nil && scripts.WriteStopScript(filepath.Join(wDir, "stop.sh")) == nil, "update/scripts")
	raw, _ := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	hasPrivRej := slices.ContainsFunc(doc["route"].(map[string]any)["rules"].([]any), func(it any) bool {
		r := it.(map[string]any)
		return r["ip_is_private"] == true && r["outbound"] == nil && r["action"] == "reject"
	})
	sbs, err := deploy.NewSingBoxServer(&config.Config{Server: config.ServerConfig{NodeTag: "los", NodeDomain: "cdn.l1.example.com", Sni: "swdist.apple.com"}})
	merged := deploy.MergeNodeContent("hysteria2://p@jp.example.com:443#sec_jp_hy2\nvless://u@cdn.l1.example.com:443?sni=swdist.apple.com#sec_cdn_vr", sbs.ShareLinkVless, sbs, "vless")
	sb := deploy.NewSubstore(&config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", SubstoreDomain: "sub.example.com", WebAdmin: config.WebAdminConfig{Enabled: true, Path: "/sr/testadminpath123"}}}, "testkey123456")
	adm, errA := sb.GetAdminURL()
	cols := deploy.AddToCollection([]any{map[string]any{"name": "Auto", "subscriptions": []any{"auto_generated_hy2"}}}, []string{"auto_generated_hy2"})
	priv, pub, errK := deploy.GenerateWireguardKeypair()
	b1, _ := base64.StdEncoding.DecodeString(priv)
	b2, _ := base64.StdEncoding.DecodeString(pub)
	v4 := deploy.BuildWireproxyConfig("172.16.0.2/32", "priv", "pub", false)
	chk(t, hasPrivRej && err == nil && sbs.VrTag() == "sec_los_vr" && sbs.Hy2Tag() == "sec_los_hy2" && deploy.MergeNodeContent("", sbs.ShareLinkHy2, sbs, "hysteria2") == sbs.ShareLinkHy2 &&
		strings.Contains(merged, "#sec_jp_hy2") && strings.Contains(merged, sbs.ShareLinkVless) && !strings.Contains(merged, "#sec_cdn_vr") &&
		errA == nil && sb.GetSubscriptionURL() == "https://sub.example.com/testkey123456/download/collection/all" && adm == "https://sub.example.com/sr/testadminpath123/" &&
		len(cols) == 1 && cols[0].(map[string]any)["name"] == "all" && errK == nil && len(b1) == 32 && len(b2) == 32 &&
		strings.Contains(v4, "MTU = 1280") && strings.Contains(v4, "ResolveStrategy = ipv4") && !strings.Contains(v4, "PersistentKeepalive"), "deploy core")
	html, meta, err := masksite.GenerateSite()
	tmpDir := t.TempDir()
	wMeta, errW := masksite.GenerateAndWrite(tmpDir)
	content, errR := os.ReadFile(filepath.Join(tmpDir, "index.html"))
	var diskMeta masksite.SiteMeta
	existing := masksite.ReadExistingMeta(tmpDir)
	titles := map[string]bool{}
	for range 10 {
		_, m, e := masksite.GenerateSite()
		ok(t, e)
		titles[m.BlogTitle+"-"+m.AuthorName] = true
	}
	chk(t, err == nil && html != "" && meta.BlogTitle != "" && meta.AuthorName != "" && meta.Category != "" && len(meta.Articles) >= 3 &&
		(strings.Contains(html, meta.BlogTitle) || strings.Contains(html, htmlpkg.EscapeString(meta.BlogTitle))) &&
		(strings.Contains(html, meta.AuthorName) || strings.Contains(html, htmlpkg.EscapeString(meta.AuthorName))) &&
		strings.Contains(html, "modal-overlay") && strings.Contains(html, "data-theme") && errW == nil && errR == nil &&
		(strings.Contains(string(content), wMeta.BlogTitle) || strings.Contains(string(content), htmlpkg.EscapeString(wMeta.BlogTitle))) &&
		existing != "" && json.Unmarshal([]byte(existing), &diskMeta) == nil && diskMeta.BlogTitle == wMeta.BlogTitle && len(titles) >= 3, "masksite")
}

func TestDeploy_IsNewerVersionSemver(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		local, remote string
		want          bool
	}{
		{"1.14.0-rc.1", "1.14.0", true},
		{"1.14.0", "1.14.0-rc.1", false},
		{"1.14.5", "1.14.4", false},
		{"", "1.14.5", false},
		{"1.14.5", "", false},
		{"v1.14.259-local", "v1.14.258", false},
		{"v1.14.259-local", "v1.14.259", true},
	} {
		if got := deploy.IsNewerVersion(tc.local, tc.remote); got != tc.want {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tc.local, tc.remote, got, tc.want)
		}
	}
	for _, tc := range [][2]string{{"V1.2.3", "1.2.3"}, {"version", "version"}, {"vv1.2.3", "vv1.2.3"}} {
		if got := deploy.NormalizeVersion(tc[0]); got != tc[1] {
			t.Errorf("NormalizeVersion(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
}

func TestRelease_ChecksumsFullExtractAndTamperMatrix(t *testing.T) {
	sums := release.ParseChecksums([]byte("# c\nabc123  file-a.tar.gz\n\nDEF456\t\tfile b.zip\n*fed789  file-c.tgz\n"))
	chk(t, sums["file-a.tar.gz"] == "abc123" && sums["file b.zip"] == "def456" && sums["file-c.tgz"] == "fed789" && len(sums) == 3, "ParseChecksums=%v", sums)
	dir := t.TempDir()
	tgz, zp, evilTar := filepath.Join(dir, "a.tar.gz"), filepath.Join(dir, "a.zip"), filepath.Join(dir, "evil.tar.gz")
	testkit.WriteFile0600(t, tgz, makeArchiveBytes(false, map[string]string{"pkg/singctl": "bin", "pkg/README": "doc"}))
	testkit.WriteFile0600(t, zp, makeArchiveBytes(true, map[string]string{"z/singctl.exe": "winbin"}))
	testkit.WriteFile0600(t, evilTar, makeArchiveBytes(false, map[string]string{"../../evil": "evil\n"}))
	chk(t, release.Extract(tgz, filepath.Join(dir, "out-tgz")) == nil && release.Extract(zp, filepath.Join(dir, "out-zip")) == nil, "Extract tgz/zip")
	g1, _ := os.ReadFile(filepath.Join(dir, "out-tgz/pkg/singctl"))
	g2, _ := os.ReadFile(filepath.Join(dir, "out-zip/z/singctl.exe"))
	_, sErr := os.Stat(filepath.Join(dir, "evil"))
	chk(t, string(g1) == "bin" && string(g2) == "winbin" && release.Extract(evilTar, filepath.Join(dir, "out-evil")) != nil && os.IsNotExist(sErr), "extract/traversal")
	archiveBytes, archiveName := makeArchiveBytes(false, map[string]string{"pkg/singctl": "#!/bin/sh\necho fake\n"}), "singctl-test-os-arch.tar.gz"
	sum := sha256.Sum256(archiveBytes)
	archiveHash := hex.EncodeToString(sum[:])
	checksums := fmt.Sprintf("%s  %s\n", archiveHash, archiveName)
	for _, tc := range []struct {
		name                                                                  string
		tamper, broken, sameSize, clearDigest, skipSHA, wErr, wMir, wSHA, wSz bool
	}{
		{"tampered-mirror-no-direct", true, true, false, false, false, true, false, false, false},
		{"same-size-tamper-caught", true, false, true, false, false, false, false, true, true},
		{"no-digest-size-only", false, false, false, true, false, false, true, false, true},
		{"skip-sha256-tampered", true, true, false, false, true, false, true, false, false},
	} {
		var baseURL string
		mal := map[bool][]byte{true: append(bytes.Repeat([]byte("."), len(archiveBytes)-1), '!'), false: bytes.Repeat([]byte("M"), 20)}[tc.sameSize]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch p := r.URL.Path; {
			case p == "/repos/sixban6/singctl/releases/latest":
				_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v9.9.9", "assets": []map[string]any{{"name": archiveName, "id": 42, "size": len(archiveBytes), "digest": "sha256:" + archiveHash, "browser_download_url": baseURL + "/dl/" + archiveName}, {"name": "checksums.txt", "id": 43, "size": len(checksums), "browser_download_url": baseURL + "/dl/checksums.txt"}}})
			case p == "/dl/"+archiveName && tc.broken:
				w.WriteHeader(403)
			case p == "/dl/"+archiveName, strings.HasPrefix(p, "/mirror/") && !tc.tamper:
				_, _ = w.Write(archiveBytes)
			case strings.HasSuffix(p, "checksums.txt"):
				_, _ = w.Write([]byte(checksums))
			case strings.HasPrefix(p, "/mirror/") && tc.tamper:
				_, _ = w.Write(mal)
			default:
				http.NotFound(w, r)
			}
		}))
		baseURL = srv.URL
		c := &release.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: false, Mirror: srv.URL + "/mirror", SkipSHA256: tc.skipSHA}
		info, err := c.FetchLatest(t.Context(), "sixban6/singctl")
		ok(t, err)
		asset := info.Assets[0]
		if tc.clearDigest {
			asset.Digest = ""
		}
		if tc.skipSHA {
			asset.Size = 0
		}
		res, err := c.Download(t.Context(), asset, t.TempDir())
		chk(t, (err != nil) == tc.wErr, "%s err=%v", tc.name, err)
		if !tc.wErr {
			chk(t, res.ViaMirror == tc.wMir && res.SHA256Verified == tc.wSHA && (!tc.wSz || res.SizeChecked), "%s flags=%+v", tc.name, res)
			if !tc.skipSHA {
				sums, sErr := c.FetchChecksums(t.Context(), "sixban6/singctl", info.TagName, nil, info)
				chk(t, release.VerifySHA256(res.Path, archiveHash) == nil && sErr == nil && sums[archiveName] == archiveHash, "%s sums=%v %v", tc.name, sums, sErr)
			}
		}
		srv.Close()
	}
}

func TestWeb_StateLockStopURLsAndSubprocessE2E(t *testing.T) {
	dir := t.TempDir()
	oSt, oLg, oEx, oC, oB, oWL, oSL := webui.WebStatePathOverride, webui.WebLogPathOverride, webui.ExecutablePathOverride, constant.SingBoxConfigFile, constant.SingBoxInstallDir, webui.LookPathFunc, singbox.LookPathFunc
	webui.WebStatePathOverride, webui.WebLogPathOverride = filepath.Join(dir, webui.WebStateName), filepath.Join(dir, "webui.log")
	constant.SingBoxConfigFile, constant.SingBoxInstallDir = filepath.Join(dir, "config.json"), filepath.Join(dir, "sing-box-not-exist")
	stub := func(string) (string, error) { return "", fmt.Errorf("not found") }
	webui.LookPathFunc, singbox.LookPathFunc = stub, stub
	t.Cleanup(func() {
		webui.WebStatePathOverride, webui.WebLogPathOverride, webui.ExecutablePathOverride = oSt, oLg, oEx
		constant.SingBoxConfigFile, constant.SingBoxInstallDir, webui.LookPathFunc, singbox.LookPathFunc = oC, oB, oWL, oSL
	})
	st := webui.WebState{Pid: 24680, Listen: ":8090", ConfigPath: "/etc/singctl/singctl.yaml", Password: "test-pass-placeholder"}
	ok(t, webui.WriteWebStateAtomic(st))
	if runtime.GOOS != "windows" {
		testkit.AssertPerm0600(t, webui.WebStatePath())
	}
	got, err := webui.ReadWebState()
	testkit.WriteFile0600(t, webui.WebStatePath(), []byte(`{"pid":99999999,"listen":":8090"}`))
	chk(t, err == nil && got == st && webui.AcquireWebLock(webui.WebState{Pid: os.Getpid(), Listen: ":8090"}) == nil && !webui.WebProcMatches(os.Getpid()) && !webui.WebProcMatches(99999999), "state/lock")
	if cmd := exec.Command("bash", "-c", "exec -a web sleep 30"); cmd.Start() == nil {
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		time.Sleep(100 * time.Millisecond)
		testkit.WriteFile0600(t, webui.WebStatePath(), []byte(`{"pid":`+strconv.Itoa(cmd.Process.Pid)+`,"listen":":8090"}`))
		chk(t, webui.AcquireWebLock(webui.WebState{Pid: os.Getpid(), Listen: ":8090"}) == webui.ErrWebAlreadyRunning, "ErrWebAlreadyRunning")
		_, r1 := webui.WebStatus()
		s1, e1 := webui.StopWeb()
		_, r2 := webui.WebStatus()
		s2, e2 := webui.StopWeb()
		chk(t, r1 && e1 == nil && s1 && !r2 && e2 == nil && !s2, "StopWeb lifecycle")
	}
	chk(t, len(webui.FormatListenURLs("192.168.1.1:9000")) == 1 && len(webui.FormatListenURLs(":8090")) > 0, "FormatListenURLs")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	defer ln.Close()
	t.Setenv("SINGCTL_WEB_BACKGROUND", "1")
	webui.ChildReadyWithOptions(webui.Options{Listen: ":8090", ConfigPath: "/tmp/example-singctl.yaml", Password: "unit-test-pass"}, "[::]:8090")
	stReady, err := webui.ReadWebState()
	c, errD := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	chk(t, err == nil && os.Getenv("SINGCTL_WEB_BACKGROUND") == "" && stReady.Listen == ":8090" && errD == nil, "ChildReady")
	_ = c.Close()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX hot-restart e2e runs on unix")
	}
	repoRoot, _ := filepath.Abs("..")
	client, tmpDir := &http.Client{Timeout: 3 * time.Second}, t.TempDir()
	binPath, binV2Path := filepath.Join(tmpDir, "singctl"), filepath.Join(tmpDir, "singctl-v2")
	for _, b := range [][2]string{{"1.99.1", binPath}, {"1.99.2", binV2Path}} {
		bc := exec.Command("go", "build", "-ldflags", "-X main.Version="+b[0], "-o", b[1], "./cmd/singctl")
		bc.Dir = repoRoot
		out, e := bc.CombinedOutput()
		chk(t, e == nil, "build %s: %v\n%s", b[0], e, out)
	}
	mkEnv := func() (string, string, string, string, []string) {
		d := t.TempDir()
		s, lg := filepath.Join(d, "w.pid"), filepath.Join(d, "w.log")
		return s, lg, testkit.NewTempConfigYAML(t, "subs:\n  - name: test\n    url: https://example.com/sub\n"), freeAddr(t), append(os.Environ(), "SINGCTL_WEB_STATE_PATH="+s, "SINGCTL_WEB_LOG_PATH="+lg)
	}
	state1, log1, cfg1, listen1, env1 := mkEnv()
	bin1 := filepath.Join(t.TempDir(), "singctl")
	rawV1, _ := os.ReadFile(binPath)
	writeExec(t, filepath.Dir(bin1), "singctl", string(rawV1))
	t.Cleanup(func() { c := exec.Command(bin1, "web", "stop"); c.Env = env1; _ = c.Run() })
	const webPass = "e2e-update-pass"
	sc := exec.Command(bin1, "--config", cfg1, "web", "start", "-l", listen1, "--password", webPass)
	sc.Env = env1
	out, err := sc.CombinedOutput()
	chk(t, err == nil, "web start v1: %v\n%s", err, out)
	webui.WebStatePathOverride, webui.WebLogPathOverride, webui.ExecutablePathOverride = state1, log1, bin1
	st1, _ := webui.ReadWebState()
	lr, err := client.Post("http://"+listen1+"/api/auth/login", "application/json", strings.NewReader(`{"password":"`+webPass+`"}`))
	chk(t, err == nil && lr.StatusCode == 200 && len(lr.Cookies()) > 0, "login v1=%v", err)
	sessCookie := lr.Cookies()[0]
	_ = lr.Body.Close()
	_ = os.Rename(binV2Path, bin1)
	for _, kv := range [][2]string{{"SINGCTL_WEB_STATE_PATH", state1}, {"SINGCTL_WEB_LOG_PATH", log1}, {"SINGCTL_WEB_BACKGROUND", "1"}, {"SINGCTL_WEB_READY_FD", "3"}} {
		t.Setenv(kv[0], kv[1])
	}
	ok(t, webui.RestartWeb(cfg1))
	st2, err := webui.ReadWebState()
	pollVersion := func(addr string, ck *http.Cookie, path string) bool {
		for dl := time.Now().Add(8 * time.Second); time.Now().Before(dl); time.Sleep(250 * time.Millisecond) {
			r, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
			r.AddCookie(ck)
			if resp, e := client.Do(r); e == nil {
				m := decMap(&http.Request{Body: resp.Body})
				_ = resp.Body.Close()
				if resp.StatusCode == 200 && (m["singctlVersion"] == "1.99.2" || m["version"] == "1.99.2") && (m["authEnabled"] == true || m["authenticated"] == true) {
					return true
				}
			}
		}
		return false
	}
	chk(t, err == nil && st2.Pid != st1.Pid && webui.ProcessAlive(st2.Pid) && pollVersion(listen1, sessCookie, "/api/status"), "RestartWeb v2")
	testExe, _ := os.Executable()
	hCmd := exec.Command(testExe, "-test.run=^TestHelperTriggerDetachedRestart$")
	hCmd.Env = append(env1, "GO_WANT_DETACHED_RESTART_HELPER=1", "HELPER_BIN_PATH="+bin1, "HELPER_CFG_PATH="+cfg1, "HELPER_LISTEN="+listen1, "HELPER_PASS="+webPass, "SINGCTL_WEB_BACKGROUND=1", "SINGCTL_WEB_READY_FD=3")
	ok(t, hCmd.Start())
	t.Cleanup(func() { _ = hCmd.Process.Kill(); _, _ = hCmd.Process.Wait() })
	chk(t, pollVersion(listen1, sessCookie, "/api/auth/check"), "ScheduleDetachedRestart recover")
	_, _, cfg2, listen2, env2 := mkEnv()
	t.Cleanup(func() { c := exec.Command(bin1, "web", "stop"); c.Env = env2; _ = c.Run() })
	const legacyPass = "legacy-120-pass"
	lCmd := exec.Command("/bin/sh", "-c", `sleep 0.2; "$1" web stop >/dev/null 2>&1 || true; exec "$@" >/dev/null 2>&1`, "--", bin1, bin1, "--config", cfg2, "web", "start", "-l", listen2)
	lCmd.Env = append(env2, "SINGCTL_WEB_BACKGROUND=1", "SINGCTL_WEB_PASSWORD=", "SINGCTL_WEB_PASSWORD="+legacyPass)
	ok(t, lCmd.Start())
	chk(t, pollVersion(listen2, &http.Cookie{Name: webui.SessionCookieName, Value: webui.New(webui.Options{Password: legacyPass}).SessionToken()}, "/api/status"), "legacy auto-heal")
}

func TestHelperTriggerDetachedRestart(t *testing.T) {
	if os.Getenv("GO_WANT_DETACHED_RESTART_HELPER") != "1" {
		return
	}
	webui.ExecutablePathOverride = os.Getenv("HELPER_BIN_PATH")
	webui.ScheduleDetachedRestart(os.Getenv("HELPER_CFG_PATH"), os.Getenv("HELPER_LISTEN"), os.Getenv("HELPER_PASS"))
	time.Sleep(10 * time.Second)
}

func TestDaemon_PidLockAndStopProcessE2E(t *testing.T) {
	withTestPaths(t)
	chk(t, daemon.AcquirePidLock() == nil && daemon.AcquirePidLock() == daemon.ErrDaemonAlreadyRunning && daemon.IsDaemonRunning(), "AcquirePidLock")
	_ = daemon.RemovePidFile()
	chk(t, !daemon.IsDaemonRunning(), "expected not running")
	testkit.WriteFile0600(t, daemon.GetPidFilePath(), []byte("99999999"))
	ok(t, daemon.AcquirePidLock())
	_ = daemon.RemovePidFile()
	ok(t, daemon.WritePidFile())
	testkit.AssertPerm0600(t, daemon.GetPidFilePath())
	_ = daemon.RemovePidFile()
	var acquired atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			if daemon.AcquirePidLock() == nil {
				acquired.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	chk(t, acquired.Load() == 1, "concurrent lock winners=%d", acquired.Load())
	_ = daemon.RemovePidFile()
	if sleep := exec.Command("sleep", "30"); sleep.Start() == nil {
		t.Cleanup(func() { _ = sleep.Process.Kill(); _, _ = sleep.Process.Wait() })
		chk(t, !daemon.DaemonProcessMatches(sleep.Process.Pid) && daemon.ProcessExists(sleep.Process.Pid), "PID reuse pid=%d", sleep.Process.Pid)
	}
	exe, _ := os.Executable()
	proc := exec.Command(exe, "-test.run=^TestHelperDaemonSleep$")
	proc.Env = append(os.Environ(), "GO_WANT_DAEMON_HELPER=1")
	ok(t, proc.Start())
	reaped := make(chan struct{})
	go func() { _, _ = proc.Process.Wait(); close(reaped) }()
	t.Cleanup(func() { _ = proc.Process.Kill(); <-reaped })
	time.Sleep(100 * time.Millisecond)
	testkit.WriteFile0600(t, daemon.GetPidFilePath(), []byte(strconv.Itoa(proc.Process.Pid)))
	ok(t, daemon.StopDaemon())
	select {
	case <-reaped:
	case <-time.After(3 * time.Second):
		t.Fatal("process alive after StopDaemon")
	}
}

func TestHelperDaemonSleep(t *testing.T) {
	if os.Getenv("GO_WANT_DAEMON_HELPER") == "1" {
		time.Sleep(30 * time.Second)
	}
}
