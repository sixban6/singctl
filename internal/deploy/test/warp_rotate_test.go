// 文件职责：覆盖 WARP 身份三阶段轮换、候选 Endpoint 去重排序与回退、wireproxy 配置规范化幂等性、预验证失败回滚、fscarmen 遗留清理与 0600 落盘保护单测。
package deploy_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/deploy"
	"singctl/internal/testkit"
)

func newWireproxyFixture(t *testing.T, initConf string) (primary, unitFile string) {
	t.Helper()
	tmp := t.TempDir()
	primary = filepath.Join(tmp, "wireproxy/wireproxy.conf")
	unitFile = filepath.Join(tmp, "wireproxy.service")
	if initConf != "" {
		testkit.WriteFile0600(t, primary, []byte(initConf))
	}
	testkit.WriteFile0600(t, unitFile, []byte("[Service]\nExecStart=/usr/local/bin/wireproxy -s -c "+primary+"\n"))
	return
}

func TestWarpIdentity_PathsNormalizationAndCandidates(t *testing.T) {
	t.Parallel()
	// 1. ResolveWireproxyConfigPaths + ParseWireproxyConfFromUnit
	tmp := t.TempDir()
	primary, compat, custom, unitFile := filepath.Join(tmp, "wireproxy/wireproxy.conf"), filepath.Join(tmp, "wireguard/proxy.conf"), filepath.Join(tmp, "custom/my-warp.conf"), filepath.Join(tmp, "wireproxy.service")
	if a, m, ex := deploy.ResolveWireproxyConfigPathsWithEnv(deploy.WireproxyPathEnv{PrimaryConf: primary, CompatConf: compat, UnitFiles: []string{unitFile}}); ex || a != primary || len(m) != 0 {
		t.Fatalf("empty resolve=(%q,%v,%v)", a, m, ex)
	}
	testkit.WriteFile0600(t, compat, []byte("[Interface]\n"))
	testkit.WriteFile0600(t, unitFile, []byte("[Service]\nExecStart=/usr/bin/wireproxy -c "+compat+"\n"))
	if a, _, ex := deploy.ResolveWireproxyConfigPathsWithEnv(deploy.WireproxyPathEnv{PrimaryConf: primary, CompatConf: compat, UnitFiles: []string{unitFile}}); ex || a != primary {
		t.Fatal("expected legacy compat ignored in pure-Go mode")
	}
	testkit.WriteFile0600(t, primary, []byte("[Interface]\n"))
	if a, m, ex := deploy.ResolveWireproxyConfigPathsWithEnv(deploy.WireproxyPathEnv{PrimaryConf: primary, CompatConf: compat, UnitFiles: []string{unitFile}}); !ex || a != primary || len(m) != 0 {
		t.Fatalf("pure-Go resolve=(%q,%v,%v)", a, m, ex)
	}
	if got := deploy.ParseWireproxyConfFromUnit("ExecStart=\"/usr/local/bin/wireproxy\" --config=\"" + custom + "\"\n"); got != custom {
		t.Fatalf("ParseWireproxyConfFromUnit=%q want %q", got, custom)
	}

	// 2. BuildOrderedWarpCandidateEndpoints + NormalizeWireproxyConfigContent idempotency + concurrency
	var reg deploy.WarpRegResponse
	reg.Config.Interface.Addresses.V4 = "172.16.0.2"
	reg.Config.Peers = []struct {
		PublicKey string `json:"public_key"`
		Endpoint  struct {
			V4   string `json:"v4"`
			V6   string `json:"v6"`
			Host string `json:"host"`
		} `json:"endpoint"`
	}{{PublicKey: "test-pub"}}
	reg.Config.Peers[0].Endpoint.V4 = "198.51.100.5:2408"
	if got := deploy.BuildOrderedWarpCandidateEndpoints(nil, "engage.cloudflareclient.com:2408", &reg); !slices.Equal(got, []string{deploy.WarpCandidateEndpoints[0], "198.51.100.5:2408"}) {
		t.Fatalf("fallback candidates=%v", got)
	}
	reg.Config.Peers[0].Endpoint.V4 = "198.51.100.5:0"
	if got := deploy.BuildOrderedWarpCandidateEndpoints([]string{"162.159.192.1:2408", "162.159.195.1:500", "162.159.192.1:2408", " "}, "162.159.195.1:500", &reg); !slices.Equal(got, []string{"162.159.195.1:500", "162.159.192.1:2408"}) {
		t.Fatalf("ordered candidates=%v", got)
	}

	legacy := "[Interface]\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\nPrivateKey = TEST_PRIV=\n\n[Peer]\nPublicKey = TEST_PUB=\nEndpoint = engage.cloudflareclient.com:2408\nPersistentKeepalive = 25\n\n[Socks5]\nBindAddress = 127.0.0.1:40000\n"
	norm, ch := deploy.NormalizeWireproxyConfigContent(legacy)
	if !ch || strings.Contains(norm, "PersistentKeepalive") || !strings.Contains(norm, "MTU = 1280") || !strings.Contains(norm, "ResolveStrategy = ipv6") || !strings.Contains(norm, "Endpoint = "+deploy.WarpCandidateEndpoints[0]) {
		t.Fatalf("NormalizeWireproxyConfigContent failed: ch=%v\n%s", ch, norm)
	}
	if _, ch2 := deploy.NormalizeWireproxyConfigContent(norm); ch2 {
		t.Fatal("NormalizeWireproxyConfigContent not idempotent")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_ = deploy.BuildOrderedWarpCandidateEndpoints(deploy.WarpCandidateEndpoints, deploy.WarpCandidateEndpoints[0], nil)
			_, _ = deploy.NormalizeWireproxyConfigContent(norm)
		})
	}
	wg.Wait()
}

func TestRotateWarpIdentity_SuccessRollbackFallbackAndStaging(t *testing.T) {
	t.Parallel()
	mkReg := func(v6 string) func(string) (*deploy.WarpRegResponse, error) {
		return func(string) (*deploy.WarpRegResponse, error) {
			var r deploy.WarpRegResponse
			r.Config.Interface.Addresses.V4 = "172.16.0.2"
			r.Config.Interface.Addresses.V6 = v6
			return &r, nil
		}
	}

	// 1. Success + 0600 hardening + 0600 backup
	p1, u1 := newWireproxyFixture(t, "ORIG-PURE-GO-CONF")
	_ = os.Chmod(p1, 0644)
	restarts1 := 0
	if ip, loc, err := deploy.RotateWarpIdentityWithDeps(&deploy.WarpRotateDeps{
		PathEnv:         deploy.WireproxyPathEnv{PrimaryConf: p1, CompatConf: filepath.Join(t.TempDir(), "proxy.conf"), UnitFiles: []string{u1}},
		GenerateKeypair: func() (string, string, error) { return "DUMMY_TEST_PRIVKEY_BASE64=", "DUMMY_TEST_PUBKEY_BASE64=", nil },
		RegisterWarp:    mkReg("2606:4700:110::2"),
		HasIPv6:         func() bool { return false },
		RestartService:  func() error { restarts1++; return nil },
		FetchExitInfo:   func(time.Duration) (string, string, string, bool) { return "198.51.100.88", "SJC", "on", true },
		PollAttempts:    2, PollInterval: time.Millisecond,
	}); err != nil || ip != "198.51.100.88" || loc != "SJC" || restarts1 != 1 {
		t.Fatalf("success rotate failed: ip=%q loc=%q restarts=%d err=%v", ip, loc, restarts1, err)
	}
	testkit.AssertPerm0600(t, p1)
	if raw, _ := os.ReadFile(p1); !strings.Contains(string(raw), "DUMMY_TEST_PRIVKEY_BASE64=") || !strings.Contains(string(raw), "MTU = 1280") {
		t.Fatalf("unexpected rotated conf:\n%s", string(raw))
	}
	baks1, _ := filepath.Glob(p1 + ".*.bak")
	if len(baks1) != 1 {
		t.Fatalf("expected 1 backup, got %v", baks1)
	}
	testkit.AssertPerm0600(t, baks1[0])

	// 2. Handshake timeout / staging failure rolls back & prunes >3 backups
	p2, u2 := newWireproxyFixture(t, "ORIG-CONF")
	for _, ts := range []string{"100", "101", "102", "103"} {
		testkit.WriteFile0600(t, p2+"."+ts+".bak", []byte("old"))
	}
	restarts2 := 0
	if _, _, err := deploy.RotateWarpIdentityWithDeps(&deploy.WarpRotateDeps{
		PathEnv: deploy.WireproxyPathEnv{PrimaryConf: p2, UnitFiles: []string{u2}},
		CandidateEndpoints: []string{"162.159.192.1:2408"},
		GenerateKeypair:    func() (string, string, error) { return "NEW_PRIV=", "NEW_PUB=", nil },
		RegisterWarp:       mkReg(""), HasIPv6: func() bool { return false },
		StageProbe:     func(string, string) (string, string, bool) { return "198.51.100.77", "NRT", true },
		RestartService: func() error { restarts2++; return nil },
		FetchExitInfo:  func(time.Duration) (string, string, string, bool) { return "", "", "", false },
		PollAttempts:   2, PollInterval: time.Millisecond,
	}); err == nil || !strings.Contains(err.Error(), "自动回滚") || restarts2 != 2 {
		t.Fatalf("expected rollback with 2 restarts, got restarts=%d err=%v", restarts2, err)
	}
	if raw, _ := os.ReadFile(p2); string(raw) != "ORIG-CONF" {
		t.Fatalf("expected ORIG-CONF restored, got %q", string(raw))
	}
	testkit.AssertPerm0600(t, p2)
	if baks2, _ := filepath.Glob(p2 + ".*.bak"); len(baks2) > 3 {
		t.Fatalf("expected <=3 pruned backups, got %v", baks2)
	}

	// 3. Multi-endpoint fallback & prioritizing current endpoint
	p3, u3 := newWireproxyFixture(t, deploy.BuildWireproxyConfigWithEndpoint("172.16.0.2/32, 2606:4700:110::2/128", "OLD_PRIV=", "OLD_PUB=", "162.159.195.1:500", false))
	var tried []string
	if ip, loc, err := deploy.RotateWarpIdentityWithDeps(&deploy.WarpRotateDeps{
		PathEnv: deploy.WireproxyPathEnv{PrimaryConf: p3, UnitFiles: []string{u3}},
		CandidateEndpoints: []string{"162.159.192.1:2408", "162.159.195.1:500", "162.159.193.10:1701"},
		GenerateKeypair:    func() (string, string, error) { return "NEW_PRIV=", "NEW_PUB=", nil },
		RegisterWarp:       mkReg("2606:4700:110::3"), HasIPv6: func() bool { return false },
		RestartService: func() error {
			raw, _ := os.ReadFile(p3)
			tried = append(tried, deploy.ExtractWireproxyEndpoint(string(raw)))
			return nil
		},
		FetchExitInfo: func(time.Duration) (string, string, string, bool) {
			raw, _ := os.ReadFile(p3)
			if deploy.ExtractWireproxyEndpoint(string(raw)) == "162.159.195.1:500" {
				return "2001:db8::9", "LAX", "on", true
			}
			return "", "", "", false
		},
		PollAttempts: 1, PollInterval: time.Millisecond,
	}); err != nil || ip != "2001:db8::9" || loc != "LAX" || !slices.Equal(tried, []string{"162.159.195.1:500"}) {
		t.Fatalf("prioritized endpoint failed: ip=%q loc=%q tried=%v err=%v", ip, loc, tried, err)
	}

	// 4. StageProbe parallel fallback + distinct IP + bootstrap fallback + SwitchWarpEndpoint + PurgeLegacyFscarmenWarp
	p4, u4 := newWireproxyFixture(t, deploy.BuildWireproxyConfigWithEndpoint("172.16.0.2/32, 2606:4700:110::1/128", "OLD_PRIV=", "OLD_PUB=", "162.159.192.1:2408", false))
	var mu sync.Mutex
	var regRound, restarts4 int
	var probed []string
	if ip, loc, err := deploy.RotateWarpIdentityWithDeps(&deploy.WarpRotateDeps{
		PathEnv: deploy.WireproxyPathEnv{PrimaryConf: p4, UnitFiles: []string{u4}},
		CandidateEndpoints: []string{"162.159.192.1:2408", "162.159.195.1:500", "188.114.96.1:4500"},
		PreviousIP:         "2001:db8::1",
		GenerateKeypair:    func() (string, string, error) { return "NEW_PRIV=", "NEW_PUB=", nil },
		RegisterWarp: func(string) (*deploy.WarpRegResponse, error) {
			mu.Lock()
			regRound++
			cur := regRound
			mu.Unlock()
			return mkReg("2606:4700:110::" + string(rune('1'+cur)))("")
		},
		HasIPv6: func() bool { return false },
		StageProbe: func(ep, conf string) (string, string, bool) {
			if !strings.Contains(conf, "ResolveStrategy = ipv6") {
				t.Errorf("missing ResolveStrategy = ipv6")
			}
			mu.Lock()
			probed = append(probed, ep)
			r := regRound
			mu.Unlock()
			if ep != "162.159.195.1:500" {
				return "", "", false
			}
			if r == 1 {
				return "2001:db8::1", "LAX", true
			}
			return "2001:db8::2", "LAX", true
		},
		RestartService: func() error { mu.Lock(); restarts4++; mu.Unlock(); return nil },
	}); err != nil || restarts4 != 1 || ip != "2001:db8::2" || loc != "LAX" || len(probed) < 2 {
		t.Fatalf("staging parallel fallback failed: ip=%q loc=%q restarts=%d probed=%v err=%v", ip, loc, restarts4, probed, err)
	}

	deployCalls := 0
	if ip, loc, err := deploy.RotateWarpIdentityWithDeps(&deploy.WarpRotateDeps{
		PathEnv:        deploy.WireproxyPathEnv{PrimaryConf: filepath.Join(t.TempDir(), "missing.conf"), CompatConf: filepath.Join(t.TempDir(), "proxy.conf"), UnitFiles: []string{filepath.Join(t.TempDir(), "missing.service")}},
		DeployFallback: func() error { deployCalls++; return nil },
		FetchExitInfo:  func(time.Duration) (string, string, string, bool) { return "203.0.113.55", "LAX", "on", true },
		PollAttempts:   2, PollInterval: time.Millisecond,
	}); err != nil || deployCalls != 1 || ip != "203.0.113.55" || loc != "LAX" {
		t.Fatalf("bootstrap fallback failed: calls=%d ip=%q err=%v", deployCalls, ip, err)
	}

	swConf := filepath.Join(t.TempDir(), "wireproxy.conf")
	testkit.WriteFile0600(t, swConf, []byte(deploy.BuildWireproxyConfig("172.16.0.2/32", "DUMMY_PRIV=", "DUMMY_PUB=", false)))
	var swTried []string
	if ep, ip, loc, err := deploy.SwitchWarpEndpointWithDeps(&deploy.WarpEndpointSwitchDeps{
		ConfPath: swConf, CandidateEndpoints: []string{"162.159.192.1:2408", "162.159.193.10:1701", "162.159.195.1:500"},
		RestartService: func() error {
			raw, _ := os.ReadFile(swConf)
			swTried = append(swTried, deploy.ExtractWireproxyEndpoint(string(raw)))
			return nil
		},
		ProbeTargets: func(time.Duration) (string, string, error) {
			if raw, _ := os.ReadFile(swConf); deploy.ExtractWireproxyEndpoint(string(raw)) == "162.159.195.1:500" {
				return "198.51.100.44", "NRT", nil
			}
			return "", "", errors.New("udp blocked")
		},
		PollAttempts: 1, PollInterval: time.Millisecond,
	}); err != nil || ep != "162.159.195.1:500" || ip != "198.51.100.44" || loc != "NRT" || !slices.Equal(swTried, []string{"162.159.193.10:1701", "162.159.195.1:500"}) {
		t.Fatalf("SwitchWarpEndpoint failed: ep=%q ip=%q tried=%v err=%v", ep, ip, swTried, err)
	}

	// PurgeLegacyFscarmenWarp
	pTmp := t.TempDir()
	ws, ob, lc, lb, ld, uf, pb, pc := filepath.Join(pTmp, "warp"), filepath.Join(pTmp, "old-wp"), filepath.Join(pTmp, "wg/proxy.conf"), filepath.Join(pTmp, "wg/proxy.conf.bak"), filepath.Join(pTmp, "opt-warp-go"), filepath.Join(pTmp, "wireproxy.service"), filepath.Join(pTmp, "wp"), filepath.Join(pTmp, "wp/wp.conf")
	for _, f := range []string{ws, ob, lc, lb, pb} {
		_ = os.MkdirAll(filepath.Dir(f), 0755)
		_ = os.WriteFile(f, []byte("legacy"), 0755)
	}
	_ = os.WriteFile(uf, []byte("[Service]\nExecStart=/usr/bin/wireproxy -c "+lc+"\n"), 0644)
	_ = os.MkdirAll(ld, 0755)
	env := &deploy.LegacyWarpPurgeEnv{
		LegacyFiles: []string{ws, ob, lc, lb}, LegacyDirs: []string{ld}, UnitFiles: []string{uf}, StopServices: []string{"warp-go"},
		StandardUnitPath: uf, PrimaryBin: pb, PrimaryConf: pc, RunSystemctl: func(...string) error { return nil },
	}
	if !deploy.HasLegacyFscarmenWarpWithEnv(env) {
		t.Fatal("expected legacy detected")
	}
	if purged, err := deploy.PurgeLegacyFscarmenWarpWithEnv(env); err != nil || !purged {
		t.Fatalf("purge=(%v,%v)", purged, err)
	}
	for _, gone := range []string{ws, ob, pb, lc, lb, ld} {
		if _, stErr := os.Stat(gone); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("expected legacy %q deleted, err=%v", gone, stErr)
		}
	}
	if raw, err := os.ReadFile(uf); err != nil || !strings.Contains(string(raw), "ExecStart="+pb+" -s -c "+pc) {
		t.Fatalf("unit rewrite failed: err=%v\n%s", err, string(raw))
	}
	_ = os.WriteFile(pb, []byte("ResolveStrategy"), 0755)
	if deploy.HasLegacyFscarmenWarpWithEnv(env) {
		t.Fatal("expected legacy cleared")
	}
}
