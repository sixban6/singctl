// 文件职责：覆盖 Tailscale 低内存 env、Mesh 子网/设备发现与防冲突保护、状态快路径/报告、二进制安装、TUN 修复及安全升级流程测试。
package tailscale_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

const fakeCombinedBinaryScript = `#!/bin/sh
case "$(basename "$0")" in
  *tailscaled*) [ "$1" = "--version" ] && echo "%s" || exit 1 ;;
  *) [ "$1" = "version" ] && echo "%s" || exit 1 ;;
esac
`

type testTarEntry struct {
	Name, Linkname string
	Typeflag       byte
	Body           []byte
	Mode           int64
}

func buildTestTarGz(t *testing.T, entries []testTarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		mode, tf := e.Mode, e.Typeflag
		if mode == 0 {
			mode = 0755
		}
		if tf == 0 {
			tf = tar.TypeReg
		}
		testkit.AssertNoErr(t, tw.WriteHeader(&tar.Header{Name: e.Name, Typeflag: tf, Mode: mode, Size: int64(len(e.Body)), Linkname: e.Linkname}))
		if len(e.Body) > 0 && tf == tar.TypeReg {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatal(err)
			}
		}
	}
	testkit.AssertNoErr(t, tw.Close())
	testkit.AssertNoErr(t, gw.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestLowMem_MeshDiscovery_And_LANShield(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024
	for _, tc := range []struct {
		ram         uint64
		limit, gogc string
	}{{224 * mib, "14MiB", "25"}, {479 * mib, "22MiB", "40"}, {1024 * mib, "48MiB", ""}, {2048 * mib, "64MiB", ""}, {4096 * mib, "128MiB", ""}} {
		if env := tailscale.ComputeMemoryEnv(tc.ram); env["GOMEMLIMIT"] != tc.limit || env["GOGC"] != tc.gogc {
			t.Fatalf("ComputeMemoryEnv(%d) = %+v", tc.ram, env)
		}
	}
	if len(tailscale.ComputeMemoryEnv(0)) != 0 ||
		!strings.Contains(tailscale.RenderInitScriptWithMem(true, 224*mib), "GOMEMLIMIT=14MiB") ||
		!strings.Contains(tailscale.RenderInitScriptWithMem(false, 2048*mib), "GOMEMLIMIT=64MiB") {
		t.Fatal("RenderInitScriptWithMem mismatch")
	}

	lmDir := t.TempDir()
	initd, unitPath, rcd := filepath.Join(lmDir, "etc_initd_tailscale"), filepath.Join(lmDir, "tailscaled.service"), filepath.Join(lmDir, "etc_rcd")
	_ = os.MkdirAll(rcd, 0755)
	_ = os.WriteFile(initd, []byte("#!/bin/sh /etc/rc.common\nstart_service() {\n  procd_open_instance\n  procd_set_param command /usr/sbin/tailscaled\n  procd_close_instance\n}\n"), 0755)
	_ = os.WriteFile(unitPath, []byte("[Service]\nExecStart=/usr/sbin/tailscaled\n"), 0644)
	for _, dup := range []string{"S80tailscale", "S81tailscale"} {
		_ = os.WriteFile(filepath.Join(rcd, dup), []byte("dup"), 0755)
	}
	if ch, _, err := tailscale.EnsureLowMemServiceEnv(initd, unitPath, rcd, 224*mib); err != nil || !ch {
		t.Fatalf("EnsureLowMemServiceEnv: %v %v", ch, err)
	}
	if ch2, _, err := tailscale.EnsureLowMemServiceEnv(initd, unitPath, rcd, 224*mib); err != nil || ch2 {
		t.Fatalf("idempotent EnsureLowMemServiceEnv: %v %v", ch2, err)
	}
	if chSys, svc, err := tailscale.EnsureLowMemServiceEnv(filepath.Join(lmDir, "missing"), unitPath, filepath.Join(lmDir, "missing-rcd"), 224*mib); err != nil || !chSys || svc != "systemd" {
		t.Fatalf("systemd env: %v %q %v", chSys, svc, err)
	}

	nets := tailscale.DiscoverLocalNetworks(t.Context(), tailscale.DiscoverOptions{
		PrimaryLANCIDR: "192.168.31.0/24", ConfiguredSubnets: "192.168.31.0/24,10.99.0.0/24", LiveAdvertisedSubnets: "192.168.31.0/24", SelfLANIP: "192.168.31.1",
		VLANHints:       []tailscale.VLANHint{{CIDR: "192.168.27.0/24", SSID: "sweetcs", VLANID: 89, OnlineClients: 2}},
		LocalRules:      []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.31.88"}}},
		DeviceNicknames: map[string]string{"192.168.31.88": "NAS"},
		RouteOutput:     "192.168.31.0/24 dev br-lan proto kernel\n192.168.27.0/24 dev br-vlan89 proto kernel\n192.168.180.0/24 via 192.168.31.151 dev br-lan\n172.17.0.0/16 dev docker0\n100.64.0.0/10 dev tailscale0\n",
		LeaseText:       "1700000000 aa:bb:cc:dd:ee:ff 192.168.31.88 nas-box *\n",
		NeighText:       "192.168.31.88 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE\n192.168.31.151 dev br-lan lladdr 11:22:33:44:55:66 STALE\n",
		ConntrackText:   "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.180.10 dst=198.51.100.1 sport=51234 dport=443\n",
		StaticHostIPs:   map[string]bool{"192.168.31.88": true},
	})
	byCIDR := map[string]tailscale.LocalNetwork{}
	for _, n := range nets {
		byCIDR[n.CIDR] = n
	}
	if _, hasDocker := byCIDR["172.17.0.0/16"]; hasDocker {
		t.Fatal("172.17.0.0/16 must be excluded")
	}
	if lan := byCIDR["192.168.31.0/24"]; lan.Kind != tailscale.LocalNetPrimaryLAN || !lan.Selected || !lan.Approved || lan.Scope != config.TailscaleScopeAllowlist || !slices.Equal(lan.SelectedDevices, []string{"192.168.31.88"}) {
		t.Fatalf("primary LAN: %+v", lan)
	}
	if vlanNet := byCIDR["192.168.27.0/24"]; vlanNet.Kind != tailscale.LocalNetVLAN || vlanNet.SSID != "sweetcs" || vlanNet.VLANID != 89 {
		t.Fatalf("VLAN network: %+v", vlanNet)
	}
	if dn := byCIDR["192.168.180.0/24"]; dn.Kind != tailscale.LocalNetDownstreamSubnet || dn.ViaGateway != "192.168.31.151" || dn.NATHint == "" {
		t.Fatalf("downstream: %+v", dn)
	}
	if custom := byCIDR["10.99.0.0/24"]; custom.Kind != tailscale.LocalNetCustom || !custom.Selected {
		t.Fatalf("custom: %+v", custom)
	}
	if fresh := tailscale.DiscoverLocalNetworks(t.Context(), tailscale.DiscoverOptions{
		PrimaryLANCIDR: "192.168.31.0/24",
		RouteOutput:    "192.168.31.0/24 dev br-lan scope link src 192.168.31.1",
		LeaseText:      " ", NeighText: " ", StaticHostIPs: map[string]bool{},
	}); len(fresh) != 1 || !fresh[0].Selected {
		t.Fatalf("fresh defaults: %+v", fresh)
	}

	var meshCmds []string
	exitTrue, exitFalse := true, false
	testkit.AssertNoErr(t, tailscale.SyncLiveTailscaleMesh(t.Context(), tailscale.SyncLiveMeshOptions{
		BinPath: "/usr/bin/tailscale", SubnetsCSV: "192.168.31.0/24", AcceptRoutes: true, IsOpenWrt: true, AdvertiseExitNode: &exitTrue,
		Runner: func(_ context.Context, _, name string, args ...string) ([]byte, error) { meshCmds = append(meshCmds, name+" "+strings.Join(args, " ")); return nil, nil },
	}))
	if len(meshCmds) != 1 || !strings.Contains(meshCmds[0], "--advertise-exit-node=true") {
		t.Fatalf("SyncLiveTailscaleMesh cmds=%v", meshCmds)
	}
	testkit.AssertNoErr(t, tailscale.SyncLiveTailscaleMesh(t.Context(), tailscale.SyncLiveMeshOptions{
		BinPath: "/usr/bin/tailscale", AdvertiseExitNode: &exitFalse, Runner: func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil },
	}))

	shieldRules, shieldAdds, shieldDels := "", 0, 0
	shieldRunner := func(_ context.Context, _, name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		if name == "ip" && strings.Contains(line, "rule show") {
			return []byte(shieldRules), nil
		}
		if name == "ip" && strings.Contains(line, "rule add") {
			shieldAdds++
			if strings.Contains(line, "pref 5265") {
				shieldRules += "5265:\tfrom 192.168.31.2 to 100.64.0.0/10 lookup main\n"
			} else {
				shieldRules += "5260:\tfrom all to 192.168.31.0/24 lookup main\n"
			}
		}
		if name == "ip" && strings.Contains(line, "rule del") {
			shieldDels++; shieldRules = ""
		}
		return nil, nil
	}
	optsShield := tailscale.LANShieldOptions{Runner: shieldRunner, IsOpenWrt: true, EnsureNetfilterOff: true, LocalLANIP: "192.168.31.2", LocalCIDRs: []string{"192.168.31.0/24"}}
	if err := tailscale.SyncLANCoexistenceShield(t.Context(), optsShield); err != nil || shieldAdds == 0 {
		t.Fatalf("shield add: %d %v", shieldAdds, err)
	}
	prevAdds := shieldAdds
	if err := tailscale.SyncLANCoexistenceShield(t.Context(), optsShield); err != nil || shieldAdds != prevAdds {
		t.Fatalf("idempotent shield: %d -> %d %v", prevAdds, shieldAdds, err)
	}
	if err := tailscale.RemoveLANCoexistenceShield(t.Context(), shieldRunner); err != nil || shieldDels == 0 {
		t.Fatalf("shield remove: %d %v", shieldDels, err)
	}
}

func TestStatusFastpath_Report_And_Install(t *testing.T) {
	t.Parallel()
	for _, tsIP := range []string{"100.64.0.1", "100.100.100.100", "[fd7a:115c:a1e0::1%utun0]"} {
		if !tailscale.IsTailscaleAddr(tsIP) {
			t.Fatalf("expected true for %q", tsIP)
		}
	}
	for _, nonTS := range []string{"", "not-ip", "127.0.0.1", "192.168.1.50", "198.51.100.1"} {
		if tailscale.IsTailscaleAddr(nonTS) {
			t.Fatalf("expected false for %q", nonTS)
		}
	}
	reqDirect := httptest.NewRequest(http.MethodGet, "/", nil); reqDirect.RemoteAddr = "100.64.10.5:51234"
	reqLoop := httptest.NewRequest(http.MethodGet, "/", nil); reqLoop.RemoteAddr = "127.0.0.1:40000"; reqLoop.Header.Set("X-Forwarded-For", "100.64.20.9, 127.0.0.1")
	reqSpoof := httptest.NewRequest(http.MethodGet, "/", nil); reqSpoof.RemoteAddr = "192.168.1.50:40000"; reqSpoof.Header.Set("X-Forwarded-For", "100.64.20.9")
	if !tailscale.IsTailscaleRequest(reqDirect) || !tailscale.IsTailscaleRequest(reqLoop) || tailscale.IsTailscaleRequest(reqSpoof) {
		t.Fatal("IsTailscaleRequest mismatch")
	}

	binDir := t.TempDir()
	fakeTS, verCnt, stCnt := filepath.Join(binDir, "tailscale"), filepath.Join(binDir, "ver.cnt"), filepath.Join(binDir, "st.cnt")
	writeTS := func(ver string) {
		s := "#!/bin/sh\n[ \"$1\" = \"version\" ] && { echo x >> \"" + verCnt + "\"; echo \"" + ver + "\"; exit 0; }\n[ \"$1\" = \"status\" ] && { echo x >> \"" + stCnt + "\"; cat <<'EOF'\n{\"BackendState\":\"Running\",\"Self\":{\"TailscaleIPs\":[\"100.108.214.2\"],\"PrimaryRoutes\":[\"192.168.31.0/24\"],\"AllowedIPs\":[\"192.168.31.0/24\",\"0.0.0.0/0\"],\"ExitNodeOption\":true}}\nEOF\nexit 0; }\nexit 1\n"
		_ = os.WriteFile(fakeTS, []byte(s), 0755)
	}
	writeTS("1.104.8")
	for range 3 {
		if st := tailscale.InspectHostStatus(t.Context(), tailscale.HostStatusOptions{BinPath: fakeTS, DaemonProcProbe: func() bool { return false }}); st["running"] != false || st["version"] != "1.104.8" {
			t.Fatalf("stopped status: %+v", st)
		}
	}
	if _, err := os.Stat(stCnt); !os.IsNotExist(err) {
		t.Fatal("status must not run when DaemonProcProbe=false")
	}
	if rawVC, _ := os.ReadFile(verCnt); len(strings.Fields(string(rawVC))) != 1 {
		t.Fatalf("version exec count = %q", rawVC)
	}
	writeTS("1.104.9-new")
	fut := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(fakeTS, fut, fut)
	if st2 := tailscale.InspectHostStatus(t.Context(), tailscale.HostStatusOptions{BinPath: fakeTS, DaemonProcProbe: func() bool { return false }}); st2["version"] != "1.104.9-new" {
		t.Fatalf("cache invalidation: %+v", st2["version"])
	}

	sockPath := newUnixJSONServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"RouteAll":true}`)) }, nil)
	if stLive := tailscale.InspectHostStatus(t.Context(), tailscale.HostStatusOptions{BinPath: fakeTS, LocalAPI: &tailscale.UnixLocalAPIClient{SocketPath: sockPath}, AuthKeyConfigured: true}); stLive["mode"] != "gateway" || stLive["liveSubnets"] != "192.168.31.0/24" || stLive["acceptRoutes"] != true {
		t.Fatalf("live InspectHostStatus: %+v", stLive)
	}
	if !tailscale.QueryAcceptRoutes(t.Context(), &tailscale.UnixLocalAPIClient{SocketPath: sockPath}, fakeTS) {
		t.Fatal("expected QueryAcceptRoutes=true")
	}

	validFuture := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC).Format(time.RFC3339)
	norm, err := tailscale.NormalizeAndValidateP2PAssistConfig(config.TailscaleP2PAssistConfig{
		JITWindowSec: 99, CooldownSec: 5,
		Peers: []config.TailscaleP2PPeerConfig{{}, {ID: "p1", Name: "a", TailscaleIP: "100.64.200.2", AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: validFuture}, {ID: "p1", Name: "dup"}},
	})
	if err != nil || !norm.Enabled || norm.JITWindowSec != 10 || norm.CooldownSec != 30 || len(norm.Peers) != 1 {
		t.Fatalf("norm: %+v %v", norm, err)
	}
	for i, bad := range []config.TailscaleP2PAssistConfig{
		{Peers: []config.TailscaleP2PPeerConfig{{Name: "b", TailscaleIP: "bad"}}},
		{Peers: []config.TailscaleP2PPeerConfig{{Name: "b", AccessMode: "root_shell"}}},
		{Peers: []config.TailscaleP2PPeerConfig{{Name: "b", AccessMode: config.TailscaleAccessBidirectionalTimed}}},
		{Peers: []config.TailscaleP2PPeerConfig{{Name: "b", AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: "tomorrow"}}},
		{Peers: []config.TailscaleP2PPeerConfig{{Name: "b", AllowedLANTargets: []string{"192.168.1.1; accept"}}}},
		{LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "bad-cidr"}}},
		{LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: "bad_scope"}}},
		{LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"bad-ip"}}}},
		{LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"10.0.0.5"}}}},
	} {
		if _, err := tailscale.NormalizeAndValidateP2PAssistConfig(bad); err == nil {
			t.Fatalf("bad case %d expected error", i)
		}
	}

	ctrlRep := &tailscale.P2PAssistController{
		LocalAPI:    &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf"}, Peers: []tailscale.PeerStatus{{ID: "pLive", ShortName: "live", TailscaleIPs: []string{"100.64.200.2"}, Online: true, Active: true, Addrs: []string{"198.51.100.55:41641"}}}}},
		FW4:         &tailscale.FW4Manager{BaseDir: t.TempDir(), Runner: func(context.Context, string, string, ...string) ([]byte, error) { return []byte(`{"nftables":[]}`), nil }},
		HostSelfIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.1")} },
	}
	repBytes, _ := json.Marshal(tailscale.BuildP2PReport(t.Context(), tailscale.P2PReportOptions{
		Config:        &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true, Peers: []config.TailscaleP2PPeerConfig{{ID: "pLive", JITEnabled: true}, {ID: "pOff", TailscaleIP: "100.64.200.9"}}}}},
		Controller:    ctrlRep, DaemonRuntime: &tailscale.P2PRuntimeSnapshot{PeerStates: map[string]tailscale.P2PPeerRuntimeState{"pLive": {PinholeOpen: true, LastResult: "direct"}}},
		DaemonRunning: true, Supported: true, DefaultLANCIDR: "192.168.1.0/24",
	}))
	var parsedRep struct {
		TailscaleRunning bool                    `json:"tailscaleRunning"`
		Peers            []tailscale.P2PPeerView `json:"peers"`
	}
	_ = json.Unmarshal(repBytes, &parsedRep)
	if !parsedRep.TailscaleRunning || len(parsedRep.Peers) != 2 || !parsedRep.Peers[0].PinholeActive || parsedRep.Peers[0].CandidatePublicCount != 1 {
		t.Fatalf("BuildP2PReport: %+v", parsedRep)
	}
	if offRep := tailscale.BuildP2PReport(t.Context(), tailscale.P2PReportOptions{Controller: &tailscale.P2PAssistController{LocalAPI: &fakeLocalAPI{statusFn: func(int) (*tailscale.StatusSnapshot, error) { return nil, os.ErrNotExist }}}}); offRep["tailscaleRunning"] != false {
		t.Fatal("expected tailscaleRunning=false on error")
	}

	srcComb, dstComb := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(srcComb, "tailscaled"), []byte("comb-elf"), 0755)
	_ = os.Symlink("tailscaled", filepath.Join(srcComb, "tailscale"))
	testkit.AssertNoErr(t, tailscale.InstallTailscaleBinaries(filepath.Join(srcComb, "tailscale"), filepath.Join(srcComb, "tailscaled"), dstComb))
	if link, err := os.Readlink(filepath.Join(dstComb, "tailscale")); err != nil || link != "tailscaled" {
		t.Fatalf("combined symlink: %q %v", link, err)
	}
	srcDual, dstDual := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(srcDual, "tailscaled"), []byte("d"), 0755)
	_ = os.WriteFile(filepath.Join(srcDual, "tailscale"), []byte("c"), 0755)
	testkit.AssertNoErr(t, tailscale.InstallTailscaleBinaries(filepath.Join(srcDual, "tailscale"), filepath.Join(srcDual, "tailscaled"), dstDual))
	if info, err := os.Lstat(filepath.Join(dstDual, "tailscale")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("dual cli: %v %v", info, err)
	}
}

func TestTunRepair_And_UpgradePreflightAndStage(t *testing.T) {
	if d := tailscale.InspectTunDiagnostics(t.Context(), true, tailscale.TunProbeDeps{
		StatPath: func(p string) bool { return p == "/dev/net/tun" }, HasInterface: func(n string) bool { return n == "tailscale0" },
		ReadFile: func(string) ([]byte, error) { return []byte("procd_append_param command --port=41641\n"), nil },
	}); !d.TunAvailable || d.UserspaceMode || !d.TunInterfaceUp {
		t.Fatalf("healthy tun diag: %+v", d)
	}
	if d := tailscale.InspectTunDiagnostics(t.Context(), true, tailscale.TunProbeDeps{
		StatPath: func(string) bool { return false }, HasInterface: func(string) bool { return false },
		ReadFile: func(string) ([]byte, error) { return []byte("--tun=userspace-networking\n"), nil },
		Runner:   func(context.Context, string, string, ...string) ([]byte, error) { return nil, errors.New("no") },
	}); d.TunAvailable || !strings.Contains(d.Reason, "kmod-tun") {
		t.Fatalf("kmod-tun hint: %+v", d)
	}

	for _, pm := range [][2]string{{"opkg", "install"}, {"apk", "add"}} {
		t.Run("repair_"+pm[0], func(t *testing.T) {
			initPath := filepath.Join(t.TempDir(), "tailscale")
			_ = os.WriteFile(initPath, []byte("--tun=userspace-networking\n"), 0755)
			installed, restarted, fwOK := false, false, false
			d, err := tailscale.RepairTunMode(t.Context(), tailscale.TunProbeDeps{
				InitScriptPath: initPath, IsOpenWrt: func() bool { return true }, TotalRAMBytes: func() uint64 { return 512 << 20 },
				StatPath:     func(p string) bool { return installed && p == "/dev/net/tun" },
				HasInterface: func(n string) bool { return restarted && n == "tailscale0" },
				LookPath:     func(b string) (string, error) { if b == pm[0] { return "/bin/" + b, nil }; return "", exec.ErrNotFound },
				Runner: func(_ context.Context, _, name string, args ...string) ([]byte, error) {
					if name == "modprobe" && !installed {
						return nil, errors.New("exit 1")
					}
					if name == pm[0] && len(args) >= 2 && args[0] == pm[1] && args[1] == "kmod-tun" {
						installed = true
					}
					if name == initPath && len(args) == 1 && args[0] == "restart" {
						restarted = true
					}
					return []byte("ok"), nil
				},
				ConfigureFW: func() { fwOK = true }, ApplyLanShieldFn: func(context.Context) error { return nil }, WaitPollAttempts: 2,
			})
			if err != nil || !d.TunInterfaceUp || d.UserspaceMode || !fwOK {
				t.Fatalf("repair(%s): %v %+v", pm[0], err, d)
			}
			if after, _ := os.ReadFile(initPath); strings.Contains(string(after), "--tun=userspace-networking") {
				t.Fatal("init script still has userspace flag")
			}
		})
	}
	abortInit := filepath.Join(t.TempDir(), "tailscale")
	_ = os.WriteFile(abortInit, []byte("#!/bin/sh\n--tun=userspace-networking\n"), 0755)
	if _, err := tailscale.RepairTunMode(t.Context(), tailscale.TunProbeDeps{
		InitScriptPath: abortInit, IsOpenWrt: func() bool { return true }, StatPath: func(string) bool { return false }, HasInterface: func(string) bool { return false },
		LookPath: func(b string) (string, error) { if b == "opkg" { return "/bin/opkg", nil }; return "", exec.ErrNotFound },
		Runner: func(_ context.Context, _, name string, args ...string) ([]byte, error) {
			if name == abortInit {
				t.Fatal("must not restart")
			}
			if name == "opkg" && len(args) >= 2 && args[0] == "info" {
				return []byte("Package: kernel\nVersion: 5.4.284-1-vermagic\n"), nil
			}
			return nil, errors.New("exit 1")
		},
	}); err == nil || !strings.Contains(err.Error(), "5.4.284-1-vermagic") {
		t.Fatalf("vermagic abort: %v", err)
	}

	amdSum, legSum := strings.Repeat("c", 64), strings.Repeat("d", 64)
	primaryTagPath := "/repos/" + constant.GitHubRepo + "/releases/tags/tailscale-latest"
	var primaryStatus atomic.Int32
	primaryStatus.Store(http.StatusOK)
	var legacyCalled atomic.Bool
	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case primaryTagPath:
			if s := int(primaryStatus.Load()); s != http.StatusOK {
				http.Error(w, "err", s); return
			}
			_ = json.NewEncoder(w).Encode(releasepkg.Info{TagName: "tailscale-latest", Assets: []releasepkg.Asset{
				{Name: "tailscale_1.104.7_arm64.tgz", Size: 6 << 20, Digest: "sha256:" + strings.Repeat("a", 64)},
				{Name: "tailscale_1.104.7_amd64.tgz", Size: 6500 * 1024}, {ID: 101, Name: "checksums.txt"},
			}})
		case "/repos/" + constant.GitHubRepo + "/releases/assets/101":
			_, _ = fmt.Fprintf(w, "%s  tailscale_1.104.7_amd64.tgz\n", amdSum)
		case "/repos/sixban6/auto_fetch_tailscale/releases/latest":
			legacyCalled.Store(true)
			_ = json.NewEncoder(w).Encode(releasepkg.Info{TagName: "latest", Assets: []releasepkg.Asset{{Name: "tailscale_1.104.7_amd64.tgz", Size: 40 << 20}, {ID: 202, Name: "checksums.txt"}}})
		case "/repos/sixban6/auto_fetch_tailscale/releases/assets/202":
			_, _ = fmt.Fprintf(w, "%s  tailscale_1.104.7_amd64.tgz\n", legSum)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	upDir := t.TempDir()
	sbin, upInit := filepath.Join(upDir, "sbin"), filepath.Join(upDir, "init")
	_ = os.MkdirAll(sbin, 0755)
	_ = os.WriteFile(filepath.Join(sbin, "tailscaled"), []byte(fmt.Sprintf(fakeCombinedBinaryScript, "1.94.2", "1.94.2")), 0755)
	_ = os.Symlink("tailscaled", filepath.Join(sbin, "tailscale"))
	_ = os.WriteFile(upInit, []byte("#!/bin/sh\nexit 0\n"), 0755)
	paths := tailscale.UpgradePaths{InstallDir: sbin, InitScript: upInit, StateFile: filepath.Join(upDir, "state"), LogFile: filepath.Join(upDir, "log"), LockFile: filepath.Join(upDir, "lock"), SocketPath: filepath.Join(upDir, "m.sock")}
	relCli := &releasepkg.Client{APIBase: relSrv.URL, DLBase: relSrv.URL, HTTP: relSrv.Client(), DirectFirst: true}

	ts := tailscale.New("", &config.TailscaleConfig{})
	mkOpts := func(p tailscale.UpgradePaths, arch, initSys string, flashMB, ramMB uint64) tailscale.UpgradeOptions {
		return tailscale.UpgradeOptions{
			Paths: p, ArchOverride: arch, InitSystemOverride: initSys, LinuxCheck: func() bool { return true }, ReleaseClient: relCli,
			StatfsFn: func(string) (uint64, error) { return flashMB << 20, nil }, MemInfoFn: func() (uint64, uint64) { return ramMB << 20, 0 },
		}
	}
	if preNon, err := ts.PreflightUpgrade(t.Context(), tailscale.UpgradeOptions{LinuxCheck: func() bool { return false }, ReleaseClient: relCli}); err != nil || preNon.Supported {
		t.Fatalf("non-linux preflight: %+v %v", preNon, err)
	}
	if preLow, err := ts.PreflightUpgrade(t.Context(), mkOpts(paths, "arm64", "", 8, 64)); err != nil || preLow.CanProceed || len(preLow.BlockedReasons) == 0 {
		t.Fatalf("low flash: %+v %v", preLow, err)
	}
	upVerDir := filepath.Join(upDir, "sbin-cur")
	_ = os.MkdirAll(upVerDir, 0755)
	_ = os.WriteFile(filepath.Join(upVerDir, "tailscaled"), []byte(fmt.Sprintf(fakeCombinedBinaryScript, "1.104.7", "1.104.7")), 0755)
	_ = os.Symlink("tailscaled", filepath.Join(upVerDir, "tailscale"))
	upPaths := paths; upPaths.InstallDir = upVerDir
	if preCur, err := ts.PreflightUpgrade(t.Context(), mkOpts(upPaths, "arm64", "", 100, 128)); err != nil || !preCur.UpToDate || preCur.CanProceed || !preCur.CanForceProceed {
		t.Fatalf("UpToDate preflight: %+v %v", preCur, err)
	}
	if preOK, err := ts.PreflightUpgrade(t.Context(), mkOpts(paths, "amd64", "systemd", 1024, 256)); err != nil || !preOK.CanProceed || !preOK.CombinedMinimal || preOK.SelectedAsset().Digest != "sha256:"+amdSum {
		t.Fatalf("primary checksum backfill: %+v %v", preOK, err)
	}
	primaryStatus.Store(http.StatusNotFound)
	if preLeg, err := ts.PreflightUpgrade(t.Context(), mkOpts(paths, "amd64", "systemd", 1024, 256)); err != nil || !legacyCalled.Load() || preLeg.CombinedMinimal || preLeg.SelectedAsset().Digest != "sha256:"+legSum {
		t.Fatalf("404 legacy fallback: %+v %v", preLeg, err)
	}
	legacyCalled.Store(false)
	primaryStatus.Store(http.StatusInternalServerError)
	if pre500, _ := ts.PreflightUpgrade(t.Context(), mkOpts(paths, "amd64", "", 1024, 256)); legacyCalled.Load() || len(pre500.BlockedReasons) == 0 {
		t.Fatalf("500 must NOT fallback: %+v", pre500)
	}
	primaryStatus.Store(http.StatusOK)

	_ = tailscale.WriteUpgradeState(paths, &tailscale.UpgradeState{Phase: tailscale.UpgradePhaseRolledBack, RolledBack: true})
	testkit.AssertPerm0600(t, paths.StateFile)
	_ = os.WriteFile(paths.LogFile, []byte(strings.Repeat("line\n", 2000)+"TAIL_OK\n"), 0600)
	if gotSt, err := tailscale.ReadUpgradeState(paths); err != nil || len(gotSt.LogTail) > 8192 || !strings.Contains(gotSt.LogTail, "TAIL_OK") {
		t.Fatalf("ReadUpgradeState: %+v %v", gotSt, err)
	}
	dryOpts := mkOpts(paths, "arm64", "", 100, 64); dryOpts.DryRun = true
	testkit.AssertNoErr(t, ts.SafeUpdate(t.Context(), dryOpts))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if p, err := ts.PreflightUpgrade(t.Context(), mkOpts(paths, "amd64", "systemd", 1024, 256)); err != nil || !p.CanProceed {
				t.Errorf("concurrent preflight: %v %+v", err, p)
			}
		})
	}
	wg.Wait()

	combArc, combSum := buildTestTarGz(t, []testTarEntry{{Name: "ts/tailscaled", Body: []byte("comb-payload")}, {Name: "ts/tailscale", Typeflag: tar.TypeSymlink, Linkname: "tailscaled", Mode: 0777}})
	badArc, _ := buildTestTarGz(t, []testTarEntry{{Name: "ts/tailscaled", Body: []byte("evil!")}, {Name: "ts/tailscale", Typeflag: tar.TypeSymlink, Linkname: "tailscaled"}})
	dualArc, dualSum := buildTestTarGz(t, []testTarEntry{{Name: "ts/tailscaled", Body: []byte("daemon-elf")}, {Name: "ts/tailscale", Body: []byte("cli-elf")}})
	mux := http.NewServeMux()
	mux.HandleFunc("/mirror/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(badArc) })
	mux.HandleFunc("/direct/comb.tgz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(combArc) })
	mux.HandleFunc("/direct/dual.tgz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(dualArc) })
	stageSrv := httptest.NewServer(mux)
	defer stageSrv.Close()

	isoTmp := t.TempDir()
	t.Setenv("TMPDIR", isoTmp)
	if comb, shaOK, viaMir, err := tailscale.StreamStageTailscaleArchive(t.Context(), &releasepkg.Client{HTTP: stageSrv.Client(), Mirror: stageSrv.URL + "/mirror"}, releasepkg.Asset{Name: "tailscale_1.104.7_arm64.tgz", BrowserDownloadURL: stageSrv.URL + "/direct/comb.tgz", Size: int64(len(combArc)), Digest: "sha256:" + combSum}, t.TempDir()); err != nil || !comb || !shaOK || viaMir {
		t.Fatalf("tampered mirror fallback: %v %v %v %v", comb, shaOK, viaMir, err)
	}
	if dualComb, dualSha, _, err := tailscale.StreamStageTailscaleArchive(t.Context(), &releasepkg.Client{HTTP: stageSrv.Client(), DirectFirst: true}, releasepkg.Asset{Name: "tailscale_1.104.7_amd64.tgz", BrowserDownloadURL: stageSrv.URL + "/direct/dual.tgz", Size: int64(len(dualArc)), Digest: "sha256:" + dualSum}, t.TempDir()); err != nil || dualComb || !dualSha {
		t.Fatalf("dual binary stage: %v %v %v", dualComb, dualSha, err)
	}
	if ents, _ := os.ReadDir(isoTmp); len(ents) != 0 {
		t.Fatalf("expected 0 tmp files, got %d", len(ents))
	}
	if _, _, _, err := tailscale.StreamStageTailscaleArchive(t.Context(), &releasepkg.Client{HTTP: stageSrv.Client(), DirectFirst: true}, releasepkg.Asset{Name: "tailscale_1.104.7_arm64.tgz", BrowserDownloadURL: stageSrv.URL + "/direct/comb.tgz", Size: int64(len(combArc) + 99), Digest: "sha256:" + combSum}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("expected size mismatch, got %v", err)
	}
	if !tailscale.SelectTailscaleAssetForArch("tailscale_1.104.7_arm64.tgz", "arm64") || tailscale.SelectTailscaleAssetForArch("tailscale_1.104.7_arm64.tgz", "arm") {
		t.Fatal("SelectTailscaleAssetForArch mismatch")
	}
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, tailscale.StagedTailscaledName), []byte("bad"), 0755)
	if _, err := tailscale.VerifyStagedBinaries(t.Context(), badDir, true); err == nil {
		t.Fatal("expected VerifyStagedBinaries error")
	}
	_ = os.WriteFile(filepath.Join(badDir, tailscale.StagedTailscaledName), []byte(fmt.Sprintf(fakeCombinedBinaryScript, "1.104.7", "1.104.7")), 0755)
	if ver, err := tailscale.VerifyStagedBinaries(t.Context(), badDir, true); err != nil || ver != "1.104.7" {
		t.Fatalf("VerifyStagedBinaries: %q %v", ver, err)
	}
}

func buildTestTarXz(t *testing.T, entries []testTarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	xw, err := xz.NewWriter(&buf)
	testkit.AssertNoErr(t, err)
	tw := tar.NewWriter(xw)
	for _, e := range entries {
		mode, tf := e.Mode, e.Typeflag
		if mode == 0 {
			mode = 0o755
		}
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.Name, Typeflag: tf, Mode: mode, Linkname: e.Linkname}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(e.Body))
		}
		testkit.AssertNoErr(t, tw.WriteHeader(hdr))
		if len(e.Body) > 0 && tf == tar.TypeReg {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatal(err)
			}
		}
	}
	testkit.AssertNoErr(t, tw.Close())
	testkit.AssertNoErr(t, xw.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestTailscale_TarXzPreferencePreflightAndStreamStage(t *testing.T) {
	for _, tc := range []struct {
		name, arch string
		want       bool
	}{
		{"tailscale_1.104.7_amd64.tar.xz", "amd64", true},
		{"tailscale_1.104.7_arm64.txz", "arm64", true},
		{"tailscale_1.104.7_arm64.tar.xz", "amd64", false},
		{"tailscale_1.104.7_amd64.tgz", "amd64", true},
		{"tailscale_1.104.7_amd64.zip", "amd64", false},
	} {
		if got := tailscale.SelectTailscaleAssetForArch(tc.name, tc.arch); got != tc.want {
			t.Fatalf("SelectTailscaleAssetForArch(%q, %q) = %v, want %v", tc.name, tc.arch, got, tc.want)
		}
	}

	xzComb, xzSum := buildTestTarXz(t, []testTarEntry{
		{Name: "tailscale_1.104.7_amd64/tailscaled", Body: []byte("ts-xz-combined-elf")},
		{Name: "tailscale_1.104.7_amd64/tailscale", Typeflag: tar.TypeSymlink, Linkname: "tailscaled", Mode: 0o777},
	})
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + constant.GitHubRepo + "/releases/tags/tailscale-latest":
			_ = json.NewEncoder(w).Encode(releasepkg.Info{
				TagName: "tailscale-latest",
				Assets: []releasepkg.Asset{
					{Name: "tailscale_1.104.7_amd64.tgz", Size: 7 << 20, Digest: "sha256:" + strings.Repeat("b", 64), BrowserDownloadURL: srvURL + "/old.tgz"},
					{Name: "tailscale_1.104.7_amd64.tar.xz", Size: 3400 * 1024, Digest: "sha256:" + xzSum, BrowserDownloadURL: srvURL + "/new.tar.xz"},
				},
			})
		case "/new.tar.xz":
			_, _ = w.Write(xzComb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	dir := t.TempDir()
	sbin, initF := filepath.Join(dir, "sbin"), filepath.Join(dir, "init")
	_ = os.MkdirAll(sbin, 0o755)
	_ = os.WriteFile(filepath.Join(sbin, "tailscaled"), []byte(fmt.Sprintf(fakeCombinedBinaryScript, "1.100.0", "1.100.0")), 0o755)
	_ = os.Symlink("tailscaled", filepath.Join(sbin, "tailscale"))
	_ = os.WriteFile(initF, []byte("#!/bin/sh\nexit 0\n"), 0o755)

	relCli := &releasepkg.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: true}
	ts := tailscale.New("", &config.TailscaleConfig{})
	paths := tailscale.UpgradePaths{InstallDir: sbin, InitScript: initF, StateFile: filepath.Join(dir, "state"), LogFile: filepath.Join(dir, "log"), LockFile: filepath.Join(dir, "lock"), SocketPath: filepath.Join(dir, "s.sock")}

	// 3400 KiB .tar.xz -> est = max(3400KiB*9/2, 16MiB) = 16MiB, required = 20MiB.
	preLow, err := ts.PreflightUpgrade(t.Context(), tailscale.UpgradeOptions{
		Paths: paths, ArchOverride: "amd64", InitSystemOverride: "procd",
		LinuxCheck: func() bool { return true }, ReleaseClient: relCli,
		StatfsFn:  func(string) (uint64, error) { return 12 << 20, nil },
		MemInfoFn: func() (uint64, uint64) { return 64 << 20, 0 },
	})
	testkit.AssertNoErr(t, err)
	if preLow.AssetName != "tailscale_1.104.7_amd64.tar.xz" || preLow.CanProceed || len(preLow.BlockedReasons) == 0 {
		t.Fatalf("expected .tar.xz selected and 12MiB flash blocked, got %+v", preLow)
	}

	preBig, err := ts.PreflightUpgrade(t.Context(), tailscale.UpgradeOptions{
		Paths: paths, ArchOverride: "amd64", InitSystemOverride: "procd",
		LinuxCheck: func() bool { return true }, ReleaseClient: relCli,
		StatfsFn:  func(string) (uint64, error) { return 32 << 20, nil },
		MemInfoFn: func() (uint64, uint64) { return 64 << 20, 0 },
	})
	testkit.AssertNoErr(t, err)
	if preBig.AssetName != "tailscale_1.104.7_amd64.tar.xz" || !preBig.CanProceed || preBig.RequiredFreeBytes < (20<<20) {
		t.Fatalf("expected .tar.xz preflight pass with >=20MiB required, got %+v", preBig)
	}

	stageDir := t.TempDir()
	comb, shaOK, viaMir, err := tailscale.StreamStageTailscaleArchive(t.Context(), relCli, releasepkg.Asset{
		Name: "tailscale_1.104.7_amd64.tar.xz", BrowserDownloadURL: srv.URL + "/new.tar.xz",
		Size: int64(len(xzComb)), Digest: "sha256:" + xzSum,
	}, stageDir)
	if err != nil || !comb || !shaOK || viaMir {
		t.Fatalf("StreamStageTailscaleArchive(.tar.xz): comb=%v shaOK=%v viaMir=%v err=%v", comb, shaOK, viaMir, err)
	}
	if got, err := os.ReadFile(filepath.Join(stageDir, tailscale.StagedTailscaledName)); err != nil || string(got) != "ts-xz-combined-elf" {
		t.Fatalf("staged .tar.xz payload mismatch: got=%q err=%v", string(got), err)
	}
}

func TestTailscale_PreflightUpgradeSemverNoDowngrade(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/"+constant.GitHubRepo+"/releases/tags/tailscale-latest" {
			_ = json.NewEncoder(w).Encode(releasepkg.Info{
				TagName: "tailscale-latest",
				Assets: []releasepkg.Asset{{
					Name:   "tailscale_1.104.7_arm64.tgz",
					Size:   6 << 20,
					Digest: "sha256:" + strings.Repeat("a", 64),
				}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	relCli := &releasepkg.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: true}
	ts := tailscale.New("", &config.TailscaleConfig{})

	for _, tc := range []struct {
		name, clientVer, daemonVer string
		wantUpToDate               bool
	}{
		{"ahead_stable_no_downgrade", "1.104.8", "1.104.8", true},
		{"prerelease_same_core_upgrades", "1.104.7-t8b5c6e7f8", "1.104.7-t8b5c6e7f8", false},
		{"prerelease_higher_core_no_downgrade", "1.104.8-t8b5c6e7f8", "1.104.8-t8b5c6e7f8", true},
		{"mismatched_client_daemon_updates", "1.104.8", "1.104.7", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			sbin, initF := filepath.Join(dir, "sbin"), filepath.Join(dir, "init")
			testkit.AssertNoErr(t, os.MkdirAll(sbin, 0755))
			testkit.AssertNoErr(t, os.WriteFile(filepath.Join(sbin, "tailscaled"), []byte(fmt.Sprintf(fakeCombinedBinaryScript, tc.daemonVer, tc.clientVer)), 0755))
			testkit.AssertNoErr(t, os.Symlink("tailscaled", filepath.Join(sbin, "tailscale")))
			testkit.AssertNoErr(t, os.WriteFile(initF, []byte("#!/bin/sh\nexit 0\n"), 0755))

			paths := tailscale.UpgradePaths{
				InstallDir: sbin, InitScript: initF,
				StateFile: filepath.Join(dir, "state"), LogFile: filepath.Join(dir, "log"),
				LockFile: filepath.Join(dir, "lock"), SocketPath: filepath.Join(dir, "s.sock"),
			}
			pre, err := ts.PreflightUpgrade(t.Context(), tailscale.UpgradeOptions{
				Paths: paths, ArchOverride: "arm64", InitSystemOverride: "procd",
				LinuxCheck: func() bool { return true }, ReleaseClient: relCli,
				StatfsFn:  func(string) (uint64, error) { return 100 << 20, nil },
				MemInfoFn: func() (uint64, uint64) { return 128 << 20, 0 },
			})
			testkit.AssertNoErr(t, err)
			if pre.UpToDate != tc.wantUpToDate || pre.CanProceed != !tc.wantUpToDate {
				t.Fatalf("%s: UpToDate=%v CanProceed=%v (cur=%q lat=%q), want UpToDate=%v", tc.name, pre.UpToDate, pre.CanProceed, pre.CurrentVersion, pre.LatestVersion, tc.wantUpToDate)
			}
		})
	}
}
