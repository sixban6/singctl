//go:build !lite

// 文件职责：合并验证标准完整版服务端命令、凭证、Sub-Store 同步、控制台面板、UI 权限/备份与 Fleet 引导/自愈/巡检集成行为。
package test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/serverweb"
	"singctl/internal/singbox/sboption"
	"singctl/internal/subhub"
	"singctl/internal/testkit"
)

func TestServer_PanelCommandsCredentialsAndUI(t *testing.T) {
	cfgP := &config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", SubstoreDomain: "sub.example.com", CFDNSKey: "dummy_token", WebAdmin: config.WebAdminConfig{Enabled: true, Port: 8092, Path: "/sr/abcdef1234567890abcdef12", Username: "admin", Password: "TestPassword123"}}}
	sbsP := &deploy.SingBoxServer{ShareLinkHy2: "hysteria2://test-hy2-link", ShareLinkVless: "vless://test-vless-link"}
	out := captureStdout(t, func() {
		cmd.ShowUnifiedServerPanel(cfgP, sbsP, nil, "📌 SingCtl 服务端核心配置与连接信息")
	})
	hasAll(t, out, "📌 SingCtl 服务端核心配置与连接信息", "专属管理控制台 (核心 Web 后台入口)", "https://sub.example.com/sr/abcdef1234567890abcdef12/", "admin", "TestPassword123", "hysteria2://test-hy2-link", "vless://test-vless-link", "https://sub.example.com/api/substore/download/singctl", "singctl doctor", "singctl sr info", "╭─", "╰─")
	noSub(t, out, "══════════")
	for line := range strings.SplitSeq(out, "\n") {
		chk(t, !strings.Contains(line, "hysteria2://test-hy2-link") || (!strings.Contains(line, "│") && strings.TrimSpace(line) == "hysteria2://test-hy2-link"), "share link adorned: %q", line)
	}
	railOut := captureStdout(t, func() {
		cmd.ShowUnifiedServerPanelInRail(cfgP, sbsP, nil, "📌 SingCtl 服务端核心配置与连接信息", true)
	})
	hasAll(t, railOut, "◆ 📌 SingCtl", "╰─")
	noSub(t, railOut, "╭─ 📌 SingCtl")
	uiCmd := cmd.NewServerWebCmd("/tmp/nonexistent.yaml")
	for _, want := range []string{"start", "stop", "restart", "r", "status", "unban"} {
		c, _, err := uiCmd.Find([]string{want})
		chk(t, err == nil && c != nil && c != uiCmd, "missing cmd/alias %q", want)
	}
	bakDir := t.TempDir()
	bakCfg := filepath.Join(bakDir, "singctl.yaml")
	for i := range 5 {
		_ = serverweb.WriteConfigBackup(bakCfg, []byte(fmt.Sprintf("v=%d", i)))
		time.Sleep(5 * time.Millisecond)
	}
	entries, _ := os.ReadDir(bakDir)
	srv, _ := testkit.NewTestServerWeb(t, func(o *serverweb.Options) { o.Username, o.Password = "opsadmin", "Password123" })
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/camouflage/defaults", nil, "opsadmin", "Password123"), 200, `"presets":`)
	cfgPath := testkit.NewTempConfigYAML(t, "server:\n  sb_domain: test.example.com\n  cf_dns_key: tok\n")
	srCmd := cmd.NewServerCmd(cfgPath)
	for _, w := range [][2]string{{"reinstall", "ri"}, {"cf-token", "cf"}, {"sync", "ss"}, {"reset", ""}, {"info", ""}} {
		c, _, err := srCmd.Find([]string{w[0]})
		chk(t, len(entries) <= 3 && err == nil && c != nil && c != srCmd && (w[1] == "" || slices.Contains(c.Aliases, w[1])), "missing cmd %v ents=%d", w, len(entries))
	}
	sf := cmd.NewSyncServerCmd(cfgPath).Flags().Lookup("restart")
	chk(t, cmd.NewReinstallServerCmd(cfgPath).Flags().Lookup("force").Shorthand == "f" && sf != nil && sf.Shorthand == "r" && sf.DefValue == "true", "flags mismatch")
	for _, bad := range [][]string{{"reinstall", "invalid_component"}, {"reset", "unknown_target"}} {
		c := cmd.NewServerCmd(cfgPath)
		c.SetArgs(bad)
		err := c.Execute()
		chk(t, err != nil && strings.Contains(err.Error(), "unknown target"), "%v err=%v", bad, err)
	}
	syncC, rc := cmd.NewSyncServerCmd(cfgPath), cmd.NewServerCmd(testkit.NewTempConfigYAML(t, "server:\n  sb_domain: \"\"\n"))
	syncC.SetArgs([]string{"extra"})
	rc.SetArgs([]string{"reinstall", "all"})
	unhold, _ := os.ReadFile("../internal/deploy/scripts/uninstall_caddy.sh")
	inst, _ := os.ReadFile("../internal/deploy/scripts/install_caddy.sh")
	err := rc.Execute()
	chk(t, syncC.Execute() != nil && err != nil && strings.Contains(err.Error(), "server.cf_dns_key are required") && strings.Contains(string(unhold), "apt-mark unhold caddy") &&
		strings.Contains(string(inst), "/etc/systemd/system/caddy.service") && !strings.Contains(string(inst), "caddy-stable.list") && !strings.Contains(string(inst), "apt-get install -y caddy"), "cmd/caddy scripts")
	defCfg, _ := config.Load(testkit.NewTempConfigYAML(t, "server:\n  sb_domain: t.example.com\n"))
	defSbs, _ := deploy.NewSingBoxServer(defCfg)
	prev, err := defSbs.PreviewServerConfig()
	chk(t, err == nil && strings.Contains(prev, "swdist.apple.com"), "default SNI")
	sbs, err := deploy.NewSingBoxServer(&config.Config{Server: config.ServerConfig{SBDomain: "test.example.com", Sni: "swdist.apple.com"}})
	ok(t, err)
	u1, pk1, sid1, h1, v1 := sbs.HyUUID(), sbs.PublicKey(), sbs.ShortID(), sbs.ShareLinkHy2, sbs.ShareLinkVless
	ok(t, sbs.RegenerateCredentials())
	preview, err := sbs.PreviewServerConfig()
	pDoc, errP := sboption.ParseDocument([]byte(preview))
	chk(t, err == nil && errP == nil && sbs.HyUUID() != u1 && sbs.PublicKey() != pk1 && sbs.ShortID() != sid1 && sbs.ShareLinkHy2 != h1 && sbs.ShareLinkVless != v1 &&
		strings.Contains(preview, sbs.HyUUID()) && strings.Contains(preview, sbs.ShortID()) && len(pDoc.Inbounds) >= 2, "Regenerate/Preview")
	for _, in := range pDoc.Inbounds {
		chk(t, in.Listen == "127.0.0.1", "listen=%q", in.Listen)
	}
	dir := t.TempDir()
	sbCfg, subFile := filepath.Join(dir, "config.json"), filepath.Join(dir, "sub-store.json")
	const testUUID, testPrivKey, testShortID = "11111111-2222-3333-4444-555555555555", "uLpIe_G30f3L8v5F0T3C8W7N2M1K4H6B9Z0X5V2P1E8", "abcd1234ef567890"
	testkit.WriteFile0600(t, sbCfg, []byte(`{"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":8443,"users":[{"uuid":"`+testUUID+`"}],"tls":{"server_name":"swdist.apple.com","reality":{"enabled":true,"private_key":"`+testPrivKey+`","short_id":["`+testShortID+`"]}}},{"type":"hysteria2","listen":"127.0.0.1","listen_port":52021,"users":[{"password":"`+testUUID+`"}]}]}`))
	sbsLoad, _ := deploy.NewSingBoxServer(&config.Config{Server: config.ServerConfig{SBDomain: "ssr.example.com", Sni: "swdist.apple.com"}})
	sbsLoad.ConfigFile = sbCfg
	chk(t, sbsLoad.LoadExistingCredentials() == nil && strings.Contains(sbsLoad.ShareLinkHy2, testUUID), "LoadExistingCredentials")
	const vpsAHy2, vpsAVless = "hysteria2://vps-a-uuid@vps-a.example.com/?sni=vps-a.example.com&alpn=h3#sec_vps-a_hy2", "vless://vps-a-uuid@vps-a.example.com:443?type=tcp&security=reality&sni=swdist.apple.com#sec_vps-a_vr"
	testkit.WriteFile0600(t, subFile, []byte(`{"subs":[{"name":"auto_generated_hy2","content":"`+vpsAHy2+`"},{"name":"auto_generated_vless","content":"`+vpsAVless+`"}],"collections":[{"name":"all","subscriptions":["auto_generated_hy2","auto_generated_vless"]}]}`))
	cfgB := &config.Config{Server: config.ServerConfig{SBDomain: "vps-b.example.com", Sni: "swdist.apple.com"}}
	sbsB, _ := deploy.NewSingBoxServer(cfgB)
	sbtB := deploy.NewSubstore(cfgB, "")
	sbtB.SubstorePath, sbtB.SkipRestart = subFile, true
	ok(t, sbtB.UpdateSubstoreConfig(sbsB))
	_ = sbsB.RegenerateCredentials()
	ok(t, sbtB.UpdateSubstoreConfig(sbsB))
	var res struct{ Subs []map[string]string }
	rawSub, _ := os.ReadFile(subFile)
	_ = json.Unmarshal(rawSub, &res)
	for _, s := range res.Subs {
		lines := strings.Split(s["content"], "\n")
		chk(t, len(lines) == 2 && (lines[0] == vpsAHy2 || lines[0] == vpsAVless) &&
			(s["name"] != "auto_generated_hy2" || lines[1] == sbsB.ShareLinkHy2) && (s["name"] != "auto_generated_vless" || lines[1] == sbsB.ShareLinkVless), "substore sync: %q", s["content"])
	}
}

func TestFleet_SyncBootstrapHealCircuitBreakerAndPatrol(t *testing.T) {
	ctx, tmpDir := t.Context(), t.TempDir()
	fStore, sStore := fleet.NewStore(filepath.Join(tmpDir, "live-fleet.yaml")), subhub.NewStore(filepath.Join(tmpDir, "sub-store"), "")
	_, err := fStore.Upsert(fleet.UpsertInput{ID: "us-lax", Name: "美西", Host: "203.0.113.10", Port: 2222, User: "root", AuthType: fleet.AuthInlineKey, PrivateKey: "MOCK-KEY"})
	ok(t, err)
	subDoc, _ := json.Marshal(map[string]any{"subs": []map[string]any{{"name": "auto_generated_hy2", "content": "hysteria2://pass@lax.example.com:443?sni=lax.example.com#LAX-HY2"}, {"name": "auto_generated_vless", "content": "vless://11111111-1111-1111-1111-111111111111@lax.example.com:443?security=reality&sni=swdist.apple.com&pbk=7abc8def9ghi0jkl1mno2pqr3stu4vwx5yz6ABC7DEF&sid=1a2b3c4d#LAX-Reality"}}})
	mgr := fleet.NewManager(fStore, sStore)
	mgr.Runner = func(_ context.Context, _ fleet.Node, script string) (string, int, error) {
		if strings.Contains(script, "SINGCTL_SUB_B64=") {
			return "SINGCTL_VER=SingCtl v1.14.32\nSINGCTL_LOAD=0.08 0.05 0.01\nSINGCTL_MEM=36.5\nSINGCTL_CC=bbr\nSINGCTL_SUB_B64=" + base64.StdEncoding.EncodeToString(subDoc) + "\n", 42, nil
		}
		if strings.Contains(script, "singctl sr doctor") {
			return "体检时间: 2026-11-04 | 综合健康指数: 100 / 100\n", 38, nil
		}
		return "OK", 35, nil
	}
	sr := mgr.SyncNode(ctx, "us-lax")
	dr, err := mgr.RunAcross(ctx, "doctor", []string{"us-lax"})
	chk(t, sr.Success && sr.SyncedNodes == 2 && sr.SingctlVersion == "v1.14.32" && err == nil && len(dr) == 1 && dr[0].Success, "Sync/RunAcross")
	masterCfg := testkit.NewTempConfigYAML(t, "github:\n  mirror_url: https://mirror.example.com\nhy2:\n  up: 80\n  down: 500\nserver:\n  node_tag: los\n  node_domain: cdn.l1.example.com\n  cf_dns_key: cf-master-secret-token\n  sni: itunes.apple.com\n")
	bStore := fleet.NewStore(filepath.Join(tmpDir, "bs-fleet.yaml"))
	bm := fleet.NewManager(bStore, subhub.NewStore(filepath.Join(tmpDir, "bs-sub"), ""))
	bm.ConfigPath = masterCfg
	bm.GeoProber = func(context.Context, string) fleet.GeoInfo {
		return fleet.GeoInfo{CountryCode: "SG", Tag: "sg", City: "Singapore", DisplayName: "新加坡"}
	}
	rbCalled := false
	bm.Runner = func(_ context.Context, _ fleet.Node, script string) (string, int, error) {
		if strings.Contains(script, "SINGCTL_FLEET_SSH_VERIFIED") {
			return "", 0, errors.New("i/o timeout")
		}
		rbCalled = rbCalled || strings.Contains(script, "PasswordAuthentication yes")
		return "OK", 20, nil
	}
	res, err := bm.BootstrapNode(ctx, fleet.BootstrapInput{UpsertInput: fleet.UpsertInput{ID: "blk", Host: "203.0.113.88", Port: 22, User: "root", Password: "Pw!"}, SkipDNS: true})
	chk(t, err == nil && !res.Success && rbCalled, "SSH rollback=%+v rb=%v err=%v", res, rbCalled, err)
	var mu sync.Mutex
	records := map[string]fleet.CFDNSRecord{"rec-conflict": {ID: "rec-conflict", Type: "A", Name: "sg2.cdn.example.com", Content: "198.51.100.77", Proxied: true}}
	var cfPut atomic.Int32
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		enc := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": v}) }
		p := r.URL.Path
		switch r.Method {
		case http.MethodGet:
			if strings.HasSuffix(p, "/dns_records") {
				var m []fleet.CFDNSRecord
				for _, rec := range records {
					if rec.Name == r.URL.Query().Get("name") {
						m = append(m, rec)
					}
				}
				enc(m)
			} else {
				enc([]fleet.CFZone{{ID: "z1", Name: "example.com"}})
			}
		case http.MethodPost:
			b := decMap(r)
			chk(t, b != nil && b["proxied"] == false, "CF proxied=true")
			rec := fleet.CFDNSRecord{ID: fmt.Sprintf("rec-%v", b["name"]), Type: fmt.Sprint(b["type"]), Name: fmt.Sprint(b["name"]), Content: fmt.Sprint(b["content"])}
			records[rec.ID] = rec
			enc(rec)
		case http.MethodPut:
			cfPut.Add(1)
			b, id := decMap(r), p[strings.LastIndex(p, "/")+1:]
			rec := records[id]
			if c, _ := b["content"].(string); c != "" {
				rec.Content = c
			}
			rec.Proxied, _ = b["proxied"].(bool)
			records[id] = rec
			enc(rec)
		case http.MethodDelete:
			delete(records, p[strings.LastIndex(p, "/")+1:])
			enc(map[string]any{"id": "deleted"})
		}
	}))
	defer cfSrv.Close()
	bm.CFClient = &fleet.CloudflareDNSClient{BaseURL: cfSrv.URL, HTTPClient: cfSrv.Client()}
	var capturedYAML string
	var sawNATDNAT, sawNATPorts bool
	bm.Runner = func(_ context.Context, n fleet.Node, script string) (string, int, error) {
		switch {
		case strings.Contains(script, "SINGCTL_LOCAL_SSH_PORT="):
			return "SINGCTL_LOCAL_SSH_PORT=22\n", 18, nil
		case strings.Contains(script, "echo SINGCTL_FLEET_SSH_VERIFIED"):
			if n.Host == "203.0.113.10" && n.Port == 2222 {
				return "", 0, errors.New("not mapped")
			}
			return "SINGCTL_FLEET_SSH_VERIFIED\n", 15, nil
		case strings.Contains(script, "PermitRootLogin prohibit-password"):
			sawNATDNAT = sawNATDNAT || strings.Contains(script, "Port 22\nPort 15500")
			return "", 16, nil
		case strings.Contains(script, "singctl sr install"):
			sawNATPorts = sawNATPorts || strings.Contains(script, "SSH_PORT=15500 HY2_PORT=11501 VLESS_PORT=11502 singctl sr install")
			for line := range strings.SplitSeq(script, "\n") {
				if strings.Contains(line, "base64 -d > /etc/singctl/singctl.yaml") {
					if fs := strings.Fields(line); len(fs) >= 3 {
						b, _ := base64.StdEncoding.DecodeString(strings.Trim(fs[2], `"'`))
						capturedYAML = string(b)
					}
				}
			}
			return "OK", 20, nil
		default:
			sd, _ := json.Marshal(map[string]any{"subs": []map[string]any{{"name": "auto_generated_hy2", "content": "hysteria2://p@" + n.Domain + ":443?sni=" + n.Domain + "#" + n.ID}}})
			return "SINGCTL_VER=SingCtl v1.14.59\nSINGCTL_CC=bbr\nSINGCTL_SUB_B64=" + base64.StdEncoding.EncodeToString(sd) + "\n", 15, nil
		}
	}
	r1, err := bm.BootstrapNode(ctx, fleet.BootstrapInput{UpsertInput: fleet.UpsertInput{Host: "203.0.113.51", Password: "InitialSecretRootPassword!"}})
	rawF, _ := os.ReadFile(filepath.Join(tmpDir, "bs-fleet.yaml"))
	r2, err2 := bm.BootstrapNode(ctx, fleet.BootstrapInput{UpsertInput: fleet.UpsertInput{Host: "203.0.113.52", Password: "Pw2!"}})
	n2, okGet, _ := bStore.Get("sg2")
	chk(t, err == nil && r1.Success && r1.ID == "sg1" && strings.Contains(capturedYAML, `sni: "itunes.apple.com"`) && !strings.Contains(capturedYAML, "subs:") &&
		!strings.Contains(string(rawF), "InitialSecretRootPassword!") && err2 == nil && r2.Success && r2.ID == "sg2" && okGet && n2.Domain == "sg3.cdn.example.com" && records["rec-conflict"].Content == "198.51.100.77", "bootstrap sg1/sg2")
	for _, dup := range []fleet.BootstrapInput{{UpsertInput: fleet.UpsertInput{ID: "sg1", Host: "203.0.113.99", Password: "p"}}, {UpsertInput: fleet.UpsertInput{ID: "alt", Host: "root@203.0.113.51:2222", Password: "p"}}} {
		_, err = bm.PreviewBootstrapNode(ctx, dup)
		chk(t, err != nil && strings.Contains(err.Error(), "--reprovision"), "dup %+v", dup.ID)
	}
	mu.Lock()
	rec1 := records["rec-sg1.cdn.example.com"]
	rec1.Content = "198.51.100.99"
	records["rec-sg1.cdn.example.com"] = rec1
	mu.Unlock()
	rp, err := bm.BootstrapNode(ctx, fleet.BootstrapInput{UpsertInput: fleet.UpsertInput{ID: "sg1", Host: "203.0.113.51"}, Reprovision: true})
	del, errD := bm.RemoveNodeWithOptions(ctx, "sg1", false)
	rNat, errN := bm.BootstrapNode(ctx, fleet.BootstrapInput{UpsertInput: fleet.UpsertInput{Host: "203.0.113.10", Port: 15500, Hy2Port: 11501, VlessPort: 11502, Password: "nat"}, SkipDNS: true})
	chk(t, err == nil && rp.Success && cfPut.Load() == 1 && errD == nil && del && errN == nil && rNat.Success && sawNATDNAT && sawNATPorts, "reprov/del/nat")
	hStore := fleet.NewStore(filepath.Join(tmpDir, "heal-fleet.yaml"))
	for _, s := range [][2]string{{"n1", "198.51.100.11"}, {"n2", "198.51.100.12"}, {"n3", "198.51.100.13"}} {
		_, _ = hStore.Upsert(fleet.UpsertInput{ID: s[0], Host: s[1], Port: 2222, AuthType: fleet.AuthSSHAlias, SSHAlias: s[0]})
	}
	hMgr := fleet.NewManager(hStore, nil)
	hJSON, _ := json.Marshal(heal.RunResult{Execution: heal.HealHistoryItem{Success: true, Summary: "ok"}, Status: heal.StatusReport{Posture: heal.PostureRebootRequired, Core: heal.CoreLayerStatus{Components: []heal.ComponentCheck{{Name: "singctl", CurrentVersion: "1.14.62"}}}, Kernel: heal.KernelLayerStatus{RebootRequired: true}}})
	var inF, maxC atomic.Int32
	var n2F, n3R atomic.Bool
	hMgr.Runner = func(_ context.Context, n fleet.Node, script string) (string, int, error) {
		switch {
		case strings.Contains(script, "singctl sr heal"):
			return string(hJSON), 12, nil
		case strings.Contains(script, "SINGCTL_REBOOT_TRIGGERED"):
			if n2F.Load() && n.ID == "n3" {
				n3R.Store(true)
			}
			for c, p := inF.Add(1), maxC.Load(); c > p && !maxC.CompareAndSwap(p, c); p = maxC.Load() {
			}
			return "SINGCTL_REBOOT_TRIGGERED\n", 10, nil
		case strings.Contains(script, "singctl sr doctor"):
			inF.Add(-1)
			if n2F.Load() && n.ID == "n2" {
				return "", 0, errors.New("timeout")
			}
			return "综合健康指数: 100 / 100\n", 15, nil
		default:
			return "OK", 10, nil
		}
	}
	rep1, err := hMgr.HealFleet(ctx, fleet.FleetHealOptions{AllowReboot: true, RebootPollInterval: 20 * time.Millisecond, RebootRecoveryTimeout: 200 * time.Millisecond})
	n2F.Store(true)
	rep2, _ := hMgr.HealFleet(ctx, fleet.FleetHealOptions{AllowReboot: true, RebootPollInterval: 20 * time.Millisecond, RebootRecoveryTimeout: 80 * time.Millisecond})
	chk(t, err == nil && maxC.Load() == 1 && rep1.RebootedNodes == 3 && !rep1.CircuitBreakerHit && rep2.CircuitBreakerHit && !n3R.Load() && rep2.Results[2].SkippedByCircuitBreaker, "heal/cb")
	var healthy atomic.Bool
	healthy.Store(true)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(map[bool]int{true: 200, false: 502}[healthy.Load()])
	}))
	defer tlsSrv.Close()
	pStore := fleet.NewStore(filepath.Join(tmpDir, "probe-fleet.yaml"))
	_, _ = pStore.Upsert(fleet.UpsertInput{ID: "sg1", Host: strings.TrimPrefix(tlsSrv.URL, "https://"), Port: 2222, AuthType: fleet.AuthKeyFile, KeyPath: filepath.Join(tmpDir, "k")})
	pMgr := fleet.NewManager(pStore, nil)
	var sshCalls atomic.Int32
	pMgr.Runner = func(context.Context, fleet.Node, string) (string, int, error) {
		sshCalls.Add(1)
		return "", 0, errors.New("no SSH")
	}
	pRes, err := pMgr.ProbeNodes(ctx, nil)
	healthy.Store(false)
	_, _ = pMgr.RunAcross(ctx, "probe", []string{"sg1"})
	gn, _, _ := pStore.Get("sg1")
	chk(t, err == nil && len(pRes) == 1 && pRes[0].Online && sshCalls.Load() == 0 && !gn.Online, "probe/offline")
	healthy.Store(true)
	pCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	pMgr.StartBackgroundPatrol(pCtx, 25*time.Millisecond)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if n, _, _ := pStore.Get("sg1"); n.Online {
			return
		}
	}
	t.Fatal("patrol did not recover sg1")
}
