// 文件职责：合并验证审计时区/Collector、配置/AdGuard/Doctor/SingBox/SSH/Tailscale/WebTerminal/Telemetry 及非 short 模式下的 CLI 构建工作流。
package test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/audit"
	"singctl/internal/cmd"
	"singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/singbox"
	"singctl/internal/ssh"
	"singctl/internal/telemetry"
	"singctl/internal/terminal"
	"singctl/internal/testkit"
)

func TestAudit_TimezoneV2MigrationAndCollector(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TZ", "")
	chk(t, time.Date(2026, 11, 12, 6, 6, 0, 0, time.UTC).In(audit.ParsePOSIXTZLocation("CST-8")).Hour() == 14 &&
		time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC).In(audit.ParsePOSIXTZLocation("EST5EDT")).Hour() == 5, "ParsePOSIXTZLocation")
	tzF, origL := filepath.Join(tmpDir, "TZ"), time.Local
	testkit.WriteFile0600(t, tzF, []byte("CST-8\n"))
	t.Cleanup(func() { time.Local = origL })
	t.Setenv("TZ", "CST-8")
	time.Local = time.UTC
	audit.InitProcessLocalTimezone()
	chk(t, time.Date(2026, 11, 12, 6, 0, 0, 0, time.UTC).In(time.Local).Hour() == 14, "InitProcessLocalTimezone")
	t.Setenv("TZ", "")
	nowSim := time.Date(2026, 11, 12, 6, 10, 0, 0, time.UTC).In(audit.ResolveLocalLocationFromFiles(tzF, ""))
	stP, l2 := filepath.Join(tmpDir, "legacy-state.json"), filepath.Join(tmpDir, "dhcp2.leases")
	testkit.WriteFile0600(t, stP, []byte(`{"updatedUnix":1794463000,"flows":{"192.168.1.20|mijia cloud|tcp":{"key":"192.168.1.20|mijia cloud|tcp","deviceIp":"192.168.1.20","target":"mijia cloud","rawHost":"Mijia Cloud","destIp":"203.0.113.45","destPort":443,"network":"tcp","uploadBytes":120000,"downloadBytes":240000,"connCount":5,"firstSeenUnix":`+strconv.FormatInt(nowSim.Unix()-600, 10)+`,"lastSeenUnix":`+strconv.FormatInt(nowSim.Unix()-60, 10)+`,"nightHits":88},"192.168.1.20|stale.example.com|tcp":{"key":"192.168.1.20|stale.example.com|tcp","deviceIp":"192.168.1.20","target":"stale.example.com","destIp":"198.51.100.12","destPort":443,"network":"tcp","uploadBytes":900000,"downloadBytes":100000,"connCount":10,"firstSeenUnix":`+strconv.FormatInt(nowSim.Unix()-100000, 10)+`,"lastSeenUnix":`+strconv.FormatInt(nowSim.Unix()-90000, 10)+`,"nightHits":5}}}`))
	testkit.WriteFile0600(t, l2, []byte("1794500000 aa:bb:cc:dd:ee:01 192.168.1.20 ImmortalWrt *\n"))
	cl2 := startJSONMockServer(t, map[string]any{"connections": []map[string]any{{"id": "c1", "upload": 32 << 10, "download": 64 << 10, "start": "2026-11-12T06:09:30Z", "chains": []string{"DIRECT"}, "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.20", "destinationIP": "198.51.100.77", "destinationPort": "443", "sniffHost": "Mijia Cloud"}}}})
	col2 := audit.NewCollector(&config.Config{})
	col2.SetEndpointsForTest([]string{cl2.URL}, "", stP)
	col2.SetLeaseFilesForTest([]string{l2}, "", "")
	col2.SetTimezoneFilesForTest(tzF, "")
	col2.SetNowFuncForTest(func() time.Time { return nowSim })
	r2 := col2.Collect(t.Context(), audit.CollectOptions{})
	chk(t, len(r2.Devices) == 1 && r2.Devices[0].DeviceRole == "router" && len(r2.Flows) == 2 && r2.Flows[0].NightHits == 0 && r2.Flows[0].AppName == "小米 / 米家", "v2/TZ: %+v", r2)
}

func TestConfig_CredentialsTemplatesAndCityTags(t *testing.T) {
	cfgDir := t.TempDir()
	cfg, err := config.Load(testkit.NewTempConfigYAML(t, "subs:\n  - name: sub1\n    url: https://example.com/sub1\n    remove-emoji: true\nhy2: {up: \"30\", down: \"300\"}\nserver:\n  node_domain: node.example.com\n  anytls_port: \"443\"\n  web_terminal: {enabled: true, port: \"18080\", path: /ops-shell-123}\nwatchdog: {interval: \"180\", confirm_wait: \"30\", max_restarts: \"5\"}\n"))
	chk(t, err == nil && cfg.Hy2.Up == 30 && cfg.Hy2.Down == 300 && cfg.Server.WebTerminal.Port == 18080 && cfg.Watchdog.Interval == 180 && cfg.Watchdog.MaxRestarts == 5 && cfg.ValidateSubs() == nil &&
		(&config.Config{Subs: []config.Subscription{{Name: "dup", URL: "https://example.com/1"}, {Name: "dup", URL: "https://example.com/2"}}}).ValidateSubs() != nil &&
		(&config.Config{Subs: []config.Subscription{{Name: "bad", URL: "https://example.com/1", Include: "[unclosed"}}}).ValidateSubs() != nil, "Load/ValidateSubs=%v", err)
	p := config.GenerateRandomAdminPath()
	sc := &config.ServerConfig{WebAdmin: config.WebAdminConfig{Path: "/sr_3002961010c61739"}}
	chk(t, strings.HasPrefix(p, "/sr/") && len(strings.TrimPrefix(p, "/sr/")) == 24 && sc.EnsureWebAdminCredentials() && strings.HasPrefix(sc.WebAdmin.Path, "/sr/") && len(sc.WebAdmin.Password) == 16 && sc.WebAdmin.PasswordPendingAck, "admin creds")
	ackP := filepath.Join(cfgDir, "ack.yaml")
	c := &config.Config{Server: *sc}
	c.Server.WebAdmin.PasswordPendingAck = false
	ok(t, config.Save(ackP, c))
	testkit.AssertPerm0600(t, ackP)
	re, err := config.Load(ackP)
	hashed, hErr := config.HashPassword("SuperSecretPass99")
	var d config.ClientDNSConfig
	chk(t, err == nil && !re.Server.WebAdmin.PasswordPendingAck && hErr == nil && config.IsHashedPassword(hashed) && config.VerifyPassword(hashed, "SuperSecretPass99") && !config.VerifyPassword(hashed, "wrong") &&
		d.IsEnabled() && d.GetDNSPort() == 5353 && d.GetWebPort() == 3000 && d.EnsureCredentials("") && len(d.Password) == 16, "auth/dns defaults")
	for _, tc := range [][3]string{{"Los Angeles", "US", "los"}, {"Singapore", "SG", "sg"}, {"Hong Kong", "HK", "hk"}, {"Tokyo", "JP", "jp"}, {"Osaka", "JP", "osaka"}, {"San Jose", "US", "sj"}, {"Unknown", "AU", "au"}} {
		chk(t, config.CityCountryToTag(tc[0], tc[1]) == tc[2], "CityCountryToTag(%s,%s)", tc[0], tc[1])
	}
	t.Cleanup(func() { config.ResetDiscoveredLocationTagForTest(); config.ResetDiscoveredPublicIPForTest() })
	config.SetDiscoveredLocationTagForTest("sg")
	config.SetDiscoveredPublicIPForTest("203.0.113.10")
	chk(t, (&config.ServerConfig{NodeTag: "los"}).GetNodeTag() == "los" && (&config.ServerConfig{}).GetNodeTag() == "sg" && (&config.ServerConfig{ServerIP: "198.51.100.5"}).GetServerIP() == "198.51.100.5" && (&config.ServerConfig{}).GetServerIP() == "203.0.113.10" &&
		strings.Contains(string(config.TemplateForCommandArgs([]string{"singctl", "sr", "install"})), "server:") && strings.Contains(string(config.TemplateForCommandArgs([]string{"singctl", "sb", "start"})), "subs:"), "tag/IP/template")
	tplBytes, err := os.ReadFile("../configs/singctl.yaml")
	ok(t, err)
	p2 := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n# custom_rules:\n#   route:\n#     - action: route\n")
	_ = config.MigrateConfig(p2, tplBytes)
	l2, _ := config.Load(p2)
	chk(t, len(l2.CustomRules.Route)+len(l2.CustomRules.DNS) == 0, "commented custom_rules leaked")
}

func TestAdGuard_Doctor_SingBox_SSH_Tailscale_Terminal_Telemetry(t *testing.T) {
	for _, tc := range []struct {
		goos, arch, want string
		err              bool
	}{{"linux", "amd64", "AdGuardHome_linux_amd64.tar.gz", false}, {"linux", "arm64", "AdGuardHome_linux_arm64.tar.gz", false}, {"linux", "arm", "AdGuardHome_linux_armv7.tar.gz", false}, {"darwin", "arm64", "AdGuardHome_darwin_arm64.zip", false}, {"windows", "amd64", "", true}} {
		got, err := adguard.SelectAssetName(tc.goos, tc.arch)
		chk(t, (err != nil) == tc.err && got == tc.want, "SelectAssetName(%s,%s)", tc.goos, tc.arch)
	}
	for _, tc := range [][2]string{{"\n", "root"}, {"alice_01\n", "alice_01"}, {"bad user;rm\n", "root"}} {
		chk(t, adguard.PromptAdminUsername(strings.NewReader(tc[0])) == tc[1], "Prompt(%q)", tc[0])
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	ok(t, err)
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		if n, addr, e := pc.ReadFrom(buf); e == nil && n >= 12 {
			buf[2] |= 0x80
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	ok(t, adguard.ProbeDNS(pc.LocalAddr().String(), time.Second))
	rep, unlock := doctor.RunDoctor(&config.Config{Server: config.ServerConfig{Sni: "www.apple.com"}}), doctor.CheckMediaUnlock()
	chk(t, rep != nil && rep.Score >= 0 && rep.Score <= 100 && len(rep.Items) > 0 && unlock != nil && unlock.TestedAt != "", "RunDoctor/CheckMediaUnlock")
	sb := singbox.New(&config.Config{Subs: []config.Subscription{{Name: "test", URL: "https://example.com/sub", RemoveEmoji: true}}, GitHub: config.GitHubConfig{MirrorURL: "https://ghfast.top"}})
	chk(t, sb != nil, "singbox.New nil")
	for _, tc := range []struct {
		in, want string
		err      bool
	}{{"sing-box version 1.12.0", "1.12.0", false}, {"sing-box version 1.13.0-rc.1", "1.13.0-rc.1", false}, {"sing-box version 1.12.0\n\nEnvironment: darwin/arm64", "1.12.0", false}, {"1.12.0", "1.12.0", false}, {"  sing-box version 1.12.0  ", "1.12.0", false}, {"", "", true}, {"  \n  ", "", true}} {
		got, err := singbox.ParseSingBoxVersionOutput(tc.in)
		chk(t, (err != nil) == tc.err && got == tc.want, "ParseSingBoxVersionOutput(%q)", tc.in)
	}
	if !testing.Short() {
		if sb.GenerateConfig() == nil {
			_ = os.Remove("/tmp/singbox-config.json")
		}
		_ = sb.Install()
		_ = sb.Update()
	}
	for _, tc := range [][2]string{{"hello", "'hello'"}, {"hello world", "'hello world'"}, {"it's dangerous", "'it'\"'\"'s dangerous'"}, {"", "''"}} {
		chk(t, ssh.EscapeShellArg(tc[0]) == tc[1], "EscapeShellArg(%q)", tc[0])
	}
	_ = ssh.TestTCPPort("127.0.0.1", 59999, 100*time.Millisecond)
	t.Setenv("TEST_SSH_PASS", "SecretPass123")
	dir := t.TempDir()
	_, hosts, err := ssh.LoadConfig(testkit.NewTempConfigYAML(t, "version: \"1.0\"\ndefaults:\n  user: root\n  current_port: 22\n  target_port: 2222\n  identity_file: ~/.ssh/id_ed25519.pub\n  private_key: ~/.ssh/id_ed25519\nhosts:\n  - name: node-1\n    host: 198.51.100.1\n    auth:\n      password: \"${TEST_SSH_PASS}\"\n  - name: node-2\n    host: mynode.example.com\n    user: admin\n    target_port: 3333\n    auth:\n      password: \"DirectPassword\"\n  - alias: edge-tunnel-01\n"))
	chk(t, err == nil && len(hosts) == 3 && hosts[0].Auth.Password == "SecretPass123" && hosts[0].TargetPort == 2222 && hosts[1].Host == "mynode.example.com" && hosts[1].TargetPort == 3333 && hosts[2].IsAliasMode && hosts[2].TargetPort > 0, "LoadConfig=%v", err)
	for _, bad := range []string{"hosts:\n  - name: dup\n    ip: 198.51.100.1\n    auth: {password: a}\n  - name: dup\n    ip: 198.51.100.2\n    auth: {password: b}\n", "hosts:\n  - name: no-auth\n    ip: 198.51.100.1\n", "hosts:\n  - name: no-ip\n    ip: \"\"\n    auth: {password: a}\n"} {
		_, _, e := ssh.LoadConfig(testkit.NewTempConfigYAML(t, bad))
		chk(t, e != nil, "bad ssh yaml")
	}
	tplPath := filepath.Join(dir, "ssh-init.yaml")
	ok(t, ssh.GenerateTemplate(tplPath, false))
	chk(t, ssh.GenerateTemplate(tplPath, false) != nil, "overwrite must fail")
	ok(t, ssh.GenerateTemplate(tplPath, true))
	cfgSSH, parsed, err := ssh.LoadConfig(tplPath)
	chk(t, err == nil && len(parsed) == 4 && cfgSSH.Defaults.TargetPort == 2222, "reload=%d err=%v", len(parsed), err)
	startCmd, _, err := cmd.NewTailscaleCmd("/tmp/singctl.yaml").Find([]string{"start"})
	ok(t, err)
	exitF, routerF := startCmd.Flags().Lookup("exit-node"), startCmd.Flags().Lookup("router")
	chk(t, exitF != nil && routerF != nil && exitF.Usage != routerF.Usage, "tailscale flags")
	hasAll(t, exitF.Usage, "exit node", "出口节点")
	hasAll(t, routerF.Usage, "subnet", "子网")
	hasAll(t, startCmd.Example, "--router", "--exit-node")
	tsSrv := startJSONMockServer(t, []release.Info{{TagName: "tailscale-latest", Assets: []release.Asset{{Name: "tailscale_1.94.2_amd64.tgz", BrowserDownloadURL: "https://example.com/tailscale_1.94.2_amd64.tgz"}}}})
	rc := release.NewClient("")
	rc.APIBase, rc.HTTP = tsSrv.URL, tsSrv.Client()
	dlURL, err := rc.FindAssetURL(t.Context(), "sixban6/singctl", func(n string) bool { return strings.HasPrefix(n, "tailscale_") })
	ok(t, err)
	m := regexp.MustCompile(`tailscale_([\d\.]+)_`).FindStringSubmatch(dlURL)
	chk(t, len(m) >= 2 && m[1] == "1.94.2", "got %v from %q", m, dlURL)
	h1, h2 := terminal.GenerateRandomHex(4), terminal.GenerateRandomHex(4)
	p1, p2 := terminal.GenerateRandomPassword(12), terminal.GenerateRandomPassword(12)
	stTerm, err := terminal.Status(&config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", NodeTag: "los", WebTerminal: config.WebTerminalConfig{Enabled: true, Port: 18080, Path: "/ops-shell-abc", Password: "secret-pass-123"}}})
	_, errC := terminal.ExportCert()
	src, dst := filepath.Join(dir, "s"), filepath.Join(dir, "d")
	testkit.WriteFile0600(t, src, []byte("hello world"))
	ok(t, terminal.CopyFile(src, dst, 0600))
	b, _ := os.ReadFile(dst)
	chk(t, len(h1) == 8 && h1 != h2 && len(p1) == 12 && p1 != p2 && err == nil && stTerm.Enabled && stTerm.URL == "https://node.example.com/ops-shell-abc/" && stTerm.Password == "secret-pass-123" && stTerm.NodeTag == "los" && errC != nil && string(b) == "hello world", "terminal")
	var upC, dnC atomic.Int64
	upC.Store(100_000)
	dnC.Store(500_000)
	telSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sec123" {
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uploadTotal": upC.Load(), "downloadTotal": dnC.Load(), "memory": 15728640, "connections": []map[string]any{
			{"id": "c1", "upload": 20000, "download": 300000, "chains": []string{"WARP"}, "rule": "rule_set=rule-openai", "metadata": map[string]any{"type": "hysteria2/HYSTERIA2", "host": "chatgpt.com"}},
			{"id": "c2", "upload": 10000, "download": 200000, "chains": []string{"DC"}, "rule": "rule_set=rule-youtube", "metadata": map[string]any{"type": "vless/vless-in", "host": "googlevideo.com"}},
		}})
	}))
	defer telSrv.Close()
	telPath := filepath.Join(dir, "tel-config.json")
	testkit.WriteFile0600(t, telPath, []byte(`{"experimental":{"clash_api":{"external_controller":"`+telSrv.Listener.Addr().String()+`","secret":"sec123"}}}`))
	col := telemetry.NewCollector(telPath)
	s1 := col.Collect(t.Context())
	time.Sleep(300 * time.Millisecond)
	upC.Add(300_000)
	dnC.Add(1_500_000)
	s2 := col.Collect(t.Context())
	chk(t, s1.Enabled && s1.Reachable && s1.ActiveConnections == 2 && s1.Protocols.Hy2Connections == 1 && s1.Protocols.RealityConnections == 1 && s1.Outbounds.WarpConnections == 1 && s1.Outbounds.DirectConnections == 1 && s2.UpBps > 0 && s2.DownBps > 0, "collector")
}

func TestCLI_BuildAndFullWorkflow(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping CLI binary build and workflow integration tests in short mode")
	}
	dir, err := filepath.Abs("..")
	ok(t, err)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "singctl-test")
	bCmd := exec.Command("go", "build", "-o", bin, "./cmd/singctl")
	bCmd.Dir = dir
	out, err := bCmd.CombinedOutput()
	chk(t, err == nil, "go build failed: %v\n%s", err, out)
	for _, tc := range []struct {
		args []string
		err  bool
	}{{[]string{"version"}, false}, {[]string{"--help"}, false}, {[]string{"invalid-command"}, true}} {
		chk(t, (exec.Command(bin, tc.args...).Run() != nil) == tc.err, "cmd %v", tc.args)
	}
	cfg := testkit.NewTempConfigYAML(t, "subs:\n  - url: \"https://example.com/test-subscription\"\ngithub:\n  mirror_url: \"https://ghfast.top\"\n")
	for _, f := range []string{"start_singbox.sh", "stop_singbox.sh"} {
		writeExec(t, filepath.Join(tmp, "scripts"), f, "#!/bin/sh\necho ok\n")
	}
	t.Chdir(tmp)
	_, _ = exec.Command(bin, "-c", cfg, "start").CombinedOutput()
	_, _ = exec.Command(bin, "-c", cfg, "stop").CombinedOutput()
}
