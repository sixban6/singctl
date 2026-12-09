// 文件职责：覆盖服务端组件注册表、部署脚本 Rocky/RHEL 兼容性、Reality 握手端口结构化写入、Caddyfile Token 与只读分享链接提取测试。
package deploy_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/testkit"
)

func TestServerRegistry_ScriptsPortAndShareLinks(t *testing.T) {
	t.Parallel()
	// 1. ServerRegistry adapters & capabilities
	reg := deploy.ServerRegistry()
	if len(reg.All()) != 4 {
		t.Fatalf("expected 4 components, got %d", len(reg.All()))
	}
	for _, tc := range []struct {
		query, wantID, wantUnit string
		wantCfg, wantUp         bool
	}{
		{"singbox", "singbox", "sing-box", true, true},
		{"sb", "singbox", "sing-box", true, true},
		{"caddy", "caddy", "caddy", true, true},
		{"subhub", "subhub", "singctl-sub", false, false},
		{"substore", "subhub", "singctl-sub", false, false},
		{"warp", "warp", "wireproxy", true, true},
		{"wireproxy", "warp", "wireproxy", true, true},
	} {
		c, err := reg.Resolve(tc.query)
		if err != nil || c.ID() != tc.wantID || c.UnitName() != tc.wantUnit {
			t.Fatalf("Resolve(%q)=(%v,%v)", tc.query, c, err)
		}
		_, isCfg := c.(component.Configurable)
		_, isUp := c.(component.Upgradable)
		_, isVer := c.(component.Versioned)
		if isCfg != tc.wantCfg || isUp != tc.wantUp || !isVer {
			t.Fatalf("Resolve(%q) caps mismatch: cfg=%v up=%v ver=%v", tc.query, isCfg, isUp, isVer)
		}
	}

	// 2. Rocky/RHEL deploy script compatibility & syntax
	scriptsDir := filepath.Join("..", "scripts")
	for _, name := range []string{"deploy_common.sh", "install_caddy.sh", "uninstall_caddy.sh"} {
		p := filepath.Join(scriptsDir, name)
		if bash, err := exec.LookPath("bash"); err == nil {
			if out, err := exec.CommandContext(t.Context(), bash, "-n", p).CombinedOutput(); err != nil {
				t.Fatalf("bash -n %s failed: %v\n%s", p, err, string(out))
			}
		}
	}
	dcBytes, _ := os.ReadFile(filepath.Join(scriptsDir, "deploy_common.sh"))
	dc := string(dcBytes)
	for _, want := range []string{"rocky|rhel|almalinux|centos|fedora", `echo "rhel"`, "configure_firewall_rhel", "configure_ssh_rhel", "firewall-cmd --permanent --add-port=", "semanage port", "ssh_port_t", "restorecon", "rhel)\n            configure_ssh_rhel"} {
		if !strings.Contains(dc, want) {
			t.Fatalf("deploy_common.sh missing %q", want)
		}
	}
	ds, de := strings.Index(dc, "configure_ssh_debian_like()"), strings.Index(dc, "configure_ssh_rhel()")
	if ds < 0 || de <= ds || strings.Contains(dc[ds:de], "semanage") || strings.Contains(dc[ds:de], "ssh_port_t") {
		t.Fatal("OCP violation or missing bounds in deploy_common.sh")
	}
	icBytes, _ := os.ReadFile(filepath.Join(scriptsDir, "install_caddy.sh"))
	for _, want := range []string{"command -v dnf", "dnf install -y", "command -v yum", "restorecon"} {
		if !strings.Contains(string(icBytes), want) {
			t.Fatalf("install_caddy.sh missing %q", want)
		}
	}
	if ucBytes, _ := os.ReadFile(filepath.Join(scriptsDir, "uninstall_caddy.sh")); !strings.Contains(string(ucBytes), "command -v apt-get") || !strings.Contains(string(ucBytes), "command -v dnf") {
		t.Fatal("uninstall_caddy.sh missing apt-get/dnf guards")
	}

	// 3. SetRealityHandshakePort lossless compact JSON update
	compactJSON := `{"inbounds":[{"type":"vless","tag":"vless-in","listen":"127.0.0.1","listen_port":8443,"tls":{"enabled":true,"server_name":"node.example.com","reality":{"enabled":true,"handshake":{"server":"127.0.0.1","server_port":443},"private_key":"priv","short_id":["0102"]}}},{"type":"hysteria2","tag":"HYSTERIA2","listen_port":52021}],"outbounds":[{"tag":"DC","type":"direct"}]}`
	updated, err := deploy.SetRealityHandshakePort(compactJSON, 9443)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Inbounds []struct {
			TLS struct {
				Reality struct {
					Handshake struct {
						ServerPort int `json:"server_port"`
					} `json:"handshake"`
					ShortID []string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(updated), &parsed); err != nil || parsed.Inbounds[0].TLS.Reality.Handshake.ServerPort != 9443 || len(parsed.Inbounds[0].TLS.Reality.ShortID) != 1 {
		t.Fatalf("SetRealityHandshakePort mismatch: %+v err=%v", parsed, err)
	}

	// 4. PreviewCaddyfile gateway token + IPv6 bracket + InspectExistingShareLinks
	cfg := &config.Config{
		Server: config.ServerConfig{
			NodeTag: "us1", NodeDomain: "us1.example.com", SubstoreDomain: "sub.example.com", ServerIP: "2001:db8::10", CFDNSKey: "cf-test-token", Sni: "www.apple.com", Hy2Port: 8443, VlessPort: 443,
			WebAdmin:    config.WebAdminConfig{Enabled: true, Port: 8092, Path: "/sr/TestAdminToken12345678"},
			WebTerminal: config.WebTerminalConfig{Enabled: true, Port: 18080, Path: "ops-shell", SSHTunnelPort: 18081, SSHTunnelPath: "ssh-ws", MtlsCA: "/nonexistent/mtls/ca.crt"},
		},
	}
	rawCaddy, err := deploy.PreviewCaddyfile(cfg)
	if err != nil || !strings.Contains(rawCaddy, config.DeriveGatewayToken("/sr/TestAdminToken12345678")) || !strings.Contains(rawCaddy, "[2001:db8::10]") {
		t.Fatalf("PreviewCaddyfile failed: err=%v\n%s", err, rawCaddy)
	}
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sbPath := filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, sbPath, []byte(`{"inbounds":[{"type":"hysteria2","users":[{"password":"11111111-1111-1111-1111-111111111111"}]},{"type":"vless","users":[{"uuid":"11111111-1111-1111-1111-111111111111"}],"tls":{"server_name":"www.apple.com","reality":{"private_key":"`+base64.RawURLEncoding.EncodeToString(key.Bytes())+`","short_id":["01020304"]}}}]}`))
	hy2Link, vrLink, hy2Port, vlessPort := deploy.InspectExistingShareLinks(cfg, sbPath)
	if !strings.HasPrefix(hy2Link, "hysteria2://11111111-1111-1111-1111-111111111111@us1.example.com:8443") || hy2Port != 8443 ||
		!strings.HasPrefix(vrLink, "vless://11111111-1111-1111-1111-111111111111@us1.example.com:443") || vlessPort != 443 {
		t.Fatalf("InspectExistingShareLinks=(%q,%q,%d,%d)", hy2Link, vrLink, hy2Port, vlessPort)
	}

	for _, tc := range []struct {
		offsetMs float64
		wantLvl  string
	}{
		{42, "ok"},
		{-12000, "warn"},
		{45000, "fail"},
	} {
		lvl, msg := deploy.EvaluateClockSkew(tc.offsetMs)
		if lvl != tc.wantLvl || msg == "" {
			t.Fatalf("EvaluateClockSkew(%v) = (%q, %q), want %q", tc.offsetMs, lvl, msg, tc.wantLvl)
		}
	}
}
