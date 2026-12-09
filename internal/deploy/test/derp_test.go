// 文件职责：覆盖服务端 Tailscale DERP 中继 Caddy L4 SNI 透传渲染、systemd 单元生成、ACL derpMap 导出、证书按需签发与只读测试。
package deploy_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"singctl/internal/common/acmedns"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/platform/servicemgr"
)

func TestDerpCaddyL4AndManagerLifecycle(t *testing.T) {
	t.Parallel()

	// 1. ValidateDerpConfig guards.
	if err := deploy.ValidateDerpConfig(&config.Config{
		Server: config.ServerConfig{
			NodeDomain: "node.example.com",
			Derp:       config.ServerDerpConfig{Enabled: true, Domain: "node.example.com"},
		},
	}); err == nil {
		t.Fatal("expected domain conflict between derp.domain and node_domain to fail")
	}
	if err := deploy.ValidateDerpConfig(&config.Config{
		Server: config.ServerConfig{
			NodeDomain: "node.example.com",
			Derp:       config.ServerDerpConfig{Enabled: true, Domain: "derp.example.com", DerpPort: 443},
		},
	}); err == nil {
		t.Fatal("expected derp_port=443 conflict to fail")
	}
	if err := deploy.ValidateDerpConfig(&config.Config{
		Server: config.ServerConfig{
			NodeDomain: "node.example.com",
			Derp:       config.ServerDerpConfig{Enabled: true, UseCaddyL4: new(false)},
		},
	}); err == nil {
		t.Fatal("expected missing domain & server_ip when enabled to fail")
	}

	// 2. PreviewCaddyfile L4 SNI passthrough preserves exact tls1.3 HTTP count.
	cfgWithDerp := &config.Config{
		Server: config.ServerConfig{
			NodeDomain:     "node.example.com",
			SubstoreDomain: "sub.example.com",
			ServerIP:       "198.51.100.10",
			CFDNSKey:       "cf-test-token",
			Sni:            "swdist.apple.com",
			Derp: config.ServerDerpConfig{
				Enabled:    true,
				Domain:     "derp.example.com",
				DerpPort:   3443,
				UseCaddyL4: new(true),
			},
		},
	}
	rendered, err := deploy.PreviewCaddyfile(cfgWithDerp)
	if err != nil {
		t.Fatalf("PreviewCaddyfile failed: %v", err)
	}
	if !strings.Contains(rendered, "@tailscale_derp") || !strings.Contains(rendered, "sni derp.example.com") || !strings.Contains(rendered, "proxy 127.0.0.1:3443") {
		t.Fatalf("Caddyfile missing @tailscale_derp L4 passthrough:\n%s", rendered)
	}
	if strings.Index(rendered, "@tailscale_derp") > strings.Index(rendered, "@http_domains") {
		t.Fatal("@tailscale_derp matcher must appear before @http_domains")
	}
	if got := strings.Count(rendered, "protocols tls1.3"); got != 3 {
		t.Fatalf("protocols tls1.3 count = %d, want 3 (Caddy L4 passthrough must not add HTTP sites)", got)
	}

	// 3. BuildDerpMapJSON produces valid Tailscale ACL derpMap JSON.
	mapJSON, err := deploy.BuildTailscaleDerpMapJSON(cfgWithDerp)
	if err != nil {
		t.Fatalf("BuildTailscaleDerpMapJSON failed: %v", err)
	}
	var parsed struct {
		OmitDefaultRegions bool `json:"OmitDefaultRegions"`
		Regions            map[string]struct {
			RegionID   int    `json:"RegionID"`
			RegionCode string `json:"RegionCode"`
			Nodes      []struct {
				Name     string `json:"Name"`
				RegionID int    `json:"RegionID"`
				HostName string `json:"HostName"`
				STUNPort int    `json:"STUNPort"`
				DERPPort int    `json:"DERPPort"`
			} `json:"Nodes"`
		} `json:"Regions"`
	}
	if err := json.Unmarshal([]byte(mapJSON), &parsed); err != nil {
		t.Fatalf("invalid derpMap JSON: %v\n%s", err, mapJSON)
	}
	reg, ok := parsed.Regions["901"]
	if !ok || len(reg.Nodes) != 1 || reg.Nodes[0].HostName != "derp.example.com" || reg.Nodes[0].STUNPort != 3478 || reg.Nodes[0].DERPPort != 443 {
		t.Fatalf("unexpected derpMap content: %+v", parsed)
	}

	// 4. Full Apply + RenewCert + Disable lifecycle with mocks.
	tmpCA := t.TempDir()
	bundle, err := acmedns.IssueLocalLeafCert(tmpCA, []string{"derp.example.com"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "derper")
	unitPath := filepath.Join(t.TempDir(), "derper.service")
	mockMgr := servicemgr.NewMock()

	var installCount, acmeCount, caddySyncCount atomic.Int32
	mgr := deploy.NewDerpManager(deploy.DerpDeps{
		StateDir:   stateDir,
		BinPath:    binPath,
		UnitPath:   unitPath,
		ServiceMgr: mockMgr,
		CaddySyncFunc: func(_ *config.Config) error {
			caddySyncCount.Add(1)
			return nil
		},
		ACMEObtainFunc: func(_ context.Context, token, email string, domains []string) ([]byte, []byte, error) {
			acmeCount.Add(1)
			if token != "cf-test-token" || !slices.Contains(domains, "derp.example.com") {
				return nil, nil, context.Canceled
			}
			return bundle.CertPEM, bundle.KeyPEM, nil
		},
		InstallDerperFunc: func(_ context.Context, dest string, _ *config.Config) (string, error) {
			installCount.Add(1)
			raw := make([]byte, 32)
			_, _ = rand.Read(raw)
			if err := os.WriteFile(dest, raw, 0755); err != nil {
				return "", err
			}
			return "derper-v1.0", nil
		},
	})

	res, err := mgr.Apply(t.Context(), cfgWithDerp)
	if err != nil || !res.OK || !res.Status.Running || !res.Status.BinaryInstalled || !res.Status.CertReady {
		t.Fatalf("DerpManager Apply failed: err=%v res=%+v", err, res)
	}
	if installCount.Load() != 1 || acmeCount.Load() != 1 || caddySyncCount.Load() != 1 {
		t.Fatalf("unexpected counts: install=%d acme=%d caddySync=%d", installCount.Load(), acmeCount.Load(), caddySyncCount.Load())
	}
	keyInfo, err := os.Stat(filepath.Join(stateDir, "certs", "derp.example.com.key"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("derp key perm = %v (err=%v), want 0600", keyInfo.Mode().Perm(), err)
	}
	unitBytes, err := os.ReadFile(unitPath)
	if err != nil || !strings.Contains(string(unitBytes), "--certmode=manual") || !strings.Contains(string(unitBytes), "--verify-clients") || !strings.Contains(string(unitBytes), "-a=127.0.0.1:3443") {
		t.Fatalf("unexpected systemd unit:\n%s\nerr=%v", string(unitBytes), err)
	}

	// Second Apply reuses existing binary & valid cert.
	if _, err := mgr.Apply(t.Context(), cfgWithDerp); err != nil {
		t.Fatal(err)
	}
	if installCount.Load() != 1 || acmeCount.Load() != 1 {
		t.Fatalf("expected second Apply to reuse binary and valid cert, got install=%d acme=%d", installCount.Load(), acmeCount.Load())
	}

	// RenewCert forces ACME renewal.
	if _, err := mgr.RenewCert(t.Context(), cfgWithDerp); err != nil {
		t.Fatal(err)
	}
	if acmeCount.Load() != 2 {
		t.Fatalf("expected RenewCert to re-issue cert (acme=%d)", acmeCount.Load())
	}

	// Disable stops and disables systemd unit.
	disCfg := cfgWithDerp.Clone()
	disCfg.Server.Derp.Enabled = false
	disRes, err := mgr.Disable(t.Context(), disCfg)
	if err != nil || !disRes.OK || disRes.Status.Running {
		t.Fatalf("Disable failed: err=%v res=%+v", err, disRes)
	}
}
