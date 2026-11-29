// 文件职责：覆盖 Caddy 独立 systemd 单元/dpkg 脱钩/定制下载、磁盘 PEM 证书扫描、Web 终端 mTLS 证书库迁移、0711/0600 权限收敛与 Caddyfile 原子校验回滚测试。
package deploy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/testkit"
)

func withTempMtlsEnv(t *testing.T) (parentDir, vaultDir, caddyConfDir, caddyMtlsDir string) {
	t.Helper()
	base := t.TempDir()
	parentDir, caddyConfDir = filepath.Join(base, "singctl"), filepath.Join(base, "caddy")
	vaultDir, caddyMtlsDir = filepath.Join(parentDir, "mtls"), filepath.Join(caddyConfDir, "mtls")
	oV, oC, oM, oCA := constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert
	t.Cleanup(func() { constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = oV, oC, oM, oCA })
	constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = vaultDir, caddyConfDir, caddyMtlsDir, filepath.Join(vaultDir, "ca.crt")
	return
}

func TestCaddy_UnitDpkgDownloadURLsAndCertInspect(t *testing.T) {
	t.Parallel()
	unit := deploy.BuildStandaloneCaddyServiceUnit()
	for _, want := range []string{"Type=notify", "User=caddy", "Group=caddy", "ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile", "ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force", "ProtectSystem=full", "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q", want)
		}
	}

	infoDir := t.TempDir()
	conffiles, prerm, postrm := filepath.Join(infoDir, "caddy.conffiles"), filepath.Join(infoDir, "caddy.prerm"), filepath.Join(infoDir, "caddy.postrm")
	_ = os.WriteFile(conffiles, []byte("/etc/caddy/Caddyfile\n"), 0644)
	_ = os.WriteFile(prerm, []byte("#!/bin/sh\ndeb-systemd-invoke stop caddy.service\n"), 0755)
	_ = os.WriteFile(postrm, []byte("#!/bin/sh\nuserdel -r caddy\nrm -rf /var/lib/caddy /etc/caddy\n"), 0755)
	if err := deploy.NeutralizeCaddyDpkgMetadata(infoDir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(conffiles); len(b) != 0 {
		t.Fatalf("conffiles=%q", string(b))
	}
	for _, p := range []string{prerm, postrm} {
		raw, _ := os.ReadFile(p)
		if st, _ := os.Stat(p); string(raw) != "#!/bin/sh\nexit 0\n" || st.Mode().Perm()&0111 == 0 {
			t.Fatalf("neutralized %s mismatch: %q %v", p, string(raw), st.Mode().Perm())
		}
	}

	directR := constant.GitHubRepoURL + "/releases/download/" + constant.CaddyReleaseTag + "/caddy-custom-linux-amd64.tar.gz"
	directL := constant.GitHubRepoURL + "/releases/latest/download/caddy-custom-linux-amd64.tar.gz"
	for _, tc := range []struct {
		cfg  *config.Config
		arch string
		want []string
	}{
		{nil, "amd64", []string{directR, directL}},
		{&config.Config{GitHub: config.GitHubConfig{MirrorURL: "https://mirror.example.com/"}}, "amd64", []string{"https://mirror.example.com/" + directR, directR, "https://mirror.example.com/" + directL, directL}},
		{&config.Config{}, "arm64", []string{constant.GitHubRepoURL + "/releases/download/" + constant.CaddyReleaseTag + "/caddy-custom-linux-arm64.tar.gz", constant.GitHubRepoURL + "/releases/latest/download/caddy-custom-linux-arm64.tar.gz"}},
		{&config.Config{}, "mipsle", nil}, {nil, "", nil},
	} {
		if got := deploy.CaddyCustomDownloadURLs(tc.cfg, tc.arch); !slices.Equal(got, tc.want) {
			t.Fatalf("CaddyCustomDownloadURLs(%q)=%v want %v", tc.arch, got, tc.want)
		}
	}
	if sb, err := os.ReadFile(filepath.Join("..", "scripts", "install_caddy.sh")); err != nil || !strings.Contains(string(sb), "/releases/download/"+constant.CaddyReleaseTag+"/${CADDY_TAR}") || strings.Contains(string(sb), "/releases/latest/download/${CADDY_TAR}") {
		t.Fatalf("install_caddy.sh release channel mismatch: %v", err)
	}

	now := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	mkLeaf := func(na time.Time) *x509.Certificate { return &x509.Certificate{Issuer: pkix.Name{Organization: []string{"Let's Encrypt"}}, NotAfter: na} }
	if h := deploy.SummarizeX509Cert("node.example.com", "代理节点域名", "caddy-disk", mkLeaf(now.Add(65*24*time.Hour)), now); h.Status != "healthy" || h.DaysRemaining != 65 {
		t.Fatalf("healthy=%+v", h)
	}
	if ex := deploy.SummarizeX509Cert("node.example.com", "代理节点域名", "caddy-disk", mkLeaf(now.Add(5*24*time.Hour)), now); ex.Status != "expiring" || ex.DaysRemaining != 5 {
		t.Fatalf("expiring=%+v", ex)
	}
	if dead := deploy.SummarizeX509Cert("node.example.com", "代理节点域名", "caddy-disk", mkLeaf(now.Add(-24*time.Hour)), now); dead.Status != "expired" || len(deploy.InspectServerCerts(nil)) != 0 {
		t.Fatalf("expired/nil=%+v", dead)
	}

	writePEM := func(path string, names []string, na time.Time) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, Issuer: pkix.Name{Organization: []string{"Let's Encrypt"}}, NotBefore: na.Add(-30 * 24 * time.Hour), NotAfter: na, DNSNames: names}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		testkit.WriteFile0600(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	certRoot := t.TempDir()
	certFile := filepath.Join(certRoot, "wildcard/example.crt")
	writePEM(certFile, []string{"*.example.com"}, now.Add(40*24*time.Hour))
	cCfg, cOpts := &config.Config{Server: config.ServerConfig{NodeDomain: "us1.example.com", SubstoreDomain: "missing.other.example"}}, deploy.InspectCertOptions{CertRoots: []string{certRoot}, DisableTLS: true, Now: now}
	if items := deploy.InspectServerCertsWithOptions(cCfg, cOpts); len(items) != 2 || items[0].Status != "missing" || items[1].Status != "healthy" || items[1].Source != "caddy-disk" {
		t.Fatalf("InspectServerCertsWithOptions: %+v", items)
	}
	writePEM(certFile, []string{"*.example.com"}, now.Add(-2*time.Hour))
	if after := deploy.InspectServerCertsWithOptions(cCfg, cOpts); after[1].Status != "expired" {
		t.Fatalf("expected immediate expired reflection: %+v", after[1])
	}
}

func TestMtlsVault_MigratePoolDegradeAndSyncRollback(t *testing.T) {
	parentDir, vaultDir, _, caddyMtlsDir := withTempMtlsEnv(t)
	_ = os.MkdirAll(parentDir, 0700)
	_ = os.Chmod(parentDir, 0700)
	_ = os.MkdirAll(caddyMtlsDir, 0755)
	legacy := map[string]string{"ca.crt": "-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----\n", "client.p12": "TEST-P12-BINARY", "client.crt": "-----BEGIN CERTIFICATE-----\nTEST-CLIENT\n-----END CERTIFICATE-----\n", "client.key": "MOCK-MTLS-CLIENT-KEY-MATERIAL\n"}
	for n, c := range legacy {
		_ = os.WriteFile(filepath.Join(caddyMtlsDir, n), []byte(c), 0644)
	}
	if err := deploy.MigrateLegacyCaddyMtlsToVault(); err != nil {
		t.Fatal(err)
	}
	if pInfo, _ := os.Stat(parentDir); pInfo.Mode().Perm() != 0711 {
		t.Fatalf("parent dir perm=%o", pInfo.Mode().Perm())
	}
	for n, want := range legacy {
		vp := filepath.Join(vaultDir, n)
		b, err := os.ReadFile(vp)
		fi, _ := os.Stat(vp)
		wantPerm := os.FileMode(0600)
		if n == "ca.crt" {
			wantPerm = 0640
		}
		if err != nil || string(b) != want || fi.Mode().Perm() != wantPerm {
			t.Fatalf("vault %s mismatch: %v %o", n, err, fi.Mode().Perm())
		}
	}
	if _, err := os.Stat(caddyMtlsDir); !os.IsNotExist(err) {
		t.Fatal("legacy dir not removed")
	}

	_, vaultDir2, _, caddyMtlsDir2 := withTempMtlsEnv(t)
	cfg := &config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", CFDNSKey: "cf-test-token", Sni: "swdist.apple.com", WebTerminal: config.WebTerminalConfig{Enabled: true, Port: 18080, Path: "/term-test", SSHTunnelPort: 18081, SSHTunnelPath: "/ssh-ws", SSHPort: 2222}}}
	eff := deploy.PrepareRuntimeCaddyConfig(cfg)
	if eff.Server.WebTerminal.Enabled || !cfg.Server.WebTerminal.Enabled {
		t.Fatal("PrepareRuntimeCaddyConfig failed")
	}
	if ren, err := deploy.PreviewCaddyfile(eff); err != nil || strings.Contains(ren, "trust_pool") || strings.Contains(ren, "client_auth") {
		t.Fatalf("degraded Caddyfile: err=%v", err)
	}
	_ = deploy.SaveMtlsBundleToVault(map[string][]byte{"ca.crt": []byte("-----BEGIN CERTIFICATE-----\nVAULT-CA\n-----END CERTIFICATE-----\n"), "client.p12": []byte("P12"), "client.crt": []byte("CRT"), "client.key": []byte("KEY")})
	if res, ready, err := deploy.EnsureCaddyMtlsTrustPool("/etc/caddy/mtls/ca.crt"); err != nil || !ready || res != filepath.Join(vaultDir2, "ca.crt") {
		t.Fatalf("EnsureCaddyMtlsTrustPool=(%q,%v,%v)", res, ready, err)
	}
	if _, err := os.Stat(caddyMtlsDir2); !os.IsNotExist(err) {
		t.Fatal("deprecated caddy mtls dir created")
	}

	_, vaultDir3, caddyConfDir3, caddyMtlsDir3 := withTempMtlsEnv(t)
	_ = os.MkdirAll(caddyMtlsDir3, 0755)
	_ = os.WriteFile(filepath.Join(caddyMtlsDir3, "ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nLEGACY-CA\n-----END CERTIFICATE-----\n"), 0640)
	caddyfile := filepath.Join(caddyConfDir3, "Caddyfile")
	initCF := "trust_pool file " + filepath.Join(caddyMtlsDir3, "ca.crt") + "\n"
	_ = os.WriteFile(caddyfile, []byte(initCF), 0640)
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeStub := func(name, script string) { _ = os.WriteFile(filepath.Join(binDir, name), []byte(script), 0755) }
	cfg.Server.WebTerminal.MtlsCA = "/etc/caddy/mtls/ca.crt"

	writeStub("caddy", "#!/bin/sh\necho bad >&2\nexit 1\n")
	writeStub("system"+"ctl", "#!/bin/sh\nexit 0\n")
	if err := deploy.SyncCaddyfile(cfg); err == nil {
		t.Fatal("expected validate failure")
	}
	if b, _ := os.ReadFile(caddyfile); string(b) != initCF {
		t.Fatal("Caddyfile mutated on validate failure")
	}
	if b, err := os.ReadFile(caddyfile + ".bak"); err != nil || string(b) != initCF {
		t.Fatalf("missing .bak: %v", err)
	}
	writeStub("caddy", "#!/bin/sh\nexit 0\n")
	writeStub("system"+"ctl", "#!/bin/sh\nexit 1\n")
	if err := deploy.SyncCaddyfile(cfg); err == nil {
		t.Fatal("expected reload failure")
	}
	if b, _ := os.ReadFile(caddyfile); string(b) != initCF {
		t.Fatal("Caddyfile not rolled back")
	}
	writeStub("system"+"ctl", "#!/bin/sh\nexit 0\n")
	if err := deploy.SyncCaddyfile(cfg); err != nil {
		t.Fatalf("SyncCaddyfile: %v", err)
	}
	if final, _ := os.ReadFile(caddyfile); !strings.Contains(string(final), "trust_pool file "+filepath.Join(vaultDir3, "ca.crt")) {
		t.Fatalf("missing unified trust_pool:\n%s", string(final))
	}
	if _, err := os.Stat(caddyMtlsDir3); !os.IsNotExist(err) {
		t.Fatal("deprecated caddy mtls dir not cleaned")
	}
}
