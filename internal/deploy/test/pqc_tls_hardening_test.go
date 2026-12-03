// 文件职责：验证 Caddyfile 全量 HTTPS 站点收敛至 TLS 1.3（保障 X25519MLKEM768 混合后量子密钥交换）及证书体检对回环 TLS 握手 PQC 状态的识别。
package deploy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
)

func TestPreviewCaddyfile_EnforcesTLS13AcrossAllHTTPSBlocks(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		cfg            *config.Config
		wantTLS13Count int
	}{
		{
			name: "dual_domain_with_public_ip_shortlived",
			cfg: &config.Config{
				Server: config.ServerConfig{
					NodeDomain:     "node.example.com",
					SubstoreDomain: "sub.example.com",
					ServerIP:       "198.51.100.10",
					CFDNSKey:       "cf-test-token",
					Sni:            "swdist.apple.com",
				},
			},
			wantTLS13Count: 3, // sub.example.com + node.example.com + public IP :9445
		},
		{
			name: "single_domain_with_fallback_internal_tls",
			cfg: &config.Config{
				Server: config.ServerConfig{
					NodeDomain: "node.example.com",
					CFDNSKey:   "cf-test-token",
					Sni:        "swdist.apple.com",
				},
			},
			wantTLS13Count: 2, // single domain :9443 + fallback :9445 internal
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rendered, err := deploy.PreviewCaddyfile(tc.cfg)
			if err != nil {
				t.Fatalf("PreviewCaddyfile err = %v", err)
			}
			gotCount := strings.Count(rendered, "protocols tls1.3")
			if gotCount != tc.wantTLS13Count {
				t.Fatalf("expected %d occurrences of 'protocols tls1.3', got %d\n--- Caddyfile ---\n%s", tc.wantTLS13Count, gotCount, rendered)
			}
		})
	}
}

func TestFormatTLSHandshake_PQCKexClassification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		state    tls.ConnectionState
		wantVer  string
		wantKex  string
		wantPQC  bool
	}{
		{"tls13_x25519mlkem768", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, "TLS 1.3", "X25519MLKEM768", true},
		{"tls13_secp256r1mlkem768", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP256r1MLKEM768}, "TLS 1.3", "SecP256r1MLKEM768", true},
		{"tls13_secp384r1mlkem1024", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP384r1MLKEM1024}, "TLS 1.3", "SecP384r1MLKEM1024", true},
		{"tls13_mlkem1024", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024}, "TLS 1.3", "MLKEM1024", true},
		{"tls13_classical_x25519", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, "TLS 1.3", "X25519", false},
		{"tls12_classical_x25519", tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519}, "TLS 1.2", "X25519", false},
		{"zero_state", tls.ConnectionState{}, "", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ver, kex, pqc := deploy.FormatTLSHandshake(tc.state)
			if ver != tc.wantVer || kex != tc.wantKex || pqc != tc.wantPQC {
				t.Fatalf("FormatTLSHandshake(%+v) = (%q, %q, %v), want (%q, %q, %v)", tc.state, ver, kex, pqc, tc.wantVer, tc.wantKex, tc.wantPQC)
			}
		})
	}
}

func makeLoopbackTestCert(t *testing.T, domain string) (tls.Certificate, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"Test ACME"}},
		Issuer:       pkix.Name{CommonName: "Test CA", Organization: []string{"Test ACME"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return pair, certPEM
}

func startOneShotTLSServer(t *testing.T, tlsCfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c *tls.Conn) {
				defer c.Close()
				_ = c.Handshake()
			}(conn.(*tls.Conn))
		}
	}()
	return ln.Addr().String()
}

func TestInspectServerCertsWithOptions_LoopbackTLSReportsPQC(t *testing.T) {
	t.Parallel()

	domain := "node.example.com"
	pair, certPEM := makeLoopbackTestCert(t, domain)
	pqcAddr := startOneShotTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	})
	tls12Addr := startOneShotTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})

	cfg := &config.Config{Server: config.ServerConfig{NodeDomain: domain}}

	// 1. Loopback-only TLS 1.3 probe reports PQC X25519MLKEM768
	emptyRoot := t.TempDir()
	resLoopback := deploy.InspectServerCertsWithOptions(cfg, deploy.InspectCertOptions{
		CertRoots:    []string{emptyRoot},
		LoopbackAddr: pqcAddr,
	})
	if len(resLoopback) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(resLoopback))
	}
	if resLoopback[0].Source != "local-tls" || resLoopback[0].TLSVersion != "TLS 1.3" || !resLoopback[0].PQCReady || !strings.Contains(resLoopback[0].KeyExchange, "MLKEM") {
		t.Fatalf("expected PQC TLS 1.3 handshake via local-tls, got %+v", resLoopback[0])
	}

	// 2. Disk cert + live loopback probe enriches TLSVersion/KeyExchange/PQCReady while preserving caddy-disk source
	diskRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(diskRoot, domain+".crt"), certPEM, 0600); err != nil {
		t.Fatalf("write disk cert: %v", err)
	}
	resDisk := deploy.InspectServerCertsWithOptions(cfg, deploy.InspectCertOptions{
		CertRoots:    []string{diskRoot},
		LoopbackAddr: pqcAddr,
	})
	if len(resDisk) != 1 || resDisk[0].Source != "caddy-disk" || !resDisk[0].PQCReady || resDisk[0].TLSVersion != "TLS 1.3" {
		t.Fatalf("expected disk cert enriched with live PQC TLS 1.3 metadata, got %+v", resDisk)
	}

	// 3. DisableTLS skips loopback dial completely
	resOffline := deploy.InspectServerCertsWithOptions(cfg, deploy.InspectCertOptions{
		CertRoots:    []string{diskRoot},
		LoopbackAddr: pqcAddr,
		DisableTLS:   true,
	})
	if len(resOffline) != 1 || resOffline[0].TLSVersion != "" || resOffline[0].KeyExchange != "" || resOffline[0].PQCReady {
		t.Fatalf("expected empty TLS handshake metadata when DisableTLS=true, got %+v", resOffline)
	}

	// 4. Legacy TLS 1.2 server reports TLS 1.2 and PQCReady=false
	resTLS12 := deploy.InspectServerCertsWithOptions(cfg, deploy.InspectCertOptions{
		CertRoots:    []string{emptyRoot},
		LoopbackAddr: tls12Addr,
	})
	if len(resTLS12) != 1 || resTLS12[0].TLSVersion != "TLS 1.2" || resTLS12[0].PQCReady {
		t.Fatalf("expected TLS 1.2 PQCReady=false, got %+v", resTLS12)
	}
}
