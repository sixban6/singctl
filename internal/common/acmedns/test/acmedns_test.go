// 文件职责：覆盖内置私有根 CA 签发/Apple 描述文件生成与纯 Go Cloudflare DNS-01 ACME 客户端测试。
package acmedns_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/common/acmedns"
)

func TestLocalCA_IssueLeafTLSAndMobileConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	ca1, err := acmedns.EnsureLocalCA(dir, "SingCtl Test Root CA")
	if err != nil {
		t.Fatalf("EnsureLocalCA(1): %v", err)
	}
	if ca1.CertPath == "" || ca1.KeyPath == "" {
		t.Fatalf("missing CA paths: %+v", ca1)
	}
	stKey, err := os.Stat(ca1.KeyPath)
	if err != nil || stKey.Mode().Perm() != 0600 {
		t.Fatalf("ca key perm = %v (err=%v), want 0600", stKey.Mode().Perm(), err)
	}
	stCert, err := os.Stat(ca1.CertPath)
	if err != nil || stCert.Mode().Perm() != 0644 {
		t.Fatalf("ca cert perm = %v (err=%v), want 0644", stCert.Mode().Perm(), err)
	}

	// Second call must reuse existing CA without regenerating serial/key.
	ca2, err := acmedns.EnsureLocalCA(dir, "SingCtl Test Root CA")
	if err != nil {
		t.Fatalf("EnsureLocalCA(2): %v", err)
	}
	if string(ca1.CertPEM) != string(ca2.CertPEM) {
		t.Fatal("EnsureLocalCA should be idempotent and reuse existing CA")
	}

	// Issue SAN leaf cert with wildcards, hostnames, and private IPs.
	leaf, err := acmedns.IssueLocalLeafCert(dir, []string{"*.home", "home", "gw.home", "192.168.1.1", "127.0.0.1"}, 365)
	if err != nil {
		t.Fatalf("IssueLocalLeafCert: %v", err)
	}
	stLeafKey, err := os.Stat(leaf.KeyPath)
	if err != nil || stLeafKey.Mode().Perm() != 0600 {
		t.Fatalf("leaf key perm = %v (err=%v), want 0600", stLeafKey.Mode().Perm(), err)
	}

	summary, err := acmedns.InspectCertFile(leaf.CertPath)
	if err != nil {
		t.Fatalf("InspectCertFile: %v", err)
	}
	if !summary.Valid || summary.DaysRemaining < 300 || !slices.Contains(summary.SANs, "gw.home") || !slices.Contains(summary.SANs, "192.168.1.1") {
		t.Fatalf("unexpected leaf cert summary: %+v", summary)
	}

	// Verify real TLS 1.3 handshake against CA pool.
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(ca1.CertPEM) {
		t.Fatal("failed to append CA PEM")
	}
	pair, err := tls.LoadX509KeyPair(leaf.CertPath, leaf.KeyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    caPool,
		ServerName: "gw.home",
	})
	if err != nil {
		t.Fatalf("tls.Dial trusted by local CA failed: %v", err)
	}
	_ = c.Close()

	// Apple mobileconfig XML sanity check.
	mc, err := acmedns.BuildAppleMobileConfig(ca1.CertPEM, "SingCtl Local Root CA")
	if err != nil {
		t.Fatalf("BuildAppleMobileConfig: %v", err)
	}
	if !strings.Contains(string(mc), "<plist") || !strings.Contains(string(mc), "com.apple.security.root") || !strings.Contains(string(mc), "<data>") {
		t.Fatalf("unexpected mobileconfig output:\n%s", string(mc))
	}
}

func TestCloudflareDNS01_ChallengeLifecycleAndCleanup(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var createdRecords []string
	var deletedIDs []string
	var recordDeleted bool

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"invalid token"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones") && !strings.Contains(r.URL.Path, "/dns_records"):
			name := r.URL.Query().Get("name")
			if name == "example.com" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-123","name":"example.com"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			createdRecords = append(createdRecords, body.Name+"="+body.Content)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec-999"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-123/dns_records/rec-999":
			mu.Lock()
			deletedIDs = append(deletedIDs, "rec-999")
			recordDeleted = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec-999"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfSrv.Close()

	// Reject empty/invalid token or forbidden domain.
	badClient := acmedns.NewCloudflareDNS01Client("bad\ntoken", acmedns.CFOptions{
		CFAPIBaseURL: cfSrv.URL,
	})
	if err := badClient.Validate(); err == nil {
		t.Fatal("expected newline token validation error")
	}

	client := acmedns.NewCloudflareDNS01Client("cf-test-token", acmedns.CFOptions{
		CFAPIBaseURL:       cfSrv.URL,
		HTTPClient:         cfSrv.Client(),
		PropagationTimeout: 2 * time.Second,
		PollInterval:       10 * time.Millisecond,
		LookupTXT: func(_ string) ([]string, error) {
			return []string{"acme-txt-token-val"}, nil
		},
	})

	cleanup, err := client.PresentAndWait(t.Context(), "router.example.com", "acme-txt-token-val")
	if err != nil {
		t.Fatalf("PresentAndWait failed: %v", err)
	}
	if err := cleanup(t.Context()); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(createdRecords, "_acme-challenge.router.example.com=acme-txt-token-val") || !recordDeleted || !slices.Contains(deletedIDs, "rec-999") {
		t.Fatalf("unexpected Cloudflare DNS-01 lifecycle: created=%v deleted=%v", createdRecords, deletedIDs)
	}

	// InspectCertFile error handling for missing file.
	if _, err := acmedns.InspectCertFile(filepath.Join(t.TempDir(), "missing.crt")); err == nil {
		t.Fatal("expected error for missing cert file")
	}
}

func TestInspectCertPEM_ParsesSANsAndExpiry(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "derp.example.com"},
		DNSNames:     []string{"derp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum, err := acmedns.InspectCertPEM(certPEM)
	if err != nil || !sum.Valid || sum.DaysRemaining < 1 || !slices.Contains(sum.SANs, "derp.example.com") {
		t.Fatalf("InspectCertPEM = %+v, err=%v", sum, err)
	}
}

func TestCloudflareDNS01_ListZones(t *testing.T) {
	t.Parallel()

	var authMode string
	var mu sync.Mutex
	setMode := func(m string) { mu.Lock(); authMode = m; mu.Unlock() }
	getMode := func() string { mu.Lock(); defer mu.Unlock(); return authMode }

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/zones" || r.URL.Query().Get("status") != "active" || r.URL.Query().Get("per_page") != "50" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer cf-zone-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Invalid access token"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch getMode() {
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Forbidden"}]}`))
		case "empty":
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		default:
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"Example.COM.","status":"active"},{"id":"z2","name":"home.example.org","status":"active"}]}`))
		}
	}))
	defer cfSrv.Close()

	// 1. Happy path: parses, normalizes, and returns active zones.
	cli := acmedns.NewCloudflareDNS01Client("cf-zone-token", acmedns.CFOptions{
		CFAPIBaseURL: cfSrv.URL,
		HTTPClient:   cfSrv.Client(),
	})
	zones, err := cli.ListZones(t.Context())
	if err != nil || len(zones) != 2 || zones[0].ID != "z1" || zones[0].Name != "example.com" || zones[0].Status != "active" || zones[1].Name != "home.example.org" {
		t.Fatalf("ListZones happy path failed: err=%v zones=%+v", err, zones)
	}

	// 2. Empty zones returns clean error.
	setMode("empty")
	if _, err := cli.ListZones(t.Context()); err == nil {
		t.Fatal("expected error when Cloudflare returns zero active zones")
	}

	// 3. HTTP 403 returns clean permission error without leaking token.
	setMode("forbidden")
	if _, err := cli.ListZones(t.Context()); err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "cf-zone-token") {
		t.Fatalf("expected 403 error without secret leak, got %v", err)
	}

	// 4. HTTP 401 returns clean auth error without leaking token.
	setMode("ok")
	badAuth := acmedns.NewCloudflareDNS01Client("wrong-secret-token", acmedns.CFOptions{
		CFAPIBaseURL: cfSrv.URL,
		HTTPClient:   cfSrv.Client(),
	})
	if _, err := badAuth.ListZones(t.Context()); err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong-secret-token") {
		t.Fatalf("expected 401 error without secret leak, got %v", err)
	}

	// 5. Empty or malformed token fails client-side validation before network call.
	for _, tok := range []string{"", "   ", "tok\nnewline"} {
		badCli := acmedns.NewCloudflareDNS01Client(tok, acmedns.CFOptions{CFAPIBaseURL: cfSrv.URL, HTTPClient: cfSrv.Client()})
		if _, err := badCli.ListZones(t.Context()); err == nil {
			t.Errorf("expected validation error for token %q", tok)
		}
	}
}

func TestParseDoHTXTResponse_AndDoHLookupFallback(t *testing.T) {
	t.Parallel()

	// 1. Parse single quoted, multi-chunk quoted, unquoted, and ignore non-TXT (type != 16).
	raw := []byte(`{
		"Status": 0,
		"Answer": [
			{"name": "_acme-challenge.example.com", "type": 1, "data": "192.0.2.1"},
			{"name": "_acme-challenge.example.com", "type": 16, "data": "\"token-one\""},
			{"name": "_acme-challenge.example.com", "type": 16, "data": "\"chunkA\" \"chunkB\""},
			{"name": "_acme-challenge.example.com", "type": 16, "data": "unquoted-val"}
		]
	}`)
	txts, err := acmedns.ParseDoHTXTResponse(raw)
	if err != nil {
		t.Fatalf("ParseDoHTXTResponse: %v", err)
	}
	want := []string{"token-one", "chunkAchunkB", "unquoted-val"}
	if !slices.Equal(txts, want) {
		t.Fatalf("ParseDoHTXTResponse = %v, want %v", txts, want)
	}

	// 2. DoH lookup queries primary endpoint and falls back to secondary endpoint on primary error.
	var cfHits, googHits int
	var mu sync.Mutex
	badDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		cfHits++
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badDoH.Close()

	goodDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		googHits++
		mu.Unlock()
		if r.URL.Query().Get("name") != "_acme-challenge.lan.example.com" || r.URL.Query().Get("type") != "TXT" || r.Header.Get("Accept") != "application/dns-json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":16,"data":"\"doh-txt-ok\""}]}`))
	}))
	defer goodDoH.Close()

	cfAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones"):
			if r.URL.Query().Get("name") == "example.com" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/z1/dns_records/r1":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"r1"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfAPI.Close()

	cli := acmedns.NewCloudflareDNS01Client("cf-test-token", acmedns.CFOptions{
		CFAPIBaseURL:       cfAPI.URL,
		DoHEndpoints:       []string{badDoH.URL, goodDoH.URL},
		HTTPClient:         goodDoH.Client(),
		PropagationTimeout: 3 * time.Second,
		PollInterval:       10 * time.Millisecond,
	})
	cleanup, err := cli.PresentAndWait(t.Context(), "lan.example.com", "doh-txt-ok")
	if err != nil {
		t.Fatalf("PresentAndWait via DoH fallback failed: %v", err)
	}
	if err := cleanup(t.Context()); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	mu.Lock()
	if cfHits == 0 || googHits == 0 {
		t.Fatalf("expected primary DoH attempt + secondary DoH fallback, got cf=%d goog=%d", cfHits, googHits)
	}
	mu.Unlock()
}

func TestCloudflareDNS01_FindZonePreservesError_AccountKeyPersist_And365DayLeaf(t *testing.T) {
	t.Parallel()

	// 1. findZoneID must preserve real Cloudflare API error (403) instead of swallowing it as "not found".
	errCF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Forbidden"}]}`))
	}))
	defer errCF.Close()
	errCli := acmedns.NewCloudflareDNS01Client("cf-test-token", acmedns.CFOptions{
		CFAPIBaseURL: errCF.URL,
		HTTPClient:   errCF.Client(),
	})
	if _, err := errCli.PresentAndWait(t.Context(), "lan.example.com", "v"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected preserved 403 Cloudflare error from findZoneID, got %v", err)
	}

	// 2. Account key persistence creates 0600 file and reuses identical key across calls.
	acctPath := filepath.Join(t.TempDir(), "acme-cf", "account.key")
	k1, err := acmedns.LoadOrCreateACMEAccountKey(acctPath)
	if err != nil || k1 == nil {
		t.Fatalf("LoadOrCreateACMEAccountKey(1): %v", err)
	}
	fi, err := os.Stat(acctPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("account.key perm = %v (err=%v), want 0600", fi.Mode().Perm(), err)
	}
	k2, err := acmedns.LoadOrCreateACMEAccountKey(acctPath)
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("LoadOrCreateACMEAccountKey(2) did not reuse saved key: err=%v", err)
	}

	// 3. Default IssueLocalLeafCert validity (validDays=0) must be 365 days (strictly <= 397 days for Apple/Chrome compliance).
	leaf, err := acmedns.IssueLocalLeafCert(t.TempDir(), []string{"singctl.home"}, 0)
	if err != nil {
		t.Fatalf("IssueLocalLeafCert(default): %v", err)
	}
	sum, err := acmedns.InspectCertFile(leaf.CertPath)
	if err != nil {
		t.Fatalf("InspectCertFile: %v", err)
	}
	if dur := sum.NotAfter.Sub(sum.NotBefore); dur > 366*24*time.Hour || dur < 364*24*time.Hour {
		t.Fatalf("default local leaf cert lifetime = %v, want ~365d (strictly < 398d)", dur)
	}
}

func TestCloudflareDNS01_ObtainCertificate_BatchWildcardApexAndCSRCN(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var createdTXTs []string
	var deletedIDs []string
	var txtsAtFirstAccept int
	var gotCSRCN string
	var gotCSRSANs []string

	// Mock Cloudflare DNS API + DoH server that serves all currently active TXT records.
	activeTXTs := map[string]string{}
	var recSeq int
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns-query":
			mu.Lock()
			var answers []map[string]any
			for _, v := range activeTXTs {
				answers = append(answers, map[string]any{"type": 16, "data": `"` + v + `"`})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": answers})
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			var body struct {
				Name    string `json:"name"`
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			recSeq++
			id := fmt.Sprintf("rec-%d", recSeq)
			activeTXTs[id] = body.Content
			createdTXTs = append(createdTXTs, body.Name+"="+body.Content)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":%q}}`, id)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/")
			mu.Lock()
			delete(activeTXTs, id)
			deletedIDs = append(deletedIDs, id)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":%q}}`, id)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfSrv.Close()

	// Minimal offline RFC 8555 ACME mock server issuing a cert from the submitted CSR.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Mock ACME CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var issuedCertPEM []byte
	var acmeSrv *httptest.Server
	acmeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce-12345")
		w.Header().Set("Content-Type", "application/json")
		base := acmeSrv.URL
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   base + "/nonce",
				"newAccount": base + "/acct",
				"newOrder":   base + "/order",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/acct":
			w.Header().Set("Location", base+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/order":
			w.Header().Set("Location", base+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": []string{base + "/authz/wild", base + "/authz/apex"},
				"finalize":       base + "/finalize",
			})
		case "/order/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "ready",
				"authorizations": []string{base + "/authz/wild", base + "/authz/apex"},
				"finalize":       base + "/finalize",
			})
		case "/authz/wild":
			mu.Lock()
			status := "pending"
			if txtsAtFirstAccept > 0 {
				status = "valid"
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     status,
				"identifier": map[string]string{"type": "dns", "value": "*.lan.example.com"},
				"challenges": []map[string]any{{"type": "dns-01", "status": status, "url": base + "/chal/wild", "token": "tok-wild"}},
			})
		case "/authz/apex":
			mu.Lock()
			status := "pending"
			if txtsAtFirstAccept > 0 {
				status = "valid"
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     status,
				"identifier": map[string]string{"type": "dns", "value": "lan.example.com"},
				"challenges": []map[string]any{{"type": "dns-01", "status": status, "url": base + "/chal/apex", "token": "tok-apex"}},
			})
		case "/chal/wild", "/chal/apex":
			mu.Lock()
			if txtsAtFirstAccept == 0 {
				txtsAtFirstAccept = len(activeTXTs)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "dns-01", "status": "valid", "url": base + r.URL.Path})
		case "/finalize":
			var jws struct {
				Payload string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&jws)
			rawPay, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var req struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(rawPay, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, pErr := x509.ParseCertificateRequest(csrDER)
			if pErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotCSRCN = csr.Subject.CommonName
			gotCSRSANs = slices.Clone(csr.DNSNames)
			mu.Unlock()
			leafTpl := &x509.Certificate{
				SerialNumber: big.NewInt(9), Subject: csr.Subject, DNSNames: csr.DNSNames,
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour),
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, caCert, csr.PublicKey, caKey)
			issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "certificate": base + "/cert/1"})
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(issuedCertPEM)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer acmeSrv.Close()

	acctPath := filepath.Join(t.TempDir(), "acme-cf", "account.key")
	cli := acmedns.NewCloudflareDNS01Client("cf-test-token", acmedns.CFOptions{
		CFAPIBaseURL:       cfSrv.URL,
		ACMEDirectoryURL:   acmeSrv.URL + "/directory",
		DoHEndpoints:       []string{cfSrv.URL + "/dns-query"},
		AccountKeyPath:     acctPath,
		HTTPClient:         acmeSrv.Client(),
		PropagationTimeout: 3 * time.Second,
		PollInterval:       10 * time.Millisecond,
	})

	// Pass wildcard FIRST to prove CSR CommonName still chooses non-wildcard apex "lan.example.com"!
	certPEM, keyPEM, err := cli.ObtainCertificate(t.Context(), "", []string{"*.lan.example.com", "lan.example.com"})
	if err != nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatalf("ObtainCertificate batch wildcard+apex failed: err=%v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(createdTXTs) != 2 || txtsAtFirstAccept != 2 || len(deletedIDs) != 2 {
		t.Fatalf("expected batch creation of 2 TXT records before first Accept and full cleanup: created=%v atFirstAccept=%d deleted=%v",
			createdTXTs, txtsAtFirstAccept, deletedIDs)
	}
	if gotCSRCN != "lan.example.com" || !slices.Contains(gotCSRSANs, "*.lan.example.com") || !slices.Contains(gotCSRSANs, "lan.example.com") {
		t.Fatalf("expected non-wildcard CSR CN lan.example.com, got CN=%q SANs=%v", gotCSRCN, gotCSRSANs)
	}
	fi, statErr := os.Stat(acctPath)
	if statErr != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("account.key must be persisted with 0600 perms: statErr=%v perm=%v", statErr, fi.Mode().Perm())
	}
}
