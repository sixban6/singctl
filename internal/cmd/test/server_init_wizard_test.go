//go:build !lite

// 文件职责：测试服务端首次交互/非交互初始化向导（最少交互决策、cf_token 前置校验、Cloudflare 自动选域与灰云 DNS、强制人工确认 SSH 公钥、3秒倒计时总览与 --deploy）。
package cmd_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

const (
	testFakeSSHPubKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestOnly user@example"
	testFakeSSHPubKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecondTestKeyMaterialForAppendOnly laptop@work"
)

type recordedCFWrite struct {
	Type, Name, Content string
	Proxied             bool
}

func newMockCFWizardServer(t *testing.T, zones []fleet.CFZone) (*httptest.Server, *[]recordedCFWrite) {
	t.Helper()
	var mu sync.Mutex
	var writes []recordedCFWrite
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer cf-test-valid-token-1234567890" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok-1","status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": zones})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/dns_records"):
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/dns_records"):
			var rec recordedCFWrite
			_ = json.NewDecoder(r.Body).Decode(&rec)
			mu.Lock()
			writes = append(writes, rec)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rec-new", "type": rec.Type, "name": rec.Name, "content": rec.Content, "proxied": rec.Proxied}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &writes
}

func baseWizardDeps(srv *httptest.Server, stdin, authPath string, out *bytes.Buffer, deployCalled *bool) cmd.ServerInitDeps {
	deps := cmd.ServerInitDeps{
		In: strings.NewReader(stdin), Out: out, DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
		DetectNodeTag: func(string) string { return "los" }, LookupIP: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
		RunPreflight: func(*config.Config, bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil }, NoDelay: true,
	}
	if srv != nil {
		deps.CFClient = &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()}
	}
	if authPath != "" {
		deps.AuthKeysPaths = []string{authPath}
	}
	if deployCalled != nil {
		deps.DeployFunc = func() error { *deployCalled = true; return nil }
	}
	return deps
}

func TestWizardHelpers_ValidationDomainAndSSHKeys(t *testing.T) {
	for _, tc := range []struct{ tok, wantErr string }{
		{"", "空"}, {"your_cloudflare_api_token", "占位符"}, {"0123456789abcdef0123456789abcdef01234", "Global API Key"},
		{"cf test token", "空白"}, {"abc123", "过短"}, {"cf-test-valid-token-1234567890", ""},
	} {
		err := cmd.ValidateCFTokenFormat(tc.tok)
		if (tc.wantErr == "" && err != nil) || (tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr))) {
			t.Fatalf("ValidateCFTokenFormat(%q) = %v, want %q", tc.tok, err, tc.wantErr)
		}
	}
	if cmd.ResolveInitDomainInput("", "los.cdn.example.com", "example.com") != "los.cdn.example.com" ||
		cmd.ResolveInitDomainInput("us1", "los.cdn.example.com", "example.com") != "us1.cdn.example.com" ||
		cmd.ResolveInitDomainInput("MyNode.Example.COM.", "los.cdn.example.com", "example.com") != "mynode.example.com" {
		t.Fatal("ResolveInitDomainInput mismatch")
	}
	if cmd.ValidateSSHPublicKeyLine("not-a-key") == nil || cmd.ValidateSSHPublicKeyLine(testFakeSSHPubKey+"\nrm -rf /") == nil || cmd.ValidateSSHPublicKeyLine(testFakeSSHPubKey) != nil {
		t.Fatal("ValidateSSHPublicKeyLine mismatch")
	}
	authPath := filepath.Join(t.TempDir(), "ssh", "authorized_keys")
	for _, k := range []string{testFakeSSHPubKey, testFakeSSHPubKey, testFakeSSHPubKey2} {
		if err := cmd.AppendAuthorizedKey0600(authPath, k); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(authPath)
	dfi, _ := os.Stat(filepath.Dir(authPath))
	testkit.AssertPerm0600(t, authPath)
	if strings.Count(string(raw), "ssh-ed25519") != 2 || dfi.Mode().Perm() != 0700 {
		t.Fatalf("authorized_keys count/dir mismatch: dir=%04o", dfi.Mode().Perm())
	}
	keys, target := cmd.ListAuthorizedKeys([]string{authPath})
	if target != authPath || len(keys) != 2 || keys[0].Comment != "user@example" || keys[1].Comment != "laptop@work" || !strings.Contains(keys[0].Preview, "...") {
		t.Fatalf("ListAuthorizedKeys = (%+v, %q)", keys, target)
	}
}

func TestRunServerInitWizard_Flows(t *testing.T) {
	runWiz := func(t *testing.T, zones []fleet.CFZone, cfgPath, authPath, stdin string, flags cmd.ServerInitFlags, seedKey bool, mut func(*cmd.ServerInitDeps)) (string, []recordedCFWrite, bool) {
		t.Helper()
		var srv *httptest.Server
		var writes *[]recordedCFWrite
		if zones != nil {
			srv, writes = newMockCFWizardServer(t, zones)
		}
		if seedKey && authPath != "" {
			_ = cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey)
		}
		var out bytes.Buffer
		var deployed bool
		deps := baseWizardDeps(srv, stdin, authPath, &out, &deployed)
		if mut != nil {
			mut(&deps)
		}
		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, flags, deps); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		var gotW []recordedCFWrite
		if writes != nil {
			gotW = *writes
		}
		return out.String(), gotW, deployed
	}

	t.Run("first_time_single_zone_and_anti_lockout", func(t *testing.T) {
		dir := t.TempDir()
		authPath := filepath.Join(dir, "authorized_keys")
		out, writes, deployed := runWiz(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}}, filepath.Join(dir, "singctl.yaml"), authPath,
			"0123456789abcdef0123456789abcdef01234\ncf-test-valid-token-1234567890\n\n"+testFakeSSHPubKey+"\n\n",
			cmd.ServerInitFlags{Deploy: true}, false, func(d *cmd.ServerInitDeps) { d.CountdownSeconds = 3 })
		for _, want := range []string{"Edit zone DNS", "Global API Key", "禁止直接回车跳过", "los.cdn.example.com", "部署方案总览", "443"} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in:\n%s", want, out)
			}
		}
		if !deployed || len(writes) != 1 || writes[0].Name != "los.cdn.example.com" || writes[0].Type != "A" || writes[0].Content != "203.0.113.10" || writes[0].Proxied {
			t.Fatalf("deployed=%v writes=%+v", deployed, writes)
		}
		if b, err := os.ReadFile(authPath); err != nil || !strings.Contains(string(b), "user@example") {
			t.Fatalf("authPath=%q err=%v", string(b), err)
		}
	})

	t.Run("existing_ssh_confirm_and_append", func(t *testing.T) {
		zones := []fleet.CFZone{{ID: "z1", Name: "example.com"}}
		outA, _, _ := runWiz(t, zones, filepath.Join(t.TempDir(), "singctl.yaml"), filepath.Join(t.TempDir(), "authorized_keys"), "cf-test-valid-token-1234567890\n1\n\n", cmd.ServerInitFlags{}, true, nil)
		if !strings.Contains(outA, "user@example") || !strings.Contains(outA, "SSH 公钥防锁死确认") {
			t.Fatalf("missing confirm:\n%s", outA)
		}
		authB := filepath.Join(t.TempDir(), "authorized_keys")
		_, _, _ = runWiz(t, zones, filepath.Join(t.TempDir(), "singctl.yaml"), authB, "cf-test-valid-token-1234567890\n2\n"+testFakeSSHPubKey2+"\n\n", cmd.ServerInitFlags{}, true, nil)
		if rawB, _ := os.ReadFile(authB); !strings.Contains(string(rawB), "user@example") || !strings.Contains(string(rawB), "laptop@work") {
			t.Fatalf("expected both SSH keys:\n%s", string(rawB))
		}
	})

	t.Run("multi_zone_and_existing_token_reuse", func(t *testing.T) {
		zones := []fleet.CFZone{{ID: "z1", Name: "example.com"}, {ID: "z2", Name: "example.org"}}
		auth := filepath.Join(t.TempDir(), "authorized_keys")
		_, writes, _ := runWiz(t, zones, filepath.Join(t.TempDir(), "singctl.yaml"), auth, "cf-test-valid-token-1234567890\n2\n1\n\n", cmd.ServerInitFlags{}, true, nil)
		if len(writes) != 1 || writes[0].Name != "los.cdn.example.org" {
			t.Fatalf("writes=%+v", writes)
		}
		cfgPath := testkit.NewTempConfig(t, &config.Config{Server: config.ServerConfig{NodeDomain: "existing.cdn.example.com", CFDNSKey: "cf-test-valid-token-1234567890", NodeTag: "sjc"}})
		out2, _, _ := runWiz(t, zones, cfgPath, auth, "1\n\n", cmd.ServerInitFlags{}, false, func(d *cmd.ServerInitDeps) { d.DetectNodeTag = func(string) string { return "sjc" } })
		if strings.Contains(out2, "请输入 Cloudflare API Token") || !strings.Contains(out2, "SSH 公钥防锁死确认") {
			t.Fatalf("unexpected reuse output:\n%s", out2)
		}
	})

	t.Run("summary_edit_and_quit", func(t *testing.T) {
		zones := []fleet.CFZone{{ID: "z1", Name: "example.com"}}
		auth, cfgEdit := filepath.Join(t.TempDir(), "authorized_keys"), filepath.Join(t.TempDir(), "singctl.yaml")
		_, writes, depE := runWiz(t, zones, cfgEdit, auth, "cf-test-valid-token-1234567890\n1\ne\nsg2\nsg2\nwww.apple.com\nsub.example.com\nopsuser\n\n", cmd.ServerInitFlags{Deploy: true}, true, nil)
		loaded, _ := config.Load(cfgEdit)
		if !depE || loaded.Server.GetNodeDomain() != "sg2.cdn.example.com" || loaded.Server.NodeTag != "sg2" || loaded.Server.Sni != "www.apple.com" || loaded.Server.SubstoreDomain != "sub.example.com" || loaded.Server.GetWebAdminUsername() != "opsuser" {
			t.Fatalf("edited mismatch: dep=%v srv=%+v", depE, loaded.Server)
		}
		var names []string
		for _, w := range writes {
			names = append(names, w.Name)
		}
		if joined := strings.Join(names, ","); !strings.Contains(joined, "sg2.cdn.example.com") || !strings.Contains(joined, "sub.example.com") {
			t.Fatalf("writes=%v", names)
		}
		cfgQ := filepath.Join(t.TempDir(), "singctl.yaml")
		_, _, depQ := runWiz(t, zones, cfgQ, auth, "cf-test-valid-token-1234567890\n1\nq\n", cmd.ServerInitFlags{Deploy: true}, false, nil)
		if _, err := os.Stat(cfgQ); depQ || err != nil {
			t.Fatalf("quit depQ=%v stat=%v", depQ, err)
		}
	})

	t.Run("non_interactive_ipv4_ipv6_and_offline_fallback", func(t *testing.T) {
		zones := []fleet.CFZone{{ID: "z1", Name: "example.com"}}
		_, w1, dep1 := runWiz(t, zones, filepath.Join(t.TempDir(), "singctl.yaml"), "", "", cmd.ServerInitFlags{CFToken: "cf-test-valid-token-1234567890", AutoYes: true, Deploy: true}, false, func(d *cmd.ServerInitDeps) {
			d.DetectPublicIP, d.DetectNodeTag = func() (string, string) { return "203.0.113.10", "2001:db8::10" }, func(string) string { return "jp" }
		})
		if !dep1 || len(w1) != 1 || w1[0].Name != "jp.cdn.example.com" || w1[0].Type != "A" {
			t.Fatalf("ipv4 auto=%v %+v", dep1, w1)
		}
		_, w2, _ := runWiz(t, zones, filepath.Join(t.TempDir(), "singctl.yaml"), "", "", cmd.ServerInitFlags{CFToken: "cf-test-valid-token-1234567890", AutoYes: true}, false, func(d *cmd.ServerInitDeps) {
			d.DetectPublicIP, d.DetectNodeTag = func() (string, string) { return "", "2001:db8::10" }, func(string) string { return "de" }
			d.LookupIP = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("2001:db8::10")}, nil }
		})
		if len(w2) != 1 || w2[0].Type != "AAAA" || w2[0].Content != "2001:db8::10" || w2[0].Proxied {
			t.Fatalf("ipv6 writes=%+v", w2)
		}
		cfgOff, authOff := filepath.Join(t.TempDir(), "singctl.yaml"), filepath.Join(t.TempDir(), "authorized_keys")
		testkit.WriteFile0600(t, authOff, []byte(testFakeSSHPubKey+"\n"))
		_, _, _ = runWiz(t, nil, cfgOff, authOff, "cf-test-offline-token-1234567890\nignore\nmanual.example.com\ns\n1\n\n", cmd.ServerInitFlags{}, false, func(d *cmd.ServerInitDeps) {
			d.CFClient = &fleet.CloudflareDNSClient{BaseURL: "http://127.0.0.1:1", HTTPClient: http.DefaultClient}
			d.LookupIP = func(string) ([]net.IP, error) { return nil, net.UnknownNetworkError("mock offline") }
		})
		if loaded, _ := config.Load(cfgOff); loaded.Server.GetNodeDomain() != "manual.example.com" {
			t.Fatalf("manual domain = %q", loaded.Server.GetNodeDomain())
		}
	})
}
