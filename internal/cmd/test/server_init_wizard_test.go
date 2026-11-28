//go:build !lite

// 文件职责：测试服务端首次交互/非交互初始化向导（cf_token 防呆校验、Cloudflare 自动识别根域名与写入灰云 DNS、SSH 防锁死公钥写入）。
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
)

const testFakeSSHPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestOnly user@example"

func TestValidateCFTokenFormat(t *testing.T) {
	cases := []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "empty", token: "", wantErr: "空"},
		{name: "placeholder", token: "your_cloudflare_api_token", wantErr: "占位符"},
		{name: "global_api_key_hex37", token: "0123456789abcdef0123456789abcdef01234", wantErr: "Global API Key"},
		{name: "whitespace_inside", token: "cf test token", wantErr: "空白"},
		{name: "too_short", token: "abc123", wantErr: "过短"},
		{name: "valid_token", token: "cf-test-valid-token-1234567890", wantErr: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := cmd.ValidateCFTokenFormat(tc.token)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected nil error for %q, got %v", tc.token, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q for %q, got nil", tc.wantErr, tc.token)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestResolveInitDomainInput(t *testing.T) {
	if got := cmd.ResolveInitDomainInput("", "los.cdn.example.com", "example.com"); got != "los.cdn.example.com" {
		t.Fatalf("empty input = %q, want los.cdn.example.com", got)
	}
	if got := cmd.ResolveInitDomainInput("us1", "los.cdn.example.com", "example.com"); got != "us1.cdn.example.com" {
		t.Fatalf("short label = %q, want us1.cdn.example.com", got)
	}
	if got := cmd.ResolveInitDomainInput("MyNode.Example.COM.", "los.cdn.example.com", "example.com"); got != "mynode.example.com" {
		t.Fatalf("fqdn input = %q, want mynode.example.com", got)
	}
}

func TestAppendAuthorizedKey0600(t *testing.T) {
	if err := cmd.ValidateSSHPublicKeyLine("not-a-key"); err == nil {
		t.Fatal("expected invalid SSH key prefix error")
	}
	if err := cmd.ValidateSSHPublicKeyLine(testFakeSSHPubKey + "\nrm -rf /"); err == nil {
		t.Fatal("expected newline injection error")
	}
	if err := cmd.ValidateSSHPublicKeyLine(testFakeSSHPubKey); err != nil {
		t.Fatalf("expected valid fake SSH key, got %v", err)
	}

	dir := t.TempDir()
	authPath := filepath.Join(dir, "ssh", "authorized_keys")
	if err := cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey); err != nil {
		t.Fatalf("AppendAuthorizedKey0600 failed: %v", err)
	}
	// Idempotent second write should not duplicate line
	if err := cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey); err != nil {
		t.Fatalf("second AppendAuthorizedKey0600 failed: %v", err)
	}

	raw, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "ssh-ed25519") != 1 {
		t.Fatalf("expected deduplicated key, got:\n%s", string(raw))
	}
	fi, err := os.Stat(authPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 authorized_keys, got %04o err=%v", fi.Mode().Perm(), err)
	}
	dfi, err := os.Stat(filepath.Dir(authPath))
	if err != nil || dfi.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 .ssh dir, got %04o err=%v", dfi.Mode().Perm(), err)
	}
}

type recordedCFWrite struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

func newMockCFWizardServer(t *testing.T, zones []fleet.CFZone) (*httptest.Server, *[]recordedCFWrite) {
	t.Helper()
	var mu sync.Mutex
	var writes []recordedCFWrite

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		if auth != "Bearer cf-test-valid-token-1234567890" {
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
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rec-new", "type": rec.Type, "name": rec.Name, "content": rec.Content, "proxied": rec.Proxied},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &writes
}

func TestRunServerInitWizard_TokenFirstAutoDomainAndGreyCloudDNS(t *testing.T) {
	t.Run("interactive_first_time_token_first_single_zone_and_ssh_key_guard", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")

		// Input sequence:
		// 1. Wrong 37-hex Global API Key -> rejected with clear prompt
		// 2. Valid CF Token -> verified & auto-discovers example.com, suggests los.cdn.example.com
		// 3. Enter -> accept suggested los.cdn.example.com and provision A 203.0.113.10 proxied=false
		// 4. SSH pubkey (because authPath doesn't exist yet)
		// 5-8. Enter for node_tag, sni, substore_domain, admin_user defaults
		stdin := strings.Join([]string{
			"0123456789abcdef0123456789abcdef01234",
			"cf-test-valid-token-1234567890",
			"",
			testFakeSSHPubKey,
			"",
			"",
			"",
			"",
		}, "\n") + "\n"

		var out bytes.Buffer
		deps := cmd.ServerInitDeps{
			In:             strings.NewReader(stdin),
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{}, deps); err != nil {
			t.Fatalf("RunServerInitWizard failed: %v\nOutput:\n%s", err, out.String())
		}

		outStr := out.String()
		for _, want := range []string{
			"Edit zone DNS",
			"Global API Key",
			"443",
			"203.0.113.10",
			"los.cdn.example.com",
		} {
			if !strings.Contains(outStr, want) {
				t.Fatalf("expected interactive guide output to contain %q, got:\n%s", want, outStr)
			}
		}

		if len(*writes) != 1 || (*writes)[0].Name != "los.cdn.example.com" || (*writes)[0].Type != "A" || (*writes)[0].Content != "203.0.113.10" || (*writes)[0].Proxied {
			t.Fatalf("unexpected DNS writes: %+v", *writes)
		}

		loaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Server.GetNodeDomain() != "los.cdn.example.com" || loaded.Server.CFDNSKey != "cf-test-valid-token-1234567890" {
			t.Fatalf("unexpected saved config: %+v", loaded.Server)
		}
		if authBytes, rErr := os.ReadFile(authPath); rErr != nil || !strings.Contains(string(authBytes), "user@example") {
			t.Fatalf("expected SSH public key saved to %s, got %q err=%v", authPath, string(authBytes), rErr)
		}
	})

	t.Run("interactive_multi_zone_selection_and_short_prefix", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{
			{ID: "z1", Name: "example.com"},
			{ID: "z2", Name: "example.org"},
		})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")
		_ = os.WriteFile(authPath, []byte(testFakeSSHPubKey+"\n"), 0600)

		stdin := strings.Join([]string{
			"cf-test-valid-token-1234567890",
			"2",
			"sg2",
			"",
			"",
			"",
			"",
		}, "\n") + "\n"

		var out bytes.Buffer
		deps := cmd.ServerInitDeps{
			In:             strings.NewReader(stdin),
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{}, deps); err != nil {
			t.Fatalf("multi-zone wizard failed: %v\nOutput:\n%s", err, out.String())
		}
		if len(*writes) != 1 || (*writes)[0].Name != "sg2.cdn.example.org" {
			t.Fatalf("expected sg2.cdn.example.org provisioned on zone 2, got %+v", *writes)
		}
	})

	t.Run("non_interactive_cf_token_only_with_auto_yes", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
		var out bytes.Buffer

		deps := cmd.ServerInitDeps{
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "2001:db8::10" },
			DetectNodeTag:  func(_ string) string { return "jp" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
		}
		flags := cmd.ServerInitFlags{
			CFToken: "cf-test-valid-token-1234567890",
			AutoYes: true,
		}
		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, flags, deps); err != nil {
			t.Fatalf("non-interactive auto-domain failed: %v", err)
		}
		// Should prefer IPv4 A record even on dual-stack VPS to prevent mobile IPv6 degradation
		if len(*writes) != 1 || (*writes)[0].Name != "jp.cdn.example.com" || (*writes)[0].Type != "A" || (*writes)[0].Content != "203.0.113.10" {
			t.Fatalf("expected IPv4 A record jp.cdn.example.com, got %+v", *writes)
		}
		loaded, _ := config.Load(cfgPath)
		if loaded.Server.GetNodeDomain() != "jp.cdn.example.com" {
			t.Fatalf("saved node_domain = %q, want jp.cdn.example.com", loaded.Server.GetNodeDomain())
		}
	})

	t.Run("ipv6_only_vps_provisions_aaaa", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
		var out bytes.Buffer

		deps := cmd.ServerInitDeps{
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "", "2001:db8::10" },
			DetectNodeTag:  func(_ string) string { return "de" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("2001:db8::10")}, nil },
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
		}
		flags := cmd.ServerInitFlags{
			CFToken: "cf-test-valid-token-1234567890",
			AutoYes: true,
		}
		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, flags, deps); err != nil {
			t.Fatalf("ipv6-only wizard failed: %v", err)
		}
		if len(*writes) != 1 || (*writes)[0].Type != "AAAA" || (*writes)[0].Content != "2001:db8::10" || (*writes)[0].Proxied {
			t.Fatalf("expected grey-cloud AAAA record 2001:db8::10, got %+v", *writes)
		}
	})

	t.Run("offline_or_unverified_token_ignore_falls_back_to_manual_domain", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
		authPath := filepath.Join(t.TempDir(), "authorized_keys")
		_ = os.WriteFile(authPath, []byte(testFakeSSHPubKey+"\n"), 0600)

		// CF server rejects verification -> user enters "ignore" -> enters manual domain "manual.example.com" -> skips DNS retry "s"
		stdin := strings.Join([]string{
			"cf-test-offline-token-1234567890",
			"ignore",
			"manual.example.com",
			"s",
			"",
			"",
			"",
			"",
		}, "\n") + "\n"

		var out bytes.Buffer
		deps := cmd.ServerInitDeps{
			In:             strings.NewReader(stdin),
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: "http://127.0.0.1:1", HTTPClient: http.DefaultClient},
			LookupIP:       func(_ string) ([]net.IP, error) { return nil, net.UnknownNetworkError("mock offline") },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{}, deps); err != nil {
			t.Fatalf("manual fallback failed: %v\nOutput:\n%s", err, out.String())
		}
		loaded, _ := config.Load(cfgPath)
		if loaded.Server.GetNodeDomain() != "manual.example.com" {
			t.Fatalf("expected saved manual.example.com, got %q", loaded.Server.GetNodeDomain())
		}
	})
}
