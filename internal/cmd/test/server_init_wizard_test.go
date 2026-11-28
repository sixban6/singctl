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
)

const (
	testFakeSSHPubKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestOnly user@example"
	testFakeSSHPubKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecondTestKeyMaterialForAppendOnly laptop@work"
)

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

func TestAppendAuthorizedKey0600_AndListAuthorizedKeys(t *testing.T) {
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
	if err := cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey); err != nil {
		t.Fatalf("second AppendAuthorizedKey0600 failed: %v", err)
	}
	if err := cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey2); err != nil {
		t.Fatalf("append second key failed: %v", err)
	}

	raw, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "ssh-ed25519") != 2 {
		t.Fatalf("expected 2 deduplicated keys, got:\n%s", string(raw))
	}
	fi, err := os.Stat(authPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 authorized_keys, got %04o err=%v", fi.Mode().Perm(), err)
	}
	dfi, err := os.Stat(filepath.Dir(authPath))
	if err != nil || dfi.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 .ssh dir, got %04o err=%v", dfi.Mode().Perm(), err)
	}

	keys, target := cmd.ListAuthorizedKeys([]string{authPath})
	if target != authPath || len(keys) != 2 {
		t.Fatalf("ListAuthorizedKeys = (%+v, %q), want 2 keys at %s", keys, target, authPath)
	}
	if keys[0].Comment != "user@example" || keys[1].Comment != "laptop@work" {
		t.Fatalf("unexpected parsed SSH key comments: %+v", keys)
	}
	if !strings.Contains(keys[0].Preview, "...") {
		t.Fatalf("expected truncated preview in %+v", keys[0])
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
	t.Run("first_time_single_zone_and_missing_ssh_key_anti_lockout", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")

		// Input:
		// 1. 37-hex Global API Key -> inline reject
		// 2. Valid CF Token -> sole zone example.com auto-selected & los.cdn.example.com auto-provisioned WITHOUT domain prompt
		// 3. Blank line at missing SSH prompt -> rejected (anti-lockout! cannot Enter-skip)
		// 4. Valid SSH pubkey -> written 0600
		// 5. Enter at 3s Summary Card countdown -> triggers DeployFunc!
		stdin := strings.Join([]string{
			"0123456789abcdef0123456789abcdef01234",
			"cf-test-valid-token-1234567890",
			"",
			testFakeSSHPubKey,
			"",
		}, "\n") + "\n"

		var out bytes.Buffer
		deployCalled := false
		deps := cmd.ServerInitDeps{
			In:               strings.NewReader(stdin),
			Out:              &out,
			DetectPublicIP:   func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:    func(_ string) string { return "los" },
			CFClient:         &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:         func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:    []string{authPath},
			RunPreflight:     func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			DeployFunc:       func() error { deployCalled = true; return nil },
			CountdownSeconds: 3,
			NoDelay:          true,
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{Deploy: true}, deps); err != nil {
			t.Fatalf("RunServerInitWizard failed: %v\nOutput:\n%s", err, out.String())
		}

		outStr := out.String()
		for _, want := range []string{
			"Edit zone DNS",
			"Global API Key",
			"禁止直接回车跳过",
			"los.cdn.example.com",
			"部署方案总览",
			"443",
		} {
			if !strings.Contains(outStr, want) {
				t.Fatalf("expected wizard output to contain %q, got:\n%s", want, outStr)
			}
		}
		if !deployCalled {
			t.Fatalf("expected DeployFunc called with Deploy=true")
		}
		if len(*writes) != 1 || (*writes)[0].Name != "los.cdn.example.com" || (*writes)[0].Type != "A" || (*writes)[0].Content != "203.0.113.10" || (*writes)[0].Proxied {
			t.Fatalf("unexpected DNS writes: %+v", *writes)
		}
		if authBytes, rErr := os.ReadFile(authPath); rErr != nil || !strings.Contains(string(authBytes), "user@example") {
			t.Fatalf("expected SSH public key saved to %s, got %q err=%v", authPath, string(authBytes), rErr)
		}
	})

	t.Run("existing_ssh_key_requires_explicit_confirm_and_supports_append", func(t *testing.T) {
		srv, _ := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})

		// Subcase A: existing key detected -> user chooses option 1 (confirm existing)
		dirA := t.TempDir()
		authA := filepath.Join(dirA, "authorized_keys")
		_ = cmd.AppendAuthorizedKey0600(authA, testFakeSSHPubKey)
		var outA bytes.Buffer
		stdinA := "cf-test-valid-token-1234567890\n1\n\n"
		if err := cmd.RunServerInitWizard(t.Context(), filepath.Join(dirA, "singctl.yaml"), cmd.ServerInitFlags{}, cmd.ServerInitDeps{
			In:             strings.NewReader(stdinA),
			Out:            &outA,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authA},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			NoDelay:        true,
		}); err != nil {
			t.Fatalf("confirm existing SSH failed: %v\nOutput:\n%s", err, outA.String())
		}
		if !strings.Contains(outA.String(), "user@example") || !strings.Contains(outA.String(), "SSH 公钥防锁死确认") {
			t.Fatalf("expected existing SSH key comment & confirmation prompt, got:\n%s", outA.String())
		}

		// Subcase B: existing key detected -> user chooses option 2 (append new key)
		dirB := t.TempDir()
		authB := filepath.Join(dirB, "authorized_keys")
		_ = cmd.AppendAuthorizedKey0600(authB, testFakeSSHPubKey)
		var outB bytes.Buffer
		stdinB := "cf-test-valid-token-1234567890\n2\n" + testFakeSSHPubKey2 + "\n\n"
		if err := cmd.RunServerInitWizard(t.Context(), filepath.Join(dirB, "singctl.yaml"), cmd.ServerInitFlags{}, cmd.ServerInitDeps{
			In:             strings.NewReader(stdinB),
			Out:            &outB,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authB},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			NoDelay:        true,
		}); err != nil {
			t.Fatalf("append SSH failed: %v\nOutput:\n%s", err, outB.String())
		}
		rawB, _ := os.ReadFile(authB)
		if !strings.Contains(string(rawB), "user@example") || !strings.Contains(string(rawB), "laptop@work") {
			t.Fatalf("expected both original and appended SSH keys, got:\n%s", string(rawB))
		}
	})

	t.Run("multi_zone_ambiguity_selects_zone_then_auto_provisions_subdomain", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{
			{ID: "z1", Name: "example.com"},
			{ID: "z2", Name: "example.org"},
		})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")
		_ = cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey)

		// Input: Token -> select zone 2 (example.org) -> confirm existing SSH key (1) -> proceed ("")
		stdin := strings.Join([]string{
			"cf-test-valid-token-1234567890",
			"2",
			"1",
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
			NoDelay:        true,
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{}, deps); err != nil {
			t.Fatalf("multi-zone wizard failed: %v\nOutput:\n%s", err, out.String())
		}
		if len(*writes) != 1 || (*writes)[0].Name != "los.cdn.example.org" {
			t.Fatalf("expected auto-allocated los.cdn.example.org on zone 2, got %+v", *writes)
		}
	})

	t.Run("existing_token_and_domain_auto_reused_only_prompts_ssh_confirm", func(t *testing.T) {
		srv, _ := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")
		_ = cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey)

		seedCfg := config.Config{Server: config.ServerConfig{
			NodeDomain: "existing.cdn.example.com",
			CFDNSKey:   "cf-test-valid-token-1234567890",
			NodeTag:    "sjc",
		}}
		if err := config.Save(cfgPath, &seedCfg); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		deps := cmd.ServerInitDeps{
			In:             strings.NewReader("1\n\n"), // ONLY SSH key confirmation + summary proceed
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "sjc" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			NoDelay:        true,
		}

		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{}, deps); err != nil {
			t.Fatalf("re-init wizard failed: %v\nOutput:\n%s", err, out.String())
		}
		if strings.Contains(out.String(), "请输入 Cloudflare API Token") {
			t.Fatalf("should reuse valid existing token without prompting, got:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "SSH 公钥防锁死确认") {
			t.Fatalf("must still require manual SSH confirmation, got:\n%s", out.String())
		}
	})

	t.Run("summary_card_edit_advanced_and_quit_before_deploy", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "singctl.yaml")
		authPath := filepath.Join(dir, "authorized_keys")
		_ = cmd.AppendAuthorizedKey0600(authPath, testFakeSSHPubKey)

		// Subcase A: press 'e' at summary card -> edit tag/prefix/sni/substore/admin -> proceed
		stdinEdit := strings.Join([]string{
			"cf-test-valid-token-1234567890",
			"1",
			"e",
			"sg2",
			"sg2",
			"www.apple.com",
			"sub.example.com",
			"opsuser",
			"",
		}, "\n") + "\n"
		var outEdit bytes.Buffer
		deployCalled := false
		err := cmd.RunServerInitWizard(t.Context(), cfgPath, cmd.ServerInitFlags{Deploy: true}, cmd.ServerInitDeps{
			In:             strings.NewReader(stdinEdit),
			Out:            &outEdit,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			DeployFunc:     func() error { deployCalled = true; return nil },
			NoDelay:        true,
		})
		if err != nil {
			t.Fatalf("summary edit failed: %v\nOutput:\n%s", err, outEdit.String())
		}
		if !deployCalled {
			t.Fatalf("expected DeployFunc called after edit + confirm")
		}
		loaded, _ := config.Load(cfgPath)
		if loaded.Server.GetNodeDomain() != "sg2.cdn.example.com" || loaded.Server.NodeTag != "sg2" ||
			loaded.Server.Sni != "www.apple.com" || loaded.Server.SubstoreDomain != "sub.example.com" ||
			loaded.Server.GetWebAdminUsername() != "opsuser" {
			t.Fatalf("unexpected edited config: %+v", loaded.Server)
		}
		var wroteDomains []string
		for _, w := range *writes {
			wroteDomains = append(wroteDomains, w.Name)
		}
		joinedWrites := strings.Join(wroteDomains, ",")
		if !strings.Contains(joinedWrites, "sg2.cdn.example.com") || !strings.Contains(joinedWrites, "sub.example.com") {
			t.Fatalf("expected DNS provisioning for sg2.cdn.example.com and sub.example.com, got %v", wroteDomains)
		}

		// Subcase B: press 'q' at summary card -> save config WITHOUT calling DeployFunc
		dirQ := t.TempDir()
		cfgQ := filepath.Join(dirQ, "singctl.yaml")
		var outQ bytes.Buffer
		deployCalledQ := false
		err = cmd.RunServerInitWizard(t.Context(), cfgQ, cmd.ServerInitFlags{Deploy: true}, cmd.ServerInitDeps{
			In:             strings.NewReader("cf-test-valid-token-1234567890\n1\nq\n"),
			Out:            &outQ,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "" },
			DetectNodeTag:  func(_ string) string { return "los" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			AuthKeysPaths:  []string{authPath},
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			DeployFunc:     func() error { deployCalledQ = true; return nil },
			NoDelay:        true,
		})
		if err != nil {
			t.Fatalf("summary quit failed: %v", err)
		}
		if deployCalledQ {
			t.Fatalf("DeployFunc must NOT be called when user presses q")
		}
		if _, statErr := os.Stat(cfgQ); statErr != nil {
			t.Fatalf("expected config saved on q exit: %v", statErr)
		}
	})

	t.Run("non_interactive_cf_token_only_with_auto_yes", func(t *testing.T) {
		srv, writes := newMockCFWizardServer(t, []fleet.CFZone{{ID: "z1", Name: "example.com"}})
		cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
		var out bytes.Buffer
		deployCalled := false

		deps := cmd.ServerInitDeps{
			Out:            &out,
			DetectPublicIP: func() (string, string) { return "203.0.113.10", "2001:db8::10" },
			DetectNodeTag:  func(_ string) string { return "jp" },
			CFClient:       &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()},
			LookupIP:       func(_ string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.10")}, nil },
			RunPreflight:   func(_ *config.Config, _ bool) (*deploy.PreflightReport, error) { return &deploy.PreflightReport{}, nil },
			DeployFunc:     func() error { deployCalled = true; return nil },
			NoDelay:        true,
		}
		flags := cmd.ServerInitFlags{
			CFToken: "cf-test-valid-token-1234567890",
			AutoYes: true,
			Deploy:  true,
		}
		if err := cmd.RunServerInitWizard(t.Context(), cfgPath, flags, deps); err != nil {
			t.Fatalf("non-interactive auto-domain failed: %v", err)
		}
		if !deployCalled {
			t.Fatalf("expected AutoYes+Deploy to trigger DeployFunc")
		}
		if len(*writes) != 1 || (*writes)[0].Name != "jp.cdn.example.com" || (*writes)[0].Type != "A" || (*writes)[0].Content != "203.0.113.10" {
			t.Fatalf("expected IPv4 A record jp.cdn.example.com, got %+v", *writes)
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

		// Token fails verify -> "ignore" -> manual domain "manual.example.com" -> "s" (skip DNS) -> "1" (confirm SSH key) -> "" (proceed)
		stdin := strings.Join([]string{
			"cf-test-offline-token-1234567890",
			"ignore",
			"manual.example.com",
			"s",
			"1",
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
			NoDelay:        true,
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
