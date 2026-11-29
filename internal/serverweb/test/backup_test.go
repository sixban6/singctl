// 文件职责：覆盖服务端 AES-256-GCM 加密灾备快照导出、恢复、mTLS 证书保险库往返、0600 权限与舰队密钥路径重写单测。
package serverweb_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

func newServerWebWithSB(t *testing.T) (*serverweb.Server, string) {
	t.Helper()
	srv, dir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "singbox.json")
	})
	testkit.WriteFile0600(t, filepath.Join(dir, "singbox.json"), []byte(`{"inbounds":[]}`))
	return srv, dir
}

func TestBackupMtlsBundleRoundTripAndLegacyCompat(t *testing.T) {
	base := t.TempDir()
	vaultDir, caddyConfDir := filepath.Join(base, "singctl", "mtls"), filepath.Join(base, "caddy")
	caddyMtlsDir := filepath.Join(caddyConfDir, "mtls")
	origVault, origCC, origCM, origCA := constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert
	t.Cleanup(func() {
		constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = origVault, origCC, origCM, origCA
	})
	constant.SingctlMtlsDir, constant.CaddyConfigDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = vaultDir, caddyConfDir, caddyMtlsDir, filepath.Join(vaultDir, "ca.crt")

	mtlsFixtures := map[string][]byte{
		"ca.crt": []byte("-----BEGIN CERTIFICATE-----\nBACKUP-CA\n-----END CERTIFICATE-----\n"), "client.p12": []byte("BACKUP-P12-BYTES"),
		"client.crt": []byte("-----BEGIN CERTIFICATE-----\nBACKUP-CLIENT\n-----END CERTIFICATE-----\n"), "client.key": []byte("MOCK-MTLS-BACKUP-KEY-MATERIAL\n"),
	}
	if err := deploy.SaveMtlsBundleToVault(mtlsFixtures); err != nil {
		t.Fatal(err)
	}

	srcSrv, srcDir := newServerWebWithSB(t)
	testkit.WriteFile0600(t, filepath.Join(srcDir, "singctl.yaml"), []byte("server:\n  node_domain: \"src.example.com\"\n  cf_dns_key: \"cf-test-token\"\n  web_terminal:\n    enabled: true\n    mtls_ca: \"/etc/caddy/mtls/ca.crt\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
	payload := srcSrv.BuildBackupPayload()
	if len(payload.MtlsFiles) != len(mtlsFixtures) {
		t.Fatalf("mtls files=%d", len(payload.MtlsFiles))
	}
	for name, want := range mtlsFixtures {
		if string(payload.MtlsFiles[name]) != string(want) {
			t.Fatalf("mismatch for %s", name)
		}
	}
	envBytes, err := serverweb.EncryptBackupBundle("StrongPass#2026", payload)
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := serverweb.DecryptBackupBundle("StrongPass#2026", envBytes); err != nil || len(dec.MtlsFiles) != len(mtlsFixtures) {
		t.Fatalf("decrypt=%v len=%d", err, len(dec.MtlsFiles))
	}

	_ = os.RemoveAll(vaultDir)
	dstSrv, dstDir := newServerWebWithSB(t)
	testkit.AssertStatus(t, testkit.DoServerReq(t, dstSrv, http.MethodPost, "/api/server/backup/restore", map[string]string{"passphrase": "StrongPass#2026", "data": string(envBytes)}), http.StatusOK)

	for name, want := range mtlsFixtures {
		p := filepath.Join(vaultDir, name)
		got, err := os.ReadFile(p)
		st, _ := os.Stat(p)
		wantPerm := os.FileMode(0600)
		if name == "ca.crt" {
			wantPerm = 0640
		}
		if err != nil || string(got) != string(want) || st.Mode().Perm() != wantPerm {
			t.Fatalf("restored %s mismatch: err=%v perm=%o", p, err, st.Mode().Perm())
		}
	}
	if _, err := os.Stat(caddyMtlsDir); !os.IsNotExist(err) {
		t.Fatalf("deprecated Caddy mTLS dir %s created", caddyMtlsDir)
	}
	if raw, _ := os.ReadFile(filepath.Join(dstDir, "singctl.yaml")); !strings.Contains(string(raw), filepath.Join(vaultDir, "ca.crt")) {
		t.Fatalf("mtls_ca not upgraded:\n%s", string(raw))
	}

	legacyEnv, _ := serverweb.EncryptBackupBundle("StrongPass#2026", serverweb.BackupPayload{
		SingctlYAML: "server:\n  node_domain: \"legacy.example.com\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n",
	})
	testkit.AssertStatus(t, testkit.DoServerReq(t, dstSrv, http.MethodPost, "/api/server/backup/restore", map[string]string{"passphrase": "StrongPass#2026", "data": string(legacyEnv)}), http.StatusOK)
}

func TestServerWeb_BackupExportAndRestore(t *testing.T) {
	srcSrv, srcDir := newServerWebWithSB(t)
	srcKeysDir, srcSubDir := filepath.Join(srcDir, "fleet_keys"), filepath.Join(srcDir, "sub-store")
	_ = os.MkdirAll(srcSubDir, 0700)
	_ = os.MkdirAll(srcKeysDir, 0700)

	testkit.WriteFile0600(t, filepath.Join(srcDir, "singctl.yaml"), []byte("server:\n  node_domain: \"master.example.com\"\n  cf_dns_key: \"cf-test-token\"\n  sni: \"swdist.apple.com\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
	testkit.WriteFile0600(t, filepath.Join(srcSubDir, "sub-store.json"), []byte(`{"subs":[{"name":"auto_generated_hy2","content":"hysteria2://11111111-1111-1111-1111-111111111111@jp1.example.com:443/#JP1"}]}`))
	testkit.WriteFile0600(t, filepath.Join(srcSubDir, "key"), []byte("subkey-example-123456"))
	testkit.WriteFile0600(t, filepath.Join(srcDir, "fleet.yaml"), []byte("nodes:\n  - id: jp1\n    name: 日本东京\n    host: 198.51.100.20\n    port: 2222\n    user: root\n    auth_type: key_file\n    key_path: "+filepath.Join(srcKeysDir, "jp1.key")+"\n    domain: jp1.example.com\n    auto_sync: true\n"))
	dummyKey := []byte("TEST-SSH-KEY-MATERIAL-JP1\n")
	testkit.WriteFile0600(t, filepath.Join(srcKeysDir, "jp1.key"), dummyKey)

	testkit.AssertStatus(t, testkit.DoServerReq(t, srcSrv, http.MethodPost, "/api/server/backup/export", `{"passphrase":"short"}`), http.StatusBadRequest)
	recExp := testkit.DoServerReq(t, srcSrv, http.MethodPost, "/api/server/backup/export", `{"passphrase":"StrongPass#2026"}`)
	testkit.AssertStatus(t, recExp, http.StatusOK)
	expResp := testkit.DecodeJSON[struct {
		Filename, Data                       string
		HasSingctlCfg, HasFleet, HasSubStore bool
		FleetKeyCount                        int
	}](t, recExp)
	if expResp.Data == "" || !expResp.HasSingctlCfg || !expResp.HasFleet || expResp.FleetKeyCount != 1 || !expResp.HasSubStore {
		t.Fatalf("export=%+v", expResp)
	}
	if strings.Contains(expResp.Data, "master.example.com") || strings.Contains(expResp.Data, "cf-test-token") {
		t.Fatal("leaked sensitive fields")
	}
	if _, err := serverweb.DecryptBackupBundle("WrongPass#2026", []byte(expResp.Data)); err == nil {
		t.Fatal("expected wrong passphrase error")
	}

	dstSrv, dstDir := newServerWebWithSB(t)
	testkit.AssertStatus(t, testkit.DoServerReq(t, dstSrv, http.MethodPost, "/api/server/backup/restore", map[string]string{"passphrase": "StrongPass#2026", "data": expResp.Data}), http.StatusOK)

	restoredKeyPath := filepath.Join(dstDir, "fleet_keys", "jp1.key")
	if gotKey, err := os.ReadFile(restoredKeyPath); err != nil || string(gotKey) != string(dummyKey) {
		t.Fatalf("restored key=%q err=%v", string(gotKey), err)
	}
	testkit.AssertPerm0600(t, filepath.Join(dstDir, "singctl.yaml"), filepath.Join(dstDir, "fleet.yaml"), restoredKeyPath, filepath.Join(dstDir, "sub-store", "sub-store.json"), filepath.Join(dstDir, "sub-store", "key"))
	if rawFleet, _ := os.ReadFile(filepath.Join(dstDir, "fleet.yaml")); !strings.Contains(string(rawFleet), restoredKeyPath) {
		t.Fatalf("key_path not rewritten:\n%s", string(rawFleet))
	}
	if _, err := fleet.SanitizeKeyFilename("../../etc/passwd"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}
