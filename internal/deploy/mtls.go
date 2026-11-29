package deploy

import (
	"bytes"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"slices"
	"strings"
)

const LegacyCaddyMtlsCACert = "/etc/caddy/mtls/ca.crt"

var allowedMtlsFiles, initDefaultCaddyMtlsCert = []string{"ca.crt", "client.p12", "client.crt", "client.key"}, constant.CaddyMtlsCACert

func MtlsVaultDir() string {
	return cmp.Or(strings.TrimSpace(constant.SingctlMtlsDir), "/etc/singctl/mtls")
}
func VaultMtlsFilePath(name string) string { return filepath.Join(MtlsVaultDir(), filepath.Base(name)) }
func DefaultCaddyMtlsCACertPath() string {
	if constant.CaddyMtlsCACert != "" && constant.CaddyMtlsCACert != initDefaultCaddyMtlsCert {
		return constant.CaddyMtlsCACert
	}
	return filepath.Join(MtlsVaultDir(), "ca.crt")
}
func IsLegacyCaddyMtlsCAPath(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" {
		return false
	}
	clean, legacyDir := filepath.Clean(t), filepath.Clean(caddyMtlsDir())
	return clean == LegacyCaddyMtlsCACert || (legacyDir != "" && clean == filepath.Join(legacyDir, "ca.crt"))
}
func NormalizeMtlsCAPath(raw string) string {
	if t := strings.TrimSpace(raw); t != "" && !IsLegacyCaddyMtlsCAPath(t) {
		return t
	}
	return DefaultCaddyMtlsCACertPath()
}
func UpgradeLegacyMtlsConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cur := strings.TrimSpace(cfg.Server.WebTerminal.MtlsCA); cur != "" && IsLegacyCaddyMtlsCAPath(cur) {
		cfg.Server.WebTerminal.MtlsCA = DefaultCaddyMtlsCACertPath()
		return true
	}
	return false
}
func caddyMtlsDir() string {
	return cmp.Or(strings.TrimSpace(constant.CaddyMtlsDir), "/etc/caddy/mtls")
}
func caddyConfigDir() string { return cmp.Or(strings.TrimSpace(constant.CaddyConfigDir), "/etc/caddy") }
func mtlsArtifactMode(name string) os.FileMode {
	if name == "ca.crt" {
		return 0640
	}
	return 0600
}
func MigrateLegacyCaddyMtlsToVault() error {
	legacyDir, vaultDir := filepath.Clean(caddyMtlsDir()), filepath.Clean(MtlsVaultDir())
	hasLegacy := legacyDir != vaultDir && slices.ContainsFunc(allowedMtlsFiles, func(name string) bool {
		info, err := os.Stat(filepath.Join(legacyDir, name))
		return err == nil && !info.IsDir() && info.Size() > 0
	})
	if st, err := os.Stat(vaultDir); (err != nil || !st.IsDir()) && !hasLegacy {
		return nil
	}
	if err := ensureVaultDir(vaultDir); err != nil {
		return err
	}
	if hasLegacy {
		for _, name := range allowedMtlsFiles {
			vaultPath, legacyPath := filepath.Join(vaultDir, name), filepath.Join(legacyDir, name)
			vInfo, vErr := os.Stat(vaultPath)
			if vErr != nil || vInfo.Size() == 0 {
				if data, rErr := os.ReadFile(legacyPath); rErr == nil && len(data) > 0 {
					if wErr := fsx.WriteAtomic(vaultPath, data, mtlsArtifactMode(name)); wErr != nil {
						return fmt.Errorf("migrate mTLS artifact %s to vault: %w", name, wErr)
					}
					vInfo, vErr = os.Stat(vaultPath)
				}
			}
			if name != "ca.crt" && legacyDir != vaultDir && vErr == nil && vInfo.Size() > 0 {
				_ = os.Remove(legacyPath)
			}
		}
		if data, err := os.ReadFile(filepath.Join(caddyConfigDir(), "Caddyfile")); err != nil || !strings.Contains(string(data), legacyDir) {
			_ = os.RemoveAll(legacyDir)
		}
	}
	return applyVaultArtifactPermissions(vaultDir)
}
func CleanupLegacyCaddyMtlsDir() {
	legacyDir, vaultDir := filepath.Clean(caddyMtlsDir()), filepath.Clean(MtlsVaultDir())
	if legacyDir != "" && legacyDir != "/" && legacyDir != "." && legacyDir != vaultDir {
		_ = MigrateLegacyCaddyMtlsToVault()
		_ = os.RemoveAll(legacyDir)
	}
}
func SaveMtlsBundleToVault(files map[string][]byte) error {
	if len(files) == 0 {
		return nil
	}
	vaultDir := MtlsVaultDir()
	if err := ensureVaultDir(vaultDir); err != nil {
		return err
	}
	for rawName, data := range files {
		name := strings.TrimSpace(rawName)
		if name == "" || !slices.Contains(allowedMtlsFiles, name) {
			return fmt.Errorf("disallowed mTLS artifact name: %q", rawName)
		}
		if len(data) > 0 {
			if err := fsx.WriteAtomic(filepath.Join(vaultDir, name), data, mtlsArtifactMode(name)); err != nil {
				return fmt.Errorf("save mTLS artifact %s: %w", name, err)
			}
		}
	}
	return applyVaultArtifactPermissions(vaultDir)
}
func LoadMtlsBundleFromVault() map[string][]byte {
	_ = MigrateLegacyCaddyMtlsToVault()
	vaultDir, out := MtlsVaultDir(), make(map[string][]byte)
	for _, name := range allowedMtlsFiles {
		if data, err := os.ReadFile(filepath.Join(vaultDir, name)); err == nil && len(data) > 0 {
			out[name] = data
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
func EnsureCaddyMtlsTrustPool(configuredCAPath string) (string, bool, error) {
	resolvedCAPath := NormalizeMtlsCAPath(configuredCAPath)
	if mErr := MigrateLegacyCaddyMtlsToVault(); mErr != nil {
		return resolvedCAPath, false, mErr
	}
	vaultDir := filepath.Clean(MtlsVaultDir())
	vaultCA := filepath.Join(vaultDir, "ca.crt")
	existingData, rErr := os.ReadFile(resolvedCAPath)
	if rErr != nil || len(bytes.TrimSpace(existingData)) == 0 {
		if filepath.Clean(resolvedCAPath) == vaultCA {
			return resolvedCAPath, false, nil
		}
		vaultData, vErr := os.ReadFile(vaultCA)
		if vErr != nil || len(bytes.TrimSpace(vaultData)) == 0 {
			return resolvedCAPath, false, nil
		}
		if err := applyCaddyReadableDir(filepath.Dir(resolvedCAPath)); err != nil {
			return resolvedCAPath, false, fmt.Errorf("prepare custom mTLS dir %s: %w", filepath.Dir(resolvedCAPath), err)
		}
		if err := fsx.WriteAtomic(resolvedCAPath, vaultData, 0640); err != nil {
			return resolvedCAPath, false, fmt.Errorf("write custom mTLS ca.crt %s: %w", resolvedCAPath, err)
		}
		if err := applyCaddyReadableFile(resolvedCAPath); err != nil {
			return resolvedCAPath, false, fmt.Errorf("set permissions on %s: %w", resolvedCAPath, err)
		}
		return resolvedCAPath, true, nil
	}
	if filepath.Clean(filepath.Dir(resolvedCAPath)) == vaultDir {
		if err := ensureVaultDir(vaultDir); err != nil {
			return resolvedCAPath, false, err
		}
		pErr := applyVaultArtifactPermissions(vaultDir)
		return resolvedCAPath, pErr == nil, pErr
	}
	if err := applyCaddyReadableFile(resolvedCAPath); err != nil {
		return resolvedCAPath, false, fmt.Errorf("update permissions on %s: %w", resolvedCAPath, err)
	}
	return resolvedCAPath, true, nil
}
func RemoveMtlsAll() error {
	err1 := os.RemoveAll(MtlsVaultDir())
	legacyDir := filepath.Clean(caddyMtlsDir())
	var err2 error
	if legacyDir != "" && legacyDir != "/" && legacyDir != "." && legacyDir != filepath.Clean(MtlsVaultDir()) {
		err2 = os.RemoveAll(legacyDir)
	}
	return cmp.Or(err1, err2)
}
func ensureVaultDir(dir string) error {
	if parent := filepath.Dir(filepath.Clean(dir)); parent != "" && parent != "/" && parent != "." {
		if err := os.MkdirAll(parent, 0711); err != nil {
			return fmt.Errorf("create parent dir %s: %w", parent, err)
		}
		if pInfo, err := os.Stat(parent); err == nil && pInfo.IsDir() {
			if perm := pInfo.Mode().Perm(); perm&0111 != 0111 {
				_ = os.Chmod(parent, perm|0111)
			}
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create mTLS vault %s: %w", dir, err)
	}
	mode := os.FileMode(0700)
	if os.Geteuid() == 0 {
		if err := chownCaddyGroup(dir); err == nil {
			mode = 0710
		} else if os.IsNotExist(err) {
			mode = 0711
		} else {
			return fmt.Errorf("chown mTLS vault %s: %w", dir, err)
		}
	}
	if err := os.Chmod(dir, mode); err != nil {
		return fmt.Errorf("chmod mTLS vault %s: %w", dir, err)
	}
	return nil
}
func applyVaultArtifactPermissions(vaultDir string) error {
	for _, name := range allowedMtlsFiles {
		p := filepath.Join(vaultDir, name)
		if info, err := os.Stat(p); err != nil || info.IsDir() {
			continue
		}
		if name == "ca.crt" {
			if err := applyCaddyReadableFile(p); err != nil {
				return err
			}
			continue
		}
		if os.Geteuid() == 0 {
			_ = os.Chown(p, 0, 0)
		}
		if err := ensureFilePermissions(p, 0600); err != nil {
			return err
		}
	}
	return nil
}
func applyCaddyReadableDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := chownCaddyGroup(dir); err == nil && os.Geteuid() == 0 {
		return os.Chmod(dir, 0750)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Chmod(dir, 0755)
}
func applyCaddyReadableFile(path string) error {
	perm := os.FileMode(0640)
	if err := chownCaddyGroup(path); err != nil {
		if os.IsNotExist(err) {
			perm = 0644
		} else {
			return err
		}
	}
	return ensureFilePermissions(path, perm)
}
