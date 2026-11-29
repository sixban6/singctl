package deploy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/subhub"
	"slices"
	"strings"
)

type Substore struct {
	Config                                        *config.Config
	ConfigPath, SSKey, SubstorePath, substorePath string
	SkipRestart                                   bool
}

func NewSubstore(cfg *config.Config, ssKey string) *Substore {
	return &Substore{Config: cfg, SSKey: ssKey, substorePath: constant.SubStoreFile}
}
func (sb *Substore) getSubstorePath() string {
	return cmp.Or(sb.SubstorePath, sb.substorePath, constant.SubStoreFile)
}
func (sb *Substore) resolvedDomain() string {
	if sb.Config == nil {
		return ""
	}
	return cmp.Or(sb.Config.Server.GetSubstoreDomain(), sb.Config.Server.GetNodeDomain())
}
func (sb *Substore) DeploySubstore() error {
	logger.Info("Deploying native SubHub subscription aggregation engine...")
	if err := os.MkdirAll(constant.SubStoreDir, 0755); err != nil {
		return fmt.Errorf("failed to create %s: %w", constant.SubStoreDir, err)
	}
	st, ssKey := subhub.NewStore(constant.SubStoreDir, sb.getSubstorePath()), strings.TrimSpace(sb.SSKey)
	if ssKey != "" {
		if err := os.WriteFile(filepath.Join(constant.SubStoreDir, "key"), []byte(ssKey), 0600); err != nil {
			return fmt.Errorf("failed to persist subscription key: %w", err)
		}
	} else {
		var err error
		if ssKey, err = st.EnsureKey(); err != nil {
			return fmt.Errorf("failed to initialize subscription key: %w", err)
		}
	}
	sb.SSKey = ssKey
	if err := subhub.InstallService(sb.ConfigPath); err != nil {
		return fmt.Errorf("failed to install singctl-sub service: %w", err)
	}
	if sb.Config != nil {
		if err := SyncCaddyfile(sb.Config); err != nil {
			logger.Warn("Caddy reload warning after SubHub deploy: %v", err)
		}
	}
	logger.Success("Native SubHub subscription engine deployed on %s.", subhub.DefaultListenAddr)
	return nil
}
func (sb *Substore) GetSubstoreKey() (string, error) {
	if sb.SSKey != "" {
		return sb.SSKey, nil
	}
	keyFile := filepath.Join(constant.SubStoreDir, "key")
	if data, err := os.ReadFile(keyFile); err == nil {
		if key := strings.TrimSpace(string(data)); key != "" {
			sb.SSKey = key
			return key, nil
		}
	}
	return "", fmt.Errorf("subscription key not found in %s", keyFile)
}
func (sb *Substore) GetAdminURL() (string, error) {
	if sb.Config == nil {
		return "", fmt.Errorf("server config is nil")
	}
	domain, adminPath := sb.resolvedDomain(), sb.Config.Server.GetWebAdminPath()
	if domain == "" || adminPath == "" {
		return "", fmt.Errorf("server domain or web_admin.path is not configured")
	}
	return fmt.Sprintf("https://%s%s/", domain, adminPath), nil
}
func (sb *Substore) GetSubscriptionURL() string {
	sbDomain := sb.resolvedDomain()
	if sbDomain == "" {
		return ""
	}
	if key, err := sb.GetSubstoreKey(); err == nil && key != "" {
		return fmt.Sprintf("https://%s/%s/download/collection/all", sbDomain, key)
	}
	return fmt.Sprintf("https://%s/download/collection/all", sbDomain)
}
func UninstallSubstore() error {
	logger.Info("Uninstalling SubHub subscription service...")
	if err := subhub.UninstallService(true); err != nil {
		return err
	}
	logger.Success("SubHub uninstallation completed.")
	return nil
}
func (sb *Substore) UpdateSubstoreConfig(sbs *SingBoxServer) error {
	filePath := sb.getSubstorePath()
	if filePath == "" {
		return fmt.Errorf("sub-store file path is empty")
	}
	if sbs == nil {
		return fmt.Errorf("sing-box server instance is nil")
	}
	nodeDomain := ""
	if sbs.cfg != nil {
		nodeDomain = sbs.cfg.Server.GetNodeDomain()
	}
	if err := subhub.NewStore(filepath.Dir(filePath), filePath).SyncAutoServerNodes(subhub.SyncServerNodesInput{
		NodeDomain: nodeDomain, Hy2URI: sbs.ShareLinkHy2, Hy2Tag: sbs.hy2Tag, VlessURI: sbs.ShareLinkVless, VrTag: sbs.vrTag,
	}); err != nil {
		return err
	}
	logger.Info("Successfully updated %s", filePath)
	if !sb.SkipRestart {
		if err := sb.RestartSubstore(); err != nil {
			logger.Warn("Failed to restart singctl-sub service (non-fatal): %v", err)
		}
	}
	return nil
}
func (sb *Substore) RestartSubstore() error { return subhub.RestartService() }
func MergeNodeContent(existingContent, newURI string, sbs *SingBoxServer, expectedScheme string) string {
	var domain, targetTag string
	if sbs != nil {
		if sbs.cfg != nil {
			domain = sbs.cfg.Server.GetNodeDomain()
		}
		if expectedScheme == "hysteria2" {
			targetTag = sbs.hy2Tag
		} else if expectedScheme == "vless" {
			targetTag = sbs.vrTag
		}
	}
	return subhub.MergeServerNodeContent(existingContent, newURI, domain, targetTag, expectedScheme)
}
func AddToCollection(collections []any, subNames []string) []any {
	raw, err := json.Marshal(collections)
	if err != nil {
		return collections
	}
	var typed []struct {
		Name          string   `json:"name"`
		DisplayName   string   `json:"displayName"`
		Subscriptions []string `json:"subscriptions"`
	}
	if json.Unmarshal(raw, &typed) != nil {
		return collections
	}
	toAny := func(ss []string) []any {
		out := make([]any, len(ss))
		for i, s := range ss {
			out[i] = s
		}
		return out
	}
	var out []any
	foundAll := false
	for _, col := range typed {
		if col.Name == "Auto" {
			continue
		}
		subs := col.Subscriptions
		if col.Name == subhub.DefaultCollectionName {
			foundAll = true
			for _, sn := range subNames {
				if !slices.Contains(subs, sn) {
					subs = append(subs, sn)
				}
			}
		}
		out = append(out, map[string]any{"name": col.Name, "displayName": col.DisplayName, "subscriptions": toAny(subs)})
	}
	if !foundAll {
		out = append(out, map[string]any{"name": subhub.DefaultCollectionName, "displayName": subhub.DefaultCollectionName, "subscriptions": toAny(subNames)})
	}
	return out
}
