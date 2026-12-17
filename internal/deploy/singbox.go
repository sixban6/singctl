// 文件职责：负责服务端 sing-box 实例安装、ACME 证书发现自愈、凭据生成、模板渲染与服务生命周期编排。
package deploy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	"singctl/internal/singbox/sboption"
	"singctl/internal/telemetry"
	"strings"
	"text/template"
	"time"
)

type SingBoxServer struct {
	crtPath, keyPath                       string
	hyUUID, privateKey, publicKey, shortID string
	cfg                                    *config.Config
	ConfigFile                             string
	SkipLoginBanner                        bool
	hy2Tag, vrTag                          string
	ShareLinkHy2, ShareLinkVless           string
}

func NewSingBoxServer(cfg *config.Config) (*SingBoxServer, error) {
	sbs := &SingBoxServer{cfg: cfg}
	_ = sbs.LoadExistingCredentials()
	sbs.initCaddyCertPath()
	if err := sbs.initVRParams(); err != nil {
		return nil, fmt.Errorf("failed to initialize VR parameters: %w", err)
	}
	sbs.initTag()
	sbs.updateShareLinks()
	return sbs, nil
}
func (sbs *SingBoxServer) initTag() {
	prefix := "node"
	if sbs.cfg != nil {
		prefix = cmp.Or(sbs.cfg.Server.GetNodeTag(), "node")
	}
	sbs.hy2Tag, sbs.vrTag = "sec_"+prefix+"_hy2", "sec_"+prefix+"_vr"
}
func (sbs *SingBoxServer) HyUUID() string    { return sbs.hyUUID }
func (sbs *SingBoxServer) PublicKey() string { return sbs.publicKey }
func (sbs *SingBoxServer) ShortID() string   { return sbs.shortID }
func (sbs *SingBoxServer) Hy2Tag() string    { return sbs.hy2Tag }
func (sbs *SingBoxServer) VrTag() string     { return sbs.vrTag }
func (sbs *SingBoxServer) Hy2Port() int {
	if sbs != nil && sbs.cfg != nil {
		return sbs.cfg.Server.GetHy2Port()
	}
	return 443
}
func (sbs *SingBoxServer) VlessPort() int {
	if sbs != nil && sbs.cfg != nil {
		return sbs.cfg.Server.GetVlessPort()
	}
	return 443
}
func InspectExistingShareLinks(cfg *config.Config, configFile string) (hy2Link, vlessLink string, hy2Port, vlessPort int) {
	if cfg == nil {
		return "", "", 443, 443
	}
	tagPrefix := cmp.Or(cfg.Server.FastNodeTag(), "node")
	sbs := &SingBoxServer{cfg: cfg, ConfigFile: configFile, hy2Tag: "sec_" + tagPrefix + "_hy2", vrTag: "sec_" + tagPrefix + "_vr"}
	_ = sbs.LoadExistingCredentials()
	return sbs.ShareLinkHy2, sbs.ShareLinkVless, sbs.Hy2Port(), sbs.VlessPort()
}
func (sbs *SingBoxServer) updateShareLinks() {
	nodeDomain := sbs.cfg.Server.GetNodeDomain()
	sbs.ShareLinkHy2 = fmt.Sprintf("hysteria2://%s@%s:%d/?sni=%s&alpn=h3&insecure=0#%s", sbs.hyUUID, nodeDomain, sbs.Hy2Port(), nodeDomain, sbs.hy2Tag)
	sbs.ShareLinkVless = fmt.Sprintf("vless://%s@%s:%d?type=tcp&encryption=none&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&flow=xtls-rprx-vision#%s", sbs.hyUUID, nodeDomain, sbs.VlessPort(), sbs.publicKey, sbs.cfg.Server.Sni, sbs.shortID, sbs.vrTag)
}
func (sbs *SingBoxServer) initVRParams() error {
	if sbs.hyUUID != "" {
		if sbs.publicKey == "" && sbs.privateKey != "" {
			pub, err := deriveRealityPublicKey(sbs.privateKey)
			if err != nil {
				return fmt.Errorf("failed to derive reality public key from existing private key: %w", err)
			}
			sbs.publicKey = pub
		}
		return nil
	}
	var err error
	if sbs.hyUUID, err = generateUUIDv4(); err != nil {
		return fmt.Errorf("failed to generate uuid: %w", err)
	}
	if sbs.privateKey, sbs.publicKey, err = generateRealityKeypair(); err != nil {
		return fmt.Errorf("failed to generate reality keypair locally: %w", err)
	}
	if sbs.shortID, err = generateHexRandom(8); err != nil {
		return fmt.Errorf("failed to generate short id: %w", err)
	}
	return nil
}
func generateUUIDv4() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	b[6], b[8] = (b[6]&0x0f)|0x40, (b[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func generateRealityKeypair() (string, string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()), base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}
func deriveRealityPublicKey(privateKey string) (string, error) {
	privBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}
func generateHexRandom(byteLen int) (string, error) {
	b, err := randomBytes(byteLen)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func SetRealityHandshakePort(rawJSON string, port int) (string, error) {
	doc, err := sboption.ParseDocument([]byte(rawJSON))
	if err != nil {
		return "", err
	}
	for i := range doc.Inbounds {
		if ib := &doc.Inbounds[i]; ib.TLS != nil && ib.TLS.Reality != nil && ib.TLS.Reality.Handshake != nil {
			ib.TLS.Reality.Handshake.ServerPort = port
		}
	}
	return doc.MarshalPretty()
}
func (sbs *SingBoxServer) LoadExistingCredentials() error {
	configFile := cmp.Or(sbs.ConfigFile, constant.SingBoxConfigFile)
	data, err := os.ReadFile(configFile)
	if err != nil {
		return fmt.Errorf("read existing config: %w", err)
	}
	var raw struct {
		Inbounds []struct {
			Users []struct {
				UUID string `json:"uuid"`
			} `json:"users"`
			TLS struct {
				ServerName string `json:"server_name"`
				Reality    struct {
					PrivateKey string   `json:"private_key"`
					ShortID    []string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse existing config: %w", err)
	}
	for _, ib := range raw.Inbounds {
		if len(ib.Users) == 0 || ib.Users[0].UUID == "" {
			continue
		}
		sbs.hyUUID = ib.Users[0].UUID
		if ib.TLS.ServerName != "" && sbs.cfg != nil && sbs.cfg.Server.Sni == "" {
			sbs.cfg.Server.Sni = ib.TLS.ServerName
		}
		if sbs.privateKey = ib.TLS.Reality.PrivateKey; sbs.privateKey != "" {
			pub, err := deriveRealityPublicKey(sbs.privateKey)
			if err != nil {
				return fmt.Errorf("derive public key from existing private key: %w", err)
			}
			sbs.publicKey = pub
		}
		if len(ib.TLS.Reality.ShortID) > 0 {
			sbs.shortID = ib.TLS.Reality.ShortID[0]
		}
		sbs.updateShareLinks()
		logger.Info("Loaded existing credentials from %s", configFile)
		return nil
	}
	return fmt.Errorf("no credentials found in existing sing-box config")
}
func IsValidPublicACMECert(crtPath string) bool {
	cert := parseLeafPEMCert(crtPath)
	if cert == nil || time.Now().After(cert.NotAfter) {
		return false
	}
	issuer := strings.ToLower(cert.Issuer.CommonName + " " + strings.Join(cert.Issuer.Organization, " "))
	return !strings.Contains(issuer, "caddy local") && cert.Issuer.String() != cert.Subject.String()
}
func LookupValidCaddyCert(domain string) (string, string) { return lookupCaddyCert(domain) }
func lookupCaddyCert(domain string) (string, string) {
	basePath := "/var/lib/caddy/.local/share/caddy/certificates"
	if _, err := os.Stat("/var/lib/caddy"); os.IsNotExist(err) {
		return "", ""
	}
	names := []string{domain}
	if parts := strings.Split(domain, "."); len(parts) >= 2 {
		names = append(names, "wildcard_."+strings.Join(parts[1:], "."))
	}
	dirs, err := os.ReadDir(basePath)
	if err != nil {
		return "", ""
	}
	for _, d := range dirs {
		if !d.IsDir() || strings.EqualFold(d.Name(), "local") || strings.EqualFold(d.Name(), "pki") {
			continue
		}
		for _, name := range names {
			crt, key := filepath.Join(basePath, d.Name(), name, name+".crt"), filepath.Join(basePath, d.Name(), name, name+".key")
			if _, e1 := os.Stat(crt); e1 == nil {
				if _, e2 := os.Stat(key); e2 == nil && IsValidPublicACMECert(crt) {
					return crt, key
				}
			}
		}
	}
	return "", ""
}
func findCaddyCertForDomain(domain string) (string, string) {
	basePath := "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory"
	fbCrt, fbKey := filepath.Join(basePath, domain, domain+".crt"), filepath.Join(basePath, domain, domain+".key")
	if _, err := os.Stat("/var/lib/caddy"); os.IsNotExist(err) {
		return fbCrt, fbKey
	}
	if crt, key := lookupCaddyCert(domain); crt != "" {
		return crt, key
	}
	logger.Info("Waiting for Caddy to generate public ACME certificates for %s...", domain)
	for range 60 {
		time.Sleep(time.Second)
		if crt, key := lookupCaddyCert(domain); crt != "" {
			logger.Success("Found valid ACME certificate at %s", crt)
			return crt, key
		}
	}
	return fbCrt, fbKey
}
func SyncHysteria2CertIfNeeded(cfg *config.Config) (bool, string, error) {
	cfgFile := constant.SingBoxConfigFile
	rawBytes, err := os.ReadFile(cfgFile)
	if err != nil {
		return false, "", nil
	}
	var doc map[string]any
	if json.Unmarshal(rawBytes, &doc) != nil {
		return false, "", nil
	}
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return false, "", nil
	}
	domain := ""
	if cfg != nil {
		domain = cfg.Server.GetNodeDomain()
	}
	var changed bool
	var healMsg string
	for _, ibAny := range inbounds {
		ib, ok := ibAny.(map[string]any)
		if !ok || ib["type"] != "hysteria2" {
			continue
		}
		tlsObj, ok := ib["tls"].(map[string]any)
		if !ok {
			continue
		}
		curCrt, _ := tlsObj["certificate_path"].(string)
		if domain == "" && curCrt != "" {
			domain = filepath.Base(filepath.Dir(curCrt))
		}
		if domain == "" {
			continue
		}
		if validCrt, validKey := lookupCaddyCert(domain); validCrt != "" && validKey != "" && (curCrt != validCrt || !IsValidPublicACMECert(curCrt)) {
			tlsObj["certificate_path"], tlsObj["key_path"] = validCrt, validKey
			changed, healMsg = true, fmt.Sprintf("Hysteria2 证书路径已自动修复同步至有效 ACME 证书 (%s)", domain)
		}
		if _, hasMasq := ib["masquerade"]; !hasMasq {
			if st, err := os.Stat("/var/www/mask-site"); err == nil && st.IsDir() {
				ib["masquerade"], changed = "file:///var/www/mask-site", true
				healMsg = cmp.Or(healMsg, "已为 Hysteria2 补齐 HTTP/3 静态伪装站回落配置 (masquerade)")
			}
		}
	}
	if !changed {
		return false, "", nil
	}
	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, "", err
	}
	tmpPath := cfgFile + ".tmp"
	if err := fsx.WriteAtomic0600(tmpPath, outBytes); err != nil {
		return false, "", err
	}
	if _, err := os.Stat(constant.SingBoxInstallDir); err == nil {
		if out, cErr := exec.Command(constant.SingBoxInstallDir, "check", "-c", tmpPath).CombinedOutput(); cErr != nil {
			_ = os.Remove(tmpPath)
			return false, "", fmt.Errorf("sing-box check failed: %s", strings.TrimSpace(string(out)))
		}
	}
	if err := os.Rename(tmpPath, cfgFile); err != nil {
		_ = os.Remove(tmpPath)
		return false, "", err
	}
	_ = os.Chmod(cfgFile, 0600)
	_ = serviceMgr().Restart(context.Background(), "sing-box")
	return true, healMsg, nil
}
func (sbs *SingBoxServer) initCaddyCertPath() {
	sbs.crtPath, sbs.keyPath = findCaddyCertForDomain(sbs.cfg.Server.GetNodeDomain())
}
func (sbs *SingBoxServer) RefreshCaddyCertPath() { sbs.initCaddyCertPath() }
func (sbs *SingBoxServer) SetConfig(cfg *config.Config) {
	if cfg != nil {
		sbs.cfg = cfg
		sbs.updateShareLinks()
	}
}

const singboxServiceContentTemplate = `[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=%s run -c %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity
[Install]
WantedBy=multi-user.target
`

func (sbs *SingBoxServer) ensureSystemdService() error {
	servicePath := constant.SingBoxSystemdService
	expected := fmt.Sprintf(singboxServiceContentTemplate, constant.SingBoxInstallDir, constant.SingBoxConfigFile)
	if existing, err := os.ReadFile(servicePath); err == nil && string(existing) == expected {
		return nil
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to check service file state: %w", err)
	}
	if err := os.WriteFile(servicePath, []byte(expected), 0644); err != nil {
		return fmt.Errorf("failed to write sing-box.service: %w", err)
	}
	if err := serviceMgr().DaemonReload(context.Background()); err != nil {
		return fmt.Errorf("failed to daemon-reload: %w", err)
	}
	logger.Success("sing-box.service is ready at %s", servicePath)
	return nil
}
func (sbs *SingBoxServer) applyConfigAndRestart() error {
	if err := sbs.renderSingboxConfig(); err != nil {
		return fmt.Errorf("failed to render config: %w", err)
	}
	if err := sbs.ensureSystemdService(); err != nil {
		return err
	}
	return restartUnit("sing-box", false, true)
}
func (sbs *SingBoxServer) DeploySingbox() error {
	logger.Info("Starting Sing-box Server deployment...")
	if err := singbox.New(sbs.cfg).Install(); err != nil {
		return fmt.Errorf("failed to install sing-box: %w", err)
	}
	if err := sbs.applyConfigAndRestart(); err != nil {
		return err
	}
	sbs.updateShareLinks()
	if !sbs.SkipLoginBanner {
		sbs.ShowLoginInfo()
	}
	return nil
}
func (sbs *SingBoxServer) RegenerateCredentials() error {
	sbs.hyUUID, sbs.privateKey, sbs.publicKey, sbs.shortID = "", "", "", ""
	if err := sbs.initVRParams(); err != nil {
		return err
	}
	sbs.updateShareLinks()
	return nil
}
func (sbs *SingBoxServer) ResetCredentials() error {
	logger.Info("Resetting sing-box server credentials...")
	if _, err := os.Stat(constant.SingBoxInstallDir); os.IsNotExist(err) {
		if err := singbox.New(sbs.cfg).Install(); err != nil {
			return fmt.Errorf("failed to install sing-box: %w", err)
		}
	}
	if err := sbs.RegenerateCredentials(); err != nil {
		return fmt.Errorf("failed to regenerate credentials: %w", err)
	}
	if err := sbs.applyConfigAndRestart(); err != nil {
		return err
	}
	sbs.ShowLoginInfo()
	return nil
}
func (sbs *SingBoxServer) ShowLoginInfo() {
	logger.Success("Sing-box 服务端核心部署完成！")
	fmt.Printf("\n┌────────────────────────────────────────────────────────────┐\n│               🚀 服务端节点分享与客户端导入                │\n└────────────────────────────────────────────────────────────┘\n")
	fmt.Printf("\n【1】Hysteria 2 节点 (端口: %d / QUIC UDP)\n• 分享链接: %s\n", sbs.Hy2Port(), sbs.ShareLinkHy2)
	fmt.Printf("\n【2】VLESS Reality 节点 (端口: %d / TCP Reality)\n• 分享链接: %s\n────────────────────────────────────────────────────────────\n\n", sbs.VlessPort(), sbs.ShareLinkVless)
}
func (sbs *SingBoxServer) PreviewServerConfig() (string, error) {
	tmplData, err := TemplateFiles.ReadFile("templates/server_config.json")
	if err != nil {
		return "", fmt.Errorf("could not read embedded sing-box template: %w", err)
	}
	t, err := template.New("singbox_config").Parse(string(tmplData))
	if err != nil {
		return "", fmt.Errorf("failed to parse sing-box template: %w", err)
	}
	cfgDir := constant.SingBoxConfigDir
	if sbs.ConfigFile != "" {
		cfgDir = filepath.Dir(sbs.ConfigFile)
	}
	telemetrySecret, _ := telemetry.EnsureSecret(cfgDir)
	sbDomain, sni := sbs.cfg.Server.GetNodeDomain(), sbs.cfg.Server.Sni
	handshakeServer, handshakePort := sni, 443
	if sbDomain != "" && strings.EqualFold(strings.TrimSpace(sni), strings.TrimSpace(sbDomain)) {
		handshakeServer, handshakePort = "127.0.0.1", 9443
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, struct {
		HyUUID, SBDomain, CertPath, KeyPath, RealityPrivateKey, RealityShortID, Sni, RealityHandshakeServer string
		RealityHandshakePort                                                                                int
		TelemetrySecret                                                                                     string
	}{sbs.hyUUID, sbDomain, sbs.crtPath, sbs.keyPath, sbs.privateKey, sbs.shortID, sni, handshakeServer, handshakePort, telemetrySecret}); err != nil {
		return "", fmt.Errorf("failed to execute sing-box template: %w", err)
	}
	rendered := buf.String()
	if handshakePort != 443 {
		if rendered, err = SetRealityHandshakePort(rendered, handshakePort); err != nil {
			return "", fmt.Errorf("failed to apply reality handshake port: %w", err)
		}
	}
	if sbs.cfg != nil {
		if compiled, applyErr := ApplyWarpRoutingWithProtectedDomains([]byte(rendered), sbs.cfg.Server.WarpRouting, CollectServerProtectedDomains(sbs.cfg)); applyErr == nil {
			rendered = string(compiled)
		}
	}
	return rendered, nil
}
func (sbs *SingBoxServer) renderSingboxConfig() error {
	content, err := sbs.PreviewServerConfig()
	if err != nil {
		return fmt.Errorf("failed to render config: %w", err)
	}
	if err := os.MkdirAll(constant.SingBoxConfigDir, 0755); err != nil {
		return err
	}
	return fsx.WriteAtomic0600(constant.SingBoxConfigFile, []byte(content))
}
func CleanupSingboxArtifacts(dir string) error {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil
	}
	owned := []string{
		"config.json",
		"cache.db",
		"singbox.nft",
		"sing-box.profile",
		".config.json.singctl-base",
		".telemetry_secret",
		"rule_sets",
	}
	for _, name := range owned {
		p := filepath.Join(cleanDir, name)
		if err := os.RemoveAll(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	// 仅在目录已空时删除目录，绝不连带误删兄弟防火墙文件（如 legacy sec_block.nft）。
	_ = os.Remove(cleanDir)
	return nil
}

func UninstallSingbox() error {
	logger.Info("Uninstalling sing-box server...")
	_ = serviceMgr().RemoveUnit(context.Background(), servicemgrUnitSpec("sing-box", constant.SingBoxSystemdService))
	if err := os.Remove(constant.SingBoxInstallDir); err != nil && !os.IsNotExist(err) {
		logger.Warn("Failed to remove sing-box executable: %v", err)
	}
	if err := CleanupSingboxArtifacts(constant.SingBoxConfigDir); err != nil {
		logger.Warn("Failed to remove sing-box config artifacts: %v", err)
	}
	logger.Success("Sing-box uninstallation completed.")
	return nil
}
