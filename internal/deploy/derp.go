// 文件职责：负责服务端 Tailscale DERP 中继二进制按需安装/升级、证书签发（复用 Caddy 或 Cloudflare DNS-01）、systemd 托管与 ACL derpMap 生成。
package deploy

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/acmedns"
	"singctl/internal/common/fsx"
	"singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const (
	defaultDerpStateDir = "/etc/singctl/derp"
	defaultDerpBinPath  = "/usr/local/bin/derper"
	defaultDerpUnitPath = "/etc/systemd/system/derper.service"
	derpUnitName        = "derper"
	derpCertRenewBefore = 14 * 24 * time.Hour
)

type DerpDeps struct {
	StateDir          string
	BinPath           string
	UnitPath          string
	ServiceMgr        servicemgr.Manager
	CmdRunner         servicemgr.CmdRunner
	CaddyCertRoots    []string
	ACMEObtainFunc    func(ctx context.Context, token, email string, domains []string) (certPEM, keyPEM []byte, err error)
	InstallDerperFunc func(ctx context.Context, destPath string, cfg *config.Config) (version string, err error)
	CaddySyncFunc     func(cfg *config.Config) error
}

type DerpQuickSummary struct {
	Enabled       bool   `json:"enabled"`
	Running       bool   `json:"running"`
	Domain        string `json:"domain,omitempty"`
	DerpPort      int    `json:"derpPort"`
	StunPort      int    `json:"stunPort"`
	UseCaddyL4    bool   `json:"useCaddyL4"`
	VerifyClients bool   `json:"verifyClients"`
}

type DerpStatus struct {
	Supported         bool                    `json:"supported"`
	Enabled           bool                    `json:"enabled"`
	Running           bool                    `json:"running"`
	BinaryInstalled   bool                    `json:"binaryInstalled"`
	BinaryVersion     string                  `json:"binaryVersion,omitempty"`
	CaddyL4Active     bool                    `json:"caddyL4Active"`
	CertReady         bool                    `json:"certReady"`
	Cert              *acmedns.CertSummary    `json:"cert,omitempty"`
	DerpPort          int                     `json:"derpPort"`
	StunPort          int                     `json:"stunPort"`
	StunEnabled       bool                    `json:"stunEnabled"`
	VerifyClients     bool                    `json:"verifyClients"`
	UseCaddyL4        bool                    `json:"useCaddyL4"`
	TailscaleDetected bool                    `json:"tailscaleDetected"`
	TailscaleSocket   string                  `json:"tailscaleSocket,omitempty"`
	Domain            string                  `json:"domain,omitempty"`
	PublicHostname    string                  `json:"publicHostname,omitempty"`
	DerpMapJSON       string                  `json:"derpMapJson,omitempty"`
	Warnings          []string                `json:"warnings,omitempty"`
	Config            config.ServerDerpConfig `json:"config"`
}

type DerpApplyResult struct {
	OK      bool       `json:"ok"`
	Message string     `json:"message"`
	Status  DerpStatus `json:"status"`
}

type DerpManager struct {
	deps    DerpDeps
	mu      sync.Mutex
	lastErr string
}

func NewDerpManager(deps DerpDeps) *DerpManager {
	return &DerpManager{deps: deps}
}

func (m *DerpManager) stateDir() string {
	if m != nil && strings.TrimSpace(m.deps.StateDir) != "" {
		return strings.TrimSpace(m.deps.StateDir)
	}
	return defaultDerpStateDir
}

func (m *DerpManager) certsDir() string { return filepath.Join(m.stateDir(), "certs") }

func (m *DerpManager) binPath() string {
	if m != nil && strings.TrimSpace(m.deps.BinPath) != "" {
		return strings.TrimSpace(m.deps.BinPath)
	}
	return defaultDerpBinPath
}

func (m *DerpManager) unitPath() string {
	if m != nil && strings.TrimSpace(m.deps.UnitPath) != "" {
		return strings.TrimSpace(m.deps.UnitPath)
	}
	return defaultDerpUnitPath
}

func (m *DerpManager) mgr() servicemgr.Manager {
	if m != nil && m.deps.ServiceMgr != nil {
		return m.deps.ServiceMgr
	}
	var runner servicemgr.CmdRunner
	if m != nil {
		runner = m.deps.CmdRunner
	}
	return servicemgr.NewSystemd(runner)
}

func (m *DerpManager) caddyRoots() []string {
	if m != nil && len(m.deps.CaddyCertRoots) > 0 {
		return m.deps.CaddyCertRoots
	}
	return []string{
		"/var/lib/caddy/.local/share/caddy/certificates",
		"/root/.local/share/caddy/certificates",
	}
}

func resolveDerpPublicHostname(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if d := strings.TrimSpace(cfg.Server.Derp.Domain); d != "" {
		return d
	}
	return StripIPBrackets(cfg.Server.ServerIP)
}

func ValidateDerpConfig(cfg *config.Config) error {
	if cfg == nil || !cfg.Server.Derp.Enabled {
		return nil
	}
	d := cfg.Server.Derp
	domain := strings.TrimSpace(d.Domain)
	if domain != "" && strings.ContainsAny(domain, " \t\r\n/\\?#") {
		return errors.New("derp.domain 包含非法字符")
	}
	nodeDom := strings.TrimSpace(cfg.Server.GetNodeDomain())
	subDom := strings.TrimSpace(cfg.Server.GetSubstoreDomain())
	if domain != "" && (strings.EqualFold(domain, nodeDom) || strings.EqualFold(domain, subDom)) {
		return fmt.Errorf("derp.domain (%s) 不能与 node_domain 或 substore_domain 冲突（需独立子域名用于 L4 SNI 分流）", domain)
	}
	if d.EffectiveUseCaddyL4() && domain == "" {
		return errors.New("启用 Caddy Layer4 复用 443 端口时必须设置独立的 derp.domain")
	}
	if resolveDerpPublicHostname(cfg) == "" {
		return errors.New("启用 DERP 必须配置 derp.domain 或 server.server_ip")
	}
	port := d.EffectiveDerpPort()
	if port < 1 || port > 65535 {
		return fmt.Errorf("derp_port 越界: %d", port)
	}
	if d.EffectiveUseCaddyL4() && port == 443 {
		return errors.New("Caddy L4 复用模式下 derp_port 不能为 443（请使用内部监听端口如 3443）")
	}
	stunPort := d.EffectiveStunPort()
	if d.EffectiveStunEnabled() && (stunPort < 1 || stunPort > 65535) {
		return fmt.Errorf("stun_port 越界: %d", stunPort)
	}
	if strings.ContainsAny(d.EffectiveRegionCode()+d.EffectiveRegionName(), "\r\n") {
		return errors.New("region 配置不能包含换行符")
	}
	return nil
}

func detectLocalTailscaleSocket() (string, bool) {
	for _, cand := range []string{"/var/run/tailscale/tailscaled.sock", "/run/tailscale/tailscaled.sock"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func BuildDerpSystemdUnit(cfg config.ServerDerpConfig, binPath, certDir, hostname, tsSock string) string {
	port := cfg.EffectiveDerpPort()
	listenHost := ""
	if cfg.EffectiveUseCaddyL4() {
		listenHost = "127.0.0.1"
	}
	var args []string
	args = append(args,
		binPath,
		fmt.Sprintf("-a=%s:%d", listenHost, port),
		"-http-port=-1",
		"--certmode=manual",
		fmt.Sprintf("--certdir=%s", certDir),
	)
	if hostname != "" {
		args = append(args, fmt.Sprintf("--hostname=%s", hostname))
	}
	if cfg.EffectiveStunEnabled() {
		args = append(args, "--stun", fmt.Sprintf("--stun-port=%d", cfg.EffectiveStunPort()))
	} else {
		args = append(args, "--stun=false")
	}
	if cfg.EffectiveVerifyClients() {
		args = append(args, "--verify-clients")
		if tsSock != "" && tsSock != "/var/run/tailscale/tailscaled.sock" {
			args = append(args, fmt.Sprintf("--verify-client-url=unix:%s", tsSock))
		}
	}

	return fmt.Sprintf(`[Unit]
Description=Tailscale DERP Relay Server (managed by singctl)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
UMask=0077

[Install]
WantedBy=multi-user.target
`, strings.Join(args, " "))
}

func BuildTailscaleDerpMapJSON(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", errors.New("empty config")
	}
	d := cfg.Server.Derp
	host := resolveDerpPublicHostname(cfg)
	if host == "" {
		return "", errors.New("missing derp hostname or server_ip")
	}
	publicPort := 443
	if !d.EffectiveUseCaddyL4() {
		publicPort = d.EffectiveDerpPort()
	}
	stunPort := 0
	if d.EffectiveStunEnabled() {
		stunPort = d.EffectiveStunPort()
	}
	regID := d.EffectiveRegionID()
	regKey := fmt.Sprintf("%d", regID)
	payload := map[string]any{
		"OmitDefaultRegions": false,
		"Regions": map[string]any{
			regKey: map[string]any{
				"RegionID":   regID,
				"RegionCode": d.EffectiveRegionCode(),
				"RegionName": d.EffectiveRegionName(),
				"Nodes": []map[string]any{
					{
						"Name":     fmt.Sprintf("%s-1", d.EffectiveRegionCode()),
						"RegionID": regID,
						"HostName": host,
						"DERPPort": publicPort,
						"STUNPort": stunPort,
					},
				},
			},
		},
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (m *DerpManager) QuickSummary(ctx context.Context, cfg *config.Config, probeRunning bool) DerpQuickSummary {
	var dc config.ServerDerpConfig
	if cfg != nil {
		dc = cfg.Server.Derp
	}
	running := probeRunning
	if !running && m != nil && m.deps.ServiceMgr != nil {
		running = m.deps.ServiceMgr.IsActive(cmp.Or(ctx, context.Background()), derpUnitName)
	}
	return DerpQuickSummary{
		Enabled:       dc.Enabled,
		Running:       running,
		Domain:        strings.TrimSpace(dc.Domain),
		DerpPort:      dc.EffectiveDerpPort(),
		StunPort:      dc.EffectiveStunPort(),
		UseCaddyL4:    dc.EffectiveUseCaddyL4(),
		VerifyClients: dc.EffectiveVerifyClients(),
	}
}

func (m *DerpManager) Status(ctx context.Context, cfg *config.Config) DerpStatus {
	ctx = cmp.Or(ctx, context.Background())
	var dc config.ServerDerpConfig
	if cfg != nil {
		dc = cfg.Server.Derp
	}
	binPath := m.binPath()
	_, binErr := os.Stat(binPath)
	verBytes, _ := os.ReadFile(binPath + ".version")
	host := resolveDerpPublicHostname(cfg)
	var certSum *acmedns.CertSummary
	certReady := false
	if host != "" {
		certPath := filepath.Join(m.certsDir(), host+".crt")
		if sum, err := acmedns.InspectCertFile(certPath); err == nil {
			certSum = &sum
			certReady = sum.Valid
		}
	}
	tsSock, tsOK := detectLocalTailscaleSocket()
	running := m.mgr().IsActive(ctx, derpUnitName)

	var mapJSON string
	if host != "" {
		mapJSON, _ = BuildTailscaleDerpMapJSON(cfg)
	}

	m.mu.Lock()
	lastErr := m.lastErr
	m.mu.Unlock()
	var warnings []string
	if lastErr != "" {
		warnings = append(warnings, lastErr)
	}
	if dc.Enabled && dc.EffectiveVerifyClients() && !tsOK {
		warnings = append(warnings, "已开启 verifyClients 但本机未检测到 tailscaled.sock，外部 DERP 连接可能会被全部拒绝")
	}

	return DerpStatus{
		Supported:         true,
		Enabled:           dc.Enabled,
		Running:           running,
		BinaryInstalled:   binErr == nil,
		BinaryVersion:     strings.TrimSpace(string(verBytes)),
		CaddyL4Active:     dc.Enabled && dc.EffectiveUseCaddyL4() && strings.TrimSpace(dc.Domain) != "",
		CertReady:         certReady,
		Cert:              certSum,
		DerpPort:          dc.EffectiveDerpPort(),
		StunPort:          dc.EffectiveStunPort(),
		StunEnabled:       dc.EffectiveStunEnabled(),
		VerifyClients:     dc.EffectiveVerifyClients(),
		UseCaddyL4:        dc.EffectiveUseCaddyL4(),
		TailscaleDetected: tsOK,
		TailscaleSocket:   tsSock,
		Domain:            strings.TrimSpace(dc.Domain),
		PublicHostname:    host,
		DerpMapJSON:       mapJSON,
		Warnings:          warnings,
		Config:            dc.Clone(),
	}
}

func (m *DerpManager) Apply(ctx context.Context, cfg *config.Config) (DerpApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil || !cfg.Server.Derp.Enabled {
		return m.Disable(ctx, cfg)
	}
	if err := ValidateDerpConfig(cfg); err != nil {
		return DerpApplyResult{}, err
	}
	if err := os.MkdirAll(m.certsDir(), 0700); err != nil {
		return DerpApplyResult{}, err
	}
	_ = os.Chmod(m.stateDir(), 0700)
	_ = os.Chmod(m.certsDir(), 0700)

	if err := m.ensureBinary(ctx, cfg); err != nil {
		m.setErr(err)
		return DerpApplyResult{}, err
	}
	if err := m.ensureCert(ctx, cfg, false); err != nil {
		m.setErr(err)
		return DerpApplyResult{}, err
	}

	host := resolveDerpPublicHostname(cfg)
	tsSock, _ := detectLocalTailscaleSocket()
	unitContent := BuildDerpSystemdUnit(cfg.Server.Derp, m.binPath(), m.certsDir(), host, tsSock)
	if err := fsx.WriteAtomic(m.unitPath(), []byte(unitContent), 0644); err != nil {
		m.setErr(err)
		return DerpApplyResult{}, fmt.Errorf("写入 derper systemd unit 失败: %w", err)
	}

	mgr := m.mgr()
	_ = mgr.DaemonReload(ctx)
	if err := mgr.Enable(ctx, derpUnitName); err != nil {
		m.setErr(err)
		return DerpApplyResult{}, fmt.Errorf("启用 derper 服务失败: %w", err)
	}
	if err := mgr.Restart(ctx, derpUnitName); err != nil {
		m.setErr(err)
		return DerpApplyResult{}, fmt.Errorf("启动 derper 服务失败: %w", err)
	}
	if cfg.Server.Derp.EffectiveUseCaddyL4() {
		if err := m.syncCaddy(cfg); err != nil {
			m.setErr(err)
			return DerpApplyResult{}, fmt.Errorf("同步 Caddy L4 规则失败: %w", err)
		}
	}

	m.setErr(nil)
	return DerpApplyResult{
		OK:      true,
		Message: fmt.Sprintf("Tailscale DERP 中继已启动（%s）", host),
		Status:  m.Status(ctx, cfg),
	}, nil
}

func (m *DerpManager) Disable(ctx context.Context, cfg *config.Config) (DerpApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	mgr := m.mgr()
	_ = mgr.Stop(ctx, derpUnitName)
	_ = mgr.Disable(ctx, derpUnitName)
	if cfg != nil && cfg.Server.Derp.EffectiveUseCaddyL4() {
		_ = m.syncCaddy(cfg)
	}
	m.setErr(nil)
	return DerpApplyResult{
		OK:      true,
		Message: "Tailscale DERP 中继已停用",
		Status:  m.Status(ctx, cfg),
	}, nil
}

func (m *DerpManager) RenewCert(ctx context.Context, cfg *config.Config) (DerpStatus, error) {
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil || !cfg.Server.Derp.Enabled {
		return m.Status(ctx, cfg), errors.New("请先启用 DERP 服务再续签证书")
	}
	if err := ValidateDerpConfig(cfg); err != nil {
		return m.Status(ctx, cfg), err
	}
	if err := m.ensureCert(ctx, cfg, true); err != nil {
		m.setErr(err)
		return m.Status(ctx, cfg), err
	}
	if err := m.mgr().Restart(ctx, derpUnitName); err != nil {
		m.setErr(err)
		return m.Status(ctx, cfg), err
	}
	m.setErr(nil)
	return m.Status(ctx, cfg), nil
}

func (m *DerpManager) setErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.lastErr = err.Error()
	} else {
		m.lastErr = ""
	}
}

func (m *DerpManager) syncCaddy(cfg *config.Config) error {
	if m != nil && m.deps.CaddySyncFunc != nil {
		return m.deps.CaddySyncFunc(cfg)
	}
	return SyncCaddyfile(cfg)
}

func (m *DerpManager) ensureBinary(ctx context.Context, cfg *config.Config) error {
	binPath := m.binPath()
	if info, err := os.Stat(binPath); err == nil && !info.IsDir() && info.Size() > 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0755); err != nil {
		return err
	}
	var ver string
	var err error
	if m != nil && m.deps.InstallDerperFunc != nil {
		ver, err = m.deps.InstallDerperFunc(ctx, binPath, cfg)
	} else {
		ver, err = defaultInstallDerper(ctx, binPath, cfg)
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(ver) != "" {
		_ = fsx.WriteAtomic(binPath+".version", []byte(strings.TrimSpace(ver)), 0644)
	}
	return nil
}

func (m *DerpManager) ensureCert(ctx context.Context, cfg *config.Config, force bool) error {
	host := resolveDerpPublicHostname(cfg)
	certPath := filepath.Join(m.certsDir(), host+".crt")
	keyPath := filepath.Join(m.certsDir(), host+".key")

	if !force {
		if sum, err := acmedns.InspectCertFile(certPath); err == nil && sum.Valid && time.Until(sum.NotAfter) > derpCertRenewBefore {
			if _, kErr := os.Stat(keyPath); kErr == nil {
				return nil
			}
		}
		if copied, err := m.tryCopyFromCaddyCache(host, certPath, keyPath); err == nil && copied {
			return nil
		}
	}

	token := strings.TrimSpace(cfg.Server.CFDNSKey)
	if token == "" && (m == nil || m.deps.ACMEObtainFunc == nil) {
		return fmt.Errorf("未配置 server.cf_dns_key 且无法从 Caddy 缓存读取 %s 证书，请先填写 Cloudflare API Token", host)
	}
	email := "admin@example.com"
	if parts := strings.Split(host, "."); len(parts) >= 2 {
		email = "admin@" + strings.Join(parts[len(parts)-2:], ".")
	}
	var certPEM, keyPEM []byte
	var err error
	if m != nil && m.deps.ACMEObtainFunc != nil {
		certPEM, keyPEM, err = m.deps.ACMEObtainFunc(ctx, token, email, []string{host})
	} else {
		client := acmedns.NewCloudflareDNS01Client(token, acmedns.CFOptions{})
		certPEM, keyPEM, err = client.ObtainCertificate(ctx, email, []string{host})
	}
	if err != nil {
		return fmt.Errorf("DERP 证书签发失败: %w", err)
	}
	if err := fsx.WriteAtomic(certPath, certPEM, 0644); err != nil {
		return err
	}
	return fsx.WriteAtomic(keyPath, keyPEM, 0600)
}

func (m *DerpManager) tryCopyFromCaddyCache(host, certPath, keyPath string) (bool, error) {
	if strings.TrimSpace(host) == "" {
		return false, nil
	}
	for _, root := range m.caddyRoots() {
		matches, _ := filepath.Glob(filepath.Join(root, "*", host, host+".crt"))
		for _, srcCert := range matches {
			srcKey := strings.TrimSuffix(srcCert, ".crt") + ".key"
			if _, err := os.Stat(srcKey); err != nil {
				continue
			}
			sum, err := acmedns.InspectCertFile(srcCert)
			if err != nil || !sum.Valid || time.Until(sum.NotAfter) <= derpCertRenewBefore {
				continue
			}
			cBytes, rErr1 := os.ReadFile(srcCert)
			kBytes, rErr2 := os.ReadFile(srcKey)
			if rErr1 == nil && rErr2 == nil {
				if wErr := fsx.WriteAtomic(certPath, cBytes, 0644); wErr != nil {
					return false, wErr
				}
				if wErr := fsx.WriteAtomic(keyPath, kBytes, 0600); wErr != nil {
					return false, wErr
				}
				logger.Info("DERP 已复用 Caddy 证书缓存: %s", host)
				return true, nil
			}
		}
	}
	return false, nil
}

func defaultInstallDerper(ctx context.Context, destPath string, cfg *config.Config) (string, error) {
	arch := runtime.GOARCH
	assetName := fmt.Sprintf("derper-linux-%s.tar.xz", arch)
	rc := newDeployReleaseClient(cfg)
	info, err := rc.FetchLatest(ctx, constant.GitHubRepo)
	if err == nil && info != nil {
		var targetAsset *release.Asset
		for i := range info.Assets {
			if info.Assets[i].Name == assetName {
				targetAsset = &info.Assets[i]
				break
			}
		}
		if targetAsset != nil {
			tmpDir, mkErr := os.MkdirTemp("", "derper-dl-*")
			if mkErr == nil {
				defer os.RemoveAll(tmpDir)
				dlRes, dlErr := rc.Download(ctx, *targetAsset, tmpDir)
				if dlErr == nil {
					if !dlRes.SHA256Verified {
						if sums, sErr := rc.FetchChecksums(ctx, constant.GitHubRepo, info.TagName, nil, info); sErr == nil {
							if expected, ok := sums[assetName]; ok {
								dlErr = release.VerifySHA256(dlRes.Path, expected)
							}
						}
					}
					if dlErr == nil {
						extracted := filepath.Join(tmpDir, "derper")
						if exErr := release.ExtractBinary(dlRes.Path, "derper", extracted); exErr == nil {
							if repErr := fsx.SafeReplace(destPath, extracted); repErr == nil {
								_ = os.Chmod(destPath, 0755)
								return strings.TrimPrefix(strings.TrimSpace(info.TagName), "v"), nil
							}
						}
					}
				}
			}
		}
	}

	// Fallback to `go install tailscale.com/cmd/derper@latest` if Go toolchain exists on host.
	goBin, lookErr := exec.LookPath("go")
	if lookErr != nil {
		return "", fmt.Errorf("未在 GitHub Release (%s) 找到 %s 且本机未安装 Go 工具链以源码编译 derper", constant.GitHubRepo, assetName)
	}
	tmpGoDir, mkErr := os.MkdirTemp("", "derper-go-*")
	if mkErr != nil {
		return "", mkErr
	}
	defer os.RemoveAll(tmpGoDir)
	cmd := exec.CommandContext(ctx, goBin, "install", "tailscale.com/cmd/derper@latest")
	cmd.Env = append(os.Environ(), "GOBIN="+tmpGoDir, "CGO_ENABLED=0")
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return "", fmt.Errorf("go install derper 失败: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	built := filepath.Join(tmpGoDir, "derper")
	if err := fsx.SafeReplace(destPath, built); err != nil {
		return "", err
	}
	_ = os.Chmod(destPath, 0755)
	return "latest", nil
}
