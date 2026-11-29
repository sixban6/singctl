// 文件职责：负责纯 Go WARP（windtf/wireproxy）完整部署编排、三阶段事务性身份轮换、Endpoint 自动切换与配置自愈。
package deploy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strings"
	"time"
)

type warpRegRequest struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	Locale       string `json:"locale"`
}

// WarpRegResponse 表示 Cloudflare WARP 设备注册接口返回的 WireGuard 地址与 Peer 信息。
type WarpRegResponse struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Token  string `json:"token"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				V6   string `json:"v6"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}
type warpRegResponse = WarpRegResponse

const (
	DefaultWireproxyBin     = "/usr/local/bin/wireproxy"
	DefaultWireproxyConf    = "/etc/wireproxy/wireproxy.conf"
	DefaultWireproxyService = "/etc/systemd/system/wireproxy.service"
	LegacyWireproxyConf     = "/etc/wireguard/proxy.conf"
)

var WarpCandidateEndpoints = []string{
	"162.159.192.1:2408", "162.159.195.1:500", "188.114.96.1:4500", "162.159.193.10:1701",
}

func restartWireproxyUnit() error { return serviceMgr().Restart(context.Background(), "wireproxy") }
func pruneBackupsByGlob(pattern string, keep int) {
	keep = max(keep, 1)
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) <= keep {
		return
	}
	slices.Sort(matches)
	slices.Reverse(matches)
	for _, old := range matches[keep:] {
		_ = os.Remove(old)
	}
}
func pollUntil(attempts int, interval time.Duration, check func() bool) bool {
	for range attempts {
		time.Sleep(interval)
		if check() {
			return true
		}
	}
	return false
}
func DeployWarp() error { return DeployWarpWithConfig(nil) }

// DeployWarpWithConfig installs and configures wireproxy with Cloudflare WARP in pure Go.
func DeployWarpWithConfig(cfg *config.Config) error {
	logger.Info("Starting WARP (wireproxy) pure-Go deployment...")
	if purged, err := PurgeLegacyFscarmenWarp(); err != nil {
		logger.Warn("清理旧版 fscarmen WARP 残留警告: %v", err)
	} else if purged {
		logger.Info("已自动清理旧版 fscarmen WARP 残留并切换至纯 Go 架构")
	}
	if IsWindtfWireproxyBinary(DefaultWireproxyBin) {
		if raw, err := os.ReadFile(DefaultWireproxyConf); err == nil {
			if normalized, changed := NormalizeWireproxyConfigContent(string(raw)); changed {
				_ = fsx.WriteAtomic0600(DefaultWireproxyConf, []byte(normalized))
				_ = writeWireproxySystemdUnit(DefaultWireproxyService, DefaultWireproxyBin, DefaultWireproxyConf)
				_ = restartUnit("wireproxy", true, false)
				time.Sleep(1500 * time.Millisecond)
			}
			if CheckWarpSocksPort() && IsWarpTunnelHealthy(3*time.Second) {
				logger.Success("WARP (wireproxy) is already running cleanly on 127.0.0.1:40000")
				return nil
			}
		}
	}
	wireproxyBin, err := ensureWireproxyBinary(cfg)
	if err != nil {
		return fmt.Errorf("failed to ensure wireproxy binary: %w", err)
	}
	privKey, pubKey, err := GenerateWireguardKeypair()
	if err != nil {
		return fmt.Errorf("failed to generate WireGuard keypair: %w", err)
	}
	logger.Info("Registering Cloudflare WARP account via API...")
	reg, err := registerCloudflareWarp(pubKey)
	if err != nil {
		return fmt.Errorf("failed to register Cloudflare WARP account: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(DefaultWireproxyConf), 0700); err != nil {
		return fmt.Errorf("failed to create /etc/wireproxy: %w", err)
	}
	hasV6 := hasGlobalIPv6()
	candidates := slices.Clone(WarpCandidateEndpoints)
	if regEP := extractRegV4Endpoint(reg); regEP != "" && !slices.Contains(candidates, regEP) {
		candidates = append(candidates, regEP)
	}
	confContent := renderWireproxyConfigFromReg(privKey, reg, hasV6, WarpCandidateEndpoints[0])
	if IsWindtfWireproxyBinary(wireproxyBin) {
		stageCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		winEP, winConf, _, _, ok := stageSelectWorkingEndpoint(stageCtx, wireproxyBin, privKey, reg, hasV6, candidates, nil)
		cancel()
		if ok && winConf != "" {
			confContent = winConf
			logger.Info("WARP 预探测选定可用 Endpoint: %s", winEP)
		}
	}
	if err := fsx.WriteAtomic0600(DefaultWireproxyConf, []byte(confContent)); err != nil {
		return fmt.Errorf("failed to write %s: %w", DefaultWireproxyConf, err)
	}
	if err := writeWireproxySystemdUnit(DefaultWireproxyService, wireproxyBin, DefaultWireproxyConf); err != nil {
		return fmt.Errorf("failed to write %s: %w", DefaultWireproxyService, err)
	}
	if err := restartUnit("wireproxy", true, true); err != nil {
		return fmt.Errorf("failed to enable/restart wireproxy service: %w", err)
	}
	logger.Info("Verifying WARP SOCKS5 proxy on 127.0.0.1:40000...")
	success := pollUntil(5, 600*time.Millisecond, func() bool { return CheckWarpSocksPort() && IsWarpTunnelHealthy(2*time.Second) })
	if !success && CheckWarpSocksPort() {
		if ep, _, _, swErr := SwitchWarpEndpoint(); swErr == nil {
			logger.Success("已自动切换至可用 Endpoint (%s)", ep)
			success = true
		}
	}
	if !success {
		logger.Warn("WARP service started, waiting for tunnel readiness. Verify with: systemctl status wireproxy")
	} else {
		logger.Success("WARP (wireproxy) deployed successfully on 127.0.0.1:40000")
	}
	return nil
}

// WarpRotateDeps 定义更换 WARP IP 时的可注入外部依赖。
type WarpRotateDeps struct {
	PathEnv            WireproxyPathEnv
	PurgeLegacy        func() (bool, error)
	CandidateEndpoints []string
	PreviousIP         string
	GenerateKeypair    func() (privKey, pubKey string, err error)
	RegisterWarp       func(pubKey string) (*warpRegResponse, error)
	HasIPv6            func() bool
	RestartService     func() error
	FetchExitInfo      func(timeout time.Duration) (ip, loc, state string, ok bool)
	StageProbe         func(endpoint, confContent string) (ip, loc string, ok bool)
	DeployFallback     func() error
	PollAttempts       int
	PollInterval       time.Duration
}
type warpConfigBackup struct {
	activePath      string
	mirrorPaths     []string
	oldActive       []byte
	bakPath         string
	existingMirrors map[string][]byte
	createdMirrors  []string
}

func RotateWarpIdentity() (string, string, error) { return RotateWarpIdentityFrom("") }
func RotateWarpIdentityFrom(previousIP string) (string, string, error) {
	return RotateWarpIdentityWithDeps(&WarpRotateDeps{PurgeLegacy: PurgeLegacyFscarmenWarp, CandidateEndpoints: WarpCandidateEndpoints, PreviousIP: strings.TrimSpace(previousIP)})
}
func RotateWarpIdentityWithDeps(deps *WarpRotateDeps) (string, string, error) {
	d := normalizeWarpRotateDeps(deps)
	activePath, mirrorPaths, exists := ResolveWireproxyConfigPathsWithEnv(d.PathEnv)
	if !exists {
		return bootstrapWarpIfMissing(d, activePath)
	}
	bak, err := prepareWarpConfigBackup(activePath, mirrorPaths)
	if err != nil {
		return "", "", err
	}
	if d.StageProbe != nil || ((deps == nil || (deps.RestartService == nil && deps.FetchExitInfo == nil)) && IsWindtfWireproxyBinary(DefaultWireproxyBin)) {
		return rotateWarpViaStaging(deps, d, bak)
	}
	return rotateWarpDirectFallback(d, bak)
}
func normalizeWarpRotateDeps(deps *WarpRotateDeps) WarpRotateDeps {
	var d WarpRotateDeps
	if deps != nil {
		d = *deps
	}
	if d.PurgeLegacy != nil {
		_, _ = d.PurgeLegacy()
	} else if d.PathEnv.PrimaryConf == "" && len(d.PathEnv.UnitFiles) == 0 {
		_, _ = PurgeLegacyFscarmenWarp()
	}
	if d.GenerateKeypair == nil {
		d.GenerateKeypair = GenerateWireguardKeypair
	}
	if d.RegisterWarp == nil {
		d.RegisterWarp = registerCloudflareWarp
	}
	if d.HasIPv6 == nil {
		d.HasIPv6 = hasGlobalIPv6
	}
	if d.RestartService == nil {
		d.RestartService = restartWireproxyUnit
	}
	if d.FetchExitInfo == nil {
		d.FetchExitInfo = func(timeout time.Duration) (string, string, string, bool) {
			if !CheckWarpSocksPort() {
				return "", "", "", false
			}
			return FetchWarpExitInfo(timeout)
		}
	}
	if d.DeployFallback == nil {
		d.DeployFallback = DeployWarp
	}
	d.PollAttempts = cmp.Or(d.PollAttempts, 2)
	d.PollInterval = cmp.Or(d.PollInterval, 350*time.Millisecond)
	return d
}
func bootstrapWarpIfMissing(d WarpRotateDeps, activePath string) (string, string, error) {
	if err := d.DeployFallback(); err != nil {
		return "", "", fmt.Errorf("未检测到已部署的 WARP 配置 (%s)，且自动初始化失败: %w", activePath, err)
	}
	for range d.PollAttempts {
		if ip, loc, _, ok := d.FetchExitInfo(2 * time.Second); ok && ip != "" {
			return ip, loc, nil
		}
		time.Sleep(d.PollInterval)
	}
	return "", "", fmt.Errorf("WARP 已完成自动初始化，但暂未探测到出口 IP，请稍后刷新查看")
}
func prepareWarpConfigBackup(activePath string, mirrorPaths []string) (warpConfigBackup, error) {
	oldActive, err := os.ReadFile(activePath)
	if err != nil {
		return warpConfigBackup{}, fmt.Errorf("读取现网 WARP 配置 (%s) 失败: %w", activePath, err)
	}
	_ = os.Chmod(activePath, 0600)
	bakPath := fmt.Sprintf("%s.%d.bak", activePath, time.Now().UnixNano())
	_ = fsx.WriteAtomic0600(bakPath, oldActive)
	pruneBackupsByGlob(activePath+".*.bak", 3)
	existingMirrors := make(map[string][]byte, len(mirrorPaths))
	var createdMirrors []string
	for _, mp := range mirrorPaths {
		if b, mErr := os.ReadFile(mp); mErr == nil {
			existingMirrors[mp] = b
		} else {
			createdMirrors = append(createdMirrors, mp)
		}
	}
	return warpConfigBackup{activePath, mirrorPaths, oldActive, bakPath, existingMirrors, createdMirrors}, nil
}
func (b warpConfigBackup) writeActiveAndMirrors(content []byte) error {
	if err := fsx.WriteAtomic0600(b.activePath, content); err != nil {
		return fmt.Errorf("写入新 wireproxy 配置 (%s) 失败: %w", b.activePath, err)
	}
	for _, mp := range b.mirrorPaths {
		_ = fsx.WriteAtomic0600(mp, content)
	}
	return nil
}
func (b warpConfigBackup) rollback(restart func() error) {
	_ = fsx.WriteAtomic0600(b.activePath, b.oldActive)
	for mp, oldBytes := range b.existingMirrors {
		_ = fsx.WriteAtomic0600(mp, oldBytes)
	}
	for _, mp := range b.createdMirrors {
		_ = os.Remove(mp)
	}
	_ = restart()
}
func rotateWarpViaStaging(deps *WarpRotateDeps, d WarpRotateDeps, bak warpConfigBackup) (string, string, error) {
	currentEP, hasV6, prevIP := ExtractWireproxyEndpoint(string(bak.oldActive)), d.HasIPv6(), strings.TrimSpace(d.PreviousIP)
	maxReg := 1
	if prevIP != "" {
		maxReg = 2
	}
	var chosenConf, stageIP, stageLoc string
	for attempt := range maxReg {
		privKey, pubKey, kErr := d.GenerateKeypair()
		if kErr != nil {
			if attempt == 0 || chosenConf == "" {
				_ = os.Remove(bak.bakPath)
				return "", "", fmt.Errorf("生成 WireGuard 密钥对失败: %w", kErr)
			}
			break
		}
		reg, rErr := d.RegisterWarp(pubKey)
		if rErr != nil {
			if attempt == 0 || chosenConf == "" {
				_ = os.Remove(bak.bakPath)
				return "", "", fmt.Errorf("注册 Cloudflare WARP 新身份失败: %w", rErr)
			}
			break
		}
		endpoints := buildOrderedWarpCandidateEndpoints(d.CandidateEndpoints, currentEP, reg)
		stageCtx, cancel := context.WithTimeout(context.Background(), 5500*time.Millisecond)
		_, winConf, sIP, sLoc, ok := stageSelectWorkingEndpoint(stageCtx, DefaultWireproxyBin, privKey, reg, hasV6, endpoints, d.StageProbe)
		cancel()
		if !ok || winConf == "" {
			if attempt == 0 || chosenConf == "" {
				_ = os.Remove(bak.bakPath)
				return "", "", fmt.Errorf("新 WARP 身份在备选 Endpoint 握手超时，已保留原隧道不断流")
			}
			break
		}
		chosenConf, stageIP, stageLoc = winConf, sIP, sLoc
		if prevIP == "" || stageIP != prevIP || attempt == maxReg-1 {
			break
		}
	}
	if err := bak.writeActiveAndMirrors([]byte(chosenConf)); err != nil {
		return "", "", err
	}
	if err := d.RestartService(); err != nil {
		bak.rollback(d.RestartService)
		return "", "", fmt.Errorf("重启 wireproxy 失败，已回滚原配置: %w", err)
	}
	if deps != nil && deps.StageProbe != nil && deps.FetchExitInfo == nil {
		return stageIP, stageLoc, nil
	}
	preferIPv6 := strings.Contains(chosenConf, "ResolveStrategy = ipv6")
	for attempt := range 4 {
		time.Sleep(time.Duration(250+min(attempt, 1)*50) * time.Millisecond)
		if deps != nil && deps.FetchExitInfo != nil {
			if liveIP, liveLoc, _, ok := d.FetchExitInfo(1800 * time.Millisecond); ok && liveIP != "" {
				return liveIP, cmp.Or(liveLoc, stageLoc), nil
			}
			continue
		}
		if CheckWarpSocksPort() {
			if liveIP, liveLoc, _, ok := fetchWarpTraceViaProxy(context.Background(), "127.0.0.1:40000", preferIPv6, 1800*time.Millisecond); ok && liveIP != "" {
				return liveIP, cmp.Or(liveLoc, stageLoc), nil
			}
			if liveIP, liveLoc, _, ok := d.FetchExitInfo(1800 * time.Millisecond); ok && liveIP != "" {
				return liveIP, cmp.Or(liveLoc, stageLoc), nil
			}
		}
	}
	bak.rollback(d.RestartService)
	return "", "", fmt.Errorf("新 WARP 身份加载后本地隧道未就绪，已自动回滚保留原有出口隧道")
}
func rotateWarpDirectFallback(d WarpRotateDeps, bak warpConfigBackup) (string, string, error) {
	privKey, pubKey, err := d.GenerateKeypair()
	if err != nil {
		return "", "", fmt.Errorf("生成 WireGuard 密钥对失败: %w", err)
	}
	reg, err := d.RegisterWarp(pubKey)
	if err != nil {
		return "", "", fmt.Errorf("注册 Cloudflare WARP 新身份失败: %w", err)
	}
	endpoints, hasV6 := buildOrderedWarpCandidateEndpoints(d.CandidateEndpoints, ExtractWireproxyEndpoint(string(bak.oldActive)), reg), d.HasIPv6()
	var lastRestartErr error
	var outIP, outLoc string
	for _, ep := range endpoints {
		if err := bak.writeActiveAndMirrors([]byte(renderWireproxyConfigFromReg(privKey, reg, hasV6, ep))); err != nil {
			return "", "", err
		}
		if err := d.RestartService(); err != nil {
			lastRestartErr = err
			continue
		}
		if pollUntil(d.PollAttempts, d.PollInterval, func() bool {
			ip, loc, _, ok := d.FetchExitInfo(1800 * time.Millisecond)
			if ok && ip != "" {
				outIP, outLoc = ip, loc
				return true
			}
			return false
		}) {
			return outIP, outLoc, nil
		}
	}
	bak.rollback(d.RestartService)
	if lastRestartErr != nil && len(endpoints) == 1 {
		return "", "", fmt.Errorf("重启 wireproxy 失败，已回滚原配置: %w", lastRestartErr)
	}
	return "", "", fmt.Errorf("新 WARP 身份握手超时，已自动回滚保留原有出口隧道")
}
func GenerateWireguardKeypair() (string, string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}
func registerCloudflareWarp(publicKey string) (*warpRegResponse, error) {
	jsonBytes, err := json.Marshal(warpRegRequest{Key: publicKey, TOS: time.Now().UTC().Format(time.RFC3339Nano), Model: "PC", Locale: "en_US"})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.cloudflareclient.com/v0a3922/reg", bytes.NewReader(jsonBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("cloudflare API error (%s): %s", resp.Status, string(body))
	}
	var reg warpRegResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		return nil, fmt.Errorf("failed to decode cloudflare registration response: %w", err)
	}
	return &reg, nil
}
func ensureWireproxyBinary(cfg *config.Config) (string, error) {
	if IsWindtfWireproxyBinary(DefaultWireproxyBin) {
		return DefaultWireproxyBin, nil
	}
	arch := runtime.GOARCH
	switch arch {
	case "amd64", "arm64", "386", "arm", "mipsle":
	default:
		return "", fmt.Errorf("unsupported architecture for wireproxy: %s", arch)
	}
	reachableURL := netx.GetReachableURL(fmt.Sprintf("https://github.com/windtf/wireproxy/releases/latest/download/wireproxy_linux_%s.tar.gz", arch), getMirrorURL(cfg))
	logger.Info("Downloading windtf/wireproxy binary from: %s", reachableURL)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Get(reachableURL)
	if err != nil {
		return "", fmt.Errorf("failed to download wireproxy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to download wireproxy (status %s)", resp.Status)
	}
	targetPath := DefaultWireproxyBin
	_ = os.MkdirAll(filepath.Dir(targetPath), 0755)
	stagedTmp, err := os.CreateTemp(filepath.Dir(targetPath), ".wireproxy.stage-*")
	if err != nil {
		return "", fmt.Errorf("failed to create staged wireproxy: %w", err)
	}
	stagedPath := stagedTmp.Name()
	_ = stagedTmp.Close()
	defer os.Remove(stagedPath)
	if err := release.ExtractBinaryStream(resp.Body, "wireproxy", stagedPath, release.DefaultMaxBinaryBytes); err != nil {
		return "", fmt.Errorf("failed to extract wireproxy: %w", err)
	}
	if !IsWindtfWireproxyBinary(stagedPath) {
		return "", fmt.Errorf("downloaded wireproxy binary failed compatibility check (missing ResolveStrategy)")
	}
	if err := os.Rename(stagedPath, targetPath); err != nil {
		return "", fmt.Errorf("failed to install %s: %w", targetPath, err)
	}
	_ = os.Chmod(targetPath, 0755)
	logger.Success("Installed windtf/wireproxy binary to %s", targetPath)
	return targetPath, nil
}

// WarpEndpointSwitchDeps 允许测试注入 Endpoint 切换流程的外部依赖。
type WarpEndpointSwitchDeps struct {
	ConfPath           string
	CandidateEndpoints []string
	RestartService     func() error
	ProbeTargets       func(timeout time.Duration) (ip, loc string, err error)
	PollAttempts       int
	PollInterval       time.Duration
}

func SwitchWarpEndpoint() (string, string, string, error) { return SwitchWarpEndpointWithDeps(nil) }
func SwitchWarpEndpointWithDeps(deps *WarpEndpointSwitchDeps) (string, string, string, error) {
	var d WarpEndpointSwitchDeps
	if deps != nil {
		d = *deps
	}
	confPath := cmp.Or(strings.TrimSpace(d.ConfPath), DefaultWireproxyConf)
	if len(d.CandidateEndpoints) == 0 {
		d.CandidateEndpoints = WarpCandidateEndpoints
	}
	if d.RestartService == nil {
		d.RestartService = restartWireproxyUnit
	}
	if d.ProbeTargets == nil {
		d.ProbeTargets = ProbeWarpRealTargets
	}
	d.PollAttempts, d.PollInterval = cmp.Or(d.PollAttempts, 2), cmp.Or(d.PollInterval, 350*time.Millisecond)
	origBytes, err := os.ReadFile(confPath)
	if err != nil {
		return "", "", "", fmt.Errorf("读取 wireproxy 配置失败: %w", err)
	}
	origContent := string(origBytes)
	ordered := orderCandidateEndpointsAfterCurrent(d.CandidateEndpoints, ExtractWireproxyEndpoint(origContent))
	var lastErr error
	var probeIP, probeLoc string
	for _, cand := range ordered {
		updated := ReplaceWireproxyEndpoint(origContent, cand)
		if normalized, changed := NormalizeWireproxyConfigContent(updated); changed {
			updated = normalized
		}
		if wErr := fsx.WriteAtomic0600(confPath, []byte(updated)); wErr != nil {
			lastErr = wErr
			continue
		}
		if rErr := d.RestartService(); rErr != nil {
			lastErr = rErr
			continue
		}
		if pollUntil(d.PollAttempts, d.PollInterval, func() bool {
			ip, loc, pErr := d.ProbeTargets(2500 * time.Millisecond)
			if pErr == nil && ip != "" {
				probeIP, probeLoc = ip, loc
				return true
			}
			if pErr != nil {
				lastErr = pErr
			}
			return false
		}) {
			return cand, probeIP, probeLoc, nil
		}
	}
	_ = fsx.WriteAtomic0600(confPath, origBytes)
	_ = d.RestartService()
	return "", "", "", fmt.Errorf("所有备选 WARP Endpoint (%d 个) 均不可达: %v", len(ordered), lastErr)
}

// SyncWarpConfigIfNeeded 检查并自愈本机 WARP (wireproxy) 配置与隧道握手状态。
func SyncWarpConfigIfNeeded() (bool, string, error) {
	purged, _ := PurgeLegacyFscarmenWarp()
	activePath, _, exists := ResolveWireproxyConfigPaths()
	if (purged && !exists) || !IsWindtfWireproxyBinary(DefaultWireproxyBin) {
		if !purged && !exists {
			return false, "", nil
		}
		if dErr := DeployWarpWithConfig(nil); dErr != nil {
			return false, "", fmt.Errorf("部署/升级纯 Go wireproxy 失败: %w", dErr)
		}
		if purged {
			return true, "已清理旧版 fscarmen WARP 并迁移至内置纯 Go wireproxy (MTU=1280)", nil
		}
		return true, "已替换升级为内置纯 Go windtf/wireproxy 引擎", nil
	}
	if !exists {
		return false, "", nil
	}
	raw, err := os.ReadFile(activePath)
	if err != nil {
		return false, "", nil
	}
	anyChanged := purged
	if normalized, changed := NormalizeWireproxyConfigContent(string(raw)); changed {
		if wErr := fsx.WriteAtomic0600(activePath, []byte(normalized)); wErr != nil {
			return false, "", fmt.Errorf("写入 %s 失败: %w", activePath, wErr)
		}
		anyChanged = true
	}
	if !anyChanged && CheckWarpSocksPort() {
		if _, _, pErr := ProbeWarpRealTargets(3 * time.Second); pErr == nil {
			return false, "", nil
		}
	}
	_ = writeWireproxySystemdUnit(DefaultWireproxyService, DefaultWireproxyBin, activePath)
	_ = restartUnit("wireproxy", true, false)
	if pollUntil(4, 800*time.Millisecond, func() bool { _, _, pErr := ProbeWarpRealTargets(3 * time.Second); return pErr == nil }) {
		return true, "WARP (wireproxy) 已规范化 MTU=1280/IPv4 策略并恢复真实出口连通", nil
	}
	if ep, _, _, swErr := SwitchWarpEndpoint(); swErr == nil {
		return true, fmt.Sprintf("WARP (wireproxy) 已自动切换至可用 Endpoint (%s)", ep), nil
	}
	newIP, _, rErr := RotateWarpIdentity()
	if rErr != nil {
		return false, "", rErr
	}
	return true, fmt.Sprintf("WARP (wireproxy) 已自动重新注册身份并切换出口 IP (%s)", newIP), nil
}
