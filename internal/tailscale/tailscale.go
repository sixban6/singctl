// 文件职责：提供 Tailscale 软件包安装、低内存服务护栏、启停热重配、内核 TUN/UDP GRO、OpenWrt UCI 与状态聚合。
package tailscale

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const installDir = "/usr/sbin"

type Tailscale struct {
	httpClient   *http.Client
	OpenWrtCheck func() bool
	DownloadURL  string
	config       *config.TailscaleConfig
}
type StartOptions struct {
	AdvertiseExitNode, IsMainRouter, Reconfigure bool
	AcceptRoutesOverride                         *bool
	SNATSubnetRoutesOverride                     *bool
	GatewayMode                                  string
}

func resolveStartSNAT(cfg *config.TailscaleConfig, opts StartOptions) bool {
	if opts.SNATSubnetRoutesOverride != nil {
		return *opts.SNATSubnetRoutesOverride
	}
	if cfg != nil {
		return cfg.EffectiveSNATSubnetRoutes(opts.GatewayMode)
	}
	return strings.EqualFold(strings.TrimSpace(opts.GatewayMode), "side")
}

func BuildTailscaleUpArgs(cfg *config.TailscaleConfig, opts StartOptions, lanSubnet string, isOpenWrt bool) []string {
	acceptRoutes := !opts.IsMainRouter && !opts.AdvertiseExitNode
	if cfg != nil && cfg.AcceptRoutes != nil {
		acceptRoutes = *cfg.AcceptRoutes
	}
	if opts.AcceptRoutesOverride != nil {
		acceptRoutes = *opts.AcceptRoutesOverride
	}
	args := []string{"up", "--reset", "--accept-dns=false", fmt.Sprintf("--accept-routes=%t", acceptRoutes)}
	if opts.IsMainRouter {
		if sub := strings.TrimSpace(lanSubnet); sub != "" {
			args = append(args, "--advertise-routes="+sub)
			if isOpenWrt || opts.SNATSubnetRoutesOverride != nil || (cfg != nil && cfg.SNATSubnetRoutes != nil) {
				args = append(args, fmt.Sprintf("--snat-subnet-routes=%t", resolveStartSNAT(cfg, opts)))
			}
		}
	}
	args = append(args, "--netfilter-mode=off")
	if opts.AdvertiseExitNode {
		args = append(args, "--advertise-exit-node")
	}
	return args
}
type tsVersionCacheEntry struct {
	mtimeNano, size int64
	version         string
}

var (
	tsVersionCacheMu            sync.Mutex
	tsVersionCache              = make(map[string]tsVersionCacheEntry)
	tsCGNATPrefix, tsULA6Prefix = netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	tsArchAliases               = map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "arm", "armv7": "arm", "i386": "386", "i686": "386"}
)

type BackendStatus struct {
	Running, AcceptRoutes, NeedsLogin         bool
	State, Mode, LiveSubnets, SelfIP, AuthURL string
}
type HostStatusOptions struct {
	BinPath, ConfiguredSubnets string
	LocalAPI                   *UnixLocalAPIClient
	AuthKeyConfigured          bool
	DaemonProcProbe            func() bool
}

func New(downloadURL string, config *config.TailscaleConfig) *Tailscale {
	return &Tailscale{httpClient: http.DefaultClient, OpenWrtCheck: sysinfo.IsOpenWrt, DownloadURL: downloadURL, config: config}
}
func (t *Tailscale) GetSystemArchitecture() (string, error) {
	out, err := exec.Command("uname", "-m").Output()
	if err != nil {
		return "", fmt.Errorf("failed to detect architecture: %w", err)
	}
	raw := strings.TrimSpace(string(out))
	if arch, ok := tsArchAliases[raw]; ok {
		return arch, nil
	}
	return "", fmt.Errorf("unsupported architecture: %s", raw)
}
func (t *Tailscale) serviceMgr(isOpenWrt bool) (servicemgr.Manager, string) {
	if isOpenWrt {
		return servicemgr.NewProcd(nil, filepath.Dir(constant.TailscaleInitdScript)), filepath.Base(constant.TailscaleInitdScript)
	}
	return servicemgr.NewSystemd(nil), "tailscaled.service"
}
func (t *Tailscale) Install() error {
	logger.Info("Starting Tailscale installation...")
	ctx := context.Background()
	tempDir, err := os.MkdirTemp("", "tailscale-install-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	client := t.newReleaseClient(nil)
	arch, err := t.resolveArch("")
	if err != nil {
		return fmt.Errorf("no suitable asset found for OS: %s, Arch: %s", runtime.GOOS, runtime.GOARCH)
	}
	_, asset, _, err := resolveTailscaleReleaseAsset(ctx, client, arch)
	if err != nil {
		return err
	}
	res, err := client.Download(ctx, *asset, tempDir)
	if err != nil {
		return fmt.Errorf("download tailscale failed: %w", err)
	}
	if res.SHA256Verified {
		logger.Success("✅ sha256 校验通过，与 GitHub 官方 digest 一致 (%s)", asset.Name)
	} else if res.ViaMirror {
		logger.Warn("⚠️ tailscale 经镜像下载；官方元数据无 digest，仅按大小校验（%d 字节），无法进行加密校验", asset.Size)
	}
	extractDir := filepath.Join(tempDir, "extracted")
	if err := releasepkg.Extract(res.Path, extractDir); err != nil {
		return fmt.Errorf("extract tailscale archive failed: %w", err)
	}
	_ = os.Remove(res.Path)
	tsBin, err := fsx.FindExecutable(extractDir, "tailscale")
	if err != nil {
		return fmt.Errorf("tailscale binary not found: %w", err)
	}
	tsdBin, err := fsx.FindExecutable(extractDir, "tailscaled")
	if err != nil {
		return fmt.Errorf("tailscaled binary not found: %w", err)
	}
	if err := InstallTailscaleBinaries(tsBin, tsdBin, installDir); err != nil {
		return err
	}
	isOpenWrt, hasTun := t.OpenWrtCheck(), CheckTunModule()
	logger.Info("Checking for kmod-tun... (%v)", hasTun)
	if isOpenWrt {
		err = CreateInitScript(hasTun)
	} else {
		_ = os.MkdirAll("/var/lib/tailscale", 0700)
		_ = os.MkdirAll("/var/run/tailscale", 0755)
		if err = os.WriteFile(constant.TailscaleSystemdService, []byte(RenderSystemdScriptWithMem(hasTun, sysinfo.TotalRAMBytes())), 0644); err != nil {
			return fmt.Errorf("write systemd script failed: %w", err)
		}
		if rErr := servicemgr.NewSystemd(nil).DaemonReload(ctx); rErr != nil {
			logger.Warn("systemctl daemon-reload failed: %v", rErr)
		}
	}
	if err != nil {
		return err
	}
	mgr, svcName := t.serviceMgr(isOpenWrt)
	if err := mgr.Enable(ctx, svcName); err != nil {
		return fmt.Errorf("enable service failed: %w", err)
	}
	if err := mgr.Start(ctx, svcName); err != nil {
		return fmt.Errorf("start service failed: %w", err)
	}
	logger.Success("Tailscale installed successfully")
	return nil
}
func (t *Tailscale) StartWithOptions(opts StartOptions) error {
	logger.Info("Starting Tailscale configuration (tun=%v)...", CheckTunModule())
	isOpenWrt := t.OpenWrtCheck()
	mgr, svcName := t.serviceMgr(isOpenWrt)
	if err := mgr.Start(context.Background(), svcName); err != nil {
		logger.Warn("Failed to start tailscaled service: %v", err)
	}
	socketPath := DefaultTailscaledSocket
	for range 20 {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if _, err := os.Stat(socketPath); err != nil {
		out, _ := exec.Command("logread", "-e", "tailscale").Output()
		if len(out) > 1000 {
			out = out[len(out)-1000:]
		}
		logger.Warn("tailscaled logs before crash:\n%s", string(out))
		return fmt.Errorf("tailscaled socket didn't become available at %s within timeout", socketPath)
	}
	tsBin := filepath.Join(installDir, "tailscale")
	st, statusOK := queryStatusJSON(context.Background(), tsBin, "")
	alreadyRunning := statusOK && st.BackendState == "Running"
	lanSubnet := ""
	if opts.IsMainRouter {
		if t.config != nil {
			lanSubnet = strings.TrimSpace(t.config.Subnets)
		}
		var err error
		if lanSubnet == "" {
			lanSubnet, err = netx.GetLANSubnet()
		}
		if err != nil {
			logger.Warn("Failed to detect LAN subnet: %v", err)
		} else if lanSubnet != "" {
			logger.Info("Detected private LAN subnet: %s, adding to advertise-routes", lanSubnet)
		}
	}
	effectiveSNAT := resolveStartSNAT(t.config, opts)
	if alreadyRunning && !opts.Reconfigure {
		logger.Success("Tailscale is already Running, skipping authorization step.")
	} else {
		if alreadyRunning {
			logger.Info("🔄 正在在线热切换 Tailscale 启动模式与路由参数（无需重启服务）...")
		}
		args := BuildTailscaleUpArgs(t.config, opts, lanSubnet, isOpenWrt)
		cmdEnv := os.Environ()
		if !alreadyRunning && t.config != nil && strings.TrimSpace(t.config.AuthKey) != "" {
			cmdEnv = append(cmdEnv, "TS_AUTHKEY="+strings.TrimSpace(t.config.AuthKey))
		}
		cmd := exec.Command(tsBin, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = cmdEnv, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("tailscale up failed: %w", err)
		}
	}
	if err := OptimizeUDPGRO(); err != nil {
		logger.Warn("Failed to optimize UDP GRO (non-critical): %v", err)
	}
	if isOpenWrt {
		configureOpenWrtTailscaleFirewall()
	}
	if runtime.GOOS == "linux" {
		t.syncLANShieldBestEffort(isOpenWrt, opts.IsMainRouter)
		t.syncSubnetSNATBestEffort(isOpenWrt, opts.IsMainRouter && effectiveSNAT, lanSubnet)
		t.syncExitNodeNAT66BestEffort(isOpenWrt, ResolveStartExitNodeNAT66(t.config, opts, alreadyRunning, st.Self.ExitNodeOption))
		t.syncDropbearSSHBestEffort(isOpenWrt, true)
		t.syncUjailSandboxBestEffort(isOpenWrt)
	}
	logger.Success("Tailscale configured and started")
	return nil
}
func (t *Tailscale) syncUjailSandboxBestEffort(isOpenWrt bool) {
	if !isOpenWrt {
		return
	}
	var wantUjail bool
	if !IsUjailAvailable() {
		if !HasUjailSandboxMarker("") {
			return
		}
		wantUjail = false
	} else {
		wantUjail = t.config == nil || t.config.P2PAssist.EffectiveSandboxUjail()
	}
	uCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if changed, err := ApplyUjailSandbox(uCtx, wantUjail, UjailOptions{}); err != nil {
		logger.Warn("同步 Tailscale Layer 3 ujail 沙盒隔离失败（非致命，已保持运行）: %v", err)
	} else if changed {
		logger.Info("已同步 OpenWrt Tailscale Layer 3 ujail 沙盒隔离: enabled=%v", wantUjail)
	}
}
func (t *Tailscale) syncDropbearSSHBestEffort(isOpenWrt, enabled bool) {
	if !isOpenWrt {
		return
	}
	sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if res, err := SyncTailscaleDropbearSSH(sCtx, DropbearSSHOptions{
		Enabled: enabled, IsOpenWrt: isOpenWrt,
	}); err != nil {
		logger.Warn("同步 Tailscale 应急 Dropbear SSH 监听失败（非致命）: %v", err)
	} else if res.Changed {
		logger.Info("已同步 OpenWrt Tailscale 应急 Dropbear SSH 监听: action=%s port=%d", res.Action, res.Port)
	}
}
func (t *Tailscale) syncSubnetSNATBestEffort(isOpenWrt, enabled bool, subnetsCSV string) {
	if !isOpenWrt {
		return
	}
	sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := SyncSubnetSNAT(sCtx, SubnetSNATOptions{
		Enabled: enabled, SubnetsCSV: subnetsCSV, IsOpenWrt: isOpenWrt,
	}); err != nil {
		logger.Warn("同步 Tailscale 子网回程 SNAT 规则表失败（非致命）: %v", err)
	}
}
func (t *Tailscale) syncExitNodeNAT66BestEffort(isOpenWrt, enabled bool) {
	if !isOpenWrt {
		return
	}
	sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := SyncExitNodeNAT66(sCtx, ExitNodeNAT66Options{
		Enabled: enabled, IsOpenWrt: isOpenWrt,
	}); err != nil {
		logger.Warn("同步 Tailscale 出口节点 IPv6 NAT66 伪装规则失败（非致命）: %v", err)
	}
}
func (t *Tailscale) syncLANShieldBestEffort(isOpenWrt, advertiseLAN bool) {
	sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var localCIDRs []string
	if t.config != nil && strings.TrimSpace(t.config.Subnets) != "" {
		localCIDRs = append(localCIDRs, t.config.Subnets)
	}
	if sub, err := netx.GetLANSubnet(); err == nil && sub != "" {
		localCIDRs = append(localCIDRs, sub)
	}
	lanIP := ""
	if ni, err := netx.GetWithTimeout(2 * time.Second); err == nil && ni != nil {
		lanIP = ni.LANIPv4
	}
	if err := SyncLANCoexistenceShield(sCtx, LANShieldOptions{
		BinPath: filepath.Join(installDir, "tailscale"), LocalCIDRs: localCIDRs, LocalLANIP: lanIP,
		AdvertiseLocalLAN: advertiseLAN, IsOpenWrt: isOpenWrt, EnsureNetfilterOff: isOpenWrt,
	}); err != nil {
		logger.Warn("同步 Tailscale 内网防劫持护盾失败（非致命）: %v", err)
	}
}
func (t *Tailscale) Stop() error {
	logger.Info("Stopping Tailscale...")
	if err := exec.Command(filepath.Join(installDir, "tailscale"), "down").Run(); err != nil {
		logger.Warn("tailscale down failed: %v", err)
	}
	if runtime.GOOS == "linux" {
		rCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = RemoveLANCoexistenceShield(rCtx, nil)
		_ = SyncSubnetSNAT(rCtx, SubnetSNATOptions{Enabled: false, IsOpenWrt: t.OpenWrtCheck()})
		_ = SyncExitNodeNAT66(rCtx, ExitNodeNAT66Options{Enabled: false, IsOpenWrt: t.OpenWrtCheck()})
		_, _ = SyncTailscaleDropbearSSH(rCtx, DropbearSSHOptions{Enabled: false, IsOpenWrt: t.OpenWrtCheck()})
		cancel()
	}
	mgr, svcName := t.serviceMgr(t.OpenWrtCheck())
	if err := mgr.Stop(context.Background(), svcName); err != nil {
		return fmt.Errorf("stop service failed: %w", err)
	}
	if err := RestoreUDPGRO(); err != nil {
		logger.Warn("Failed to restore UDP GRO (non-critical): %v", err)
	}
	logger.Success("Tailscale stopped successfully")
	return nil
}
func ParseVersionOutput(out string) (string, error) {
	first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if first = strings.TrimSpace(first); first == "" {
		return "", fmt.Errorf("unexpected tailscale version output: %s", out)
	}
	return first, nil
}
func runVersionCheck(ctx context.Context, binPath, arg string, timeout time.Duration) (string, string, error) {
	vCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(vCtx, binPath, arg).CombinedOutput()
	if err != nil {
		return "", strings.TrimSpace(string(out)), err
	}
	ver, parseErr := ParseVersionOutput(string(out))
	return ver, strings.TrimSpace(string(out)), parseErr
}
func (t *Tailscale) getInstalledVersionOf(binPath string) (string, error) {
	arg := "version"
	if strings.Contains(filepath.Base(binPath), "tailscaled") {
		arg = "--version"
	}
	ver, _, err := runVersionCheck(context.Background(), binPath, arg, 3*time.Second)
	if err != nil {
		return "", fmt.Errorf("failed to run %s %s: %w", binPath, arg, err)
	}
	return ver, nil
}
func InstallTailscaleBinaries(tsBin, tsdBin, targetDir string) error {
	targetTSD, targetTS := filepath.Join(targetDir, "tailscaled"), filepath.Join(targetDir, "tailscale")
	if err := fsx.InstallOrReplace(tsdBin, targetTSD); err != nil {
		return fmt.Errorf("install tailscaled binary failed: %w", err)
	}
	linfo, lErr := os.Lstat(tsBin)
	tsStat, sErr := os.Stat(tsBin)
	tsdStat, dErr := os.Stat(tsdBin)
	if (lErr == nil && linfo.Mode()&os.ModeSymlink != 0) || (sErr == nil && dErr == nil && os.SameFile(tsStat, tsdStat)) {
		tmpLink := filepath.Join(targetDir, ".tailscale.tmp-link")
		_ = os.Remove(tmpLink)
		if err := os.Symlink("tailscaled", tmpLink); err != nil {
			return fmt.Errorf("create tailscale symlink: %w", err)
		}
		if err := os.Rename(tmpLink, targetTS); err != nil {
			_ = os.Remove(tmpLink)
			return fmt.Errorf("replace tailscale symlink: %w", err)
		}
		return nil
	}
	if err := fsx.InstallOrReplace(tsBin, targetTS); err != nil {
		return fmt.Errorf("install tailscale binary failed: %w", err)
	}
	return nil
}
func configureOpenWrtTailscaleFirewall() {
	logger.Info("Configuring firewall and network for OpenWrt...")
	CleanupTailscaleFirewall()
	batch := strings.Join([]string{
		"set network.tailscale=interface", "set network.tailscale.device=tailscale0", "set network.tailscale.proto=unmanaged",
		"set firewall.tailscale_zone=zone", "set firewall.tailscale_zone.name=tailscale", "set firewall.tailscale_zone.network=tailscale",
		"set firewall.tailscale_zone.input=ACCEPT", "set firewall.tailscale_zone.output=ACCEPT", "set firewall.tailscale_zone.forward=ACCEPT", "set firewall.tailscale_zone.masq=1",
		"set firewall.ts_fwd_to_lan=forwarding", "set firewall.ts_fwd_to_lan.src=tailscale", "set firewall.ts_fwd_to_lan.dest=lan",
		"set firewall.ts_fwd_from_lan=forwarding", "set firewall.ts_fwd_from_lan.src=lan", "set firewall.ts_fwd_from_lan.dest=tailscale",
		"set firewall.ts_fwd_to_wan=forwarding", "set firewall.ts_fwd_to_wan.src=tailscale", "set firewall.ts_fwd_to_wan.dest=wan", "commit network", "commit firewall",
	}, "\n") + "\n"
	cmd := exec.Command("uci", "batch")
	cmd.Stdin = strings.NewReader(batch)
	_ = cmd.Run()
	_ = exec.Command("/etc/init.d/network", "reload").Run()
	_ = exec.Command("/etc/init.d/firewall", "reload").Run()
}
func CleanupTailscaleFirewall() {
	for _, item := range [][3]string{{"zone", "name", "tailscale"}, {"forwarding", "src", "tailscale"}, {"forwarding", "dest", "tailscale"}} {
		RemoveAnonymousUCISections("firewall", item[0], item[1], item[2])
	}
}
func RemoveAnonymousUCISections(config, sectionType, key, value string) {
	out, err := exec.Command("uci", "show", config).Output()
	if err != nil {
		return
	}
	targetPrefix, matchSuffix, indexSet := config+".@"+sectionType+"[", "."+key+"='"+value+"'", map[int]struct{}{}
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.HasPrefix(line, targetPrefix) || !strings.HasSuffix(strings.TrimRight(line, "\r"), matchSuffix) {
			continue
		}
		if rest, _, ok := strings.Cut(strings.TrimPrefix(line, targetPrefix), "]"); ok {
			var idx int
			if _, err := fmt.Sscanf(rest, "%d", &idx); err == nil {
				indexSet[idx] = struct{}{}
			}
		}
	}
	indices := slices.Sorted(maps.Keys(indexSet))
	slices.Reverse(indices)
	if len(indices) > 0 {
		var batch strings.Builder
		for _, idx := range indices {
			sec := fmt.Sprintf("%s.@%s[%d]", config, sectionType, idx)
			batch.WriteString("delete " + sec + "\n")
			logger.Info("Removed duplicate anonymous section: %s", sec)
		}
		batch.WriteString("commit " + config + "\n")
		cmd := exec.Command("uci", "batch")
		cmd.Stdin = strings.NewReader(batch.String())
		_ = cmd.Run()
	}
}
func setUDPGRO(fwd, groList, msg string) error {
	if _, err := exec.LookPath("ethtool"); err != nil {
		return fmt.Errorf("ethtool not found")
	}
	out, err := exec.Command("ip", "-o", "route", "get", "8.8.8.8").Output()
	if err != nil {
		return fmt.Errorf("failed to get default route: %w", err)
	}
	netdev := ""
	for fields, i := strings.Fields(string(out)), 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			netdev = fields[i+1]
			break
		}
	}
	if netdev == "" {
		return fmt.Errorf("could not determine network interface")
	}
	if err := exec.Command("ethtool", "-K", netdev, "rx-udp-gro-forwarding", fwd, "rx-gro-list", groList).Run(); err != nil {
		return fmt.Errorf("ethtool command failed: %w", err)
	}
	logger.Success("%s", msg)
	return nil
}
func OptimizeUDPGRO() error { return setUDPGRO("on", "off", "UDP GRO optimization applied") }
func RestoreUDPGRO() error  { return setUDPGRO("off", "on", "UDP GRO settings restored to default") }
func CheckTunModule() bool {
	if slices.ContainsFunc([]string{"/dev/net/tun", "/sys/class/misc/tun"}, func(p string) bool { _, err := os.Stat(p); return err == nil }) ||
		exec.Command("modprobe", "tun").Run() == nil {
		return true
	}
	if out, err := exec.Command("lsmod").Output(); err == nil {
		for line := range strings.SplitSeq(string(out), "\n") {
			if parts := strings.Fields(line); len(parts) > 0 && parts[0] == "tun" {
				return true
			}
		}
	}
	return false
}
func CreateInitScript(hasTun bool) error {
	if err := os.WriteFile(constant.TailscaleInitdScript, []byte(RenderInitScriptWithMem(hasTun, sysinfo.TotalRAMBytes())), 0755); err != nil {
		return fmt.Errorf("write init script failed: %w", err)
	}
	return nil
}
func ComputeServiceEnv(totalRAMBytes uint64) map[string]string {
	env := map[string]string{"TS_FORCE_NOISE_443": "true"}
	if mem := ComputeMemoryEnv(totalRAMBytes); len(mem) > 0 {
		maps.Copy(env, mem)
	}
	return env
}
func ComputeMemoryEnv(totalRAMBytes uint64) map[string]string {
	const mib uint64 = 1024 * 1024
	switch {
	case totalRAMBytes == 0:
		return nil
	case sysinfo.IsUltraLowMemoryRAM(totalRAMBytes):
		return map[string]string{"GOMEMLIMIT": "14MiB", "GOGC": "25", "TS_NO_LOGS_NO_SUPPORT": "true"}
	case sysinfo.IsLowMemoryRAM(totalRAMBytes):
		return map[string]string{"GOMEMLIMIT": "22MiB", "GOGC": "40", "TS_NO_LOGS_NO_SUPPORT": "true"}
	case totalRAMBytes <= 1024*mib:
		return map[string]string{"GOMEMLIMIT": "48MiB"}
	case totalRAMBytes <= 2048*mib:
		return map[string]string{"GOMEMLIMIT": "64MiB"}
	default:
		return map[string]string{"GOMEMLIMIT": "128MiB"}
	}
}
func RenderInitScriptWithMem(hasTun bool, totalRAMBytes uint64) string {
	prep, modeFlag := "    sysctl -w net.ipv4.ip_forward=1 > /dev/null\n", "    procd_append_param command --tun=userspace-networking\n"
	if hasTun {
		prep = "    modprobe tun > /dev/null 2>&1\n    if [ ! -c /dev/net/tun ]; then\n        mkdir -p /dev/net\n        mknod /dev/net/tun c 10 200\n        chmod 0666 /dev/net/tun\n    fi\n" + prep
		modeFlag = ""
	}
	base := fmt.Sprintf(`#!/bin/sh /etc/rc.common
USE_PROCD=1
START=99
STOP=10

start_service() {
%s    mkdir -p %s
    mkdir -p /var/run/tailscale

    procd_open_instance
    procd_set_param command /usr/sbin/tailscaled
%s    procd_append_param command --state=%s/tailscaled.state
    procd_append_param command --socket=/var/run/tailscale/tailscaled.sock
    procd_append_param command --port=41641

    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
`, prep, constant.TailscaleStateDir, modeFlag, constant.TailscaleStateDir)
	if env := ComputeServiceEnv(totalRAMBytes); len(env) > 0 {
		if rendered, err := servicemgr.RenderProcdBody(servicemgr.UnitSpec{Name: "tailscale", ProcdBody: base, Env: env}); err == nil {
			return rendered
		}
	}
	return base
}
func RenderSystemdScriptWithMem(hasTun bool, totalRAMBytes uint64) string {
	tunFlag := "--tun=userspace-networking "
	if hasTun {
		tunFlag = ""
	}
	base := fmt.Sprintf(`[Unit]
Description=Tailscale node agent
Documentation=https://tailscale.com/kb/
Wants=network-pre.target
After=network-pre.target NetworkManager.service systemd-resolved.service

[Service]
ExecStartPre=/usr/sbin/tailscaled --cleanup
ExecStart=/usr/sbin/tailscaled %s--state=/var/lib/tailscale/tailscaled.state --socket=/var/run/tailscale/tailscaled.sock --port=41641
ExecStopPost=/usr/sbin/tailscaled --cleanup
Restart=on-failure
RuntimeDirectory=tailscale
RuntimeDirectoryMode=0755
StateDirectory=tailscale
StateDirectoryMode=0700
CacheDirectory=tailscale
CacheDirectoryMode=0750
Type=notify

[Install]
WantedBy=multi-user.target
`, tunFlag)
	if env := ComputeServiceEnv(totalRAMBytes); len(env) > 0 {
		if rendered, err := servicemgr.RenderSystemdBody(servicemgr.UnitSpec{Name: "tailscaled", SystemdBody: base, Env: env}); err == nil {
			return rendered
		}
	}
	return base
}
func EnsureLowMemServiceEnv(initdPath, systemdPath, rcdDir string, totalRAMBytes uint64) (bool, string, error) {
	if totalRAMBytes == 0 {
		return false, "", nil
	}
	env := ComputeServiceEnv(totalRAMBytes)
	rcCleaned := false
	if strings.TrimSpace(rcdDir) != "" {
		_, err99 := os.Lstat(filepath.Join(rcdDir, "S99tailscale"))
		_, err80 := os.Lstat(filepath.Join(rcdDir, "S80tailscale"))
		rcCleaned = err99 == nil && err80 == nil && os.Remove(filepath.Join(rcdDir, "S80tailscale")) == nil
	}
	for _, target := range []struct {
		path, kind, marker string
		perm               fs.FileMode
		drop               func(string) bool
		render             func(string) (string, error)
	}{
		{initdPath, "procd", "procd_open_instance", 0755,
			func(t string) bool {
				return (strings.HasPrefix(t, "procd_set_param env ") && (strings.Contains(t, "GOMEMLIMIT=") || strings.Contains(t, "TS_FORCE_NOISE_443="))) ||
					(strings.HasPrefix(t, "procd_append_param env ") && strings.Contains(t, "TS_FORCE_NOISE_443="))
			},
			func(body string) (string, error) {
				return servicemgr.RenderProcdBody(servicemgr.UnitSpec{Name: "tailscale", ProcdBody: body, Env: env})
			}},
		{systemdPath, "systemd", "[Service]", 0644,
			func(t string) bool {
				return strings.HasPrefix(t, `Environment="GOMEMLIMIT=`) ||
					strings.HasPrefix(t, `Environment="GOGC=`) ||
					strings.HasPrefix(t, `Environment="TS_NO_LOGS_NO_SUPPORT=`) ||
					strings.HasPrefix(t, `Environment="TS_FORCE_NOISE_443=`)
			},
			func(body string) (string, error) {
				return servicemgr.RenderSystemdBody(servicemgr.UnitSpec{Name: "tailscaled", SystemdBody: body, Env: env})
			}},
	} {
		if strings.TrimSpace(target.path) == "" {
			continue
		}
		raw, err := os.ReadFile(target.path)
		if err != nil || !strings.Contains(string(raw), target.marker) {
			continue
		}
		orig := string(raw)
		var kept []string
		for _, line := range strings.Split(orig, "\n") {
			if !target.drop(strings.TrimSpace(line)) {
				kept = append(kept, line)
			}
		}
		rendered, rErr := target.render(strings.Join(kept, "\n"))
		if rErr != nil {
			return rcCleaned, target.kind, rErr
		}
		if rendered != orig {
			if wErr := fsx.WriteAtomic(target.path, []byte(rendered), target.perm); wErr != nil {
				return rcCleaned, target.kind, wErr
			}
			return true, target.kind, nil
		}
		return rcCleaned, target.kind, nil
	}
	return rcCleaned, "", nil
}
func cachedTailscaleVersion(ctx context.Context, binPath string) string {
	if strings.TrimSpace(binPath) == "" {
		return ""
	}
	info, statErr := os.Stat(binPath)
	if statErr == nil {
		tsVersionCacheMu.Lock()
		ent, ok := tsVersionCache[binPath]
		tsVersionCacheMu.Unlock()
		if ok && ent.mtimeNano == info.ModTime().UnixNano() && ent.size == info.Size() {
			return ent.version
		}
	}
	ver, _, err := runVersionCheck(ctx, binPath, "version", 3*time.Second)
	if err != nil {
		return ""
	}
	if statErr == nil {
		tsVersionCacheMu.Lock()
		tsVersionCache[binPath] = tsVersionCacheEntry{mtimeNano: info.ModTime().UnixNano(), size: info.Size(), version: ver}
		tsVersionCacheMu.Unlock()
	}
	return ver
}
func pickTSIP(ips []string) string {
	for _, raw := range ips {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && addr.Unmap().Is4() {
			return addr.Unmap().String()
		}
	}
	if len(ips) > 0 {
		return strings.TrimSpace(ips[0])
	}
	return ""
}
func IsTailscaleAddr(rawIP string) bool {
	s := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rawIP), "["), "]")
	if i := strings.LastIndexByte(s, '%'); i > 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return tsCGNATPrefix.Contains(addr) || tsULA6Prefix.Contains(addr)
}
func IsTailscaleRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if IsTailscaleAddr(remote) {
		return true
	}
	if addr, err := netip.ParseAddr(remote); err == nil && addr.Unmap().IsLoopback() {
		if first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ","); first != "" && IsTailscaleAddr(first) {
			return true
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" && IsTailscaleAddr(xri) {
			return true
		}
	}
	return false
}
func (c *UnixLocalAPIClient) RouteAllPrefs(ctx context.Context) (bool, error) {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var prefs struct{ RouteAll bool }
	if err := c.doLocalJSON(pCtx, "prefs", http.MethodGet, "/localapi/v0/prefs", 16*1024, &prefs); err != nil {
		return false, err
	}
	return prefs.RouteAll, nil
}
func QueryAcceptRoutes(ctx context.Context, localAPI *UnixLocalAPIClient, binPath string) bool {
	if routeAll, err := cmp.Or(localAPI, defaultUnixLocalAPIClient).RouteAllPrefs(ctx); err == nil {
		return routeAll
	}
	if strings.TrimSpace(binPath) != "" {
		if out, err := exec.CommandContext(ctx, binPath, "debug", "prefs").Output(); err == nil {
			var prefs struct{ RouteAll bool }
			if json.Unmarshal(out, &prefs) == nil {
				return prefs.RouteAll
			}
		}
	}
	return false
}

type tsStatusPayload struct {
	BackendState, AuthURL string
	Self                  struct {
		TailscaleIPs, AdvertisedRoutes, PrimaryRoutes, AllowedIPs []string
		ExitNodeOption                                            bool
	}
}

func queryStatusJSON(ctx context.Context, binPath, socketPath string) (tsStatusPayload, bool) {
	args := []string{"status", "--json"}
	if socketPath != "" {
		args = []string{"--socket=" + socketPath, "status", "--json"}
	}
	out, err := exec.CommandContext(ctx, binPath, args...).Output()
	var st tsStatusPayload
	return st, err == nil && json.Unmarshal(out, &st) == nil && st.BackendState != ""
}
func QueryBackendStatus(ctx context.Context, binPath string, localAPI *UnixLocalAPIClient) BackendStatus {
	if strings.TrimSpace(binPath) == "" {
		return BackendStatus{}
	}
	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	st, ok := queryStatusJSON(qCtx, binPath, "")
	if !ok {
		return BackendStatus{}
	}
	seenRoutes, lanRoutes := make(map[string]struct{}), []string(nil)
	appendSubnet := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "0.0.0.0/0" || trimmed == "::/0" {
			return
		}
		if pfx, err := netip.ParsePrefix(trimmed); err == nil {
			addr := pfx.Addr().Unmap()
			if (addr.Is4() && pfx.Bits() >= 32) || (addr.Is6() && pfx.Bits() >= 128) || tsCGNATPrefix.Contains(addr) || tsULA6Prefix.Contains(addr) {
				return
			}
			trimmed = netip.PrefixFrom(addr, pfx.Bits()).Masked().String()
		}
		if _, dup := seenRoutes[trimmed]; !dup {
			seenRoutes[trimmed], lanRoutes = struct{}{}, append(lanRoutes, trimmed)
		}
	}
	for _, list := range [][]string{st.Self.AdvertisedRoutes, st.Self.PrimaryRoutes} {
		for _, r := range list {
			appendSubnet(r)
		}
	}
	if len(lanRoutes) == 0 {
		for _, r := range st.Self.AllowedIPs {
			appendSubnet(r)
		}
	}
	mode := ""
	if len(lanRoutes) > 0 {
		mode = "router"
	}
	if st.Self.ExitNodeOption {
		mode = "exit"
		if len(lanRoutes) > 0 {
			mode = "gateway"
		}
	}
	return BackendStatus{Running: true, State: st.BackendState, Mode: mode, AcceptRoutes: QueryAcceptRoutes(qCtx, localAPI, binPath), LiveSubnets: strings.Join(lanRoutes, ", "), SelfIP: pickTSIP(st.Self.TailscaleIPs), NeedsLogin: strings.EqualFold(st.BackendState, "NeedsLogin"), AuthURL: strings.TrimSpace(st.AuthURL)}
}
func FindInstalledTailscaleBin() string {
	for _, c := range []string{"/usr/sbin/tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale"} {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("tailscale"); err == nil {
		return p
	}
	return ""
}
func InspectHostStatus(ctx context.Context, opts HostStatusOptions) map[string]any {
	binPath := cmp.Or(strings.TrimSpace(opts.BinPath), FindInstalledTailscaleBin())
	version, skip := cachedTailscaleVersion(ctx, binPath), false
	var bs BackendStatus
	if opts.LocalAPI == nil {
		if opts.DaemonProcProbe != nil && !opts.DaemonProcProbe() {
			skip = true
		} else if runtime.GOOS == "linux" {
			_, e1 := os.Stat("/var/run/tailscale/tailscaled.sock")
			_, e2 := os.Stat("/run/tailscale/tailscaled.sock")
			skip = e1 != nil && e2 != nil
		}
	}
	if !skip {
		bs = QueryBackendStatus(ctx, binPath, opts.LocalAPI)
	}
	daemonUp := bs.Running || (binPath == "" && opts.DaemonProcProbe != nil && opts.DaemonProcProbe())
	out := map[string]any{
		"installed": binPath != "", "running": daemonUp, "state": bs.State, "mode": bs.Mode,
		"acceptRoutes": bs.AcceptRoutes, "subnets": cmp.Or(strings.TrimSpace(opts.ConfiguredSubnets), bs.LiveSubnets),
		"liveSubnets": bs.LiveSubnets, "selfIp": bs.SelfIP, "needsLogin": bs.NeedsLogin, "version": version, "authKeySet": opts.AuthKeyConfigured,
	}
	if bs.AuthURL != "" {
		out["authUrl"] = bs.AuthURL
	}
	if runtime.GOOS == "linux" && binPath != "" {
		td := InspectTunDiagnostics(ctx, daemonUp, TunProbeDeps{})
		out["tunAvailable"], out["userspaceMode"], out["tunInterfaceUp"], out["canSwitchToKernel"] = td.TunAvailable, td.UserspaceMode, td.TunInterfaceUp, td.CanSwitchToKernel
		if td.Reason != "" {
			out["tunReason"] = td.Reason
		}
	}
	return out
}
