// 文件职责：提供服务端 GoTTY + Tmux + wstunnel + mTLS Web 终端的安装、卸载、运行状态检查、证书导出与 SSH 端口识别主入口。
package terminal

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTerminalPort  = 18080
	DefaultSSHTunnelPort = 18081
	DefaultSSHTunnelPath = "/ssh-ws"
	DefaultMtlsCADir     = "/etc/singctl/mtls"
	DefaultMtlsCACert    = "/etc/singctl/mtls/ca.crt"
	DefaultClientP12     = "/etc/singctl/mtls/client.p12"
	DefaultClientCrt     = "/etc/singctl/mtls/client.crt"
	MtlsCAKeyBits        = 4096
	MtlsClientKeyBits    = 3072
	DefaultClientKey     = "/etc/singctl/mtls/client.key"
	GottyVersion         = "v1.5.0"
	GottyBinaryPath      = "/usr/local/bin/gotty"
	GottyServicePath     = "/etc/systemd/system/gotty.service"
	WstunnelVersion      = "v11.1.0"
	WstunnelBinaryPath   = "/usr/local/bin/wstunnel"
	WstunnelServicePath  = "/etc/systemd/system/wstunnel.service"
)

type InstallOptions struct {
	Path, Password  string
	Port            int
	Force           bool
	SkipCaddyDeploy bool
}
type InstallResult struct {
	URL, Domain, Path, Password, P12Path, P12Base64, ClientCrtPath, ClientKeyPath, NodeTag, SSHTunnelPath string
	Port, SSHTunnelPort, SSHPort                                                                          int
}
type StatusResult struct {
	Enabled, ServiceActive, WstunnelActive, P12Exists, ClientCrtExists                         bool
	Domain, Path, SSHTunnelPath, URL, P12Path, ClientCrtPath, ClientKeyPath, Password, NodeTag string
	Port, SSHTunnelPort, SSHPort                                                               int
}

func GenerateRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
func GenerateRandomPassword(length int) string {
	const charset = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, length)
	_, _ = rand.Read(b)
	for i, v := range b {
		b[i] = charset[int(v)%len(charset)]
	}
	return string(b)
}
func resolveDomain(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return cmp.Or(cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain())
}
func Install(cfg *config.Config, configPath string, opts InstallOptions) (*InstallResult, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("Web 终端服务端仅支持在 Linux 系统上运行 (当前为: %s)", runtime.GOOS)
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return nil, fmt.Errorf("不支持的 CPU 架构: %s (仅支持 amd64 与 arm64)", arch)
	}
	var wt config.WebTerminalConfig
	if cfg != nil {
		wt = cfg.Server.WebTerminal
	}
	termPath := strings.TrimSuffix(cmp.Or(strings.TrimSpace(opts.Path), wt.Path, "/term-"+GenerateRandomHex(4)), "/")
	if !strings.HasPrefix(termPath, "/") {
		termPath = "/" + termPath
	}
	port, forceCert, password := cmp.Or(opts.Port, wt.Port, DefaultTerminalPort), opts.Force, strings.TrimSpace(opts.Password)
	if password != "" {
		forceCert = forceCert || wt.Password != password
	} else if wt.Password != "" {
		password = wt.Password
	} else {
		password = GenerateRandomPassword(10)
		_, ok := resolveMtlsArtifact("client.p12", DefaultClientP12)
		forceCert = forceCert || ok
	}
	domain := resolveDomain(cfg)
	if domain == "" {
		return nil, fmt.Errorf("未在配置中找到有效域名 (node_domain 或 substore_domain)，请先在 %s 中配置域名", configPath)
	}
	logger.Info("═══════════════════════════════════════════════════════════\n🚀 正在安装与配置 GoTTY + Tmux + mTLS 双向认证 Web 终端...\n═══════════════════════════════════════════════════════════")
	if err := installDependencies(); err != nil {
		return nil, fmt.Errorf("安装基础依赖失败: %w", err)
	}
	if err := installReleaseBinary(cfg, GottyBinaryPath, GottyVersion,
		fmt.Sprintf("https://github.com/sorenisanerd/gotty/releases/download/%s/gotty_%s_linux_%s.tar.gz", GottyVersion, GottyVersion, arch), "gotty", "GoTTY"); err != nil {
		return nil, fmt.Errorf("安装 GoTTY 二进制失败: %w", err)
	}
	if err := generateMTLSCertificates(password, forceCert); err != nil {
		return nil, fmt.Errorf("生成 mTLS 双向认证证书失败: %w", err)
	}
	tmuxPath, err := exec.LookPath("tmux")
	if err != nil {
		tmuxPath = "/usr/bin/tmux"
	}
	if err := installSystemdUnit("gotty", GottyServicePath, "GoTTY Web Terminal",
		"Environment=\"LANG=en_US.UTF-8\"\nEnvironment=\"TERM=xterm-256color\"\nWorkingDirectory=/root\n",
		fmt.Sprintf("%s -a 127.0.0.1 -p %d -w --ws-origin \".*\" --path %s %s new -A -s web", GottyBinaryPath, port, termPath, tmuxPath)); err != nil {
		return nil, fmt.Errorf("创建 GoTTY Systemd 服务失败: %w", err)
	}
	logger.Success("GoTTY Systemd 守护进程已启动 (监听 127.0.0.1:%d, 挂载 tmux 会话: web)", port)
	sshPort := ResolveWebTerminalSSHPort(cfg, DetectSSHPort)
	sshTunnelPort, sshTunnelPath := cmp.Or(wt.SSHTunnelPort, DefaultSSHTunnelPort), cmp.Or(strings.TrimSpace(wt.SSHTunnelPath), DefaultSSHTunnelPath)
	mtlsCA := deploy.NormalizeMtlsCAPath(wt.MtlsCA)
	_, _, _ = deploy.EnsureCaddyMtlsTrustPool(mtlsCA)
	if err := installReleaseBinary(cfg, WstunnelBinaryPath, WstunnelVersion,
		fmt.Sprintf("https://github.com/erebe/wstunnel/releases/download/%s/wstunnel_%s_linux_%s.tar.gz", WstunnelVersion, strings.TrimPrefix(WstunnelVersion, "v"), arch), "wstunnel", "wstunnel"); err != nil {
		logger.Warn("安装 wstunnel 失败 (Native SSH 穿透可能不可用): %v", err)
	} else if err := installSystemdUnit("wstunnel", WstunnelServicePath, "wstunnel SSH WebSocket Bridge", "",
		fmt.Sprintf("%s server --restrict-to 127.0.0.1:%d ws://127.0.0.1:%d", WstunnelBinaryPath, sshPort, sshTunnelPort)); err != nil {
		logger.Warn("启动 wstunnel 守护进程失败: %v", err)
	} else {
		logger.Success("wstunnel 守护进程已启动 (监听 127.0.0.1:%d, 转发至本地 SSH 127.0.0.1:%d)", sshTunnelPort, sshPort)
	}
	if cfg != nil {
		cfg.Server.WebTerminal = config.WebTerminalConfig{
			Enabled: true, Port: port, Path: termPath, MtlsCA: mtlsCA, Password: password,
			SSHTunnelPort: sshTunnelPort, SSHTunnelPath: sshTunnelPath, SSHPort: sshPort,
		}
		if err := config.Save(configPath, cfg); err != nil {
			logger.Warn("保存 singctl.yaml 失败: %v", err)
		} else {
			logger.Success("已更新 Web 终端与 SSH 穿透配置至 %s", configPath)
		}
	}
	if !opts.SkipCaddyDeploy {
		logger.Info("正在更新 Caddyfile 并重载 Caddy 路由...")
		if err := deploy.DeployCaddy(cfg); err != nil {
			return nil, fmt.Errorf("更新 Caddy 配置失败: %w", err)
		}
	}
	p12Path, _ := resolveMtlsArtifact("client.p12", DefaultClientP12)
	crtPath, _ := resolveMtlsArtifact("client.crt", DefaultClientCrt)
	keyPath, _ := resolveMtlsArtifact("client.key", DefaultClientKey)
	var p12Base64 string
	if p12Bytes, err := os.ReadFile(p12Path); err == nil {
		p12Base64 = base64.StdEncoding.EncodeToString(p12Bytes)
	}
	nodeTag := "node"
	if cfg != nil {
		nodeTag = cmp.Or(cfg.Server.GetNodeTag(), "node")
	}
	return &InstallResult{
		URL: fmt.Sprintf("https://%s%s/", domain, termPath), Domain: domain, Path: termPath, Port: port,
		SSHTunnelPath: sshTunnelPath, SSHTunnelPort: sshTunnelPort, SSHPort: sshPort, Password: password,
		P12Path: p12Path, P12Base64: p12Base64, ClientCrtPath: crtPath, ClientKeyPath: keyPath, NodeTag: nodeTag,
	}, nil
}
func Uninstall(cfg *config.Config, configPath string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("Web 终端操作仅支持在 Linux 系统上运行")
	}
	logger.Info("正在停止并禁用 GoTTY 与 wstunnel 服务...")
	mgr, ctx := servicemgr.NewSystemd(nil), context.Background()
	_ = mgr.RemoveUnit(ctx, servicemgr.UnitSpec{Name: "gotty", SystemdPath: GottyServicePath})
	_ = mgr.RemoveUnit(ctx, servicemgr.UnitSpec{Name: "wstunnel", SystemdPath: WstunnelServicePath})
	logger.Info("正在清理 mTLS 证书目录...")
	if err := deploy.RemoveMtlsAll(); err != nil {
		logger.Warn("清理 mTLS 证书警告: %v", err)
	}
	if cfg != nil {
		cfg.Server.WebTerminal.Enabled = false
		if err := config.Save(configPath, cfg); err != nil {
			logger.Warn("更新配置失败: %v", err)
		}
		logger.Info("正在更新 Caddyfile 并移除 Web 终端与 SSH 穿透路由...")
		if err := deploy.DeployCaddy(cfg); err != nil {
			logger.Warn("重载 Caddy 失败: %v", err)
		}
	}
	logger.Success("GoTTY Web 终端、wstunnel SSH 穿透服务与 mTLS 证书已彻底卸载。")
	return nil
}
func Status(cfg *config.Config) (*StatusResult, error) {
	p12Path, p12Exists := resolveMtlsArtifact("client.p12", DefaultClientP12)
	crtPath, crtExists := resolveMtlsArtifact("client.crt", DefaultClientCrt)
	keyPath, _ := resolveMtlsArtifact("client.key", DefaultClientKey)
	res := &StatusResult{
		P12Path: p12Path, P12Exists: p12Exists, ClientCrtPath: crtPath, ClientCrtExists: crtExists,
		ClientKeyPath: keyPath, SSHTunnelPath: DefaultSSHTunnelPath, SSHTunnelPort: DefaultSSHTunnelPort, SSHPort: 22, NodeTag: "node",
	}
	if cfg != nil {
		wt := cfg.Server.WebTerminal
		res.NodeTag = cmp.Or(cfg.Server.GetNodeTag(), "node")
		res.Enabled, res.Path, res.Port, res.Password = wt.Enabled, wt.Path, wt.Port, wt.Password
		res.SSHTunnelPath, res.SSHTunnelPort = cmp.Or(wt.SSHTunnelPath, res.SSHTunnelPath), cmp.Or(wt.SSHTunnelPort, res.SSHTunnelPort)
		res.SSHPort, res.Domain = ResolveWebTerminalSSHPort(cfg, DetectSSHPort), resolveDomain(cfg)
		if res.Domain != "" && res.Path != "" {
			res.URL = fmt.Sprintf("https://%s%s/", res.Domain, res.Path)
		}
	} else {
		res.SSHPort = DetectSSHPort()
	}
	if runtime.GOOS == "linux" {
		mgr, ctx := servicemgr.NewSystemd(nil), context.Background()
		res.ServiceActive, res.WstunnelActive = mgr.IsActive(ctx, "gotty"), mgr.IsActive(ctx, "wstunnel")
	}
	return res, nil
}
func ExportCert() (string, error) {
	p12Path, ok := resolveMtlsArtifact("client.p12", DefaultClientP12)
	if !ok {
		return "", fmt.Errorf("客户端证书文件 %s 不存在，请先执行 singctl term install", p12Path)
	}
	raw, err := os.ReadFile(p12Path)
	if err != nil {
		return "", fmt.Errorf("读取证书失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
func DetectSSHPort() int {
	return DetectSSHPortFrom(os.Getenv("SSH_CONNECTION"), "/etc/ssh/sshd_config.d/*.conf", "/etc/ssh/sshd_config")
}
func ResolveWebTerminalSSHPort(cfg *config.Config, detector func() int) int {
	if cfg != nil && cfg.Server.WebTerminal.SSHPort > 0 {
		return cfg.Server.WebTerminal.SSHPort
	}
	if detector != nil {
		if p := detector(); p > 0 {
			return p
		}
	}
	return 22
}
func DetectSSHPortFrom(envConn, configDGlob, mainConfigPath string) int {
	fallbackPort := 0
	scanFile := func(path string) int {
		for _, p := range scanSSHDConfigPorts(path) {
			if p != 22 {
				return p
			}
			fallbackPort = cmp.Or(fallbackPort, p)
		}
		return 0
	}
	if configDGlob != "" {
		matches, _ := filepath.Glob(configDGlob)
		slices.Sort(matches)
		for _, match := range matches {
			if p := scanFile(match); p != 0 {
				return p
			}
		}
	}
	if parts := strings.Fields(strings.TrimSpace(envConn)); len(parts) >= 4 {
		if p, err := strconv.Atoi(parts[3]); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if mainConfigPath != "" {
		if p := scanFile(mainConfigPath); p != 0 {
			return p
		}
	}
	return cmp.Or(fallbackPort, 22)
}
func scanSSHDConfigPorts(path string) []int {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ports []int
	for line := range strings.SplitSeq(string(data), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		for _, rawPort := range fields[1:] {
			if p, err := strconv.Atoi(rawPort); err == nil && p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	return ports
}
func installDependencies() error {
	logger.Info("正在检查并安装系统依赖 (tmux, openssl, tar, wget)...")
	pkgs := []string{"tmux", "openssl", "tar", "wget"}
	hasAll := func() bool {
		return !slices.ContainsFunc(pkgs, func(c string) bool {
			_, err := exec.LookPath(c)
			return err != nil
		})
	}
	if hasAll() {
		logger.Success("基础依赖环境已完备。")
		return nil
	}
	for _, m := range []struct {
		bin                 string
		preArgs, args, post []string
	}{
		{"apt-get", []string{"update", "-y"}, append([]string{"install", "-y"}, pkgs...), []string{"install", "-y", "openssl-provider-legacy"}},
		{"dnf", nil, append([]string{"install", "-y"}, pkgs...), nil},
		{"yum", nil, append([]string{"install", "-y"}, pkgs...), nil},
		{"apk", nil, append([]string{"add", "--no-cache"}, pkgs...), nil},
	} {
		if _, err := exec.LookPath(m.bin); err != nil {
			continue
		}
		if len(m.preArgs) > 0 {
			_ = exec.Command(m.bin, m.preArgs...).Run()
		}
		cmd := exec.Command(m.bin, m.args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s 安装依赖失败: %w", m.bin, err)
		}
		if len(m.post) > 0 {
			_ = exec.Command(m.bin, m.post...).Run()
		}
		if hasAll() {
			logger.Success("基础依赖环境已安装完成。")
			return nil
		}
		return fmt.Errorf("基础依赖未完全就绪，请手动安装 tmux 与 openssl")
	}
	return fmt.Errorf("未识别的 Linux 包管理器 (请先手动安装 tmux, openssl, tar, wget)")
}
func installReleaseBinary(cfg *config.Config, destPath, version, rawURL, binName, label string) error {
	if fi, err := os.Stat(destPath); err == nil && fi.Size() > 0 {
		logger.Success("%s 二进制已就绪 (%s)", label, destPath)
		return nil
	}
	logger.Info("正在下载 %s %s...", label, version)
	if cfg != nil && cfg.GitHub.MirrorURL != "" {
		rawURL = strings.TrimSuffix(cfg.GitHub.MirrorURL, "/") + "/" + rawURL
	}
	if err := release.DownloadAndExtractBinary(context.Background(), &http.Client{Timeout: 30 * time.Second}, rawURL, "", binName, destPath); err != nil {
		return fmt.Errorf("下载并安装 %s 失败: %w", label, err)
	}
	logger.Success("%s 二进制已成功安装至 %s", label, destPath)
	return nil
}
func installSystemdUnit(name, unitPath, desc, serviceExtra, execStart string) error {
	body := fmt.Sprintf("[Unit]\nDescription=%s\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\n%sExecStart=%s\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n",
		desc, serviceExtra, execStart)
	if err := servicemgr.NewSystemd(nil).InstallUnit(context.Background(), servicemgr.UnitSpec{Name: name, SystemdPath: unitPath, SystemdBody: body}); err != nil {
		return fmt.Errorf("启动 %s.service 失败: %w", name, err)
	}
	return nil
}
func runCmd(name string, arg ...string) error {
	if out, err := exec.Command(name, arg...).CombinedOutput(); err != nil {
		return fmt.Errorf("command execution failed (%s %v): %v, output: %s", name, arg, err, string(out))
	}
	return nil
}
func CopyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
func resolveMtlsArtifact(name, legacyPath string) (string, bool) {
	vaultPath := deploy.VaultMtlsFilePath(name)
	for _, p := range []string{vaultPath, legacyPath} {
		if p != "" {
			if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
				return p, true
			}
		}
	}
	return vaultPath, false
}
func generateMTLSCertificates(password string, force bool) error {
	if err := deploy.MigrateLegacyCaddyMtlsToVault(); err != nil {
		return err
	}
	if !force {
		if p12, pErr := os.Stat(deploy.VaultMtlsFilePath("client.p12")); pErr == nil && p12.Size() > 0 {
			if ca, cErr := os.Stat(deploy.VaultMtlsFilePath("ca.crt")); cErr == nil && ca.Size() > 0 {
				if _, _, err := deploy.EnsureCaddyMtlsTrustPool(""); err != nil {
					return err
				}
				logger.Success("检测到已有 mTLS 证书，复用现有证书 (如需重建可加 --force)")
				return nil
			}
		}
	}
	logger.Info("正在生成 10 年期 mTLS 双向认证证书 (兼容 macOS 与现代浏览器)...")
	tmpDir, err := os.MkdirTemp("", "singctl-mtls-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	caKey, caCrt, clientKey, clientCsr, clientExt, clientCrt, clientP12 :=
		filepath.Join(tmpDir, "ca.key"), filepath.Join(tmpDir, "ca.crt"), filepath.Join(tmpDir, "client.key"), filepath.Join(tmpDir, "client.csr"), filepath.Join(tmpDir, "client.ext"), filepath.Join(tmpDir, "client.crt"), filepath.Join(tmpDir, "client.p12")
	if err := os.WriteFile(clientExt, []byte("basicConstraints = CA:FALSE\nnsCertType = client\nnsComment = \"OpenSSL Generated Client Certificate\"\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\nkeyUsage = critical, nonRepudiation, digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n"), 0644); err != nil {
		return fmt.Errorf("写入 client.ext 失败: %w", err)
	}
	for _, st := range BuildMtlsOpenSSLStages(caKey, caCrt, clientKey, clientCsr, clientExt, clientCrt) {
		if err := runCmd("openssl", st.Args...); err != nil {
			return fmt.Errorf("%s失败: %w", st.Label, err)
		}
	}
	baseP12 := []string{"-out", clientP12, "-inkey", clientKey, "-in", clientCrt, "-certfile", caCrt, "-passout", "pass:" + password}
	var exportErr, firstErr error
	for _, extra := range [][]string{{"-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"}, {"-legacy"}, {"-provider", "default", "-provider", "legacy"}, nil} {
		if exportErr = runCmd("openssl", append(append([]string{"pkcs12", "-export"}, extra...), baseP12...)...); exportErr == nil {
			break
		}
		if firstErr == nil {
			firstErr = exportErr
		}
	}
	if exportErr != nil {
		return fmt.Errorf("打包 PKCS#12 客户端证书失败: %w", firstErr)
	}
	bundle := make(map[string][]byte, 4)
	for _, spec := range []struct {
		name, src string
		req       bool
	}{{"ca.crt", caCrt, true}, {"client.p12", clientP12, true}, {"client.crt", clientCrt, false}, {"client.key", clientKey, false}} {
		data, rErr := os.ReadFile(spec.src)
		if rErr != nil {
			if spec.req {
				return fmt.Errorf("读取生成的 %s 失败: %w", spec.name, rErr)
			}
			continue
		}
		bundle[spec.name] = data
	}
	if err := deploy.SaveMtlsBundleToVault(bundle); err != nil {
		return fmt.Errorf("保存 mTLS 证书至主库失败: %w", err)
	}
	if _, _, err := deploy.EnsureCaddyMtlsTrustPool(""); err != nil {
		return fmt.Errorf("投射 Caddy ca.crt 失败: %w", err)
	}
	logger.Success("mTLS 证书生成成功：主库 %s 与 Caddy 只读 ca.crt 已就绪。", deploy.MtlsVaultDir())
	return nil
}

// MtlsOpenSSLStage 描述自建 mTLS PKI 签发流程中的单个 OpenSSL 命令阶段。
type MtlsOpenSSLStage struct {
	Label string
	Args  []string
}

// BuildMtlsOpenSSLStages 生成 10 年期自建 mTLS PKI 的 OpenSSL 参数序列（根 CA 采用 RSA 4096，客户端叶子证书采用 RSA 3072 过渡强密钥）。
func BuildMtlsOpenSSLStages(caKey, caCrt, clientKey, clientCsr, clientExt, clientCrt string) []MtlsOpenSSLStage {
	return []MtlsOpenSSLStage{
		{Label: "生成 CA 私钥", Args: []string{"genrsa", "-out", caKey, strconv.Itoa(MtlsCAKeyBits)}},
		{Label: "生成 CA 证书", Args: []string{"req", "-x509", "-new", "-nodes", "-key", caKey, "-sha256", "-days", "3650", "-subj", "/O=PersonalOps/CN=OpsRootCA", "-out", caCrt}},
		{Label: "生成客户端私钥", Args: []string{"genrsa", "-out", clientKey, strconv.Itoa(MtlsClientKeyBits)}},
		{Label: "生成客户端 CSR", Args: []string{"req", "-new", "-key", clientKey, "-subj", "/O=PersonalOps/CN=AdminClient", "-out", clientCsr}},
		{Label: "签发客户端证书", Args: []string{"x509", "-req", "-in", clientCsr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial", "-out", clientCrt, "-days", "3650", "-sha256", "-extfile", clientExt}},
	}
}
