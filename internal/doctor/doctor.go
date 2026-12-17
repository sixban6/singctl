//go:build !lite

// 文件职责：定义全链路健康体检模型、声明式检查项注册表（Registry）、可注入宿主/网络探针契约（Deps）与报告输出。
package doctor

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/subhub"
	"strings"
	"sync"
	"time"
)

type Scope string

const ScopeServer, ScopeClient Scope = "server", "client"

type DoctorItem struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
}
type DoctorReport struct {
	Score     int          `json:"score"`
	CheckedAt string       `json:"checkedAt"`
	Items     []DoctorItem `json:"items"`
	Summary   string       `json:"summary"`
}
type TLSPeerInfo struct {
	NotAfter   time.Time
	TLSVersion string
}
type Deps struct {
	GOOS, GOARCH         string
	NumCPU               int
	Now                  func() time.Time
	ReadFile             func(path string) ([]byte, error)
	FileExists           func(path string) bool
	FileNonEmpty         func(path string) bool
	DialTCP              func(addr string, timeout time.Duration) error
	HTTPGetStatus        func(url string, timeout time.Duration) (statusCode int, latency time.Duration, err error)
	ProbeServerTLS       func(domain string, port int) (TLSPeerInfo, error)
	ProbeRealitySNI      func(sni string) (latency time.Duration, tlsVer string, err error)
	LookupValidCaddyCert func(domain string) (crtPath, keyPath string)
	IsServiceActive      func(serviceName string) bool
	CheckMediaUnlock     func() *MediaUnlockReport
	InspectFirewall      func(ctx context.Context) firewall.QuickStatus
	InspectFail2ban      func(ctx context.Context) firewall.Fail2banStatus
	DetectSSHPorts       func(ctx context.Context, cfg *config.Config) []int
}

func DefaultDeps() Deps { return Deps{}.withDefaults() }
func (d Deps) withDefaults() Deps {
	d.GOOS = cmp.Or(d.GOOS, runtime.GOOS)
	d.GOARCH = cmp.Or(d.GOARCH, runtime.GOARCH)
	if d.NumCPU <= 0 {
		d.NumCPU = runtime.NumCPU()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.ReadFile == nil {
		d.ReadFile = os.ReadFile
	}
	if d.FileExists == nil {
		d.FileExists = func(path string) bool { _, err := os.Stat(path); return err == nil }
	}
	if d.FileNonEmpty == nil {
		d.FileNonEmpty = fileNonEmpty
	}
	if d.DialTCP == nil {
		d.DialTCP = defaultDialTCP
	}
	if d.HTTPGetStatus == nil {
		d.HTTPGetStatus = defaultHTTPGetStatus
	}
	if d.ProbeServerTLS == nil {
		d.ProbeServerTLS = defaultProbeServerTLS
	}
	if d.ProbeRealitySNI == nil {
		d.ProbeRealitySNI = defaultProbeRealitySNI
	}
	if d.LookupValidCaddyCert == nil {
		d.LookupValidCaddyCert = deploy.LookupValidCaddyCert
	}
	if d.IsServiceActive == nil {
		d.IsServiceActive = defaultIsServiceActive
	}
	if d.CheckMediaUnlock == nil {
		d.CheckMediaUnlock = CheckMediaUnlock
	}
	if d.InspectFirewall == nil {
		d.InspectFirewall = func(ctx context.Context) firewall.QuickStatus {
			return firewall.InspectQuickStatusWith(ctx, nil)
		}
	}
	if d.InspectFail2ban == nil {
		d.InspectFail2ban = func(ctx context.Context) firewall.Fail2banStatus {
			return firewall.InspectFail2ban(ctx, firewall.Fail2banDeps{})
		}
	}
	if d.DetectSSHPorts == nil {
		d.DetectSSHPorts = firewall.DetectEffectiveSSHPorts
	}
	return d
}

type Check struct {
	ID    string
	Scope Scope
	Run   func(ctx context.Context, cfg *config.Config, deps Deps) []DoctorItem
}
type Registry struct {
	mu     sync.RWMutex
	checks []Check
}

func NewRegistry() *Registry { return &Registry{} }
func (r *Registry) Register(checks ...Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks = append(r.checks, checks...)
}
func (r *Registry) RunScope(ctx context.Context, scope Scope, cfg *config.Config, deps Deps, healthyMsg string) *DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}
	deps = deps.withDefaults()
	r.mu.RLock()
	var snapshot []Check
	for _, c := range r.checks {
		if c.Scope == scope && c.Run != nil {
			snapshot = append(snapshot, c)
		}
	}
	r.mu.RUnlock()
	report := &DoctorReport{Score: 100, CheckedAt: deps.Now().Format("2006-01-02 15:04:05"), Items: make([]DoctorItem, 0, len(snapshot))}
	for _, c := range snapshot {
		if ctx.Err() != nil {
			break
		}
		report.Items = append(report.Items, c.Run(ctx, cfg, deps)...)
	}
	FinalizeReport(report, healthyMsg)
	return report
}

var defaultRegistry = sync.OnceValue(func() *Registry {
	reg := NewRegistry()
	reg.Register(defaultServerChecks()...)
	reg.Register(defaultClientChecks()...)
	return reg
})

func DefaultRegistry() *Registry { return defaultRegistry() }
func IsServerEnvironment(cfg *config.Config) bool {
	return IsServerEnvironmentWithDeps(cfg, DefaultDeps())
}
func IsServerEnvironmentWithDeps(cfg *config.Config, deps Deps) bool {
	deps = deps.withDefaults()
	if deps.FileExists("/etc/caddy/Caddyfile") || deps.FileExists("/etc/sub-store") {
		return true
	}
	if cfg != nil {
		domain := cfg.Server.GetNodeDomain()
		if (domain != "" && domain != "node.yourdomain.com" && domain != "node.example.com") || cfg.Server.GetWebAdminPath() != "" {
			return true
		}
	}
	return false
}
func RunDoctor(cfg *config.Config) *DoctorReport {
	if IsServerEnvironment(cfg) {
		return RunServerDoctor(cfg)
	}
	return RunClientDoctor(cfg)
}
func RunServerDoctor(cfg *config.Config) *DoctorReport {
	return RunServerDoctorWithDeps(context.Background(), cfg, DefaultDeps())
}
func RunServerDoctorWithDeps(ctx context.Context, cfg *config.Config, deps Deps) *DoctorReport {
	return DefaultRegistry().RunScope(ctx, ScopeServer, cfg, deps, "🎉 系统运行状态极佳！所有核心组件、TLS 证书与高可用链路均处于健康状态。")
}
func RunClientDoctor(cfg *config.Config) *DoctorReport {
	return RunClientDoctorWithDeps(context.Background(), cfg, DefaultDeps())
}
func RunClientDoctorWithDeps(ctx context.Context, cfg *config.Config, deps Deps) *DoctorReport {
	return DefaultRegistry().RunScope(ctx, ScopeClient, cfg, deps, "🎉 客户端运行环境健康，代理与网络组件状态良好。")
}
func FinalizeReport(report *DoctorReport, healthyMsg string) {
	var fails, warns int
	for _, item := range report.Items {
		switch item.Status {
		case "fail":
			fails++
		case "warn":
			warns++
		}
	}
	report.Score = max(0, 100-(fails*20)-(warns*5))
	switch {
	case fails == 0 && warns == 0:
		report.Summary = healthyMsg
	case fails == 0:
		report.Summary = fmt.Sprintf("⚠️ 系统整体可用，但发现 %d 项次要警告，建议排查优化。", warns)
	default:
		report.Summary = fmt.Sprintf("❌ 检测到 %d 项严重异常与 %d 项警告，部分代理或网关链路可能受阻，请根据下方详情排查！", fails, warns)
	}
}
func defaultDialTCP(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
func defaultHTTPGetStatus(url string, timeout time.Duration) (int, time.Duration, error) {
	start := time.Now()
	resp, err := (&http.Client{Timeout: timeout}).Get(url)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, time.Since(start), nil
}
func defaultProbeServerTLS(domain string, vlessPort int) (TLSPeerInfo, error) {
	tlsCfg := &tls.Config{ServerName: domain}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("%s:%d", domain, vlessPort), tlsCfg)
	if err != nil {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", vlessPort), tlsCfg)
	}
	if err != nil {
		return TLSPeerInfo{}, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return TLSPeerInfo{}, errors.New("no peer certificates presented")
	}
	return TLSPeerInfo{NotAfter: state.PeerCertificates[0].NotAfter, TLSVersion: tlsVersionToString(state.Version)}, nil
}
func defaultProbeRealitySNI(sni string) (time.Duration, string, error) {
	start := time.Now()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", sni+":443", &tls.Config{ServerName: sni})
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	return time.Since(start), tlsVersionToString(conn.ConnectionState().Version), nil
}
func defaultIsServiceActive(serviceName string) bool {
	ctx := context.Background()
	mgr := servicemgr.Detect(nil)
	if (serviceName == "singctl-sub" || serviceName == "substore" || serviceName == "sub-store") &&
		(mgr.IsActive(ctx, "singctl-sub") || defaultDialTCP(subhub.DefaultListenAddr, 300*time.Millisecond) == nil) {
		return true
	}
	if serviceName == "wireproxy" && (defaultDialTCP("127.0.0.1:40000", 300*time.Millisecond) == nil || mgr.IsActive(ctx, "warp-svc")) {
		return true
	}
	if mgr.IsActive(ctx, serviceName) {
		return true
	}
	out, err := exec.Command("pgrep", "-f", serviceName).Output()
	return err == nil && len(strings.TrimSpace(string(out))) > 0
}
func tlsVersionToString(v uint16) string {
	return cmp.Or(map[uint16]string{tls.VersionTLS13: "1.3", tls.VersionTLS12: "1.2"}[v], "未知")
}
func joinInts(ints []int) string {
	s := make([]string, len(ints))
	for i, v := range ints {
		s[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(s, ", ")
}
func fileNonEmpty(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}
func PrintDoctorReport(r *DoctorReport) {
	const bar, sep = "═══════════════════════════════════════════════════════════", "───────────────────────────────────────────────────────────"
	logger.Info(bar)
	logger.Success("                 🩺 SINGCTL 全链路健康体检报告")
	logger.Info(bar)
	logger.Info("体检时间: %s  |  综合健康指数: %d / 100", r.CheckedAt, r.Score)
	logger.Info(sep)
	hasFail := false
	for _, item := range r.Items {
		switch item.Status {
		case "ok":
			logger.Success("  [✓] %-18s : %s", item.Name, item.Summary)
		case "warn":
			logger.Warn("  [!] %-18s : %s", item.Name, item.Summary)
			if item.Detail != "" {
				logger.Info("      ➜ 说明: %s", item.Detail)
			}
		case "fail":
			hasFail = true
			logger.Error("  [✗] %-18s : %s", item.Name, item.Summary)
			if item.Detail != "" {
				logger.Info("      ➜ 修复建议: %s", item.Detail)
			}
		}
	}
	logger.Info(sep)
	switch {
	case r.Score >= 90:
		logger.Success("结论: %s", r.Summary)
	case !hasFail:
		logger.Warn("结论: %s", r.Summary)
	default:
		logger.Error("结论: %s", r.Summary)
	}
	logger.Info(bar + "\n")
}
