// 文件职责：定义新一代网关全链路深度体检引擎的状态枚举、检查结果、综合报告、OCP Checker 契约与全可注入 Env。
package doctor

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
	"strings"
	"time"
)

const defaultSmartDNSConfPath, defaultAdGuardConfPath, defaultSingBoxConfPath = "/etc/singctl/smartdns.conf", "/etc/AdGuardHome/AdGuardHome.yaml", "/etc/sing-box/config.json"

type Status string

const StatusPass, StatusWarn, StatusFail, StatusSkip Status = "pass", "warn", "fail", "skip"

type CheckResult struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Title      string `json:"title"`
	Status     Status `json:"status"`
	Summary    string `json:"summary"`
	Detail     string `json:"detail,omitzero"`
	Advice     string `json:"advice,omitzero"`
	FixAction  string `json:"fixAction,omitzero"`
	FixLabel   string `json:"fixLabel,omitzero"`
	DurationMs int64  `json:"durationMs"`
}
type Report struct {
	Score      int           `json:"score"`
	Overall    Status        `json:"overall"`
	Passed     int           `json:"passed"`
	Warnings   int           `json:"warnings"`
	Failed     int           `json:"failed"`
	Skipped    int           `json:"skipped"`
	DurationMs int64         `json:"durationMs"`
	CheckedAt  string        `json:"checkedAt"`
	Checks     []CheckResult `json:"checks"`
}
type Checker interface {
	ID() string
	Run(ctx context.Context, env *Env) CheckResult
}
type Env struct {
	Config                                                                     *config.Config
	ConfigPath, SingBoxConfigPath, SmartDNSConfPath, AdGuardConfPath, ProcRoot string
	NowFunc                                                                    func() time.Time
	RunCmd                                                                     func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath                                                                   func(file string) (string, error)
	HTTPProbe                                                                  func(ctx context.Context, url string) (statusCode int, latencyMs int64, err error)
	HTTPProbeIPv6                                                              func(ctx context.Context, url string) (statusCode int, latencyMs int64, err error)
	DialTCP                                                                    func(ctx context.Context, addr string) error
	ReadFile                                                                   func(path string) ([]byte, error)
	WriteFile                                                                  func(path string, data []byte) error
	Statfs                                                                     func(path string) (sysinfo.DiskSpace, error)
	ReadMemInfo                                                                func() (sysinfo.MemInfo, error)
	IsOpenWrt                                                                  func() bool
	OpenWrtMajorVersion                                                        func() int
	ServiceManager                                                             servicemgr.Manager
	ClockProbe                                                                 func(ctx context.Context) (ntp.ClockProbeResult, error)
	QuickFixHandlers                                                           map[string]func(ctx context.Context) (string, error)
}

func (e *Env) withDefaults() *Env {
	var out Env
	if e != nil {
		out = *e
		if e.QuickFixHandlers != nil {
			out.QuickFixHandlers = maps.Clone(e.QuickFixHandlers)
		}
	}
	out.SingBoxConfigPath = cmp.Or(strings.TrimSpace(out.SingBoxConfigPath), constant.SingBoxConfigFile, defaultSingBoxConfPath)
	out.SmartDNSConfPath = cmp.Or(strings.TrimSpace(out.SmartDNSConfPath), defaultSmartDNSConfPath)
	out.AdGuardConfPath = cmp.Or(strings.TrimSpace(out.AdGuardConfPath), constant.AdGuardConfigFile, defaultAdGuardConfPath)
	out.ProcRoot = strings.TrimSpace(out.ProcRoot)
	if out.NowFunc == nil {
		out.NowFunc = time.Now
	}
	if out.RunCmd == nil {
		out.RunCmd = defaultRunCmd
	}
	if out.LookPath == nil {
		out.LookPath = exec.LookPath
	}
	if out.HTTPProbe == nil {
		out.HTTPProbe = defaultHTTPProbe
	}
	if out.HTTPProbeIPv6 == nil {
		if e != nil && e.HTTPProbe != nil {
			out.HTTPProbeIPv6 = e.HTTPProbe
		} else {
			out.HTTPProbeIPv6 = DefaultHTTPProbeIPv6
		}
	}
	if out.DialTCP == nil {
		out.DialTCP = ProbeLocalDNS
	}
	if out.ReadFile == nil {
		out.ReadFile = os.ReadFile
	}
	if out.Statfs == nil {
		out.Statfs = sysinfo.Statfs
	}
	if out.ReadMemInfo == nil {
		out.ReadMemInfo = sysinfo.ReadMemInfo
	}
	if out.IsOpenWrt == nil {
		out.IsOpenWrt = sysinfo.IsOpenWrt
	}
	if out.OpenWrtMajorVersion == nil {
		out.OpenWrtMajorVersion = sysinfo.OpenWrtMajorVersion
	}
	return &out
}
func (e *Env) lookPathOK(file string) bool {
	if e == nil || e.LookPath == nil {
		return false
	}
	p, err := e.LookPath(file)
	return err == nil && strings.TrimSpace(p) != ""
}
func (e *Env) effectiveIPv6Mode() string {
	if e != nil && e.Config != nil {
		return e.Config.Gateway.EffectiveIPv6Mode()
	}
	return config.GatewayIPv6Off
}
func defaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
func ProbeLocalDNS(ctx context.Context, addr string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	const probeTimeout = 800 * time.Millisecond
	d := &net.Dialer{Timeout: probeTimeout}
	if conn, err := d.DialContext(ctx, "tcp", addr); err == nil {
		_ = conn.Close()
		return nil
	}
	udpConn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer udpConn.Close()
	deadline := time.Now().Add(probeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = udpConn.SetDeadline(deadline)
	var txid [2]byte
	_, _ = rand.Read(txid[:])
	query := []byte{txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01}
	if _, err := udpConn.Write(query); err != nil {
		return err
	}
	resp := make([]byte, 512)
	n, err := udpConn.Read(resp)
	if err != nil {
		return err
	}
	if n < 12 {
		return fmt.Errorf("short DNS response (%d bytes)", n)
	}
	if resp[0] != txid[0] || resp[1] != txid[1] {
		return fmt.Errorf("mismatched DNS transaction ID")
	}
	if resp[2]&0x80 == 0 {
		return fmt.Errorf("response missing QR flag")
	}
	return nil
}
func probeHTTPWithTransport(ctx context.Context, targetURL string, tr *http.Transport) (int, int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "singctl-doctor/1.0")
	client := &http.Client{Timeout: 4 * time.Second}
	if tr != nil {
		client.Transport = tr
		defer tr.CloseIdleConnections()
	}
	start := time.Now()
	resp, err := client.Do(req)
	latencyMs := max(1, time.Since(start).Milliseconds())
	if err != nil {
		return 0, latencyMs, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode, latencyMs, nil
}
func defaultHTTPProbe(ctx context.Context, targetURL string) (int, int64, error) {
	return probeHTTPWithTransport(ctx, targetURL, nil)
}
func DefaultHTTPProbeIPv6(ctx context.Context, targetURL string) (int, int64, error) {
	return probeHTTPWithTransport(ctx, targetURL, &http.Transport{
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dCtx, "tcp6", addr)
		},
		TLSHandshakeTimeout: 3 * time.Second, DisableKeepAlives: true,
	})
}

var statusRanks = map[Status]int{StatusFail: 4, StatusWarn: 3, StatusPass: 2, StatusSkip: 1}

func worstStatus(a, b Status) Status {
	if statusRanks[b] > statusRanks[a] {
		return b
	}
	return a
}
func formatMiB(bytes uint64) string { return fmt.Sprintf("%.1fMB", float64(bytes)/(1024.0*1024.0)) }

type checkAcc struct {
	res              CheckResult
	details, advices []string
}

func newCheckAcc(id, category, title string) *checkAcc {
	return &checkAcc{res: CheckResult{ID: id, Category: category, Title: title, Status: StatusPass}}
}
func (a *checkAcc) note(detail string) {
	if detail != "" {
		a.details = append(a.details, detail)
	}
}
func (a *checkAcc) issue(sev Status, detail, advice string) {
	a.res.Status = worstStatus(a.res.Status, sev)
	a.note(detail)
	if advice != "" {
		a.advices = append(a.advices, advice)
	}
}
func (a *checkAcc) fix(action, label string) {
	if a.res.FixAction == "" {
		a.res.FixAction, a.res.FixLabel = action, label
	}
}
func (a *checkAcc) finish(passSummary, warnSummary, failSummary string) CheckResult {
	a.res.Detail, a.res.Advice = strings.Join(a.details, " | "), strings.Join(a.advices, "；")
	switch a.res.Status {
	case StatusFail:
		a.res.Summary = failSummary
	case StatusWarn:
		a.res.Summary = warnSummary
	default:
		a.res.Summary = passSummary
	}
	return a.res
}
