package gfw

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type RiskLevel string

const (
	RiskLevelClean    RiskLevel = "Clean (正常/安全)"
	RiskLevelLow      RiskLevel = "Low (低风险/轻度存疑)"
	RiskLevelHigh     RiskLevel = "High (高风险/高度存疑)"
	RiskLevelCritical RiskLevel = "Critical (极度危险/几乎确认为代理)"
)

type ProbeOptions struct {
	IP         string
	Ports      []int
	SNI        string
	Domain     string
	Timeout    time.Duration
	Verbose    bool
	JSONOutput bool
}

func (o ProbeOptions) GetHTTPPort() int {
	if len(o.Ports) > 0 {
		return o.Ports[0]
	}
	return 80
}
func (o ProbeOptions) GetHTTPSPort() int {
	if len(o.Ports) >= 2 {
		return o.Ports[1]
	}
	if len(o.Ports) == 1 {
		return o.Ports[0]
	}
	return 443
}

type CheckItem struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Score       int    `json:"score"`
	MaxScore    int    `json:"max_score"`
	Passed      bool   `json:"passed"`
	Details     string `json:"details"`
	Mitigation  string `json:"mitigation"`
}
type Category struct {
	Name     string      `json:"name"`
	Score    int         `json:"score"`
	MaxScore int         `json:"max_score"`
	Items    []CheckItem `json:"items"`
}
type Report struct {
	TargetIP        string     `json:"target_ip"`
	TargetSNI       string     `json:"target_sni,omitempty"`
	TargetDomain    string     `json:"target_domain,omitempty"`
	ScanTime        time.Time  `json:"scan_time"`
	TotalScore      int        `json:"total_score"`
	RiskLevel       RiskLevel  `json:"risk_level"`
	Categories      []Category `json:"categories"`
	Findings        []string   `json:"findings"`
	Recommendations []string   `json:"recommendations"`
}
type Detector struct{ opts ProbeOptions }

func NewDetector(opts ProbeOptions) *Detector {
	opts.Timeout = cmp.Or(opts.Timeout, 4*time.Second)
	return &Detector{opts: opts}
}
func finishCategory(name string, maxScore int, items ...CheckItem) Category {
	score := 0
	for _, it := range items {
		score += it.Score
	}
	return Category{Name: name, Score: min(score, maxScore), MaxScore: maxScore, Items: items}
}
func dialTCPTimed(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

// Run 执行全套模拟探测并生成打分报告（各探测维度并发执行）
func (d *Detector) Run(ctx context.Context) (*Report, error) {
	if d.opts.IP == "" {
		return nil, fmt.Errorf("target IP is required for GFW probe")
	}
	cats := make([]Category, 5)
	probes := []func(context.Context, ProbeOptions) Category{probePorts, probeHTTP, ProbeTLS, probeEntropy, probeQUIC}
	var wg sync.WaitGroup
	for i, fn := range probes {
		wg.Go(func() { cats[i] = fn(ctx, d.opts) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("probe canceled or timed out: %w", err)
	}
	report := &Report{
		TargetIP: d.opts.IP, TargetSNI: d.opts.SNI, TargetDomain: d.opts.Domain,
		ScanTime: time.Now(), Categories: cats, Findings: []string{}, Recommendations: []string{},
	}
	totalScore := 0
	for _, cat := range cats {
		totalScore += cat.Score
		for _, item := range cat.Items {
			if !item.Passed && item.Score > 0 {
				report.Findings = append(report.Findings, fmt.Sprintf("[+%d分] %s: %s", item.Score, item.Name, item.Details))
				if item.Mitigation != "" {
					report.Recommendations = append(report.Recommendations, fmt.Sprintf("• [%s] %s", item.Name, item.Mitigation))
				}
			}
		}
	}
	report.TotalScore = max(0, min(100, totalScore))
	switch {
	case report.TotalScore <= 20:
		report.RiskLevel = RiskLevelClean
	case report.TotalScore <= 50:
		report.RiskLevel = RiskLevelLow
	case report.TotalScore <= 75:
		report.RiskLevel = RiskLevelHigh
	default:
		report.RiskLevel = RiskLevelCritical
	}
	return report, nil
}
func PrintReport(w io.Writer, report *Report, verbose bool) error {
	divider, subDivider := strings.Repeat("=", 64), strings.Repeat("-", 64)
	fmt.Fprintf(w, "\n%s\n🛡️  广域网主动探测模拟与抗压风险评估报告\n🎯 目标 IP: %s", divider, report.TargetIP)
	if report.TargetSNI != "" {
		fmt.Fprintf(w, " | 伪装 SNI: %s", report.TargetSNI)
	}
	if report.TargetDomain != "" {
		fmt.Fprintf(w, " | 节点域名: %s", report.TargetDomain)
	}
	fmt.Fprintf(w, "\n⏱️  检测时间: %s\n%s\n", report.ScanTime.Format("2006-01-02 15:04:05"), divider)
	for i, cat := range report.Categories {
		fmt.Fprintf(w, "\n[%d/%d] %s (得分贡献: %d/%d 分)\n", i+1, len(report.Categories), cat.Name, cat.Score, cat.MaxScore)
		for _, item := range cat.Items {
			mark, scoreInfo := "✅", ""
			if !item.Passed && item.Score > 0 {
				mark, scoreInfo = "❌", fmt.Sprintf(" (+%d分)", item.Score)
			} else if !item.Passed {
				mark = "⚠️"
			}
			fmt.Fprintf(w, "      ├─ %-32s: %s%s\n", item.Name, mark, scoreInfo)
			if verbose || !item.Passed {
				fmt.Fprintf(w, "      │  └─ 详情: %s\n", item.Details)
			}
		}
	}
	fmt.Fprintf(w, "\n%s\n📊 判定风险总评分: %d / 100 分\n🚨 风险等级: %s\n%s\n", divider, report.TotalScore, report.RiskLevel, divider)
	if len(report.Findings) > 0 {
		fmt.Fprintln(w, "\n⚠️  识别到的异常私有网关特征 (扣分明细):")
		for _, f := range report.Findings {
			fmt.Fprintf(w, "  • %s\n", f)
		}
	} else {
		fmt.Fprintln(w, "\n✨ 未发现异常私有协议特征，行为与标准公网 Web 服务器高度一致！")
	}
	if len(report.Recommendations) > 0 {
		fmt.Fprintf(w, "\n%s\n💡 singctl 节点伪装与安全加固建议:\n", subDivider)
		for _, r := range report.Recommendations {
			fmt.Fprintf(w, "  %s\n", r)
		}
		fmt.Fprintln(w, subDivider)
	}
	fmt.Fprintln(w)
	return nil
}
func PrintJSONReport(w io.Writer, report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}
func probePorts(ctx context.Context, opts ProbeOptions) Category {
	timeout, httpPort, httpsPort := cmp.Or(opts.Timeout, 3*time.Second), opts.GetHTTPPort(), opts.GetHTTPSPort()
	const canaryPort = 59183
	var pHTTPOpen, pHTTPSOpen, isTransparentProxy bool
	var wg sync.WaitGroup
	wg.Go(func() { pHTTPOpen = isPortOpen(ctx, opts.IP, httpPort, timeout) })
	wg.Go(func() { pHTTPSOpen = isPortOpen(ctx, opts.IP, httpsPort, timeout) })
	wg.Go(func() { isTransparentProxy = isPortOpen(ctx, opts.IP, canaryPort, 800*time.Millisecond) })
	wg.Wait()
	itemPortSymmetry := CheckItem{Name: fmt.Sprintf("%d/%d 端口对称性分析", httpPort, httpsPort), Description: "分析公网 Web 标准端口开放状态", MaxScore: 10}
	switch {
	case pHTTPSOpen && !pHTTPOpen:
		itemPortSymmetry.Score = 10
		itemPortSymmetry.Details = fmt.Sprintf("端口 %d (HTTPS) 开放，但端口 %d (HTTP) 关闭/超时。正常商业 Web 站点几乎 100%% 开放标准 HTTP 端口用于证书 ACME 挑战与协议跳转，只有 HTTPS 开放具备非标私有网关特征。", httpsPort, httpPort)
		itemPortSymmetry.Mitigation = fmt.Sprintf("在服务器防火墙放行 %d 端口，并由 Web 服务器 (Caddy/Nginx) 提供强制重定向至 HTTPS。", httpPort)
	case !pHTTPSOpen && !pHTTPOpen:
		itemPortSymmetry.Details = fmt.Sprintf("%d 与 %d 端口均不可达，可能服务器未运行或防火墙已拦截。", httpPort, httpsPort)
	default:
		itemPortSymmetry.Passed = true
		itemPortSymmetry.Details = fmt.Sprintf("%d 端口 (%v), %d 端口 (%v) 状态符合公网服务器标准。", httpPort, pHTTPOpen, httpsPort, pHTTPSOpen)
	}
	itemRedirect := CheckItem{Name: fmt.Sprintf("HTTP %d 到 HTTPS 重定向合规度", httpPort), Description: fmt.Sprintf("检测端口 %d 是否返回规范的 301/302/307/308 重定向", httpPort), MaxScore: 5}
	if !pHTTPOpen {
		itemRedirect.Passed, itemRedirect.Details = true, fmt.Sprintf("%d 端口未开放，已在前项计入特征，本项跳过。", httpPort)
	} else if redirects, targetURL, err := checkHTTPRedirect(ctx, opts.IP, httpPort, timeout); err != nil || !redirects {
		itemRedirect.Score = 5
		itemRedirect.Details = fmt.Sprintf("%d 端口未返回到 HTTPS 的重定向响应 (状态: %v, 目标: %s)", httpPort, err, targetURL)
		itemRedirect.Mitigation = "配置 Caddy / Web 服务器对 HTTP 端口全部请求返回 308/301 强制跳转至 HTTPS。"
	} else {
		itemRedirect.Passed, itemRedirect.Details = true, fmt.Sprintf("%d 端口正确重定向至 HTTPS (Location: %s)", httpPort, targetURL)
	}
	var exposed []int
	if !isTransparentProxy {
		var mu sync.Mutex
		var sWg sync.WaitGroup
		for _, port := range []int{7895, 9090, 9099, 2080, 3001, 8092} {
			sWg.Go(func() {
				if isPortOpen(ctx, opts.IP, port, 1200*time.Millisecond) {
					mu.Lock()
					exposed = append(exposed, port)
					mu.Unlock()
				}
			})
		}
		sWg.Wait()
		slices.Sort(exposed)
	}
	itemSensitive := CheckItem{Name: "敏感代理管理端口暴露扫描", Description: "扫描 7895(tproxy), 9090/9099(clash api), 2080(mixed), 3001(sub-store), 8092(serverweb)", MaxScore: 15}
	switch {
	case isTransparentProxy:
		itemSensitive.Passed = true
		itemSensitive.Details = fmt.Sprintf("检测到当前测试客户端处于透明代理/软路由全端口拦截环境中 (金丝雀端口 %d 异常联通)，已自动规避假阳性误报。建议在直连网络中复测。", canaryPort)
	case len(exposed) > 0:
		itemSensitive.Score = min(15, len(exposed)*5)
		itemSensitive.Details = fmt.Sprintf("公网暴露了敏感端口: %v，直接泄露了代理程序运行痕迹！", exposed)
		itemSensitive.Mitigation = "在 Linux 防火墙 (nftables/ufw) 中阻断非信任 IP 对上述管理端口的访问，或仅监听 127.0.0.1。"
	default:
		itemSensitive.Passed, itemSensitive.Details = true, "未在公网探测到常见的代理入站与管理端口暴露。"
	}
	return finishCategory("基础端口与服务画像探测", 15, itemPortSymmetry, itemRedirect, itemSensitive)
}
func isPortOpen(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	conn, err := dialTCPTimed(ctx, ip, port, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
func checkHTTPRedirect(ctx context.Context, ip string, port int, timeout time.Duration) (bool, string, error) {
	client := &http.Client{
		Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s/", net.JoinHostPort(ip, fmt.Sprintf("%d", port))), nil)
	if err != nil {
		return false, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	loc := resp.Header.Get("Location")
	return slices.Contains([]int{301, 302, 307, 308}, resp.StatusCode) && strings.HasPrefix(strings.ToLower(loc), "https://"), loc, nil
}
func newInsecureHTTPClient(serverName string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName},
			DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
		},
	}
}
func probeHTTP(ctx context.Context, opts ProbeOptions) Category {
	timeout, httpPort, httpsPort := cmp.Or(opts.Timeout, 3*time.Second), opts.GetHTTPPort(), opts.GetHTTPSPort()
	itemDirect := CheckItem{Name: "裸 IP 访问与伪装页面真实性", Description: fmt.Sprintf("模拟扫描器直接以 IP 作为 Host 访问 %d/%d 端口", httpsPort, httpPort), MaxScore: 10}
	if directResult, isProxyFeature, err := testDirectIPAccess(ctx, opts.IP, httpPort, httpsPort, timeout); isProxyFeature {
		itemDirect.Score, itemDirect.Details, itemDirect.Mitigation = 10, fmt.Sprintf("直接以 IP 访问触发代理特征: %s", directResult),
			"请确保配置了真实静态博客站点，并保证 Caddyfile 中对直接 IP 访问能正常输出伪装网页，而非代理报错或空白连接。"
	} else if err != nil {
		itemDirect.Score, itemDirect.Details, itemDirect.Mitigation = 5, fmt.Sprintf("直接以 IP 访问连接失败或超时: %v", err),
			"检查 Caddy / Web 服务器是否在监听并正确处理直接 IP 请求。"
	} else {
		itemDirect.Passed, itemDirect.Details = true, fmt.Sprintf("直接以 IP 访问返回合法 Web 站点响应: %s", directResult)
	}
	itemMalformed := CheckItem{Name: "畸形 HTTP 报文容错合规性", Description: "发送非标或超长非法请求头，检验服务端是否返回标准 RFC 400 响应", MaxScore: 5}
	if ok, details := testMalformedHTTPRequest(ctx, opts.IP, httpPort, httpsPort, timeout); !ok {
		itemMalformed.Score, itemMalformed.Details, itemMalformed.Mitigation = 5, details,
			"使用合规的 Web 服务器（如 Caddy/Nginx），确保底层协议栈严格遵循 RFC 7230 错误处理规范。"
	} else {
		itemMalformed.Passed, itemMalformed.Details = true, details
	}
	wsPassed, wsScore, wsDetails, wsMitigation := testWebSocketProbePaths(ctx, opts.IP, httpPort, httpsPort, cmp.Or(opts.Domain, opts.SNI), timeout)
	itemWS := CheckItem{
		Name: "WebSocket / 代理特征路径探测", Description: "针对 /ws, /vless, /ray, /grpc 发送 WebSocket Upgrade 探针，与随机路径对照分析",
		MaxScore: 10, Passed: wsPassed, Score: wsScore, Details: wsDetails, Mitigation: wsMitigation,
	}
	return finishCategory("HTTP 规范与回落伪装测试", 25, itemDirect, itemMalformed, itemWS)
}
func testDirectIPAccess(ctx context.Context, ip string, httpPort, httpsPort int, timeout time.Duration) (string, bool, error) {
	client := newInsecureHTTPClient("", timeout)
	doGet := func(scheme string, port int) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(ip, fmt.Sprintf("%d", port))), nil)
		if err != nil {
			return nil, err
		}
		return client.Do(req)
	}
	resp, err := doGet("https", httpsPort)
	if err != nil {
		var httpErr error
		if resp, httpErr = doGet("http", httpPort); httpErr != nil {
			return "", false, err
		}
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 10240))
	bodyStr := string(bodyBytes)
	lower := strings.ToLower(bodyStr)
	switch {
	case strings.Contains(lower, "sub-store"), strings.Contains(lower, "substore"):
		return "检测到 Sub-Store 面板直接对公网裸露！", true, nil
	case strings.Contains(lower, "sing-box"), strings.Contains(lower, "vless"), strings.Contains(lower, "hysteria"):
		return "页面中直接包含代理软件名称！", true, nil
	case resp.StatusCode == 200 && strings.TrimSpace(bodyStr) == "":
		return "返回 200 OK 但内容完全为空白", true, nil
	}
	return fmt.Sprintf("状态码: %d, Server: %q, Content-Type: %q, 页面大小: %d 字节",
		resp.StatusCode, resp.Header.Get("Server"), resp.Header.Get("Content-Type"), len(bodyBytes)), false, nil
}
func testMalformedHTTPRequest(ctx context.Context, ip string, httpPort, httpsPort int, timeout time.Duration) (bool, string) {
	conn, err := dialTCPTimed(ctx, ip, httpPort, timeout)
	if err != nil {
		if conn, err = dialTCPTimed(ctx, ip, httpsPort, timeout); err != nil {
			return true, "无法连接端口执行畸形测试，跳过"
		}
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + ip + "\r\nInvalidHeaderWithoutColon\r\n\r\n")); err != nil {
		return false, fmt.Sprintf("写入畸形请求失败: %v", err)
	}
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, fmt.Sprintf("未收到任何响应直接断开 (EOF/RST): %v", err)
	}
	statusLine = strings.TrimSpace(statusLine)
	hasCode := func(codes ...string) bool {
		return slices.ContainsFunc(codes, func(c string) bool { return strings.Contains(statusLine, c) })
	}
	if hasCode("400", "405", "501") {
		return true, fmt.Sprintf("服务端底层协议栈符合 RFC 规范，正确响应: %s", statusLine)
	}
	if hasCode("301", "302", "307", "308") {
		return true, fmt.Sprintf("服务端运行规范的 HTTP->HTTPS 重定向网关 (%s)，符合主流 Web 服务器标准", statusLine)
	}
	return false, fmt.Sprintf("服务端对非法请求返回了非标准响应: %s", statusLine)
}
func testWebSocketProbePaths(ctx context.Context, ip string, httpPort, httpsPort int, hostHeader string, timeout time.Duration) (bool, int, string, string) {
	client := newInsecureHTTPClient(hostHeader, timeout)
	sendWS := func(base, path string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, err
		}
		for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="} {
			req.Header.Set(k, v)
		}
		if hostHeader != "" {
			req.Host = hostHeader
		}
		return client.Do(req)
	}
	baseURL := fmt.Sprintf("https://%s", net.JoinHostPort(ip, fmt.Sprintf("%d", httpsPort)))
	controlPath := fmt.Sprintf("/rnd-probe-%x", time.Now().UnixNano()%0xffff)
	controlResp, err := sendWS(baseURL, controlPath)
	if err != nil {
		baseURL = fmt.Sprintf("http://%s", net.JoinHostPort(ip, fmt.Sprintf("%d", httpPort)))
		if controlResp, err = sendWS(baseURL, controlPath); err != nil {
			return true, 0, "Web 端口无法连接，跳过 WebSocket 路径探测", ""
		}
	}
	controlStatus := controlResp.StatusCode
	controlResp.Body.Close()
	for _, path := range []string{"/ws", "/vless", "/ray", "/grpc"} {
		if ctx.Err() != nil {
			return true, 0, "探测超时中断", ""
		}
		resp, err := sendWS(baseURL, path)
		if err != nil {
			continue
		}
		code := resp.StatusCode
		resp.Body.Close()
		if code == 101 {
			return false, 10, fmt.Sprintf("路径 %s 响应了 101 Switching Protocols，直接暴露出活跃的 WebSocket 代理服务端！", path),
				"修改 WebSocket 代理路径为高强度随机路径，或使用 mTLS / 凭证校验保护。"
		}
		if (code == 400 || code == 200) && controlStatus == 404 {
			return false, 8, fmt.Sprintf("特征路径 %s 响应 %d，而随机基准路径响应 404，存在明显的分流与后端代理特征！", path, code),
				"在 Caddy/Web 反向代理配置中统一错误回落处理，避免未认证代理路径与正常 404 页面表现差异过大。"
		}
	}
	return true, 0, fmt.Sprintf("测试特征路径 (/ws, /vless, /ray, /grpc) 表现与随机路径一致 (%d)，未暴露异常分流痕迹。", controlStatus), ""
}
func probeEntropy(ctx context.Context, opts ProbeOptions) Category {
	timeout, httpsPort := cmp.Or(opts.Timeout, 4*time.Second), opts.GetHTTPSPort()
	randPayload := func(n int) []byte {
		p := make([]byte, n)
		_, _ = rand.Read(p)
		if len(p) > 0 && (p[0] == 0x16 || (p[0] >= 0x20 && p[0] <= 0x7e)) {
			p[0] = 0x8f
		}
		return p
	}
	ascii := make([]byte, 64)
	copy(ascii, "PROBETST")
	_, _ = rand.Read(ascii[8:])
	payloads := [][]byte{
		randPayload(13), randPayload(64), {0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc}, ascii}
	type probeResult struct {
		duration time.Duration
		resp     []byte
		err      error
	}
	var res [4]probeResult
	var wg sync.WaitGroup
	for i, p := range payloads {
		wg.Go(func() {
			d, b, e := testCustomPayload(ctx, opts.IP, httpsPort, p, timeout)
			res[i] = probeResult{d, b, e}
		})
	}
	wg.Wait()
	res13B, res64B, resTrunc, resASCII := res[0], res[1], res[2], res[3]
	isTimeout := func(err error) bool { return err != nil && strings.Contains(err.Error(), "i/o timeout") }
	diff := res13B.duration - res64B.duration
	if diff < 0 {
		diff = -diff
	}
	itemVarLen := CheckItem{
		Name: fmt.Sprintf("端口 %d 多阶段变长高熵数据包注入测试", httpsPort), MaxScore: 12,
		Description: "基于 IMC 2020 研究并发注入 13B/64B 变长随机密文，观测绝对挂起时长与长度-断开时延差 (Δt)",
	}
	switch {
	case isTimeout(res64B.err) || isTimeout(res13B.err):
		itemVarLen.Score = 12
		itemVarLen.Details = fmt.Sprintf("服务端在接收变长高熵数据包后处于挂起等待状态 (13B: %v, 64B: %v)！这是私有加密协议等待凑齐认证头部的典型特征！",
			res13B.duration.Round(time.Millisecond), res64B.duration.Round(time.Millisecond))
		itemVarLen.Mitigation = "配置前端网关在收到非 TLS/HTTP 握手数据时立即关闭连接 (ReadTimeout < 1s) 或快速返回错误。"
	case diff > 1200*time.Millisecond && (res13B.duration > 1500*time.Millisecond || res64B.duration > 1500*time.Millisecond):
		itemVarLen.Score = 10
		itemVarLen.Details = fmt.Sprintf("检测到短包 (13B: %v) 与长包 (64B: %v) 断开时延差达 %v，暴露了定长头部缓冲等待侧信道 (IMC 2020 特征)！",
			res13B.duration.Round(time.Millisecond), res64B.duration.Round(time.Millisecond), diff.Round(time.Millisecond))
		itemVarLen.Mitigation = "消除前置代理对特定字节数 (如 16/32B Salt) 的阻塞读取，统一异常流超时时间。"
	case res64B.duration > 2*time.Second || res13B.duration > 2*time.Second:
		itemVarLen.Score = 8
		itemVarLen.Details = fmt.Sprintf("服务端对高熵探针挂起较久后断开 (13B: %v, 64B: %v)，存在可疑等待行为。",
			res13B.duration.Round(time.Millisecond), res64B.duration.Round(time.Millisecond))
		itemVarLen.Mitigation = "缩短网关握手读取超时 (ReadHeaderTimeout)，防止主动探测器对连接存活时长画像。"
	case res64B.err == nil && len(res64B.resp) > 0 && !IsStandardRejectPayload(res64B.resp):
		itemVarLen.Score = 8
		itemVarLen.Details = fmt.Sprintf("服务端对高熵随机包返回了非标准回声数据 (首字节: 0x%02x, 长度: %d 字节)", res64B.resp[0], len(res64B.resp))
		itemVarLen.Mitigation = "检查端口转发逻辑，禁止将未知二进制流直接透传给会产生非标响应的代理后端。"
	default:
		itemVarLen.Passed = true
		itemVarLen.Details = fmt.Sprintf("13B/64B 变长高熵探针均在极短时间内被拒绝 (13B: %v, 64B: %v, Δt: %v)，无定长等待侧信道。",
			res13B.duration.Round(time.Millisecond), res64B.duration.Round(time.Millisecond), diff.Round(time.Millisecond))
	}
	itemBoundary := CheckItem{
		Name: "L4 SNI 预读截断与 ExEntropy 豁免边界探测", MaxScore: 8,
		Description: "发送 9B 截断 TLS ClientHello 与 ASCII 前缀混合流，检测前置 L4 分流器是否存在挂起或脑裂特征",
	}
	switch {
	case isTimeout(resASCII.err) || (resASCII.err == nil && len(resASCII.resp) > 0 && !IsStandardRejectPayload(resASCII.resp)):
		itemBoundary.Score = 8
		itemBoundary.Details = fmt.Sprintf("ExEntropy ASCII 前缀边界探针触发异常挂起或非标响应 (耗时: %v)，协议嗅探器存在分流破绽！", resASCII.duration.Round(time.Millisecond))
		itemBoundary.Mitigation = "避免使用仅靠首字节判断协议的简陋分流器，确保非标准 ASCII 前缀流交由标准 Web 引擎快速返回 400 或 RST。"
	case (isTimeout(resTrunc.err) || resTrunc.duration > 2500*time.Millisecond) && res64B.duration < 600*time.Millisecond && (resTrunc.duration-res64B.duration) > 1800*time.Millisecond:
		itemBoundary.Score = 5
		itemBoundary.Details = fmt.Sprintf("截断 TLS ClientHello (声明 512B 仅发 9B) 导致服务端挂起 %v（普通乱码仅 %v），暴露前置 L4 SNI 预读器等待侧信道。",
			resTrunc.duration.Round(time.Millisecond), res64B.duration.Round(time.Millisecond))
		itemBoundary.Mitigation = "在 Caddy layer4 或 Nginx ssl_preread 中缩短 TLS 握手预读超时时间，防止半截握手包长期占用连接。"
	default:
		itemBoundary.Passed = true
		itemBoundary.Details = fmt.Sprintf("截断 TLS 头 (%v) 与 ASCII 边界探针 (%v) 均得到一致快速处置，未见 L4 嗅探器脑裂。",
			resTrunc.duration.Round(time.Millisecond), resASCII.duration.Round(time.Millisecond))
	}
	return finishCategory("高熵随机垃圾数据探测 (Active Probing)", 20, itemVarLen, itemBoundary)
}
func IsStandardRejectPayload(b []byte) bool {
	if len(b) == 0 || (len(b) >= 2 && b[0] == 0x15) {
		return true
	}
	s := string(b)
	return strings.Contains(s, "400") || strings.Contains(s, "Bad Request") || strings.Contains(s, "HTTP/")
}
func testCustomPayload(ctx context.Context, ip string, port int, payload []byte, timeout time.Duration) (time.Duration, []byte, error) {
	conn, err := dialTCPTimed(ctx, ip, port, timeout)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	start := time.Now()
	if _, err := conn.Write(payload); err != nil {
		return time.Since(start), nil, err
	}
	buf := make([]byte, 1024)
	n, readErr := conn.Read(buf)
	return time.Since(start), buf[:n], readErr
}
