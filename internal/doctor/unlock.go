//go:build !lite

// 文件职责：提供流媒体与 AI 服务（OpenAI/Netflix/YouTube/Disney+/Google）双出口（原生直连与 WARP）解锁探测。
package doctor

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type ServiceUnlockStatus struct {
	Status  string `json:"status"`
	Region  string `json:"region,omitempty"`
	Details string `json:"details,omitempty"`
}
type ExitProfile struct {
	Name        string              `json:"name"`
	Available   bool                `json:"available"`
	ExitIP      string              `json:"exitIP"`
	ExitLoc     string              `json:"exitLoc"`
	OpenAI      ServiceUnlockStatus `json:"openai"`
	Netflix     ServiceUnlockStatus `json:"netflix"`
	YouTube     ServiceUnlockStatus `json:"youtube"`
	Disney      ServiceUnlockStatus `json:"disney"`
	Google      ServiceUnlockStatus `json:"google"`
	ErrorReason string              `json:"errorReason,omitempty"`
}
type MediaUnlockReport struct {
	Direct   ExitProfile `json:"direct"`
	WARP     ExitProfile `json:"warp"`
	TestedAt string      `json:"testedAt"`
}

func CheckMediaUnlock() *MediaUnlockReport {
	report := &MediaUnlockReport{Direct: ExitProfile{Name: "VPS 原生直连出口 (Direct)"}, WARP: ExitProfile{Name: "WARP 本地分流出口 (127.0.0.1:40000)"}, TestedAt: time.Now().Format("2006-01-02 15:04:05")}
	var wg sync.WaitGroup
	wg.Go(func() {
		report.Direct = RunExitDiagnostics("VPS 原生直连出口 (Direct)", newUnlockHTTPClient("", 4*time.Second), false)
	})
	wg.Go(func() {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:40000", 500*time.Millisecond)
		if err != nil {
			report.WARP.ErrorReason = "WARP 服务未运行或 40000 端口未就绪"
			return
		}
		_ = conn.Close()
		socksURL, err := url.Parse("socks5://127.0.0.1:40000")
		if err != nil {
			report.WARP.ErrorReason = err.Error()
			return
		}
		_ = socksURL
		report.WARP = RunExitDiagnostics("WARP 本地分流出口 (127.0.0.1:40000)", newUnlockHTTPClient("socks5://127.0.0.1:40000", 4*time.Second), true)
	})
	wg.Wait()
	return report
}
func newUnlockHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}, DialContext: (&net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}).DialContext, ResponseHeaderTimeout: timeout}
	if proxyAddr != "" {
		if u, err := url.Parse(proxyAddr); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}
func doUnlockGET(client *http.Client, targetURL, ua string, timeout time.Duration, readBody bool) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if !readBody {
		return resp.StatusCode, "", nil
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}
func RunExitDiagnostics(name string, client *http.Client, isWarp bool) ExitProfile {
	profile := ExitProfile{Name: name, Available: true}
	profile.ExitIP, profile.ExitLoc = probeExitIPAndLoc(client, isWarp)
	var wg sync.WaitGroup
	wg.Go(func() { profile.OpenAI = checkOpenAI(client) })
	wg.Go(func() { profile.Netflix = checkNetflix(client) })
	wg.Go(func() { profile.YouTube = checkYouTube(client) })
	wg.Go(func() { profile.Disney = checkDisney(client) })
	wg.Go(func() { profile.Google = checkGoogle(client) })
	wg.Wait()
	return profile
}
func parseTraceKV(body string) (ip, loc string) {
	for line := range strings.SplitSeq(body, "\n") {
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			ip = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "loc="); ok {
			loc = strings.TrimSpace(v)
		}
	}
	return ip, loc
}
func probeExitIPAndLoc(client *http.Client, isWarp bool) (string, string) {
	traceURLs := []string{"https://1.1.1.1/cdn-cgi/trace"}
	if isWarp {
		traceURLs = []string{"https://cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"}
	}
	for _, traceURL := range traceURLs {
		if _, body, err := doUnlockGET(client, traceURL, "", 3*time.Second, true); err == nil {
			if ip, loc := parseTraceKV(body); ip != "" {
				return ip, loc
			}
		}
	}
	return "", ""
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

func checkOpenAI(client *http.Client) ServiceUnlockStatus {
	code, content, err := doUnlockGET(client, "https://chatgpt.com/cdn-cgi/trace", chromeUA, 4*time.Second, true)
	if err != nil {
		return ServiceUnlockStatus{Status: "locked", Details: "无法连接 OpenAI 认证节点"}
	}
	if code == 403 || strings.Contains(content, "1020") || (strings.Contains(content, "cloudflare") && strings.Contains(content, "challenge")) {
		return ServiceUnlockStatus{Status: "locked", Details: "受到 Cloudflare 阻断 (403)"}
	}
	_, region := parseTraceKV(content)
	if region != "" && region != "CN" && region != "HK" && region != "RU" && region != "IR" {
		return ServiceUnlockStatus{Status: "unlocked", Region: region, Details: "支持完整访问与原生交互"}
	}
	return ServiceUnlockStatus{Status: "locked", Region: region, Details: "当前出口地区受限"}
}
func checkNetflix(client *http.Client) ServiceUnlockStatus {
	code, _, err := doUnlockGET(client, "https://www.netflix.com/title/81280792", chromeUA, 4*time.Second, false)
	if err != nil {
		return ServiceUnlockStatus{Status: "error", Details: "探测超时或网络错误"}
	}
	if code == http.StatusOK {
		return ServiceUnlockStatus{Status: "unlocked", Details: "完整解锁 (支持非自制剧播放)"}
	}
	if code2, _, err2 := doUnlockGET(client, "https://www.netflix.com/title/80018499", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 4*time.Second, false); err2 == nil && code2 == http.StatusOK {
		return ServiceUnlockStatus{Status: "partially_unlocked", Details: "仅解锁自制剧 (Originals Only)"}
	}
	return ServiceUnlockStatus{Status: "locked", Details: "未解锁或 IP 遭流媒体风控"}
}
func checkYouTube(client *http.Client) ServiceUnlockStatus {
	_, str, err := doUnlockGET(client, "https://www.youtube.com/premium", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", 4*time.Second, true)
	if err != nil {
		return ServiceUnlockStatus{Status: "error", Details: "无法连接 YouTube"}
	}
	if strings.Contains(str, "Premium is not available in your country") {
		return ServiceUnlockStatus{Status: "locked", Details: "所在地区不支持 Premium"}
	}
	return ServiceUnlockStatus{Status: "unlocked", Details: "原生支持 (无地区限制)"}
}
func checkDisney(client *http.Client) ServiceUnlockStatus {
	code, _, err := doUnlockGET(client, "https://www.disneyplus.com", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 4*time.Second, false)
	if err != nil {
		return ServiceUnlockStatus{Status: "error", Details: "无法连接 Disney+"}
	}
	if code == 403 {
		return ServiceUnlockStatus{Status: "locked", Details: "受到地区风控或拦截 (403)"}
	}
	return ServiceUnlockStatus{Status: "unlocked", Details: "支持正常访问"}
}
func checkGoogle(client *http.Client) ServiceUnlockStatus {
	code, content, err := doUnlockGET(client, "https://www.google.com/search?q=singctl", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 4*time.Second, true)
	if err != nil {
		return ServiceUnlockStatus{Status: "error", Details: "无法连接 Google"}
	}
	if strings.Contains(content, "detected unusual traffic") || strings.Contains(content, "recaptcha") || code == 429 {
		return ServiceUnlockStatus{Status: "warn", Details: "触发人机验证 (可能存在滥用记录)"}
	}
	return ServiceUnlockStatus{Status: "unlocked", Details: "正常 (无验证码)"}
}
