// 文件职责：提供可注入 HTTP 客户端与端点的公网 IP 回显探测、GeoIP 地区简写映射及测试桩辅助。
package netx

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var defaultPublicIPEndpoints = []string{"https://api.ipify.org", "https://ip.sb", "https://icanhazip.com", "https://ifconfig.me/ip"}

type Prober struct {
	HTTPClient                   *http.Client
	PublicIPEndpoints            []string
	IPAPIBaseURL, IPWhoisBaseURL string
}

func (p *Prober) doGet(ctx context.Context, url string, limit int64, ua string) ([]byte, bool) {
	hc := &http.Client{Timeout: 2 * time.Second}
	if p != nil && p.HTTPClient != nil {
		hc = p.HTTPClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, limit))
	return body, rErr == nil && resp.StatusCode == http.StatusOK
}

func (p *Prober) DiscoverPublicIP(ctx context.Context) string {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoints := defaultPublicIPEndpoints
	if p != nil && len(p.PublicIPEndpoints) > 0 {
		endpoints = p.PublicIPEndpoints
	}
	for _, ep := range endpoints {
		if body, ok := p.doGet(ctx, ep, 256, ""); ok {
			if ip := strings.TrimSpace(string(body)); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	return ""
}

func (p *Prober) DiscoverLocationTag(ctx context.Context, ip string) string {
	if ctx == nil {
		ctx = context.Background()
	}
	if ip = strings.TrimSpace(ip); ip == "" {
		ip = p.DiscoverPublicIP(ctx)
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() {
		return ""
	}
	apiBase, whoisBase := "http://ip-api.com/json/", "https://ipwho.is/"
	if p != nil {
		apiBase, whoisBase = cmp.Or(p.IPAPIBaseURL, apiBase), cmp.Or(p.IPWhoisBaseURL, whoisBase)
	}
	if body, ok := p.doGet(ctx, apiBase+ip+"?fields=status,country,countryCode,city", 4096, "curl/7.88.1"); ok {
		var r struct{ Status, CountryCode, City string }
		if json.Unmarshal(body, &r) == nil && strings.EqualFold(r.Status, "success") {
			if tag := CityCountryToTag(r.City, r.CountryCode); tag != "" {
				return tag
			}
		}
	}
	if body, ok := p.doGet(ctx, whoisBase+ip, 4096, "curl/7.88.1"); ok {
		var r struct {
			Success     bool
			CountryCode string `json:"country_code"`
			City        string
		}
		if json.Unmarshal(body, &r) == nil && r.Success {
			return CityCountryToTag(r.City, r.CountryCode)
		}
	}
	return ""
}

var (
	probeCacheMu                              sync.Mutex
	discoveredPublicIP, discoveredLocationTag string
	publicIPProbed, locationProbed            bool
)

func DiscoverPublicIP() string {
	probeCacheMu.Lock()
	defer probeCacheMu.Unlock()
	if !publicIPProbed {
		discoveredPublicIP, publicIPProbed = (&Prober{}).DiscoverPublicIP(context.Background()), true
	}
	return discoveredPublicIP
}

func SetDiscoveredPublicIPForTest(ip string) {
	probeCacheMu.Lock()
	discoveredPublicIP, publicIPProbed = ip, true
	probeCacheMu.Unlock()
}
func ResetDiscoveredPublicIPForTest() {
	probeCacheMu.Lock()
	discoveredPublicIP, publicIPProbed = "", false
	probeCacheMu.Unlock()
}
func CachedLocationTag() string {
	probeCacheMu.Lock()
	defer probeCacheMu.Unlock()
	return discoveredLocationTag
}
func SetDiscoveredLocationTagForTest(t string) {
	probeCacheMu.Lock()
	discoveredLocationTag, locationProbed = t, true
	probeCacheMu.Unlock()
}
func ResetDiscoveredLocationTagForTest() {
	probeCacheMu.Lock()
	discoveredLocationTag, locationProbed = "", false
	probeCacheMu.Unlock()
}

func DiscoverLocationTag(ip string) string {
	probeCacheMu.Lock()
	if discoveredLocationTag != "" {
		tag := discoveredLocationTag
		probeCacheMu.Unlock()
		return tag
	}
	probeCacheMu.Unlock()
	if ip = strings.TrimSpace(ip); ip == "" {
		ip = DiscoverPublicIP()
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() {
		return ""
	}
	probeCacheMu.Lock()
	defer probeCacheMu.Unlock()
	if !locationProbed {
		discoveredLocationTag, locationProbed = (&Prober{}).DiscoverLocationTag(context.Background(), ip), true
	}
	return discoveredLocationTag
}

const packedCityTags = "los=los angeles|sj=san jose,santa clara,fremont,sunnyvale,san francisco|sea=seattle|" +
	"ny=new york,brooklyn,manhattan,queens,newark|chi=chicago|dal=dallas,fort worth|atl=atlanta|mia=miami|phx=phoenix|" +
	"ash=ashburn,reston,herndon|jp=tokyo|osaka=osaka|sg=singapore|hk=hong kong|tw=taipei|kr=seoul|" +
	"lon=london|fra=frankfurt|par=paris|ams=amsterdam|syd=sydney"

func CityCountryToTag(city, countryCode string) string {
	c, cc := strings.ToLower(strings.TrimSpace(city)), strings.ToLower(strings.TrimSpace(countryCode))
	for row := range strings.SplitSeq(packedCityTags, "|") {
		tag, names, _ := strings.Cut(row, "=")
		for n := range strings.SplitSeq(names, ",") {
			if strings.Contains(c, n) {
				return tag
			}
		}
	}
	if cc != "" && cc != "us" {
		return cc
	}
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, c)
	if len(clean) >= 3 {
		return clean[:3]
	}
	return cc
}

func SanitizeTag(tag string) string {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return -1
	}, strings.ToLower(strings.TrimSpace(tag)))
	return strings.Trim(clean, "_-")
}
