package netdiag

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

type ipAPIResponse struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	RegionName  string `json:"regionName"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	AS          string `json:"as"`
	Query       string `json:"query"`
}
type ipSBResponse struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	ASN         int    `json:"asn"`
	ASNOrg      string `json:"asn_organization"`
}

func (r ipAPIResponse) toISPInfo() *ISPInfo {
	info := &ISPInfo{IP: r.Query, Country: r.Country, CountryCode: r.CountryCode, Region: r.RegionName, City: r.City, ISP: r.ISP, Org: r.Org, ASN: r.AS}
	info.Type = CategorizeISP(info.ISP, info.Org, info.ASN, info.CountryCode)
	return info
}
func (r ipSBResponse) toISPInfo() *ISPInfo {
	asnStr := ""
	if r.ASN > 0 {
		asnStr = fmt.Sprintf("AS%d %s", r.ASN, r.ASNOrg)
	}
	info := &ISPInfo{IP: r.IP, Country: r.Country, CountryCode: r.CountryCode, Region: r.Region, City: r.City, ISP: r.ISP, Org: r.ASNOrg, ASN: asnStr}
	info.Type = CategorizeISP(info.ISP, info.Org, info.ASN, info.CountryCode)
	return info
}

// curlOrHTTPGet 优先通过 curl 探测（免疫应用防火墙拦截），失败后回退原生 Go http.Client。
func curlOrHTTPGet(ctx context.Context, targetURL string, timeoutSec string, httpTimeout time.Duration, ua string) []byte {
	if _, err := exec.LookPath("curl"); err == nil {
		args := []string{"-s", "--max-time", timeoutSec}
		if ua != "" {
			args = append(args, "-H", "User-Agent: "+ua)
		}
		args = append(args, targetURL)
		if out, err := exec.CommandContext(ctx, "curl", args...).Output(); err == nil && len(out) > 0 {
			return out
		}
	}
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil); err == nil {
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		if resp, err := (&http.Client{Timeout: httpTimeout}).Do(req); err == nil {
			defer resp.Body.Close()
			if b, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024)); err == nil {
				return b
			}
		}
	}
	return nil
}
func GetPublicISP(ctx context.Context) (*ISPInfo, error) {
	if ip := fetchDomesticIP(ctx); ip != "" {
		if info, err := GetTargetISP(ctx, ip); err == nil && info.IP != "" {
			return info, nil
		}
	}
	if info, err := fetchFromCipCC(ctx); err == nil && info.IP != "" {
		return info, nil
	}
	client := &http.Client{Timeout: 3 * time.Second}
	if data, err := fetchJSONWithClient[ipAPIResponse](ctx, client, "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,query", "", "", 16*1024); err == nil && data.Status == "success" {
		if info := data.toISPInfo(); info.IP != "" {
			return info, nil
		}
	}
	if info, err := fetchIPSBWithClient(ctx, client, ""); err == nil && info.IP != "" {
		return info, nil
	}
	return nil, fmt.Errorf("failed to fetch public ISP info from all sources")
}
func fetchIPSBWithClient(ctx context.Context, client *http.Client, ip string) (*ISPInfo, error) {
	ep := "https://api.ip.sb/geoip"
	if ip != "" {
		ep += "/" + ip
	}
	data, err := fetchJSONWithClient[ipSBResponse](ctx, client, ep, "Mozilla/5.0 (singctl netdiag)", "", 16*1024)
	if err != nil || data.IP == "" {
		return nil, fmt.Errorf("ip.sb lookup failed")
	}
	return data.toISPInfo(), nil
}
func fetchDomesticIP(ctx context.Context) string {
	for _, ep := range []string{"http://members.3322.org/dyndns/getip", "http://ip.3322.net"} {
		if body := curlOrHTTPGet(ctx, ep, "2", 1500*time.Millisecond, ""); len(body) > 0 {
			if ip := strings.TrimSpace(string(body)); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	return ""
}
func fetchFromCipCC(ctx context.Context) (*ISPInfo, error) {
	body := curlOrHTTPGet(ctx, "http://cip.cc", "3", 2*time.Second, "curl/7.68.0")
	if len(body) == 0 {
		return nil, fmt.Errorf("cip.cc failed")
	}
	return ParseCipCCOutput(string(body))
}
func ParseCipCCOutput(output string) (*ISPInfo, error) {
	info := &ISPInfo{Country: "中国", CountryCode: "CN"}
	for line := range strings.SplitSeq(output, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "IP":
			info.IP = val
		case "地址":
			if f := strings.Fields(val); len(f) >= 1 {
				info.Country = f[0]
				if len(f) >= 2 {
					info.Region = f[1]
				}
				if len(f) >= 3 {
					info.City = f[2]
				}
			}
		case "运营商":
			info.ISP, info.Org = val, val
		case "数据二", "数据三":
			if info.ISP == "" {
				if _, right, ok := strings.Cut(val, "|"); ok {
					info.ISP = strings.TrimSpace(right)
					info.Org = info.ISP
				}
			}
		}
	}
	if info.IP == "" {
		return nil, fmt.Errorf("invalid cip.cc response")
	}
	info.Type = CategorizeISP(info.ISP, info.Org, "", info.CountryCode)
	return info, nil
}
func GetTargetISP(ctx context.Context, ip string) (*ISPInfo, error) {
	body := curlOrHTTPGet(ctx, fmt.Sprintf("http://ip-api.com/json/%s?fields=status,message,country,countryCode,regionName,city,isp,org,as,query", ip), "3", 3*time.Second, "")
	var data ipAPIResponse
	if len(body) == 0 || json.Unmarshal(body, &data) != nil || data.Status != "success" {
		return nil, fmt.Errorf("lookup failed for %s", ip)
	}
	return data.toISPInfo(), nil
}

var ispKeywords = []struct {
	ispType ISPType
	tokens  []string
}{
	{ISPTelecom, []string{"电信", "telecom", "chinanet", "as4134", "as4809", "ct-"}},
	{ISPUnicom, []string{"联通", "unicom", "cncgroup", "as4837", "as9929", "as10099", "cu-"}},
	{ISPMobile, []string{"移动", "铁通", "mobile", "cmcc", "as9808", "as58807", "tiexintong"}},
	{ISPBroadnet, []string{"广电", "教育网", "cernet", "education", "broadnet", "as4538", "gwbn"}},
}

func CategorizeISP(isp, org, asn, countryCode string) ISPType {
	combined := strings.ToLower(fmt.Sprintf("%s %s %s", isp, org, asn))
	for _, rule := range ispKeywords {
		for _, tok := range rule.tokens {
			if strings.Contains(combined, tok) {
				return rule.ispType
			}
		}
	}
	return ISPOverseas
}
