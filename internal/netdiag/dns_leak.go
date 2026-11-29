// 文件职责：定义 DNS 泄漏检测聚合报告模型、主检测流水线 RunDNSLeakTest 及网关 EDNS 解析器画像采样。
package netdiag

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"singctl/internal/config"
	"singctl/internal/gateway"
	"strings"
	"sync"
	"time"
)

const DNSTypeA, DNSTypeTXT, DNSTypeAAAA, DNSTypeHTTPS uint16 = 1, 16, 28, 65

var fakeIPv4Prefix = netip.MustParsePrefix("198.18.0.0/15")

type DNSLeakCheckItem struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Status    string `json:"status"`
	LatencyMs int64  `json:"latencyMs,omitempty"`
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
}
type DNSResolverProfile struct {
	IP             string `json:"ip,omitempty"`
	Country        string `json:"country,omitempty"`
	CountryCode    string `json:"countryCode,omitempty"`
	ISP            string `json:"isp,omitempty"`
	ECS            string `json:"ecs,omitempty"`
	ECSCountryCode string `json:"ecsCountryCode,omitempty"`
}
type EgressEndpoint struct {
	IP          string `json:"ip,omitempty"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	ASN         string `json:"asn,omitempty"`
	LatencyMs   int64  `json:"latencyMs,omitempty"`
	Reachable   bool   `json:"reachable"`
	Error       string `json:"error,omitempty"`
}
type EgressMatrix struct {
	DomesticIPv4 *EgressEndpoint `json:"domesticIpv4,omitempty"`
	DomesticIPv6 *EgressEndpoint `json:"domesticIpv6,omitempty"`
	OverseasIPv4 *EgressEndpoint `json:"overseasIpv4,omitempty"`
	OverseasIPv6 *EgressEndpoint `json:"overseasIpv6,omitempty"`
}
type DNSServerObservation struct {
	IP             string `json:"ip"`
	Country        string `json:"country,omitempty"`
	CountryCode    string `json:"countryCode,omitempty"`
	ISP            string `json:"isp,omitempty"`
	ECS            string `json:"ecs,omitempty"`
	ECSCountryCode string `json:"ecsCountryCode,omitempty"`
	Hits           int    `json:"hits"`
	Source         string `json:"source"`
	Leaked         bool   `json:"leaked"`
	LeakReason     string `json:"leakReason,omitempty"`
}
type EDNSProbeResult struct{ DNSIP, DNSGeo, EDNSIP, EDNSGeo string }
type DNSLeakReport struct {
	Verdict          string                 `json:"verdict"`
	IPv6Mode         string                 `json:"ipv6Mode"`
	CheckedAt        string                 `json:"checkedAt"`
	DurationMs       int64                  `json:"durationMs"`
	HomePublicIP     string                 `json:"homePublicIp,omitempty"`
	HomeISP          string                 `json:"homeIsp,omitempty"`
	OverseasResolver *DNSResolverProfile    `json:"overseasResolver,omitempty"`
	Egress           *EgressMatrix          `json:"egress,omitempty"`
	DNSServers       []DNSServerObservation `json:"dnsServers,omitempty"`
	GatewayRounds    int                    `json:"gatewayRounds"`
	Checks           []DNSLeakCheckItem     `json:"checks"`
}
type DNSLeakTestOptions struct {
	IPv6Mode, GatewayMode          string
	SingBoxRunning, AdGuardHealthy bool
	IPv6Status                     gateway.IPv6StatusInfo
	PrimaryDNS, PlaintextProbeDNS  string
	SkipTCP6Dial                   bool
	GatewayRounds                  int
	SkipMultiProbe                 bool
	MultiProbeFetcher              func(ctx context.Context, round int) (*EDNSProbeResult, error)
	EgressProber                   func(ctx context.Context) *EgressMatrix
	LookupISP                      func(ctx context.Context, ip string) (*ISPInfo, error)
	LookupHomeISP                  func(ctx context.Context) (*ISPInfo, error)
}
type dnsAnswerSet struct {
	As, AAAAs, TXTs []string
	HTTPSCount      int
	RCode           uint8
}

func clampGatewayRounds(n int) int {
	if n <= 0 {
		return 8
	}
	return min(n, 20)
}
func RunDNSLeakTest(ctx context.Context, opts DNSLeakTestOptions) *DNSLeakReport {
	start := time.Now()
	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ipv6Mode, ok := config.NormalizeGatewayIPv6Mode(opts.IPv6Mode)
	if !ok {
		ipv6Mode = config.GatewayIPv6Off
	}
	gwMode := cmp.Or(strings.ToLower(strings.TrimSpace(opts.GatewayMode)), gateway.ModeMain)
	plaintextDNS := cmp.Or(strings.TrimSpace(opts.PlaintextProbeDNS), "114.114.114.114:53")
	lookupBase := opts.LookupISP
	if lookupBase == nil {
		lookupBase = lookupTargetISPWithFallback
	}
	lookupISP := newMemoizedISPLookup(lookupBase)
	lookupHome := opts.LookupHomeISP
	if lookupHome == nil {
		lookupHome = GetPublicISP
	}
	var homeOnce sync.Once
	var homeCached *ISPInfo
	getHome := func() *ISPInfo {
		homeOnce.Do(func() {
			if info, err := lookupHome(testCtx); err == nil && info != nil {
				homeCached = info
			}
		})
		return homeCached
	}
	runMultiProbe := !opts.SkipMultiProbe && !(strings.TrimSpace(opts.PrimaryDNS) != "" && opts.MultiProbeFetcher == nil)
	requestedRounds := 0
	if runMultiProbe {
		requestedRounds = clampGatewayRounds(opts.GatewayRounds)
	}
	var (
		egress                              *EgressMatrix
		txtResIP, txtECSCIDR, txtViaAddr    string
		txtErr                              error
		txtLatencyMs                        int64
		ednsSamples                         []*EDNSProbeResult
		port53Item, overseasResItem, v6Item DNSLeakCheckItem
		wg                                  sync.WaitGroup
	)
	wg.Go(func() {
		switch {
		case opts.EgressProber != nil:
			egress = opts.EgressProber(testCtx)
		case opts.LookupHomeISP != nil || strings.TrimSpace(opts.PrimaryDNS) != "":
			if info := getHome(); info != nil && strings.TrimSpace(info.IP) != "" {
				egress = &EgressMatrix{DomesticIPv4: endpointFromISP(info, 0)}
			}
		default:
			egress = probeEgressMatrix(testCtx, ipv6Mode, lookupISP)
		}
	})
	wg.Go(func() {
		var subWg sync.WaitGroup
		subWg.Go(func() {
			t0 := time.Now()
			txtResIP, txtECSCIDR, txtViaAddr, txtErr = probeDNSEgressResolver(testCtx, opts.PrimaryDNS)
			txtLatencyMs = max(1, time.Since(t0).Milliseconds())
		})
		if runMultiProbe {
			subWg.Go(func() { ednsSamples = probeGatewayEDNSRounds(testCtx, requestedRounds, opts.MultiProbeFetcher) })
		}
		subWg.Wait()
	})
	wg.Go(func() { port53Item = checkPort53Hijack(testCtx, plaintextDNS, lookupISP, getHome) })
	wg.Go(func() { overseasResItem = checkOverseasResolution(testCtx, opts.PrimaryDNS) })
	wg.Go(func() { v6Item = checkIPv6Split(testCtx, ipv6Mode, opts) })
	wg.Wait()
	var homeIPv4, homeISPDesc, homeIPv6 string
	if egress != nil {
		if egress.DomesticIPv4 != nil && egress.DomesticIPv4.Reachable && egress.DomesticIPv4.IP != "" {
			homeIPv4 = egress.DomesticIPv4.IP
			homeISPDesc = strings.TrimSpace(cmp.Or(egress.DomesticIPv4.ISP, egress.DomesticIPv4.ASN, egress.DomesticIPv4.Country))
		}
		if egress.DomesticIPv6 != nil && egress.DomesticIPv6.Reachable && egress.DomesticIPv6.IP != "" {
			homeIPv6 = egress.DomesticIPv6.IP
		}
	}
	if homeIPv4 == "" {
		if info := getHome(); info != nil {
			homeIPv4 = strings.TrimSpace(info.IP)
			homeISPDesc = strings.TrimSpace(cmp.Or(info.ISP, info.ASN, info.Country))
		}
	}
	dnsServers, resolverProfile := aggregateDNSObservations(testCtx, ednsSamples, txtResIP, txtECSCIDR, homeIPv4, homeIPv6, lookupISP)
	results := []DNSLeakCheckItem{buildOverseasDNSEgressCheck(dnsServers, resolverProfile, txtViaAddr, txtErr, txtLatencyMs, len(ednsSamples), requestedRounds), port53Item, overseasResItem, refineIPv6SplitWithEgress(v6Item, ipv6Mode, egress, homeIPv6), checkGatewayBaseline(ipv6Mode, gwMode, opts)}
	verdict := "safe"
	for _, item := range results {
		if item.Status == "fail" {
			verdict = "leaked"
			break
		}
		if item.Status == "warn" {
			verdict = "warning"
		}
	}
	return &DNSLeakReport{Verdict: verdict, IPv6Mode: ipv6Mode, CheckedAt: time.Now().Format(time.RFC3339), DurationMs: max(1, time.Since(start).Milliseconds()), HomePublicIP: homeIPv4, HomeISP: homeISPDesc, OverseasResolver: resolverProfile, Egress: egress, DNSServers: dnsServers, GatewayRounds: requestedRounds, Checks: results}
}
func newMemoizedISPLookup(fn func(context.Context, string) (*ISPInfo, error)) func(context.Context, string) (*ISPInfo, error) {
	var mu sync.Mutex
	cache := make(map[string]*ISPInfo)
	return func(ctx context.Context, ip string) (*ISPInfo, error) {
		key := strings.TrimSpace(ip)
		if key == "" {
			return nil, errors.New("empty ip")
		}
		mu.Lock()
		if cached, ok := cache[key]; ok {
			mu.Unlock()
			if cached == nil {
				return nil, errors.New("cached lookup failure")
			}
			return cached, nil
		}
		mu.Unlock()
		info, err := fn(ctx, key)
		mu.Lock()
		if err == nil && info != nil {
			cache[key] = info
		} else {
			cache[key] = nil
		}
		mu.Unlock()
		return info, err
	}
}
func SameIPv6Prefix48(a, b string) bool {
	addrA, errA := netip.ParseAddr(strings.TrimSpace(a))
	addrB, errB := netip.ParseAddr(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	addrA, addrB = addrA.Unmap(), addrB.Unmap()
	return addrA.Is6() && addrB.Is6() && netip.PrefixFrom(addrA, 48).Masked() == netip.PrefixFrom(addrB, 48).Masked()
}

var countryNameToISO2 = map[string]string{
	"china": "CN", "peoples republic of china": "CN",
	"united states": "US", "united states of america": "US", "usa": "US",
	"japan": "JP", "hong kong": "HK", "taiwan": "TW", "macao": "MO", "macau": "MO",
	"singapore": "SG", "united kingdom": "GB", "great britain": "GB", "germany": "DE",
	"south korea": "KR", "korea": "KR", "republic of korea": "KR",
	"netherlands": "NL", "the netherlands": "NL", "canada": "CA", "australia": "AU",
	"france": "FR", "russia": "RU", "russian federation": "RU", "india": "IN",
	"switzerland": "CH", "sweden": "SE", "finland": "FI", "ireland": "IE",
	"brazil": "BR", "indonesia": "ID", "malaysia": "MY", "thailand": "TH",
	"vietnam": "VN", "philippines": "PH", "turkey": "TR", "türkiye": "TR",
	"united arab emirates": "AE", "italy": "IT", "spain": "ES", "poland": "PL",
	"ukraine": "UA", "norway": "NO", "denmark": "DK", "austria": "AT",
	"belgium": "BE", "new zealand": "NZ", "mexico": "MX", "argentina": "AR",
	"south africa": "ZA", "israel": "IL",
}

func ParseEDNSGeo(geo string) (country, countryCode, isp string) {
	trimmed := strings.TrimSpace(geo)
	if trimmed == "" {
		return "", "", ""
	}
	if left, right, ok := strings.Cut(trimmed, " - "); ok {
		country, isp = strings.TrimSpace(left), strings.TrimSpace(right)
	} else {
		country = trimmed
	}
	if code, ok := countryNameToISO2[strings.ToLower(country)]; ok {
		countryCode = code
	} else if len(country) == 2 {
		countryCode = strings.ToUpper(country)
	} else if country == "中国" {
		countryCode = "CN"
	}
	return country, countryCode, isp
}
func probeGatewayEDNSRounds(ctx context.Context, rounds int, fetcher func(context.Context, int) (*EDNSProbeResult, error)) []*EDNSProbeResult {
	if rounds <= 0 {
		return nil
	}
	if fetcher == nil {
		client := &http.Client{Timeout: 4 * time.Second}
		fetcher = func(reqCtx context.Context, _ int) (*EDNSProbeResult, error) {
			return fetchOneEDNSProbe(reqCtx, client)
		}
	}
	out := make([]*EDNSProbeResult, rounds)
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := range rounds {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if res, err := fetcher(ctx, i); err == nil && res != nil && strings.TrimSpace(res.DNSIP) != "" {
				out[i] = res
			}
		})
	}
	wg.Wait()
	cleaned := make([]*EDNSProbeResult, 0, rounds)
	for _, r := range out {
		if r != nil {
			cleaned = append(cleaned, r)
		}
	}
	return cleaned
}
func fetchOneEDNSProbe(ctx context.Context, client *http.Client) (*EDNSProbeResult, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%x.edns.ip-api.com/json", raw[:]), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("edns probe HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	var payload struct {
		DNS  *struct{ IP, Geo string } `json:"dns"`
		EDNS *struct{ IP, Geo string } `json:"edns"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	if payload.DNS == nil || strings.TrimSpace(payload.DNS.IP) == "" {
		return nil, errors.New("edns probe missing dns.ip")
	}
	res := &EDNSProbeResult{DNSIP: strings.TrimSpace(payload.DNS.IP), DNSGeo: strings.TrimSpace(payload.DNS.Geo)}
	if payload.EDNS != nil {
		res.EDNSIP, res.EDNSGeo = strings.TrimSpace(payload.EDNS.IP), strings.TrimSpace(payload.EDNS.Geo)
	}
	return res, nil
}
func ProbeGatewayEDNSOnce(ctx context.Context) (*DNSResolverProfile, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res, err := fetchOneEDNSProbe(probeCtx, &http.Client{Timeout: 4 * time.Second})
	if err != nil {
		return nil, err
	}
	c, cc, isp := ParseEDNSGeo(res.DNSGeo)
	_, ecsCC, _ := ParseEDNSGeo(res.EDNSGeo)
	return &DNSResolverProfile{IP: res.DNSIP, Country: c, CountryCode: cc, ISP: isp, ECS: res.EDNSIP, ECSCountryCode: ecsCC}, nil
}
