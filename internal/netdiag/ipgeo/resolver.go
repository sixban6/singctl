// 文件职责：提供实例级 IP 地理信息双通道批量解析（ip-api / geojs）、/24 网段归属共享与 0600 异步防阻塞持久化缓存。
package ipgeo

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/fsx"
)

const (
	maxGeoCacheEntries   = 5000
	geoCacheTTL          = 7 * 24 * time.Hour
	geoSaveMinDT         = 60 * time.Second
	defaultIPAPIBatchURL = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,isp"
	defaultGeoJSBatchURL = "https://get.geojs.io/v1/ip/geo.json"
)

type Info struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Flag        string `json:"flag,omitempty"`
	Geo         string `json:"geo,omitempty"`
}

type CacheEntry struct {
	Info      Info      `json:"info"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Resolver struct {
	mu                           sync.RWMutex
	Cache                        map[string]CacheEntry
	subnetCache                  map[string]Info
	inFlight                     map[string]bool
	pendingQueue                 []string
	filePath                     string
	dirty                        bool
	lastSaveAt                   time.Time
	HTTPClient                   *http.Client
	IPAPIBatchURL, GeoJSBatchURL string
	batchRunning                 atomic.Bool
	rev                          atomic.Uint64
	writeSeq                     uint64
	writer                       *fsx.AsyncSnapshotWriter
}

func NewResolver(filePath ...string) *Resolver {
	fp := ""
	if len(filePath) > 0 {
		fp = strings.TrimSpace(filePath[0])
	}
	r := &Resolver{
		Cache: make(map[string]CacheEntry), subnetCache: make(map[string]Info), inFlight: make(map[string]bool),
		filePath: fp, HTTPClient: &http.Client{Timeout: 2500 * time.Millisecond},
		writer: fsx.NewAsyncSnapshotWriter(fp, fsx.WriteAtomic0600),
	}
	r.loadLocked()
	return r
}

func (r *Resolver) Revision() uint64 {
	if r == nil {
		return 0
	}
	return r.rev.Load()
}

func localGeoInfo(ipStr string) Info {
	return Info{IP: ipStr, Country: "本地", City: "内网/回环", ISP: "本机直连", Geo: "本地网络"}
}

func makeGeoInfo(ip, cc, rawCountry, city, isp string) Info {
	ccUpper := strings.ToUpper(strings.TrimSpace(cc))
	cn := ResolveCountryDisplayName(ccUpper, rawCountry)
	return Info{IP: ip, Country: cn, CountryCode: ccUpper, City: city, ISP: isp, Flag: CountryCodeToFlag(ccUpper), Geo: FormatGeoLabel(ccUpper, cn, city)}
}

func (r *Resolver) setSubnetCacheLocked(ip string, info Info) {
	if cidr := ComputeSubnetCIDR(ip); info.CountryCode != "" && cidr != "" {
		r.subnetCache[cidr] = Info{Country: info.Country, CountryCode: info.CountryCode, Flag: info.Flag, ISP: info.ISP, Geo: info.Country}
	}
}

func (r *Resolver) storeResolvedLocked(ipStr string, info Info, ttl time.Duration) {
	info.IP, info.CountryCode = ipStr, strings.ToUpper(strings.TrimSpace(info.CountryCode))
	info.Country = ResolveCountryDisplayName(info.CountryCode, info.Country)
	if info.Flag == "" && info.CountryCode != "" {
		info.Flag = CountryCodeToFlag(info.CountryCode)
	}
	info.Geo = cmp.Or(info.Geo, FormatGeoLabel(info.CountryCode, info.Country, info.City))
	if len(r.Cache) >= maxGeoCacheEntries {
		now := time.Now()
		for k, v := range r.Cache {
			if now.After(v.ExpiresAt) {
				delete(r.Cache, k)
			}
		}
		for k := range r.Cache {
			if len(r.Cache) <= maxGeoCacheEntries-500 {
				break
			}
			delete(r.Cache, k)
		}
	}
	r.Cache[ipStr] = CacheEntry{Info: info, ExpiresAt: time.Now().Add(ttl)}
	r.setSubnetCacheLocked(ipStr, info)
	r.dirty = true
	r.rev.Add(1)
}

func (r *Resolver) SeedCountry(ipStr, countryCode string) {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if r == nil || cc == "" || IsPrivateOrLoopbackIP(ipStr) {
		return
	}
	isFresh := func() bool {
		ent, ok := r.Cache[ipStr]
		return ok && ent.Info.CountryCode != "" && time.Until(ent.ExpiresAt) > 30*time.Minute
	}
	r.mu.RLock()
	ok := isFresh()
	r.mu.RUnlock()
	if ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !isFresh() {
		cn := ResolveCountryDisplayName(cc, cc)
		r.storeResolvedLocked(ipStr, Info{IP: ipStr, Country: cn, CountryCode: cc, Flag: CountryCodeToFlag(cc), Geo: cn}, 6*time.Hour)
	}
}

func (r *Resolver) lookupFallbackLocked(ip string) Info {
	if ent, ok := r.Cache[ip]; ok && ent.Info.CountryCode != "" {
		return ent.Info
	}
	if cidr := ComputeSubnetCIDR(ip); cidr != "" {
		if sub, ok := r.subnetCache[cidr]; ok && sub.CountryCode != "" {
			sub.IP = ip
			return sub
		}
	}
	return Info{IP: ip}
}

func (r *Resolver) Resolve(ipStr string) Info {
	if IsPrivateOrLoopbackIP(ipStr) {
		return localGeoInfo(ipStr)
	}
	if r == nil {
		return Info{IP: ipStr}
	}
	now := time.Now()
	r.mu.RLock()
	ent, found := r.Cache[ipStr]
	fresh := found && now.Before(ent.ExpiresAt) && ent.Info.CountryCode != ""
	var fb Info
	if !fresh {
		fb = r.lookupFallbackLocked(ipStr)
	}
	r.mu.RUnlock()
	if fresh {
		return ent.Info
	}
	if !IsRFC5737DocumentationIP(ipStr) {
		r.enqueueForBatch(ipStr)
	}
	return fb
}

func (r *Resolver) scanCacheLocked(ips []string, populateStale bool) (map[string]Info, []string) {
	out, now, seen := make(map[string]Info, len(ips)), time.Now(), make(map[string]struct{})
	var missing []string
	for _, ip := range ips {
		if IsPrivateOrLoopbackIP(ip) {
			out[ip] = localGeoInfo(ip)
			continue
		}
		ent, ok := r.Cache[ip]
		fresh := ok && now.Before(ent.ExpiresAt) && ent.Info.CountryCode != ""
		if fresh {
			out[ip] = ent.Info
			continue
		}
		if populateStale {
			out[ip] = r.lookupFallbackLocked(ip)
		}
		if !IsRFC5737DocumentationIP(ip) {
			if _, dup := seen[ip]; !dup {
				seen[ip] = struct{}{}
				missing = append(missing, ip)
			}
		}
	}
	return out, missing
}

func (r *Resolver) ResolveCachedOrEnqueue(ips []string) map[string]Info {
	if len(ips) == 0 || r == nil {
		return make(map[string]Info)
	}
	r.mu.RLock()
	out, missing := r.scanCacheLocked(ips, true)
	r.mu.RUnlock()
	for _, ip := range missing {
		r.enqueueForBatch(ip)
	}
	return out
}

func (r *Resolver) ResolveBatch(ctx context.Context, ips []string) map[string]Info {
	if len(ips) == 0 || r == nil {
		return make(map[string]Info)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.RLock()
	out, missing := r.scanCacheLocked(ips, false)
	r.mu.RUnlock()
	if len(missing) > 0 {
		const batchSize = 100
		syncLimit := min(len(missing), 3*batchSize)
		var wg sync.WaitGroup
		for start := 0; start < syncLimit; start += batchSize {
			chunk := missing[start:min(start+batchSize, syncLimit)]
			wg.Go(func() {
				bCtx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
				defer cancel()
				r.fetchBatchSync(bCtx, chunk)
			})
		}
		wg.Wait()
		for _, ip := range missing[syncLimit:] {
			r.enqueueForBatch(ip)
		}
	}
	r.mu.RLock()
	for _, ip := range ips {
		if _, done := out[ip]; !done {
			out[ip] = r.lookupFallbackLocked(ip)
		}
	}
	r.mu.RUnlock()
	r.scheduleAsyncSaveIfNeeded()
	return out
}

func (r *Resolver) enqueueForBatch(ipStr string) {
	r.mu.Lock()
	if r.inFlight[ipStr] {
		r.mu.Unlock()
		return
	}
	r.inFlight[ipStr] = true
	r.pendingQueue = append(r.pendingQueue, ipStr)
	r.mu.Unlock()
	if r.batchRunning.CompareAndSwap(false, true) {
		go r.drainBatchLoop()
	}
}

func (r *Resolver) drainBatchLoop() {
	defer r.batchRunning.Store(false)
	time.Sleep(80 * time.Millisecond)
	for {
		r.mu.Lock()
		if len(r.pendingQueue) == 0 {
			r.mu.Unlock()
			r.scheduleAsyncSaveIfNeeded()
			return
		}
		take := min(len(r.pendingQueue), 100)
		chunk := append([]string(nil), r.pendingQueue[:take]...)
		r.pendingQueue = r.pendingQueue[take:]
		r.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		r.fetchBatchSync(ctx, chunk)
		cancel()
		r.mu.Lock()
		for _, ip := range chunk {
			delete(r.inFlight, ip)
		}
		r.mu.Unlock()
	}
}

func (r *Resolver) fetchBatchSync(ctx context.Context, chunk []string) {
	if len(chunk) == 0 {
		return
	}
	resolved := r.queryIPAPIBatch(ctx, chunk)
	var unresolved []string
	for _, ip := range chunk {
		if _, ok := resolved[ip]; !ok {
			unresolved = append(unresolved, ip)
		}
	}
	if len(unresolved) > 0 {
		for k, v := range r.queryGeoJSBatch(ctx, unresolved) {
			resolved[k] = v
		}
	}
	if len(resolved) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for ip, info := range resolved {
		r.storeResolvedLocked(ip, info, geoCacheTTL)
	}
}

func (r *Resolver) doJSONRequest(ctx context.Context, method, url string, body []byte, target any) bool {
	hc := r.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 2500 * time.Millisecond}
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, url, nil)
	}
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "singctl-ipgeo/1.0")
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(target) == nil
}

func (r *Resolver) queryIPAPIBatch(ctx context.Context, ips []string) map[string]Info {
	out := make(map[string]Info, len(ips))
	bodyBytes, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	var items []struct{ Status, Query, Country, CountryCode, City, ISP string }
	if r.doJSONRequest(ctx, http.MethodPost, cmp.Or(strings.TrimSpace(r.IPAPIBatchURL), defaultIPAPIBatchURL), bodyBytes, &items) {
		for _, it := range items {
			if it.Status == "success" && it.Query != "" && it.CountryCode != "" {
				out[it.Query] = makeGeoInfo(it.Query, it.CountryCode, it.Country, it.City, it.ISP)
			}
		}
	}
	return out
}

func (r *Resolver) queryGeoJSBatch(ctx context.Context, ips []string) map[string]Info {
	out, baseURL, sep := make(map[string]Info, len(ips)), cmp.Or(strings.TrimSpace(r.GeoJSBatchURL), defaultGeoJSBatchURL), "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	for start := 0; start < len(ips); start += 50 {
		var items []struct {
			IP, Country, City string
			CountryCode       string `json:"country_code"`
			OrgName           string `json:"organization_name"`
		}
		if r.doJSONRequest(ctx, http.MethodGet, baseURL+sep+"ip="+strings.Join(ips[start:min(start+50, len(ips))], ","), nil, &items) {
			for _, it := range items {
				if it.IP != "" && it.CountryCode != "" && it.CountryCode != "nil" {
					out[it.IP] = makeGeoInfo(it.IP, it.CountryCode, it.Country, it.City, it.OrgName)
				}
			}
		}
	}
	return out
}

func (r *Resolver) loadLocked() {
	if r.filePath == "" {
		return
	}
	raw, err := os.ReadFile(r.filePath)
	if err != nil {
		return
	}
	var entries map[string]CacheEntry
	if json.Unmarshal(raw, &entries) != nil {
		return
	}
	now := time.Now()
	for ip, ent := range entries {
		if now.After(ent.ExpiresAt) || ent.Info.CountryCode == "" {
			continue
		}
		ent.Info.Country = ResolveCountryDisplayName(ent.Info.CountryCode, ent.Info.Country)
		ent.Info.Geo = FormatGeoLabel(ent.Info.CountryCode, ent.Info.Country, ent.Info.City)
		r.Cache[ip] = ent
		r.setSubnetCacheLocked(ip, ent.Info)
	}
	if len(r.Cache) > 0 {
		r.rev.Add(1)
	}
}

func (r *Resolver) persistBytes(force bool, wait time.Duration) {
	if r == nil || r.filePath == "" || r.writer == nil {
		return
	}
	r.mu.Lock()
	var raw []byte
	var seq uint64
	if r.dirty && (force || r.lastSaveAt.IsZero() || time.Since(r.lastSaveAt) >= geoSaveMinDT) {
		r.lastSaveAt, r.dirty = time.Now(), false
		if b, err := json.Marshal(r.Cache); err == nil {
			r.writeSeq++
			raw, seq = b, r.writeSeq
		}
	}
	r.mu.Unlock()
	if len(raw) > 0 {
		r.writer.Submit(raw, seq, wait)
	}
}

func (r *Resolver) scheduleAsyncSaveIfNeeded() { r.persistBytes(false, 0) }
func (r *Resolver) Flush() {
	r.persistBytes(true, 25*time.Millisecond)
	if r != nil && r.writer != nil {
		r.writer.Flush(500 * time.Millisecond)
	}
}
