// 文件职责：基于本地 sing-box 规则集 (.srs) 反编译缓存与内置特征识别目标流所属应用/厂商。
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/constant"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ruleSetAppDisplayNames = map[string]string{
	"block-builtin-pcdn": "内置防 PCDN 规则集", "geosite-telegram": "Telegram", "geoip-telegram": "Telegram",
	"geosite-baidu": "百度 Baidu", "geosite-ali": "阿里 Alibaba", "geosite-tencent": "腾讯 Tencent",
	"geosite-bytedance": "字节跳动 ByteDance", "geosite-tiktok": "TikTok", "geosite-bili": "哔哩哔哩 Bilibili",
	"geosite-jd": "京东 JD", "geosite-pdd": "拼多多 PDD", "geosite-meituan": "美团 Meituan",
	"geosite-ctrip": "携程 Ctrip", "geosite-bank-cn": "中国银行机构", "geosite-apple": "Apple",
	"geoip-apple": "Apple", "geosite-icloud": "iCloud", "geosite-google": "Google", "geoip-google": "Google",
	"geosite-youtube": "YouTube", "geosite-github": "GitHub", "geosite-microsoft": "Microsoft",
	"geosite-onedrive": "OneDrive", "geosite-chat": "AI / ChatGPT", "geosite-openai": "OpenAI",
	"geosite-anthropic": "Claude / Anthropic", "geosite-netflix": "Netflix", "geoip-netflix": "Netflix",
	"geosite-disney": "Disney+", "geosite-hbo": "HBO", "geosite-primevideo": "Prime Video",
	"geosite-spotify": "Spotify", "geosite-x": "X (Twitter)", "geosite-twitter": "X (Twitter)",
	"geosite-paypal": "PayPal", "geosite-cryptocurrency": "加密货币 Crypto",
	"geosite-sourcehut": "SourceHut", "geosite-hok": "王者荣耀国际服", "geosite-ctm_cn": "自定义直连",
}
var orderedAppRuleSetTags = []string{
	"geosite-telegram", "geoip-telegram", "geosite-youtube", "geosite-onedrive", "geosite-github",
	"geosite-chat", "geosite-tiktok", "geosite-hok", "geosite-bili", "geosite-netflix", "geoip-netflix",
	"geosite-disney", "geosite-hbo", "geosite-primevideo", "geosite-spotify", "geosite-x", "geosite-paypal",
	"geosite-cryptocurrency", "geosite-sourcehut", "geosite-jd", "geosite-pdd", "geosite-meituan",
	"geosite-ctrip", "geosite-bank-cn", "geosite-baidu", "geosite-bytedance", "geosite-tencent",
	"geosite-ali", "geosite-apple", "geoip-apple", "geosite-microsoft", "geosite-google", "geoip-google",
	"geosite-ctm_cn",
}

type persistedAppIndex struct {
	Fingerprint   string            `json:"fingerprint"`
	ExactDomains  map[string]string `json:"exactDomains"`
	SuffixDomains map[string]string `json:"suffixDomains"`
	Keywords      []keywordAppEntry `json:"keywords"`
	CIDRs         []cidrAppEntry    `json:"cidrs"`
}
type keywordAppEntry struct {
	Keyword string `json:"k"`
	App     string `json:"a"`
}
type cidrAppEntry struct {
	CIDR string `json:"c"`
	App  string `json:"a"`
}
type compiledCIDRRule struct {
	net *net.IPNet
	app string
}

const (
	appDirFingerprintTTL = 30 * time.Second
	appResultCacheMax    = 4096
)

type appIdentifierCache struct {
	mu                          sync.RWMutex
	fingerprint, dirFP          string
	dirCheckAt                  time.Time
	exactDomains, suffixDomains map[string]string
	keywords                    []keywordAppEntry
	cidrs                       []compiledCIDRRule
	resultCache                 map[string]string
	building                    bool
}

var globalAppCache = &appIdentifierCache{exactDomains: make(map[string]string), suffixDomains: make(map[string]string), resultCache: make(map[string]string)}

func defaultAppIndexCachePath() string {
	return filepath.Join(os.TempDir(), "singctl-ruleset-app-index.json")
}
func IdentifyApp(target, destIP, ruleStr string, rawHints ...string) string {
	target, destIP, ruleStr = strings.ToLower(strings.TrimSpace(target)), strings.TrimSpace(destIP), strings.TrimSpace(ruleStr)
	idx, cacheKey := getOrLoadAppIndex(), buildAppIdentifyCacheKey(target, destIP, ruleStr, rawHints)
	if cacheKey != "" {
		globalAppCache.mu.RLock()
		cached, ok := globalAppCache.resultCache[cacheKey]
		globalAppCache.mu.RUnlock()
		if ok {
			return cached
		}
	}
	app := identifyAppUncached(idx, target, destIP, ruleStr, rawHints)
	if cacheKey != "" {
		globalAppCache.mu.Lock()
		if globalAppCache.resultCache == nil || len(globalAppCache.resultCache) >= appResultCacheMax {
			globalAppCache.resultCache = make(map[string]string, 256)
		}
		globalAppCache.resultCache[cacheKey] = app
		globalAppCache.mu.Unlock()
	}
	return app
}
func buildAppIdentifyCacheKey(target, destIP, ruleStr string, rawHints []string) string {
	if target == "" && destIP == "" && ruleStr == "" && len(rawHints) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(target) + len(destIP) + len(ruleStr) + 8)
	b.WriteString(target + "\x00" + destIP + "\x00" + ruleStr)
	for _, h := range rawHints {
		if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
			b.WriteString("\x00" + trimmed)
		}
	}
	return b.String()
}
func identifyAppUncached(idx *appIdentifierCache, target, destIP, ruleStr string, rawHints []string) string {
	if idx != nil {
		if app := idx.matchExactOrSuffixOrCIDR(target, destIP); app != "" {
			return app
		}
	}
	if app := matchBuiltinService(target, destIP); app != "" {
		return app
	}
	for _, hint := range rawHints {
		if h := strings.ToLower(strings.TrimSpace(hint)); h != "" && h != target {
			if app := matchBuiltinService(h, ""); app != "" {
				return app
			}
		}
	}
	if idx != nil {
		if app := idx.matchKeywords(target); app != "" {
			return app
		}
	}
	if strings.Contains(ruleStr, "rule_set=") && !strings.Contains(ruleStr, "rule_set=[") {
		return ruleSetAppDisplayNames[strings.Fields(strings.SplitN(ruleStr, "rule_set=", 2)[1])[0]]
	}
	return ""
}
func (c *appIdentifierCache) matchExactOrSuffixOrCIDR(target, destIP string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if target != "" && net.ParseIP(target) == nil {
		if app, ok := c.exactDomains[target]; ok {
			return app
		}
		for cur := target; ; {
			if app, ok := c.suffixDomains[cur]; ok {
				return app
			}
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot+1 >= len(cur) {
				break
			}
			cur = cur[dot+1:]
		}
	}
	for _, ipStr := range []string{destIP, target} {
		if ip := net.ParseIP(ipStr); ip != nil {
			for _, cr := range c.cidrs {
				if cr.net != nil && cr.net.Contains(ip) {
					return cr.app
				}
			}
		}
	}
	return ""
}
func (c *appIdentifierCache) matchKeywords(target string) string {
	if target == "" || net.ParseIP(target) != nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, kw := range c.keywords {
		if len(kw.Keyword) >= 5 && strings.Contains(target, kw.Keyword) {
			return kw.App
		}
	}
	return ""
}
func tryLoadCachedIndex(ruleSetDir string) (*appIdentifierCache, string, bool) {
	fp := computeRuleSetDirFingerprint(ruleSetDir)
	if fp == "" {
		return nil, "", false
	}
	globalAppCache.mu.RLock()
	ready := globalAppCache.fingerprint == fp && (len(globalAppCache.suffixDomains) > 0 || len(globalAppCache.cidrs) > 0)
	globalAppCache.mu.RUnlock()
	if ready {
		return globalAppCache, fp, true
	}
	if data, err := os.ReadFile(defaultAppIndexCachePath()); err == nil && len(data) > 0 {
		var p persistedAppIndex
		if json.Unmarshal(data, &p) == nil && p.Fingerprint == fp {
			applyPersistedIndex(globalAppCache, &p)
			return globalAppCache, fp, true
		}
	}
	return globalAppCache, fp, false
}
func getOrLoadAppIndex() *appIdentifierCache {
	now := time.Now()
	globalAppCache.mu.RLock()
	if !globalAppCache.dirCheckAt.IsZero() && now.Sub(globalAppCache.dirCheckAt) < appDirFingerprintTTL {
		fp := globalAppCache.dirFP
		globalAppCache.mu.RUnlock()
		if fp == "" {
			return nil
		}
		return globalAppCache
	}
	globalAppCache.mu.RUnlock()
	ruleSetDir := filepath.Join(constant.SingBoxConfigDir, "rule_sets")
	fp := computeRuleSetDirFingerprint(ruleSetDir)
	globalAppCache.mu.Lock()
	globalAppCache.dirCheckAt, globalAppCache.dirFP = now, fp
	isBuilding := globalAppCache.building
	globalAppCache.mu.Unlock()
	idx, fp, ready := tryLoadCachedIndex(ruleSetDir)
	if fp == "" || ready {
		return idx
	}
	if !isBuilding {
		globalAppCache.mu.Lock()
		if !globalAppCache.building {
			globalAppCache.building = true
			go buildAppIndexInBackground(ruleSetDir, fp, defaultAppIndexCachePath())
		}
		globalAppCache.mu.Unlock()
	}
	return globalAppCache
}
func WarmupAppIndex(ruleSetDir string) {
	if ruleSetDir == "" {
		ruleSetDir = filepath.Join(constant.SingBoxConfigDir, "rule_sets")
	}
	if _, fp, ready := tryLoadCachedIndex(ruleSetDir); fp != "" && !ready {
		buildAppIndexInBackground(ruleSetDir, fp, defaultAppIndexCachePath())
	}
}
func computeRuleSetDirFingerprint(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return ""
	}
	var maxMod int64
	var count int
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".srs") {
			continue
		}
		count++
		if info, err := e.Info(); err == nil && info.ModTime().Unix() > maxMod {
			maxMod = info.ModTime().Unix()
		}
	}
	if count == 0 {
		return ""
	}
	return "v2:" + strconv.Itoa(count) + ":" + filepath.Base(dir) + ":" + time.Unix(maxMod, 0).UTC().Format("20060102150405")
}

type SRSStringList []string

func (s *SRSStringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		*s = nil
		if single != "" {
			*s = SRSStringList{single}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*s = SRSStringList(list)
	return nil
}

type DecompiledSRSRule struct {
	Domain        SRSStringList `json:"domain"`
	DomainSuffix  SRSStringList `json:"domain_suffix"`
	DomainKeyword SRSStringList `json:"domain_keyword"`
	IPCIDR        SRSStringList `json:"ip_cidr"`
}
type DecompiledSRS struct {
	Rules []DecompiledSRSRule `json:"rules"`
}

func buildAppIndexInBackground(ruleSetDir, fp, cacheFile string) {
	defer func() { globalAppCache.mu.Lock(); globalAppCache.building = false; globalAppCache.mu.Unlock() }()
	sbBin, err := exec.LookPath("sing-box")
	if err != nil {
		for _, cand := range []string{"/usr/bin/sing-box", "/usr/local/bin/sing-box", "/etc/sing-box/sing-box"} {
			if _, statErr := os.Stat(cand); statErr == nil {
				sbBin = cand
				break
			}
		}
	}
	if sbBin == "" {
		return
	}
	p := &persistedAppIndex{Fingerprint: fp, ExactDomains: make(map[string]string), SuffixDomains: make(map[string]string)}
	for _, tag := range orderedAppRuleSetTags {
		appName, ok := ruleSetAppDisplayNames[tag]
		if !ok {
			continue
		}
		srsPath := filepath.Join(ruleSetDir, tag+".srs")
		if info, err := os.Stat(srsPath); err != nil || info.Size() == 0 || info.Size() > 512*1024 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, sbBin, "rule-set", "decompile", srsPath, "-o", "/dev/stdout").Output()
		cancel()
		var parsed DecompiledSRS
		if err != nil || len(out) == 0 || json.Unmarshal(out, &parsed) != nil {
			continue
		}
		for _, r := range parsed.Rules {
			for _, d := range r.Domain {
				if d = strings.ToLower(strings.TrimSpace(d)); d != "" && p.ExactDomains[d] == "" {
					p.ExactDomains[d] = appName
				}
			}
			for _, ds := range r.DomainSuffix {
				if ds = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ds), ".")); ds != "" && p.SuffixDomains[ds] == "" {
					p.SuffixDomains[ds] = appName
				}
			}
			for _, kw := range r.DomainKeyword {
				if kw = strings.ToLower(strings.TrimSpace(kw)); len(kw) >= 3 {
					p.Keywords = append(p.Keywords, keywordAppEntry{Keyword: kw, App: appName})
				}
			}
			for _, cidr := range r.IPCIDR {
				if cidr = strings.TrimSpace(cidr); cidr != "" {
					p.CIDRs = append(p.CIDRs, cidrAppEntry{CIDR: cidr, App: appName})
				}
			}
		}
	}
	if len(p.SuffixDomains) == 0 && len(p.CIDRs) == 0 {
		return
	}
	applyPersistedIndex(globalAppCache, p)
	if encoded, err := json.Marshal(p); err == nil {
		_ = fsx.WriteAtomic0600(cacheFile, encoded)
	}
}
func applyPersistedIndex(dst *appIdentifierCache, p *persistedAppIndex) {
	if dst == nil || p == nil {
		return
	}
	var compiled []compiledCIDRRule
	for _, ce := range p.CIDRs {
		if _, ipNet, err := net.ParseCIDR(ce.CIDR); err == nil && ipNet != nil {
			compiled = append(compiled, compiledCIDRRule{net: ipNet, app: ce.App})
		}
	}
	dst.mu.Lock()
	dst.fingerprint, dst.exactDomains, dst.suffixDomains, dst.keywords, dst.cidrs = p.Fingerprint, p.ExactDomains, p.SuffixDomains, p.Keywords, compiled
	dst.resultCache = make(map[string]string, 256)
	dst.mu.Unlock()
}

var builtinCloudflareNets = sync.OnceValue(func() []*net.IPNet {
	cidrs := []string{
		"104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "173.245.48.0/20",
		"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
		"198.41.128.0/17", "2606:4700::/32",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, ipNet, err := net.ParseCIDR(c); err == nil && ipNet != nil {
			out = append(out, ipNet)
		}
	}
	return out
})
var builtinPublicDNSNames = map[string]string{
	"223.5.5.5": "阿里公共 DNS", "223.6.6.6": "阿里公共 DNS",
	"119.29.29.29": "腾讯 DNSPod", "119.28.28.28": "腾讯 DNSPod",
	"1.1.1.1": "Cloudflare DNS", "1.0.0.1": "Cloudflare DNS",
	"8.8.8.8": "Google DNS", "8.8.4.4": "Google DNS", "114.114.114.114": "114 DNS",
}
var builtinServiceRules = []struct {
	app               string
	domains, contains []string
}{
	{"Telegram", []string{"t.me"}, []string{"telegram"}},
	{"百度 Baidu", []string{"bdimg.com", "bdstatic.com"}, []string{"baidu"}},
	{"腾讯 / 微信", []string{"qq.com", "wxgateway.com", "qpic.cn", "gtimg.cn", "tenpay.com"}, []string{"weixin", "wechat", "tencent"}},
	{"阿里 / 淘宝", nil, []string{"alicdn", "aliyun", "taobao", "tmall", "alipay"}},
	{"字节 / 抖音", []string{"volces.com"}, []string{"bytedance", "douyin", "snssdk", "toutiao", "byteimg"}},
	{"哔哩哔哩 Bilibili", []string{"bilivideo.com", "hdslb.com"}, []string{"bilibili"}},
	{"小红书", nil, []string{"xiaohongshu", "xhscdn"}},
	{"小米 / 米家", []string{"mi.com", "miui.com"}, []string{"xiaomi", "mijia"}},
	{"智能家居云 (PSmart)", nil, []string{"psmartcloud"}},
	{"涂鸦智能 Tuya", nil, []string{"tuya"}},
	{"Apple", []string{"apple.com", "apple.com.cn", "icloud.com", "mzstatic.com", "aaplimg.com"}, nil},
	{"YouTube", []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com"}, nil},
	{"Google", []string{"gstatic.com", "1e100.net"}, []string{"google"}},
	{"GitHub", nil, []string{"github"}},
	{"Microsoft", []string{"live.com"}, []string{"microsoft", "office"}},
	{"Brave", []string{"brave.com"}, nil},
	{"TradingView", []string{"tradingview.com"}, nil},
	{"xAI / Grok", []string{"grok.com", "x.ai"}, nil},
	{"X (Twitter)", []string{"x.com", "twitter.com", "twimg.com"}, nil},
	{"OpenAI", []string{"openai.com", "chatgpt.com", "oaistatic.com"}, nil},
	{"Claude / Anthropic", []string{"anthropic.com", "claude.ai"}, nil},
	{"Meta", []string{"meta.ai", "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net"}, nil},
	{"Tailscale", nil, []string{"tailscale"}},
	{"Cloudflare", nil, []string{"cloudflare"}},
}

func matchBuiltinService(target, destIP string) string {
	for _, ipStr := range []string{destIP, target} {
		if ipStr == "" {
			continue
		}
		if name := builtinPublicDNSNames[ipStr]; name != "" {
			return name
		}
		if ip := net.ParseIP(ipStr); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
					return "Tailscale 组网"
				}
				if ip4[0] == 17 {
					return "Apple"
				}
			}
		}
	}
	for _, rule := range builtinServiceRules {
		for _, d := range rule.domains {
			if target == d || strings.HasSuffix(target, "."+d) {
				return rule.app
			}
		}
		for _, kw := range rule.contains {
			if strings.Contains(target, kw) {
				return rule.app
			}
		}
	}
	if target == "" || net.ParseIP(target) != nil {
		for _, ipStr := range []string{destIP, target} {
			if ip := net.ParseIP(ipStr); ip != nil {
				for _, cfNet := range builtinCloudflareNets() {
					if cfNet.Contains(ip) {
						return "Cloudflare"
					}
				}
			}
		}
	}
	return ""
}
