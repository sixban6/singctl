// 文件职责：将解析归一后的订阅节点集合（ResolvedBundle）渲染为各客户端目标配置格式。
package subhub

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sixban6/singgen/pkg/model"
	"github.com/sixban6/singgen/pkg/singgen"
	"gopkg.in/yaml.v3"
	"net"
	"net/url"
	"singctl/internal/singbox"
	"slices"
	"strconv"
	"strings"
)

// TargetFormat identifies the output subscription configuration format.
type TargetFormat string

const (
	TargetBase64    TargetFormat = "base64"
	TargetPlain     TargetFormat = "plain"
	TargetClashMeta TargetFormat = "clashmeta"
	TargetSingBox   TargetFormat = "singbox"
	TargetSurge     TargetFormat = "surge"
	TargetLoon      TargetFormat = "loon"
)

// RenderOptions customizes target rendering.
type RenderOptions struct {
	Target           TargetFormat
	Platform         string // optional sing-box platform ("ios", "darwin", "linux", "windows")
	SingBoxVersion   string // optional sing-box template version ("v1.14", "v1.13", "v1.12")
	MirrorURL        string
	RequestURL       string // full URL for Surge #!MANAGED-CONFIG header
	UpMbps, DownMbps int
}

// RenderResult holds the rendered payload and HTTP response metadata.
type RenderResult struct {
	Body                  []byte
	ContentType, Filename string
	Format                TargetFormat
}
type targetRendererFunc func(ctx context.Context, bundle *ResolvedBundle, opts RenderOptions, baseName string) (*RenderResult, error)

func textRenderResult(body []byte, ct, filename string, fmtType TargetFormat) *RenderResult {
	return &RenderResult{Body: body, ContentType: ct, Filename: filename, Format: fmtType}
}

var targetRenderers = map[TargetFormat]targetRendererFunc{
	TargetPlain: func(_ context.Context, b *ResolvedBundle, _ RenderOptions, base string) (*RenderResult, error) {
		return textRenderResult([]byte(strings.Join(bundleURIs(b), "\n")+"\n"), "text/plain; charset=utf-8", base+".txt", TargetPlain), nil
	},
	TargetBase64: func(_ context.Context, b *ResolvedBundle, _ RenderOptions, base string) (*RenderResult, error) {
		return textRenderResult([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(bundleURIs(b), "\n")))), "text/plain; charset=utf-8", base+".txt", TargetBase64), nil
	},
	TargetClashMeta: func(_ context.Context, b *ResolvedBundle, opts RenderOptions, base string) (*RenderResult, error) {
		data, err := renderClashMeta(b, opts)
		return errOrRender(data, err, "text/yaml; charset=utf-8", base+"-clash.yaml", TargetClashMeta)
	},
	TargetSingBox: func(ctx context.Context, b *ResolvedBundle, opts RenderOptions, base string) (*RenderResult, error) {
		data, err := renderSingBox(ctx, b, opts)
		return errOrRender(data, err, "application/json; charset=utf-8", base+"-singbox.json", TargetSingBox)
	},
	TargetSurge: func(_ context.Context, b *ResolvedBundle, opts RenderOptions, base string) (*RenderResult, error) {
		return textRenderResult(renderINIProfile(b, opts, true), "text/plain; charset=utf-8", base+"-surge.conf", TargetSurge), nil
	},
	TargetLoon: func(_ context.Context, b *ResolvedBundle, opts RenderOptions, base string) (*RenderResult, error) {
		return textRenderResult(renderINIProfile(b, opts, false), "text/plain; charset=utf-8", base+"-loon.conf", TargetLoon), nil
	},
}

func errOrRender(data []byte, err error, ct, filename string, fmtType TargetFormat) (*RenderResult, error) {
	if err != nil {
		return nil, err
	}
	return textRenderResult(data, ct, filename, fmtType), nil
}

var (
	queryTargetRules = []struct {
		target TargetFormat
		keys   []string
	}{
		{TargetPlain, []string{"plain", "plaintext", "raw"}},
		{TargetBase64, []string{"uri", "base64", "v2ray", "shadowrocket"}},
		{TargetClashMeta, []string{"clash", "clashmeta", "clash.meta", "mihomo", "stash"}},
		{TargetSingBox, []string{"sing-box", "singbox", "sfi", "sfa", "sfm"}},
		{TargetSurge, []string{"surge", "surge5", "surge4"}},
		{TargetLoon, []string{"loon"}},
	}
	uaTargetRules = []struct {
		target TargetFormat
		subs   []string
	}{{TargetSingBox, []string{"sfi/", "sfa/", "sfm/", "sing-box"}}, {TargetClashMeta, []string{"clash", "mihomo", "stash", "flclash"}}, {TargetSurge, []string{"surge/"}}, {TargetLoon, []string{"loon/"}}}
	privateIPv4CIDRs = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
)

// DetectTarget determines the target format from query parameters and User-Agent.
func DetectTarget(queryTarget, rawParam, userAgent string) TargetFormat {
	if raw := strings.ToLower(strings.TrimSpace(rawParam)); raw == "1" || raw == "true" {
		return TargetPlain
	}
	qt := strings.ToLower(strings.TrimSpace(queryTarget))
	for _, r := range queryTargetRules {
		if slices.Contains(r.keys, qt) {
			return r.target
		}
	}
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	if strings.Contains(ua, "singctl-subhub") {
		return TargetBase64
	}
	for _, r := range uaTargetRules {
		if containsAnySub(ua, r.subs...) {
			return r.target
		}
	}
	return TargetBase64
}
func containsAnySub(s string, subs ...string) bool {
	return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
}

// RenderBundle converts a ResolvedBundle into the requested client configuration format.
func RenderBundle(ctx context.Context, bundle *ResolvedBundle, opts RenderOptions) (*RenderResult, error) {
	if bundle == nil || (len(bundle.Nodes) == 0 && len(bundle.URIs) == 0) {
		return nil, errors.New("当前订阅集合暂无可用节点")
	}
	renderer, ok := targetRenderers[cmp.Or(opts.Target, TargetBase64)]
	if !ok {
		renderer = targetRenderers[TargetBase64]
	}
	return renderer(ctx, bundle, opts, cmp.Or(strings.TrimSpace(bundle.Name), DefaultCollectionName))
}
func bundleURIs(bundle *ResolvedBundle) []string {
	if len(bundle.URIs) > 0 {
		return bundle.URIs
	}
	var out []string
	for _, n := range bundle.Nodes {
		if u := NodeToURI(n); u != "" {
			out = append(out, u)
		}
	}
	return out
}

type memoryFetcher struct{ data []byte }

func (m memoryFetcher) Fetch(_ context.Context, _ string) ([]byte, error) { return m.data, nil }
func renderSingBox(ctx context.Context, bundle *ResolvedBundle, opts RenderOptions) ([]byte, error) {
	uris := bundleURIs(bundle)
	if len(uris) == 0 {
		return nil, errors.New("no valid proxy URIs available for sing-box generation")
	}
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))
	switch platform {
	case "darwin", "linux", "windows", "ios":
	default:
		platform = "ios"
	}
	tplVer := cmp.Or(strings.TrimSpace(opts.SingBoxVersion), "v1.14")
	pipeOpts := []singgen.Option{singgen.WithTemplate(tplVer), singgen.WithPlatform(platform), singgen.WithOutputFormat("json")}
	if opts.MirrorURL != "" {
		pipeOpts = append(pipeOpts, singgen.WithMirrorURL(opts.MirrorURL))
	}
	if opts.UpMbps > 0 && opts.DownMbps > 0 {
		pipeOpts = append(pipeOpts, singgen.WithBandwidthParams(opts.UpMbps, opts.DownMbps))
	}
	rawBytes, err := singgen.NewPipeline(
		singgen.WithPipelineOptions(pipeOpts...),
		singgen.WithCustomFetcher(memoryFetcher{data: []byte(strings.Join(uris, "\n"))}),
	).ExecuteBytes(ctx, "in-memory-subhub")
	if err != nil {
		return nil, fmt.Errorf("singgen pipeline failed: %w", err)
	}
	if platform == "ios" {
		adapted, adaptErr := singbox.AdaptIOSConfigForVersion(string(rawBytes), opts.MirrorURL, tplVer)
		if adaptErr != nil {
			return nil, fmt.Errorf("ios config adaptation failed: %w", adaptErr)
		}
		rawBytes = []byte(adapted)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, rawBytes, "", "  ") == nil {
		pretty.WriteByte('\n')
		return pretty.Bytes(), nil
	}
	return rawBytes, nil
}
func renderClashMeta(bundle *ResolvedBundle, opts RenderOptions) ([]byte, error) {
	proxies, proxyNames := make([]map[string]any, 0, len(bundle.Nodes)), make([]string, 0, len(bundle.Nodes))
	for _, n := range bundle.Nodes {
		if n.Addr == "" || n.Port == 0 {
			continue
		}
		base := map[string]any{"name": cmp.Or(n.Tag, fmt.Sprintf("%s-%s", n.Type, n.Addr)), "server": n.Addr, "port": int(n.Port), "udp": true}
		if p, ok := defaultProtocols.EncodeClash(n, base, opts); ok {
			name, _ := p["name"].(string)
			proxies = append(proxies, p)
			proxyNames = append(proxyNames, name)
		}
	}
	if len(proxies) == 0 {
		return nil, errors.New("no Clash.Meta compatible nodes found")
	}
	selectProxies := append([]string{"♻️ 自动选择", "🔯 故障转移", "DIRECT"}, proxyNames...)
	cfg := struct {
		MixedPort          int              `yaml:"mixed-port"`
		AllowLan           bool             `yaml:"allow-lan"`
		Mode               string           `yaml:"mode"`
		LogLevel           string           `yaml:"log-level"`
		UnifiedDelay       bool             `yaml:"unified-delay"`
		TCPConcurrent      bool             `yaml:"tcp-concurrent"`
		ExternalController string           `yaml:"external-controller"`
		DNS                map[string]any   `yaml:"dns"`
		Proxies            []map[string]any `yaml:"proxies"`
		ProxyGroups        []map[string]any `yaml:"proxy-groups"`
		Rules              []string         `yaml:"rules"`
	}{
		MixedPort: 7890, AllowLan: false, Mode: "rule", LogLevel: "info",
		UnifiedDelay: true, TCPConcurrent: true, ExternalController: "127.0.0.1:9090",
		DNS: map[string]any{
			"enable": true, "ipv6": true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
			"default-nameserver": []string{"223.5.5.5", "119.29.29.29"},
			"nameserver":         []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"},
			"fallback":           []string{"https://1.1.1.1/dns-query", "https://dns.google/dns-query"},
			"fallback-filter":    map[string]any{"geoip": true, "geoip-code": "CN"},
		},
		Proxies: proxies,
		ProxyGroups: []map[string]any{
			{"name": "🚀 节点选择", "type": "select", "proxies": selectProxies},
			{"name": "♻️ 自动选择", "type": "url-test", "proxies": proxyNames, "url": "https://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50},
			{"name": "🔯 故障转移", "type": "fallback", "proxies": proxyNames, "url": "https://www.gstatic.com/generate_204", "interval": 300},
			{"name": "🎯 全球直连", "type": "select", "proxies": []string{"DIRECT", "🚀 节点选择"}},
		},
	}
	rules := make([]string, 0, len(privateIPv4CIDRs)+9)
	for _, cidr := range append(append([]string(nil), privateIPv4CIDRs...), "100.64.0.0/10") {
		rules = append(rules, "IP-CIDR,"+cidr+",DIRECT,no-resolve")
	}
	rules = append(rules,
		"IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,cn,🎯 全球直连",
		"DOMAIN-KEYWORD,-cn,🎯 全球直连", "GEOIP,CN,🎯 全球直连", "MATCH,🚀 节点选择",
	)
	cfg.Rules = rules
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&cfg); err != nil {
		return nil, fmt.Errorf("encode Clash.Meta YAML: %w", err)
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}
func sanitizeConfTag(tag string) string {
	return strings.TrimSpace(strings.NewReplacer(",", "_", "=", "_", "\r", "", "\n", "").Replace(tag))
}
func renderINIProfile(bundle *ResolvedBundle, opts RenderOptions, isSurge bool) []byte {
	var proxyLines, proxyNames []string
	for _, n := range bundle.Nodes {
		tag := sanitizeConfTag(cmp.Or(n.Tag, fmt.Sprintf("%s-%s", n.Type, n.Addr)))
		var line string
		var ok bool
		if isSurge {
			line, ok = defaultProtocols.EncodeSurgeLine(n, tag, opts)
		} else {
			line, ok = defaultProtocols.EncodeLoonLine(n, tag, opts)
		}
		if ok {
			proxyLines, proxyNames = append(proxyLines, line), append(proxyNames, tag)
		}
	}
	var b strings.Builder
	if isSurge && opts.RequestURL != "" {
		fmt.Fprintf(&b, "#!MANAGED-CONFIG %s interval=43200 strict=false\n\n", opts.RequestURL)
	}
	b.WriteString("[General]\n")
	if isSurge {
		b.WriteString("loglevel = notify\n")
	}
	b.WriteString("dns-server = 223.5.5.5, 119.29.29.29\n")
	if isSurge {
		b.WriteString("encrypted-dns-server = https://dns.alidns.com/dns-query\n")
	} else {
		b.WriteString("doh-server = https://dns.alidns.com/dns-query\n")
	}
	b.WriteString("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local\nipv6 = true\n\n[Proxy]\n")
	if isSurge {
		b.WriteString("DIRECT = direct\n")
	}
	for _, line := range proxyLines {
		b.WriteString(line + "\n")
	}
	b.WriteString("\n[Proxy Group]\n")
	if len(proxyNames) > 0 {
		joined := strings.Join(proxyNames, ", ")
		fmt.Fprintf(&b, "🚀 节点选择 = select, ♻️ 自动选择, %s, DIRECT\n", joined)
		fmt.Fprintf(&b, "♻️ 自动选择 = url-test, %s, url=http://www.gstatic.com/generate_204, interval=300\n", joined)
	} else {
		b.WriteString("🚀 节点选择 = select, DIRECT\n")
	}
	b.WriteString("\n[Rule]\n")
	for _, cidr := range privateIPv4CIDRs {
		b.WriteString("IP-CIDR," + cidr + ",DIRECT,no-resolve\n")
	}
	if isSurge {
		b.WriteString("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n")
	}
	b.WriteString("DOMAIN-SUFFIX,cn,DIRECT\nGEOIP,CN,DIRECT\n")
	if isSurge {
		b.WriteString("FINAL,🚀 节点选择,dns-failed\n")
	} else {
		b.WriteString("FINAL,🚀 节点选择\n")
	}
	return []byte(b.String())
}

// NodeToURI synthesizes a canonical share link URI from a parsed model.Node.
func NodeToURI(n model.Node) string {
	return defaultProtocols.EncodeURI(n, net.JoinHostPort(n.Addr, strconv.Itoa(int(n.Port))), url.PathEscape(n.Tag))
}
