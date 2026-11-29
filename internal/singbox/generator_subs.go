// 文件职责：承载 singgen 订阅源拉取、节点正则过滤/重命名、静默日志脱敏及出站节点去重格式化。
package singbox

import (
	"context"
	"fmt"
	"github.com/sixban6/singgen/pkg/model"
	"github.com/sixban6/singgen/pkg/singgen"
	"log/slog"
	"regexp"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	log "singctl/internal/logger"
	"singctl/internal/singbox/sboption"
	"strings"
	"sync"
	"time"
)

func (g *ConfigGenerator) GetWebUIAddress() string { return g.webui }
func (g *ConfigGenerator) platformParams(dnsServer, platform string) (webui, authKey, lanCIDR, clientSubnet string) {
	webui = g.webuiForPlatform(platform)
	if platform != PlatformIOS {
		authKey, lanCIDR = g.getTailScaleParmas()
		clientSubnet = g.getSubnetFromIP(dnsServer)
	}
	return
}
func (g *ConfigGenerator) generateSingleSubscription(ctx context.Context, dnsServer, platform string) (string, error) {
	sub := g.config.Subs[0]
	if !g.silent {
		log.Info("Platform for singgen:%s", platform)
	}
	webui, authKey, lanCIDR, clientSubnet := g.platformParams(dnsServer, platform)
	slogger := slog.New(newSubLogHandlerWithSilent(g.silent))
	opts := []singgen.Option{
		singgen.WithTemplate(g.defaultTplVer), singgen.WithPlatform(platform), singgen.WithOutputFormat("json"),
		singgen.WithDNSServer(dnsServer), singgen.WithExternalController(webui), singgen.WithClientSubnet(clientSubnet),
		singgen.WithMirrorURL(g.config.GitHub.MirrorURL), singgen.WithEmojiRemoval(sub.RemoveEmoji),
		singgen.WithBandwidthParams(g.config.Hy2.Up, g.config.Hy2.Down), singgen.WithTSAuthKey(authKey),
		singgen.WithTSLanIPCIDR(lanCIDR), singgen.WithLogger(slogger),
	}
	if g.cacheDir != "" {
		opts = append(opts, singgen.WithCacheDir(g.cacheDir))
	}
	var configBytes []byte
	var err error
	if hasSubNodeRules(sub) {
		fp, ruleErr := newRuleFilteringParser(sub, slogger)
		if ruleErr != nil {
			return "", fmt.Errorf("failed to generate single subscription config (订阅 [%s]): %w", sub.Name, ruleErr)
		}
		configBytes, err = singgen.NewPipeline(singgen.WithPipelineOptions(opts...), singgen.WithCustomParser(fp)).ExecuteBytes(ctx, sub.URL)
	} else {
		configBytes, err = singgen.GenerateConfigBytes(ctx, sub.URL, opts...)
	}
	if err != nil {
		return "", fmt.Errorf("failed to generate single subscription config (订阅 [%s]): %w", sub.Name, err)
	}
	return string(configBytes), nil
}
func (g *ConfigGenerator) getTailScaleParmas() (string, string) {
	if !g.config.Tailscale.UseBuild {
		return "", ""
	}
	subnet := ""
	if g.config.Tailscale.AuthKey != "" {
		if s := g.config.Tailscale.Subnets; s != "" {
			subnet = s
		} else if s, err := netx.GetLANSubnet(); err == nil {
			subnet = s
		}
	}
	return g.config.Tailscale.AuthKey, subnet
}
func (g *ConfigGenerator) generateMultiSubscription(ctx context.Context, dnsServer, platform string) (string, error) {
	if !g.silent {
		log.Info("Platform for singgen:%s", platform)
	}
	webui, authKey, lanCIDR, clientSubnet := g.platformParams(dnsServer, platform)
	multiConfig := &singgen.MultiConfig{
		Global:        singgen.GlobalConfig{Template: g.defaultTplVer, Platform: platform, MirrorURL: g.config.GitHub.MirrorURL, DNSLocalServer: dnsServer, WebUIAddress: webui, ClientSubnet: clientSubnet, HTTPTimeout: 30 * time.Second, Format: "json", UpMbps: g.config.Hy2.Up, DownMbps: g.config.Hy2.Down, TSAuthKey: authKey, TSLanIPCIDR: lanCIDR},
		Subscriptions: make([]singgen.SubscriptionConfig, 0, len(g.config.Subs)),
	}
	for _, sub := range g.config.Subs {
		sc := singgen.SubscriptionConfig{Name: sub.Name, URL: sub.URL, RemoveEmoji: new(sub.RemoveEmoji), SkipTLSVerify: new(sub.SkipTlsVerify)}
		if sub.Include != "" {
			sc.Include = new(sub.Include)
		}
		if sub.Exclude != "" {
			sc.Exclude = new(sub.Exclude)
		}
		if len(sub.Rename) > 0 {
			sc.Rename = make([]singgen.RenameRule, len(sub.Rename))
			for i, rr := range sub.Rename {
				sc.Rename[i] = singgen.RenameRule{Match: rr.Match, Replace: rr.Replace}
			}
		}
		multiConfig.Subscriptions = append(multiConfig.Subscriptions, sc)
	}
	handler := newSubLogHandlerWithSilent(g.silent)
	multiOpts := []singgen.Option{singgen.WithLogger(slog.New(handler))}
	if g.cacheDir != "" {
		multiOpts = append(multiOpts, singgen.WithCacheDir(g.cacheDir))
	}
	configData, err := singgen.GenerateConfigBytesFromMulti(ctx, multiConfig, multiOpts...)
	if err != nil {
		handler.mu.Lock()
		defer handler.mu.Unlock()
		if len(handler.failedSubs) > 0 {
			var details []string
			for _, sub := range g.config.Subs {
				if reason, ok := handler.failedSubs[sub.Name]; ok {
					details = append(details, fmt.Sprintf("- 订阅 [%s]: %s", sub.Name, reason))
				}
			}
			return "", fmt.Errorf("所有订阅均未获取到有效节点，配置生成终止。失败详情:\n%s", strings.Join(details, "\n"))
		}
		return "", fmt.Errorf("failed to generate multi-subscription config: %w", err)
	}
	return string(configData), nil
}

type subLogHandler struct {
	mu          sync.Mutex
	silent      bool
	failedSubs  map[string]string
	successSubs map[string]int
}

func newSubLogHandlerWithSilent(silent bool) *subLogHandler {
	return &subLogHandler{silent: silent, failedSubs: make(map[string]string), successSubs: make(map[string]int)}
}
func (h *subLogHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (h *subLogHandler) WithAttrs(_ []slog.Attr) slog.Handler         { return h }
func (h *subLogHandler) WithGroup(_ string) slog.Handler              { return h }
func (h *subLogHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.Any(); return true })
	str := func(k string) string { v, _ := attrs[k].(string); return v }
	name := str("name")
	info := func(msg string, args ...any) {
		if !h.silent {
			log.Info(msg, args...)
		}
	}
	warn := func(msg string, args ...any) {
		if !h.silent {
			log.Warn(msg, args...)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch r.Message {
	case "Processing subscription":
		info("正在解析订阅 [%s] (%s)...", name, MaskSensitiveText(str("url")))
	case "Failed to parse subscription":
		errStr := MaskSensitiveText(fmt.Sprintf("%v", attrs["error"]))
		h.failedSubs[name] = errStr
		warn("订阅 [%s] 获取或解析失败 (原因: %s)，已跳过该订阅", name, errStr)
	case "No nodes found in subscription":
		h.failedSubs[name] = "未获取到有效节点"
		warn("订阅 [%s] 未获取到有效节点，已跳过该订阅", name)
	case "Node rules applied":
		info("订阅 [%s] 节点过滤规则已生效: 保留 %d 个，剔除 %d 个", name, attrInt(attrs, "kept"), attrInt(attrs, "dropped"))
	case "All nodes were filtered out by node rules":
		h.failedSubs[name] = "所有节点均被过滤规则剔除"
		warn("订阅 [%s] 所有节点均被过滤规则剔除，已跳过该订阅", name)
	case "Failed to transform nodes":
		h.failedSubs[name] = fmt.Sprintf("节点转换失败: %v", attrs["error"])
		warn("订阅 [%s] 节点转换失败 (原因: %v)，已跳过该订阅", name, attrs["error"])
	case "Successfully processed subscription":
		nodeCount := attrInt(attrs, "node_count")
		h.successSubs[name] = nodeCount
		if !h.silent {
			log.Success("订阅 [%s] 成功解析 %d 个有效节点 (生成 %d 个出站)", name, nodeCount, attrInt(attrs, "outbound_count"))
		}
	case "Removed duplicate nodes across subscriptions":
		info("跨订阅节点去重: 已移除 %d 个重复节点", attrInt(attrs, "removed"))
	case "Merged all subscriptions":
		info("所有可用订阅合并完成，有效出站节点总计: %d 个", attrInt(attrs, "total_outbounds"))
	case "Subscription usage":
		if !h.silent {
			summary := fmt.Sprintf("已用 %s", str("used"))
			if total := str("total"); total != "" {
				summary += fmt.Sprintf(" / 总计 %s (剩余 %s)", total, str("remaining"))
			}
			if expire := str("expire"); expire != "" {
				summary += fmt.Sprintf(", 到期 %s", expire)
			}
			log.Info("订阅用量 (%s): %s", MaskSensitiveText(str("url")), summary)
		}
	case "Subscription traffic is running low":
		warn("⚠️ 订阅流量即将耗尽 (%s): 剩余 %s / 总计 %s", MaskSensitiveText(str("url")), str("remaining"), str("total"))
	case "Subscription has expired":
		warn("⚠️ 订阅已过期 (%s): 到期日 %s", MaskSensitiveText(str("url")), str("expire"))
	case "Subscription expires soon":
		warn("⚠️ 订阅即将到期 (%s): 到期日 %s", MaskSensitiveText(str("url")), str("expire"))
	case "Subscription fetch failed, using cached copy":
		warn("⚠️ 订阅拉取失败 (%s)，已回退使用本地缓存副本 (缓存距今 %s, 原因: %s)", MaskSensitiveText(str("url")), str("age"), MaskSensitiveText(fmt.Sprintf("%v", attrs["error"])))
	}
	return nil
}
func attrInt(attrs map[string]any, key string) int {
	switch v := attrs[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	}
	return 0
}
func hasSubNodeRules(sub config.Subscription) bool {
	return sub.Include != "" || sub.Exclude != "" || len(sub.Rename) > 0
}

type compiledRenameRule struct {
	re      *regexp.Regexp
	replace string
}
type ruleFilteringParser struct {
	base             singgen.ContextParser
	subName          string
	include, exclude *regexp.Regexp
	rename           []compiledRenameRule
	logger           *slog.Logger
}

func newRuleFilteringParser(sub config.Subscription, logger *slog.Logger) (*ruleFilteringParser, error) {
	p := &ruleFilteringParser{base: singgen.NewContextParser(singgen.GenerateOptions{Logger: logger}), subName: sub.Name, logger: logger}
	var err error
	if sub.Include != "" {
		if p.include, err = regexp.Compile(sub.Include); err != nil {
			return nil, fmt.Errorf("%w: subscription %q include %q: %v", singgen.ErrInvalidNodeRule, sub.Name, sub.Include, err)
		}
	}
	if sub.Exclude != "" {
		if p.exclude, err = regexp.Compile(sub.Exclude); err != nil {
			return nil, fmt.Errorf("%w: subscription %q exclude %q: %v", singgen.ErrInvalidNodeRule, sub.Name, sub.Exclude, err)
		}
	}
	for i, rr := range sub.Rename {
		if rr.Match == "" {
			continue
		}
		re, err := regexp.Compile(rr.Match)
		if err != nil {
			return nil, fmt.Errorf("%w: subscription %q rename[%d] %q: %v", singgen.ErrInvalidNodeRule, sub.Name, i, rr.Match, err)
		}
		p.rename = append(p.rename, compiledRenameRule{re: re, replace: rr.Replace})
	}
	return p, nil
}
func (p *ruleFilteringParser) DetectFormat(ctx context.Context, data []byte) string {
	return p.base.DetectFormat(ctx, data)
}
func (p *ruleFilteringParser) Parse(ctx context.Context, data []byte) ([]model.Node, error) {
	return p.ParseWithHint(ctx, data, "")
}
func (p *ruleFilteringParser) ParseWithHint(ctx context.Context, data []byte, formatHint string) ([]model.Node, error) {
	nodes, err := p.base.ParseWithHint(ctx, data, formatHint)
	if err != nil || len(nodes) == 0 {
		return nodes, err
	}
	kept := make([]model.Node, 0, len(nodes))
	for _, node := range nodes {
		name := node.Tag
		if name == "" {
			name = node.Addr
		}
		if (p.exclude != nil && p.exclude.MatchString(name)) || (p.include != nil && !p.include.MatchString(name)) {
			continue
		}
		for _, rr := range p.rename {
			name = rr.re.ReplaceAllString(name, rr.replace)
		}
		node.Tag = name
		kept = append(kept, node)
	}
	if dropped := len(nodes) - len(kept); dropped > 0 && p.logger != nil {
		p.logger.Info("Node rules applied", "name", p.subName, "dropped", dropped, "kept", len(kept))
	}
	if len(kept) == 0 && p.logger != nil {
		p.logger.Warn("All nodes were filtered out by node rules", "name", p.subName)
	}
	return kept, nil
}
func deduplicateOutboundsInDoc(doc *sboption.Document) (bool, error) {
	if doc == nil || doc.Outbounds == nil {
		return false, nil
	}
	fingerprints, counter := make(map[string]string, len(doc.Outbounds)), make(map[string]int)
	clean := make([]sboption.Outbound, 0, len(doc.Outbounds))
	for _, node := range doc.Outbounds {
		if node.Tag == "" {
			clean = append(clean, node)
			continue
		}
		fpStr, err := sboption.CanonicalJSON(node)
		if err != nil {
			return false, fmt.Errorf("dedup: marshal node failed: %w", err)
		}
		existingFP, seen := fingerprints[node.Tag]
		switch {
		case !seen:
			fingerprints[node.Tag] = fpStr
			clean = append(clean, node)
		case existingFP == fpStr:
			log.Info("dedup: dropping exact duplicate outbound tag=%q", node.Tag)
		default:
			counter[node.Tag]++
			newTag := fmt.Sprintf("%s_%d", node.Tag, counter[node.Tag])
			newNode := node.Clone()
			newNode.Tag = newTag
			newFP, _ := sboption.CanonicalJSON(newNode)
			fingerprints[newTag] = newFP
			log.Info("dedup: renamed conflicting outbound %q → %q", node.Tag, newTag)
			clean = append(clean, newNode)
		}
	}
	doc.Outbounds = clean
	return true, nil
}
func DeduplicateOutbounds(jsonStr string) (string, error) {
	out, _, err := patchDocumentJSON(jsonStr, marshalCompact, false, "dedup: invalid JSON", deduplicateOutboundsInDoc)
	return out, err
}
func PrettyJSON(jsonStr string) (string, error) { return sboption.PrettyBytes([]byte(jsonStr)) }
