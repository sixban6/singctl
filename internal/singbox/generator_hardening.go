// 文件职责：负责客户端运行态安全加固与本地链路适配（Clash API 回环隔离、日志级别收敛、遗留字段清洗、本地 DNS 接管）。
package singbox

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"singctl/internal/adguard"
	"singctl/internal/config"
	"singctl/internal/constant"
	log "singctl/internal/logger"
	"singctl/internal/singbox/sboption"
	"strings"
	"time"
)

func generateRandomClashSecret() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
func HardenClientClashAPIInDoc(doc *sboption.Document) (bool, error) {
	if doc == nil {
		return false, nil
	}
	sanitizeLegacyTransportProtocolInDoc(doc)
	changed, sharedSecret := false, ""
	ensureSecret := func(cur, label string) (string, error) {
		if s := strings.TrimSpace(cur); s != "" {
			if sharedSecret == "" {
				sharedSecret = s
			}
			return s, nil
		}
		if sharedSecret == "" {
			sec, err := generateRandomClashSecret()
			if err != nil {
				return "", fmt.Errorf("generate %s secret: %w", label, err)
			}
			sharedSecret = sec
		}
		return sharedSecret, nil
	}
	if doc.Experimental != nil && doc.Experimental.ClashAPI != nil {
		ca := doc.Experimental.ClashAPI
		ca.ExternalController, ca.ExternalUI, ca.ExternalUIDownloadURL, ca.ExternalUIDownloadDetour = "127.0.0.1:9090", "", "", ""
		var err error
		if ca.Secret, err = ensureSecret(ca.Secret, "clash api"); err != nil {
			return false, err
		}
		changed = true
	}
	for i := range doc.Services {
		svc := &doc.Services[i]
		if !strings.EqualFold(strings.TrimSpace(svc.Type), "api") {
			continue
		}
		svc.Listen, svc.Dashboard = "127.0.0.1", nil
		var err error
		if svc.Secret, err = ensureSecret(svc.Secret, "api service"); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}
func HardenClientClashAPI(rawJSON, platform string) (string, error) {
	resolved, err := ResolvePlatform(platform)
	if err != nil {
		resolved = strings.ToLower(strings.TrimSpace(platform))
	}
	if resolved == PlatformIOS {
		return rawJSON, nil
	}
	out, _, err := patchDocumentJSON(rawJSON, marshalCompact, false, "failed to parse config JSON for Clash API hardening", HardenClientClashAPIInDoc)
	return out, err
}
func (g *ConfigGenerator) InjectTrafficRoutingForPlatform(rawJSON, platform string) (string, error) {
	if g == nil || g.config == nil {
		return rawJSON, nil
	}
	return ApplyTrafficRoutingForPlatform(rawJSON, g.config.TrafficRouting, g.config.CustomRules, platform)
}
func NormalizeClientLogLevelInDoc(doc *sboption.Document) bool {
	if doc == nil {
		return false
	}
	changedRules, changedLog := sanitizeLegacyTransportProtocolInDoc(doc), false
	if doc.Log == nil {
		doc.Log, changedLog = &sboption.LogOptions{Disabled: new(false), Level: "warn", Timestamp: new(true)}, true
	} else if doc.Log.Disabled == nil || !*doc.Log.Disabled {
		if t := strings.ToLower(strings.TrimSpace(doc.Log.Level)); t == "" || t == "info" {
			doc.Log.Level, changedLog = "warn", true
			if doc.Log.Timestamp == nil {
				doc.Log.Timestamp = new(true)
			}
		}
	}
	return changedRules || changedLog
}
func NormalizeClientLogLevel(rawJSON string) (string, error) {
	out, _, err := patchDocumentJSON(rawJSON, marshalCompact, false, "failed to parse config JSON for log level normalization", func(doc *sboption.Document) (bool, error) { return NormalizeClientLogLevelInDoc(doc), nil })
	return out, err
}
func sanitizeLegacyTransportProtocolInDoc(doc *sboption.Document) bool {
	if doc == nil || doc.Route == nil || len(doc.Route.Rules) == 0 {
		return false
	}
	return sanitizeRouteRulesTransportProtocol(doc.Route.Rules)
}
func sanitizeRouteRulesTransportProtocol(rules []sboption.RouteRule) bool {
	changed := false
	for i := range rules {
		r := &rules[i]
		if len(r.Rules) > 0 && sanitizeRouteRulesTransportProtocol(r.Rules) {
			changed = true
		}
		if r.Protocol.Len() == 1 {
			if low := strings.ToLower(strings.TrimSpace(r.Protocol.Items[0])); low == "udp" || low == "tcp" {
				r.Protocol = sboption.Listable[string]{}
				if r.Network.IsEmpty() {
					r.Network = sboption.ScalarOf(low)
				}
				changed = true
			}
		}
	}
	return changed
}
func isAdGuardLocalDNSReady(cfg *config.Config, dnsPort int) bool {
	if !adguard.IsInstalled() {
		return false
	}
	if runtime.GOOS == "linux" && !adguard.HasInstalledCheckOverrideForTest() {
		dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
		if adguard.ProbeDNS(dnsAddr, 800*time.Millisecond) != nil {
			if err := adguard.NewManager(cfg, "").EnsureHealthy(); err != nil {
				log.Warn("AdGuard Home (%s) 未就绪 (%v)，本次配置回退内置加密 DoH 以保障不断网", dnsAddr, err)
				return false
			}
		}
	}
	return true
}
func isSmartDNSLocalDNSReady(dnsPort int) bool {
	if info, err := os.Stat(constant.SmartDNSInstallPath); err != nil || info.IsDir() {
		return false
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	if err := adguard.ProbeDNS(dnsAddr, 800*time.Millisecond); err != nil {
		log.Warn("SmartDNS (%s) 未就绪 (%v)，本次配置回退内置加密 DoH 以保障不断网", dnsAddr, err)
		return false
	}
	return true
}
func resolveExternalLocalDNSEngine(g *ConfigGenerator, cfg *config.Config, platform string) (string, bool) {
	if platform != "linux" || cfg == nil || !cfg.DNS.IsEnabled() {
		return "", false
	}
	dnsPort := cfg.DNS.GetDNSPort()
	probe := func(eng string) bool {
		if g != nil && g.localDNSProbe != nil {
			return g.localDNSProbe(eng, dnsPort)
		}
		switch eng {
		case constant.DNSEngineAdGuard:
			return isAdGuardLocalDNSReady(cfg, dnsPort)
		case constant.DNSEngineSmartDNS:
			return isSmartDNSLocalDNSReady(dnsPort)
		}
		return false
	}
	candidates := []string{constant.DNSEngineAdGuard, constant.DNSEngineSmartDNS}
	if eng := cfg.DNS.GetEngine(); eng == constant.DNSEngineAdGuard || eng == constant.DNSEngineSmartDNS {
		candidates = []string{eng}
	}
	for _, eng := range candidates {
		if probe(eng) {
			return eng, true
		}
	}
	return "", false
}
func injectLocalDNSInDoc(g *ConfigGenerator, doc *sboption.Document, platform string) bool {
	if platform != "linux" || doc == nil || doc.DNS == nil || len(doc.DNS.Servers) == 0 {
		return false
	}
	var cfg *config.Config
	if g != nil {
		cfg = g.config
	}
	if engine, useExternal := resolveExternalLocalDNSEngine(g, cfg, platform); useExternal {
		dnsPort := cfg.DNS.GetDNSPort()
		if !patchDNSLocalInDoc(doc, true, dnsPort, "") {
			return false
		}
		if g == nil || !g.silent {
			if engine == constant.DNSEngineSmartDNS {
				log.Info("已将 sing-box dns_local 指向本地 SmartDNS (127.0.0.1:%d)，并交由 SmartDNS 统一管理 DNS 缓存与测速", dnsPort)
			} else {
				log.Info("已将 sing-box dns_local 指向本地 AdGuard Home (127.0.0.1:%d)，并交由 AdGuard Home 统一管理 DNS 缓存", dnsPort)
			}
		}
		return true
	}
	var resolvPaths, localIPs []string
	if g != nil {
		resolvPaths, localIPs = g.fallbackResolvPaths, g.fallbackLocalIPs
	}
	fallbackIP := ProbeSafeWANFallbackDNS(resolvPaths, localIPs)
	changed := patchDNSLocalInDoc(doc, false, 0, fallbackIP)
	if changed && (g == nil || !g.silent) {
		log.Info("未检测到就绪的本地 DNS 引擎（AdGuard Home / SmartDNS），已启用宿主机运营商/基础公网 DNS (udp://%s:53) 应急零断网兜底", fallbackIP)
	}
	return changed
}
func (g *ConfigGenerator) InjectLocalDNS(rawJSON, platform string) (string, error) {
	if g == nil || platform != "linux" {
		return rawJSON, nil
	}
	out, _, err := patchDocumentJSON(rawJSON, marshalCompact, false, "failed to parse config JSON for local DNS injection", func(doc *sboption.Document) (bool, error) { return injectLocalDNSInDoc(g, doc, platform), nil })
	return out, err
}
