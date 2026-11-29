// 文件职责：sing-box 配置生成器主控入口（ConfigGenerator），负责平台校验、审计纯直连基础模板生成与统一编译流水线驱动。
package singbox

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sixban6/singgen/pkg/singgen"
	"regexp"
	"runtime"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	log "singctl/internal/logger"
	"strings"
	"sync/atomic"
)

type ConfigGenerator struct {
	config                                *config.Config
	webui                                 string
	netInfo                               *netx.NetInfoResult
	defaultTplVer, cacheDir               string
	silent, offline                       bool
	totalRAMOverride                      atomic.Pointer[uint64]
	localDNSProbe                         func(engine string, dnsPort int) bool
	isOpenWrtProbe                        func() bool
	isLowFlashProbe                       func() bool
	fallbackResolvPaths, fallbackLocalIPs []string
}

const PlatformIOS = "ios"

func ResolvePlatform(p string) (string, error) {
	switch p {
	case "", "auto":
		return runtime.GOOS, nil
	case "darwin", "windows", "linux", PlatformIOS:
		return p, nil
	default:
		return "", fmt.Errorf("不支持的目标平台 %q (可选: auto/darwin/windows/linux/ios)", p)
	}
}
func NewConfigGenerator(cfg *config.Config) *ConfigGenerator {
	cg := &ConfigGenerator{config: cfg, webui: "127.0.0.1:9090", defaultTplVer: constant.SingBoxTargetTemplateVersion, cacheDir: singgen.DefaultCacheDir()}
	var err error
	if cg.netInfo, err = netx.Get(); err != nil {
		log.Error("error getting netResult: %v", err)
	}
	return cg
}
func (g *ConfigGenerator) SetCacheDir(dir string) { g.cacheDir = dir }
func (g *ConfigGenerator) SetSilent(silent bool)  { g.silent = silent }
func (g *ConfigGenerator) SetLocalDNSProbe(fn func(engine string, dnsPort int) bool) {
	if g != nil {
		g.localDNSProbe = fn
	}
}
func (g *ConfigGenerator) SetFallbackDNSResolvForTest(resolvPaths, localIPs []string) {
	if g != nil {
		g.fallbackResolvPaths, g.fallbackLocalIPs = resolvPaths, localIPs
	}
}
func (g *ConfigGenerator) SetHostFlashProbes(isOpenWrt, isLowFlash func() bool) {
	if g != nil {
		g.isOpenWrtProbe, g.isLowFlashProbe = isOpenWrt, isLowFlash
	}
}
func NewOfflineConfigGenerator(cfg *config.Config) *ConfigGenerator {
	cg := &ConfigGenerator{
		config: cfg, defaultTplVer: constant.SingBoxTargetTemplateVersion, webui: "127.0.0.1:9090",
		silent: true, offline: true, isOpenWrtProbe: func() bool { return false }, isLowFlashProbe: func() bool { return false },
	}
	zero := uint64(0)
	cg.totalRAMOverride.Store(&zero)
	return cg
}

var sensitiveURLRe = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)

func MaskSensitiveText(s string) string {
	if s == "" {
		return ""
	}
	return sensitiveURLRe.ReplaceAllStringFunc(s, func(raw string) string {
		if strings.HasPrefix(strings.ToLower(raw), "http://") {
			return "http://******"
		}
		return "https://******"
	})
}
func (g *ConfigGenerator) webuiForPlatform(platform string) string {
	if platform == PlatformIOS {
		return "127.0.0.1:9095"
	}
	return "127.0.0.1:9090"
}
func (c *ConfigGenerator) getSubnetFromIP(ip string) string {
	if c != nil && c.offline {
		return netx.DefaultClientSubnet
	}
	return netx.ResolveClientSubnet(context.Background(), ip)
}
func (g *ConfigGenerator) resolveLocalDNSServer(isIOS bool) string {
	if isIOS {
		return ""
	}
	if g.netInfo != nil && len(g.netInfo.DNSServers) > 0 {
		if g.config != nil && g.config.Gateway.IsSideRouter() {
			for _, cand := range g.netInfo.DNSServers {
				if !netx.IsPrivateIP(cand) {
					return cand
				}
			}
		} else {
			return g.netInfo.DNSServers[0]
		}
	}
	return "223.5.5.5"
}
func generateDirectAuditBase(dnsServer string) (string, error) {
	doc := map[string]any{
		"log":          map[string]any{"level": "warn", "timestamp": true},
		"experimental": map[string]any{"clash_api": map[string]any{"external_controller": "127.0.0.1:9090"}},
		"dns":          map[string]any{"servers": []map[string]any{{"tag": "dns_local", "type": "udp", "server": cmp.Or(strings.TrimSpace(dnsServer), "223.5.5.5"), "server_port": 53}}, "rules": []any{}, "final": "dns_local", "strategy": "ipv4_only"},
		"inbounds":     []map[string]any{{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895}},
		"outbounds":    []map[string]any{{"type": "direct", "tag": "direct"}},
		"route":        map[string]any{"default_domain_resolver": "dns_local", "auto_detect_interface": true, "default_mark": 1, "rules": []map[string]any{{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}, {"ip_is_private": true, "outbound": "direct"}}, "final": "direct"},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
func (g *ConfigGenerator) Generate() (string, error) { return g.GenerateForPlatform(runtime.GOOS) }
func (g *ConfigGenerator) GenerateForPlatform(platform string) (string, error) {
	resolved, err := ResolvePlatform(platform)
	if err != nil {
		return "", err
	}
	if g == nil || g.config == nil {
		return "", errors.New("配置未初始化")
	}
	ctx, dnsServer := context.Background(), g.resolveLocalDNSServer(resolved == PlatformIOS)
	if g.config.IsDirectAuditMode() && resolved != PlatformIOS {
		raw, err := generateDirectAuditBase(dnsServer)
		if err != nil {
			return "", err
		}
		return g.RunCompilePipeline(raw, resolved)
	}
	if len(g.config.Subs) == 0 {
		if resolved == PlatformIOS {
			return "", errors.New("iOS 客户端配置需要至少配置一条订阅链接")
		}
		return "", errors.New("配置中未找到任何订阅源 (subs 列表为空)；当前主路由已绑定旁路由托管，本机无需生成 sing-box 配置")
	}
	var raw string
	if len(g.config.Subs) == 1 {
		raw, err = g.generateSingleSubscription(ctx, dnsServer, resolved)
	} else {
		raw, err = g.generateMultiSubscription(ctx, dnsServer, resolved)
	}
	if err != nil {
		return "", err
	}
	return g.RunCompilePipeline(raw, resolved)
}
