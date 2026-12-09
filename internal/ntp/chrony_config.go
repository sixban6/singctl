// 文件职责：负责 Chrony 授时源安全校验、配置校验与 chrony.conf 渲染生成。
package ntp

import (
	"fmt"
	"net/netip"
	"regexp"
	"singctl/internal/config"
	"slices"
	"strings"
)

const defaultCloudflareNTS = "time.cloudflare.com"

var (
	validHostLabelRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	privateAllowCIDR = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
		"fe80::/10",
	}
)

type RenderOptions struct {
	SupportsNTS bool
	DriftFile   string
}

func ValidateServerHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 253 {
		return "", fmt.Errorf("invalid NTP server %q", raw)
	}
	if strings.ContainsAny(trimmed, " \t\r\n;\"'`$\\/#") {
		return "", fmt.Errorf("NTP server %q contains forbidden characters", raw)
	}
	if addr, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil && !addr.IsUnspecified() {
		return addr.Unmap().String(), nil
	}
	if !validHostLabelRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid NTP server hostname %q", trimmed)
	}
	return trimmed, nil
}

func sanitizeServerList(servers []string) ([]string, error) {
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		host, err := ValidateServerHost(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one valid NTP server is required")
	}
	return out, nil
}

func ValidateConfig(cfg config.NTPConfig) error {
	if rawProfile := strings.TrimSpace(cfg.Profile); rawProfile != "" {
		if _, ok := config.NormalizeNTPProfile(rawProfile); !ok {
			return fmt.Errorf("invalid NTP profile %q (expected balanced or strict)", cfg.Profile)
		}
	}
	if cfg.MaxDelayMs != 0 && (cfg.MaxDelayMs < 10 || cfg.MaxDelayMs > 500) {
		return fmt.Errorf("max_delay_ms=%d out of valid range [10, 500]", cfg.MaxDelayMs)
	}
	if cfg.MaxDelayRatio != 0 && (cfg.MaxDelayRatio < 1.1 || cfg.MaxDelayRatio > 10.0) {
		return fmt.Errorf("max_delay_ratio=%.2f out of valid range [1.1, 10.0]", cfg.MaxDelayRatio)
	}
	servers, err := sanitizeServerList(cfg.EffectiveServers())
	if err != nil {
		return err
	}
	effectiveTotal := len(servers)
	if cfg.EnableNTS && !slices.Contains(servers, defaultCloudflareNTS) {
		effectiveTotal++
	}
	if minSrc := cfg.EffectiveMinSources(); minSrc > effectiveTotal {
		return fmt.Errorf("min_sources (%d) exceeds configured server count (%d)", minSrc, effectiveTotal)
	}
	return nil
}

func RenderChronyConf(cfg config.NTPConfig, opts RenderOptions) (string, []string, error) {
	if err := ValidateConfig(cfg); err != nil {
		return "", nil, err
	}
	servers, err := sanitizeServerList(cfg.EffectiveServers())
	if err != nil {
		return "", nil, err
	}
	driftFile := strings.TrimSpace(opts.DriftFile)
	if driftFile == "" {
		driftFile = "/var/lib/chrony/drift"
	}
	maxDelaySec := cfg.EffectiveMaxDelaySec()
	maxDelayRatio := cfg.EffectiveMaxDelayRatio()
	minSources := cfg.EffectiveMinSources()

	var (
		b        strings.Builder
		warnings []string
	)
	b.WriteString("# Managed by singctl high-precision NTP (Chrony)\n")
	b.WriteString("# Note: OpenWrt confdir/sourcedir intentionally omitted so upstream pools remain authoritative.\n\n")
	for _, host := range servers {
		fmt.Fprintf(&b, "server %s iburst minpoll 4 maxpoll 6 maxdelay %.3f maxdelayratio %.2f\n", host, maxDelaySec, maxDelayRatio)
	}
	if cfg.EnableNTS {
		if opts.SupportsNTS {
			fmt.Fprintf(&b, "server %s iburst nts\n", defaultCloudflareNTS)
		} else {
			warnings = append(warnings, "当前安装的 chronyd 不支持 NTS 加密校验（如 OpenWrt 轻量版 chrony），已自动跳过 NTS 源以保障正常启动")
			if minSources > len(servers) {
				minSources = len(servers)
			}
		}
	}
	fmt.Fprintf(&b, "\nminsources %d\n", minSources)
	fmt.Fprintf(&b, "driftfile %s\n", driftFile)
	b.WriteString("makestep 0.1 3\n")
	b.WriteString("rtcsync\n")
	b.WriteString("noclientlog\n")
	b.WriteString("logchange 0.5\n\n")
	b.WriteString("# Local management socket/cmdmon only (never exposed to LAN/WAN)\n")
	b.WriteString("bindcmdaddress 127.0.0.1\n")
	b.WriteString("bindcmdaddress ::1\n\n")
	if cfg.EffectiveServeLAN() {
		b.WriteString("# Serve private LAN / Tailscale subnets only (strictly prevent WAN NTP amplification)\n")
		b.WriteString("# Only serve downstream once synced to upstream sources (safe for RTC-less / virtual-RTC devices).\n")
		for _, cidr := range privateAllowCIDR {
			fmt.Fprintf(&b, "allow %s\n", cidr)
		}
	} else {
		b.WriteString("# Client-only mode (do not listen on UDP 123 server port)\n")
		b.WriteString("port 0\n")
	}
	return b.String(), warnings, nil
}
