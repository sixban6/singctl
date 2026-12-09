// 文件职责：定义纯内网 HTTPS 反向代理配置模型（LANHTTPSConfig/LANHTTPSRoute）与默认值、深拷贝辅助方法。
package config

import (
	"slices"
	"strings"
)

const (
	LANHTTPSCertModeLocalCA = "local_ca"
	LANHTTPSCertModeACMECF  = "acme_cf"
)

type LANHTTPSRoute struct {
	Host               string `yaml:"host" json:"host"`
	Target             string `yaml:"target" json:"target"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty" json:"insecureSkipVerify,omitempty"`
	Enabled            *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

func (r LANHTTPSRoute) IsEnabled() bool { return boolPtrOrTrue(r.Enabled) }

type LANHTTPSConfig struct {
	Enabled        bool            `yaml:"enabled,omitempty" json:"enabled"`
	ListenPort     int             `yaml:"listen_port,omitempty" json:"listenPort,omitempty"`
	CertMode       string          `yaml:"cert_mode,omitempty" json:"certMode,omitempty"`
	Domain         string          `yaml:"domain,omitempty" json:"domain,omitempty"`
	CFDNSKey       string          `yaml:"cf_dns_key,omitempty" json:"cfDnsKey,omitempty"`
	AutoHomeDomain *bool           `yaml:"auto_home_domain,omitempty" json:"autoHomeDomain,omitempty"`
	Routes         []LANHTTPSRoute `yaml:"routes,omitempty" json:"routes,omitempty"`
	ExcludedHosts  []string        `yaml:"excluded_hosts,omitempty" json:"excludedHosts,omitempty"`
}

func NormalizeExcludedHosts(hosts []string) []string {
	if len(hosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func (l LANHTTPSConfig) EffectiveListenPort() int {
	if l.ListenPort > 0 && l.ListenPort <= 65535 {
		return l.ListenPort
	}
	return 443
}

func (l LANHTTPSConfig) EffectiveCertMode() string {
	switch strings.ToLower(strings.TrimSpace(l.CertMode)) {
	case LANHTTPSCertModeACMECF:
		return LANHTTPSCertModeACMECF
	default:
		return LANHTTPSCertModeLocalCA
	}
}

func (l LANHTTPSConfig) EffectiveAutoHomeDomain() bool { return boolPtrOrTrue(l.AutoHomeDomain) }

func (l *LANHTTPSConfig) SetAutoHomeDomain(v bool) {
	if l != nil {
		setDefaultTrueBoolPtr(&l.AutoHomeDomain, v)
	}
}

func (l LANHTTPSConfig) IsEmpty() bool {
	return !l.Enabled && l.ListenPort == 0 && strings.TrimSpace(l.CertMode) == "" &&
		strings.TrimSpace(l.Domain) == "" && strings.TrimSpace(l.CFDNSKey) == "" &&
		l.AutoHomeDomain == nil && len(l.Routes) == 0 && len(l.ExcludedHosts) == 0
}

func (l LANHTTPSConfig) Clone() LANHTTPSConfig {
	out := l
	out.AutoHomeDomain = cloneBoolPtr(l.AutoHomeDomain)
	out.Routes = cloneSliceWith(l.Routes, func(r LANHTTPSRoute) LANHTTPSRoute {
		r.Enabled = cloneBoolPtr(r.Enabled)
		return r
	})
	_ = slices.Clip(out.Routes)
	out.ExcludedHosts = slices.Clone(l.ExcludedHosts)
	return out
}
