//go:build !lite

// 文件职责：验证标准完整版专属的运营商 VPS 选型百科输出（非 lite 构建）。
package netdiag_test

import (
	"strings"
	"testing"

	"singctl/internal/netdiag"
)

func TestCarrierBuyingGuideAndTailoredAdvice(t *testing.T) {
	for _, isp := range []*netdiag.ISPInfo{
		nil,
		{Type: netdiag.ISPTelecom, Country: "CN", Region: "SH", City: "Shanghai", IP: "198.51.100.1"},
		{Type: netdiag.ISPUnicom, Country: "CN", Region: "BJ", City: "Beijing", IP: "198.51.100.2"},
		{Type: netdiag.ISPMobile, Country: "CN", Region: "GD", City: "Shenzhen", IP: "198.51.100.3"},
		{Type: netdiag.ISPOverseas, Country: "US", IP: "203.0.113.5"},
	} {
		if strings.TrimSpace(netdiag.GetTailoredCarrierAdvice(isp)) == "" {
			t.Fatalf("empty carrier guide for %+v", isp)
		}
	}
}
