//go:build !lite

// 文件职责：验证标准完整版服务端核心配置面板（ShowUnifiedServerPanel）的终端输出字段完整性。
package test

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/deploy"
)

func TestShowUnifiedServerPanel(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{
			NodeDomain:     "node.example.com",
			SubstoreDomain: "sub.example.com",
			CFDNSKey:       "dummy_token",
			WebAdmin: config.WebAdminConfig{
				Enabled:  true,
				Port:     8092,
				Path:     "/sr/abcdef1234567890abcdef12",
				Username: "admin",
				Password: "TestPassword123",
			},
		},
	}

	sbs := &deploy.SingBoxServer{
		ShareLinkHy2:   "hysteria2://test-hy2-link",
		ShareLinkVless: "vless://test-vless-link",
	}

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	cmd.ShowUnifiedServerPanel(cfg, sbs, nil, "📌 SingCtl 服务端核心配置与连接信息")

	_ = w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	output := buf.String()

	// 1. Verify header title
	if !strings.Contains(output, "📌 SingCtl 服务端核心配置与连接信息") {
		t.Errorf("missing header title in output:\n%s", output)
	}

	// 2. Verify WebAdmin credentials & URL
	if !strings.Contains(output, "专属管理控制台 (核心 Web 后台入口)") {
		t.Errorf("missing WebAdmin panel header in output:\n%s", output)
	}
	if !strings.Contains(output, "https://sub.example.com/sr/abcdef1234567890abcdef12/") {
		t.Errorf("missing WebAdmin access URL in output:\n%s", output)
	}
	if !strings.Contains(output, "admin") || !strings.Contains(output, "TestPassword123") {
		t.Errorf("missing username or password in output:\n%s", output)
	}

	// 3. Verify node links
	if !strings.Contains(output, "hysteria2://test-hy2-link") || !strings.Contains(output, "vless://test-vless-link") {
		t.Errorf("missing node share links in output:\n%s", output)
	}

	// 4. Verify subscription URL
	if !strings.Contains(output, "https://sub.example.com/api/substore/download/singctl") {
		t.Errorf("missing subscription download URL in output:\n%s", output)
	}

	// 5. Verify maintenance commands
	if !strings.Contains(output, "singctl doctor") || !strings.Contains(output, "singctl sr info") {
		t.Errorf("missing maintenance commands in output:\n%s", output)
	}

	// 6. Verify unified Clack TUI formatting & copyable share link layout
	if strings.Contains(output, "══════════════════════════════════════════════════════════════════════════") {
		t.Errorf("legacy double-line separator must be replaced with Clack TUI cards:\n%s", output)
	}
	for _, want := range []string{"╭─", "╰", "╰─"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing unified Clack TUI border/outro %q:\n%s", want, output)
		}
	}
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, "hysteria2://test-hy2-link") && (strings.Contains(line, "│") || strings.TrimSpace(line) != "hysteria2://test-hy2-link") {
			t.Errorf("share link line must be pure link + indentation without any vertical box rail for clean triple-click copy: %q", line)
		}
	}

	// 7. Verify in-rail mode suppresses duplicate top Banner (╭─) so the vertical rail stays unbroken
	oldStdout2 := os.Stdout
	r2, w2, _ := os.Pipe()
	os.Stdout = w2
	cmd.ShowUnifiedServerPanelInRail(cfg, sbs, nil, "📌 SingCtl 服务端核心配置与连接信息", true)
	_ = w2.Close()
	os.Stdout = oldStdout2
	var buf2 bytes.Buffer
	_, _ = io.Copy(&buf2, r2)
	railOut := buf2.String()
	if strings.Contains(railOut, "╭─ 📌 SingCtl") {
		t.Errorf("in-rail mode must not start a duplicate top banner:\n%s", railOut)
	}
	if !strings.Contains(railOut, "◆ 📌 SingCtl") || !strings.Contains(railOut, "╰─") {
		t.Errorf("in-rail mode should continue rail with ◆ node and close with ╰─:\n%s", railOut)
	}
}
