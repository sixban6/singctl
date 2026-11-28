//go:build linux || darwin || windows

// 文件职责：测试轻量级 Clack 风格终端交互包 internal/common/tui（非 TTY 退化、宽字符对齐、掩码输入、选择与倒计时）。
package tui_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"singctl/internal/common/table"
	"singctl/internal/common/tui"
)

func TestMaskSecret(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"abc", "••••••"},
		{"12345678", "••••••••"},
		{"cf-test-valid-token-1234567890", "cf-t••••••7890"},
	}
	for _, tc := range cases {
		if got := tui.MaskSecret(tc.in); got != tc.want {
			t.Fatalf("MaskSecret(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUI_CardsAndAlignment(t *testing.T) {
	var out bytes.Buffer
	ui := tui.New(strings.NewReader(""), &out)
	ui.Color = false
	ui.RawTTY = false

	ui.Banner("SingCtl 服务端一键部署", "自动探测并减少手动输入")
	ui.Step("正在校验 Cloudflare Token")
	ui.Done("Cloudflare 校验通过", "根域名: example.com", "子域名: los.cdn.example.com")
	ui.Warn("未检测到 SSH 公钥")
	ui.Error("Token 格式有误")
	ui.Callout("获取 Cloudflare Token",
		"1. 打开 "+ui.Link("dash.cloudflare.com", "https://dash.cloudflare.com/profile/api-tokens"),
		"2. Create Token -> Edit zone DNS",
	)
	ui.SummaryCard("部署方案总览", [][2]string{
		{"节点域名", "los.cdn.example.com"},
		{"地区标识", "los"},
		{"Reality SNI", "swdist.apple.com"},
	})

	rendered := out.String()
	for _, want := range []string{
		"SingCtl 服务端一键部署",
		"Cloudflare 校验通过",
		"los.cdn.example.com",
		"https://dash.cloudflare.com/profile/api-tokens",
		"部署方案总览",
		"swdist.apple.com",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered output missing %q:\n%s", want, rendered)
		}
	}

	// 验证所有 SummaryCard 边框行东亚宽字符对齐宽度严格一致
	var cardLines []string
	inCard := false
	for line := range strings.SplitSeq(rendered, "\n") {
		if strings.HasPrefix(line, "╭─ 部署方案总览") {
			inCard = true
		}
		if inCard {
			cardLines = append(cardLines, line)
			if strings.HasPrefix(line, "╰") {
				break
			}
		}
	}
	if len(cardLines) < 5 {
		t.Fatalf("expected >= 5 summary card lines, got %d:\n%s", len(cardLines), rendered)
	}
	wantW := table.StringDisplayWidth(cardLines[0])
	for i, l := range cardLines {
		if gotW := table.StringDisplayWidth(l); gotW != wantW {
			t.Fatalf("summary card line %d width=%d, want %d\nline=%q\ncard:\n%s", i, gotW, wantW, l, strings.Join(cardLines, "\n"))
		}
	}

	// 非 TTY 默认不输出 OSC 8 转义序列，启用 Color+RawTTY 后输出标准 OSC 8 超链接
	if plain := ui.Link("Token页面", "https://dash.cloudflare.com"); strings.Contains(plain, "\x1b]8;;") || !strings.Contains(plain, "https://dash.cloudflare.com") {
		t.Fatalf("non-TTY Link unexpected output: %q", plain)
	}
	ui.Color = true
	ui.RawTTY = true
	if osc8 := ui.Link("Token页面", "https://dash.cloudflare.com"); !strings.Contains(osc8, "\x1b]8;;https://dash.cloudflare.com\x07") {
		t.Fatalf("TTY Link missing OSC 8 sequence: %q", osc8)
	}
}

func TestUI_InteractivePromptsSharedReader(t *testing.T) {
	input := strings.Join([]string{
		"my-secret-token",
		"",
		"custom-sni.example.com",
		"99",
		"2",
		"",
		"e",
		"q",
	}, "\n") + "\n"

	var out bytes.Buffer
	ui := tui.New(strings.NewReader(input), &out)

	tok, ok := ui.PromptSecret("请输入 Token", "")
	if !ok || tok != "my-secret-token" {
		t.Fatalf("PromptSecret = (%q, %v), want my-secret-token", tok, ok)
	}

	defVal, ok := ui.PromptLine("地区标识", "los")
	if !ok || defVal != "los" {
		t.Fatalf("PromptLine default = (%q, %v), want los", defVal, ok)
	}

	sni, ok := ui.PromptLine("SNI", "swdist.apple.com")
	if !ok || sni != "custom-sni.example.com" {
		t.Fatalf("PromptLine override = (%q, %v), want custom-sni.example.com", sni, ok)
	}

	idx, ok := ui.PromptSelect("请选择根域名", []tui.SelectOption{
		{Label: "example.com", Hint: "los.cdn.example.com"},
		{Label: "example.org", Hint: "los.cdn.example.org"},
	}, 0)
	if !ok || idx != 1 {
		t.Fatalf("PromptSelect = (%d, %v), want (1, true)", idx, ok)
	}

	if act := ui.CountdownConfirm(t.Context(), 3, "自动开始部署"); act != tui.ActionProceed {
		t.Fatalf("CountdownConfirm empty enter = %q, want proceed", act)
	}
	if act := ui.CountdownConfirm(t.Context(), 3, "自动开始部署"); act != tui.ActionEdit {
		t.Fatalf("CountdownConfirm 'e' = %q, want edit", act)
	}
	if act := ui.CountdownConfirm(t.Context(), 3, "自动开始部署"); act != tui.ActionQuit {
		t.Fatalf("CountdownConfirm 'q' = %q, want quit", act)
	}
	// EOF fallback cleanly returns proceed
	if act := ui.CountdownConfirm(t.Context(), 3, "自动开始部署"); act != tui.ActionProceed {
		t.Fatalf("CountdownConfirm EOF = %q, want proceed", act)
	}
}

func TestUI_SpinAndConcurrentRace(t *testing.T) {
	var out bytes.Buffer
	ui := tui.New(strings.NewReader(""), &out)

	wantErr := errors.New("boom")
	if err := ui.Spin(t.Context(), "探测中", func() error { return nil }); err != nil {
		t.Fatalf("Spin nil failed: %v", err)
	}
	if err := ui.Spin(t.Context(), "探测失败", func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("Spin err = %v, want %v", err, wantErr)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ui.Step("并发渲染")
			ui.Done("完成", "细节")
		})
	}
	wg.Wait()
	_ = context.Background()
}
