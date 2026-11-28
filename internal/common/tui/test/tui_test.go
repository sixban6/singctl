//go:build linux || darwin || windows

// 文件职责：测试轻量级 Clack 风格终端交互包 internal/common/tui（非 TTY 退化、宽字符对齐、掩码输入、选择与倒计时）。
package tui_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

	// 验证所有 SummaryCard 边框行（挂在 │ 导轨下）东亚宽字符对齐宽度严格一致
	var cardLines []string
	inCard := false
	for line := range strings.SplitSeq(rendered, "\n") {
		if strings.Contains(line, "╭─ 部署方案总览") {
			inCard = true
		}
		if inCard {
			cardLines = append(cardLines, line)
			if strings.Contains(line, "╰") {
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

func TestUI_HighContrastCalloutsAndCopyableBlock(t *testing.T) {
	var colorOut bytes.Buffer
	ui := tui.New(strings.NewReader(""), &colorOut)
	ui.Color = true
	ui.RawTTY = true
	ui.Width = 100

	ui.NoticeStep("请核对关键配置")
	ui.WarnCallout("SSH 公钥防锁死核对",
		ui.Danger("后续将禁用密码登录！"),
		"点击链接: "+ui.Link("dash.example.com", "https://dash.example.com/very/long/api-tokens/path"),
	)
	ui.DangerCallout("高危防锁死警告", "未检测到任何公钥")
	ui.SummaryCard("凭证卡片", [][2]string{
		{"初始密码", ui.Highlight("Secr3tPass!")},
	})
	longShare := "hysteria2://test-user-credential@node.example.com:443/?sni=swdist.apple.com#example-long-node-tag"
	ui.CopyableBlock("节点直连分享链接", [][2]string{
		{"Hysteria 2", longShare},
	})
	ui.Outro("全部部署已完成")

	got := colorOut.String()
	for _, want := range []string{
		"\x1b[1;93m", // 亮黄粗体
		"\x1b[1;91m", // 亮红粗体
		"\x1b[1;41;97m",
		"[必核对]",
		"[高危]",
		"Secr3tPass!",
		longShare,
		"╰─",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("color output missing %q:\n%s", want, got)
		}
	}

	// CopyableBlock 中的长链接行应独立成行且无前后竖边框，确保三击只复制纯链接
	foundShareLine := false
	for line := range strings.SplitSeq(got, "\n") {
		if strings.Contains(line, longShare) {
			foundShareLine = true
			if strings.Contains(line, "│") || strings.TrimSpace(line) != longShare {
				t.Fatalf("share link line must contain only indentation + pure link, got %q", line)
			}
		}
	}
	if !foundShareLine {
		t.Fatalf("missing longShare line in output:\n%s", got)
	}

	// 验证含 OSC 8 超链接的 WarnCallout 各框行显示宽度完全一致
	var boxLines []string
	inBox := false
	for line := range strings.SplitSeq(got, "\n") {
		if strings.Contains(line, "╭─") && strings.Contains(line, "SSH 公钥防锁死核对") {
			inBox = true
		}
		if inBox {
			boxLines = append(boxLines, line)
			if strings.Contains(line, "╰") {
				break
			}
		}
	}
	if len(boxLines) < 4 {
		t.Fatalf("expected >=4 warn box lines, got %d:\n%s", len(boxLines), got)
	}
	wantW := table.StringDisplayWidth(boxLines[0])
	for i, l := range boxLines {
		if w := table.StringDisplayWidth(l); w != wantW {
			t.Fatalf("OSC8 box line %d visual width=%d, want %d\nline=%q", i, w, wantW, l)
		}
	}
}

func TestStepProgress_SuccessAndFailureBurst(t *testing.T) {
	t.Run("quiet_success_hides_noise_and_writes_0600_log", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "deploy.log")
		var termOut bytes.Buffer
		ui := tui.New(strings.NewReader(""), &termOut)
		ui.Color = false
		ui.RawTTY = false

		sp := tui.NewStepProgress(ui, 2, logPath, false)
		defer sp.Close()

		if err := sp.RunStep(t.Context(), "环境预检与 BBR 内核调优", func(w *tui.CaptureBuffer) error {
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					_, _ = fmt.Fprintln(w, "NOISY_APT_TRACE_LINE")
				})
			}
			wg.Wait()
			return nil
		}); err != nil {
			t.Fatalf("step 1 failed: %v", err)
		}
		if err := sp.RunStep(t.Context(), "部署 Caddy 网关与 TLS 证书", func(w *tui.CaptureBuffer) error {
			_, _ = fmt.Fprintln(w, "NOISY_SYSTEMD_LINE")
			return nil
		}); err != nil {
			t.Fatalf("step 2 failed: %v", err)
		}
		sp.Finish("全组件自动部署完成")
		_ = sp.Close()

		termStr := termOut.String()
		if strings.Contains(termStr, "NOISY_APT_TRACE_LINE") || strings.Contains(termStr, "NOISY_SYSTEMD_LINE") {
			t.Fatalf("quiet mode leaked noisy command output to terminal:\n%s", termStr)
		}
		for _, want := range []string{"[1/2]", "[2/2]", "环境预检与 BBR 内核调优", "部署 Caddy 网关与 TLS 证书", "✓", "◆", "100%"} {
			if !strings.Contains(termStr, want) {
				t.Fatalf("progress terminal output missing %q:\n%s", want, termStr)
			}
		}

		// 验证已完成步骤折叠进度条、耗时固定 1 位小数秒、且混排中英文显示宽度严格齐平
		var stepLines []string
		for line := range strings.SplitSeq(strings.TrimSpace(termStr), "\n") {
			if strings.Contains(line, "│  ✓") {
				stepLines = append(stepLines, line)
				if strings.Contains(line, "50%") || strings.Contains(line, "█") || strings.Contains(line, "ms") {
					t.Fatalf("completed step line should fold bar and use uniform seconds format: %q", line)
				}
			}
		}
		if len(stepLines) != 2 {
			t.Fatalf("expected 2 folded completed step lines, got %d:\n%s", len(stepLines), termStr)
		}
		if w0, w1 := table.StringDisplayWidth(stepLines[0]), table.StringDisplayWidth(stepLines[1]); w0 != w1 {
			t.Fatalf("CJK/ASCII step lines misaligned: w0=%d w1=%d\nline0=%q\nline1=%q", w0, w1, stepLines[0], stepLines[1])
		}

		st, err := os.Stat(logPath)
		if err != nil {
			t.Fatalf("stat deploy log: %v", err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("deploy log perm = %04o, want 0600", st.Mode().Perm())
		}
		rawLog, _ := os.ReadFile(logPath)
		if !strings.Contains(string(rawLog), "NOISY_APT_TRACE_LINE") || !strings.Contains(string(rawLog), "NOISY_SYSTEMD_LINE") {
			t.Fatalf("deploy log file missing captured output:\n%s", string(rawLog))
		}
	})

	t.Run("failure_bursts_tail_and_error_callout", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "fail.log")
		var termOut bytes.Buffer
		ui := tui.New(strings.NewReader(""), &termOut)
		ui.Color = false
		ui.RawTTY = false

		sp := tui.NewStepProgress(ui, 3, logPath, false)
		defer sp.Close()

		wantErr := errors.New("exit status 1: caddy validate failed")
		err := sp.RunStep(t.Context(), "部署 Caddy 网关", func(w *tui.CaptureBuffer) error {
			for i := 1; i <= 40; i++ {
				_, _ = fmt.Fprintf(w, "step output line %02d\n", i)
			}
			_, _ = fmt.Fprintln(w, "FATAL_CAUSE_PORT_443_CONFLICT")
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("RunStep err = %v, want %v", err, wantErr)
		}

		termStr := termOut.String()
		for _, want := range []string{"✕", "部署 Caddy 网关", "FATAL_CAUSE_PORT_443_CONFLICT", "caddy validate failed", logPath} {
			if !strings.Contains(termStr, want) {
				t.Fatalf("failure burst missing %q:\n%s", want, termStr)
			}
		}
	})
}
