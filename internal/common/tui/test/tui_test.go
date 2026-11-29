//go:build linux || darwin || windows

// 文件职责：测试轻量级 Clack 风格终端交互包 internal/common/tui（非 TTY 退化、宽字符对齐、掩码输入、选择与倒计时）。
package tui_test

import (
	"bytes"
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

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}

func assertBoxAligned(t *testing.T, rendered, startToken string, minLines int) {
	t.Helper()
	var lines []string
	for in := false; rendered != ""; {
		var line string
		line, rendered, _ = strings.Cut(rendered, "\n")
		if in = in || strings.Contains(line, startToken); in {
			if lines = append(lines, line); strings.Contains(line, "╰") {
				break
			}
		}
	}
	chk(t, len(lines) >= minLines, len(lines), minLines)
	for i, l := range lines {
		chk(t, table.StringDisplayWidth(l) == table.StringDisplayWidth(lines[0]), i, l)
	}
}

func TestMaskSecret_CardsPromptsAndProgress(t *testing.T) {
	for _, tc := range [][2]string{{"", ""}, {"abc", "••••••"}, {"12345678", "••••••••"}, {"cf-test-valid-token-1234567890", "cf-t••••••7890"}} {
		chk(t, tui.MaskSecret(tc[0]) == tc[1], tc)
	}
	var out bytes.Buffer
	ui := tui.New(strings.NewReader(""), &out)
	ui.Banner("SingCtl 服务端一键部署", "自动探测并减少手动输入")
	ui.Step("正在校验 Cloudflare Token")
	ui.Done("Cloudflare 校验通过", "根域名: example.com", "子域名: los.cdn.example.com")
	ui.Warn("未检测到 SSH 公钥")
	ui.Error("Token 格式有误")
	ui.Callout("获取 Cloudflare Token", "1. 打开 "+ui.Link("dash.cloudflare.com", "https://dash.cloudflare.com/profile/api-tokens"))
	ui.SummaryCard("部署方案总览", [][2]string{{"节点域名", "los.cdn.example.com"}, {"地区标识", "los"}, {"Reality SNI", "swdist.apple.com"}})
	rendered := out.String()
	for _, w := range []string{"SingCtl 服务端一键部署", "Cloudflare 校验通过", "los.cdn.example.com", "https://dash.cloudflare.com/profile/api-tokens", "部署方案总览", "swdist.apple.com"} {
		chk(t, strings.Contains(rendered, w), w)
	}
	assertBoxAligned(t, rendered, "╭─ 部署方案总览", 5)
	plain := ui.Link("Token页面", "https://dash.cloudflare.com")
	ui.Color, ui.RawTTY = true, true
	chk(t, !strings.Contains(plain, "\x1b]8;;") && strings.Contains(plain, "https://dash.cloudflare.com") && strings.Contains(ui.Link("Token页面", "https://dash.cloudflare.com"), "\x1b]8;;https://dash.cloudflare.com\x07"), "Link TTY")
	var pOut bytes.Buffer
	pui := tui.New(strings.NewReader("my-secret-token\n\ncustom-sni.example.com\n99\n2\n\ne\nq\n"), &pOut)
	tok, ok1 := pui.PromptSecret("请输入 Token", "")
	defVal, ok2 := pui.PromptLine("地区标识", "los")
	sni, ok3 := pui.PromptLine("SNI", "swdist.apple.com")
	idx, ok4 := pui.PromptSelect("请选择根域名", []tui.SelectOption{{Label: "example.com", Hint: "a"}, {Label: "example.org", Hint: "b"}}, 0)
	wantErr := errors.New("boom")
	chk(t, ok1 && tok == "my-secret-token" && ok2 && defVal == "los" && ok3 && sni == "custom-sni.example.com" && ok4 && idx == 1 &&
		pui.Spin(t.Context(), "ok", func() error { return nil }) == nil && errors.Is(pui.Spin(t.Context(), "fail", func() error { return wantErr }), wantErr), "prompt/spin")
	for _, want := range []string{string(tui.ActionProceed), string(tui.ActionEdit), string(tui.ActionQuit), string(tui.ActionProceed)} {
		chk(t, string(pui.CountdownConfirm(t.Context(), 3, "自动开始部署")) == want, want)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { pui.Step("并发渲染"); pui.Done("完成", "细节") })
	}
	wg.Wait()
	var colorOut bytes.Buffer
	cui := tui.New(strings.NewReader(""), &colorOut)
	cui.Color, cui.RawTTY, cui.Width = true, true, 100
	cui.NoticeStep("请核对关键配置")
	cui.WarnCallout("SSH 公钥防锁死核对", cui.Danger("后续将禁用密码登录！"), "点击链接: "+cui.Link("dash.example.com", "https://dash.example.com/very/long/api-tokens/path"))
	cui.DangerCallout("高危防锁死警告", "未检测到任何公钥")
	cui.SummaryCard("凭证卡片", [][2]string{{"初始密码", cui.Highlight("Secr3tPass!")}})
	longShare := "hysteria2://test-user-credential@node.example.com:443/?sni=swdist.apple.com#example-long-node-tag"
	cui.CopyableBlock("节点直连分享链接", [][2]string{{"Hysteria 2", longShare}})
	cui.Outro("全部部署已完成")
	got, foundShare := colorOut.String(), false
	for _, w := range []string{"\x1b[1;93m", "\x1b[1;91m", "\x1b[1;41;97m", "[必核对]", "[高危]", "Secr3tPass!", longShare, "╰─"} {
		chk(t, strings.Contains(got, w), w)
	}
	for line := range strings.SplitSeq(got, "\n") {
		if strings.Contains(line, longShare) {
			foundShare = true
			chk(t, !strings.Contains(line, "│") && strings.TrimSpace(line) == longShare, line)
		}
	}
	chk(t, foundShare, "missing longShare")
	assertBoxAligned(t, got, "SSH 公钥防锁死核对", 4)
	logPath, failLog := filepath.Join(t.TempDir(), "deploy.log"), filepath.Join(t.TempDir(), "fail.log")
	var termOut, failOut bytes.Buffer
	sp := tui.NewStepProgress(tui.New(strings.NewReader(""), &termOut), 2, logPath, false)
	defer sp.Close()
	_ = sp.RunStep(t.Context(), "环境预检与 BBR 内核调优", func(w *tui.CaptureBuffer) error {
		for range 4 {
			wg.Go(func() { _, _ = fmt.Fprintln(w, "NOISY_APT_TRACE_LINE") })
		}
		wg.Wait()
		return nil
	})
	_ = sp.RunStep(t.Context(), "部署 Caddy 网关与 TLS 证书", func(w *tui.CaptureBuffer) error { _, _ = fmt.Fprintln(w, "NOISY_SYSTEMD_LINE"); return nil })
	sp.Finish("全组件自动部署完成")
	_ = sp.Close()
	termStr := termOut.String()
	var stepLines []string
	for line := range strings.SplitSeq(strings.TrimSpace(termStr), "\n") {
		if strings.Contains(line, "│  ✓") {
			stepLines = append(stepLines, line)
		}
	}
	rawLog, _ := os.ReadFile(logPath)
	st, sErr := os.Stat(logPath)
	chk(t, !strings.Contains(termStr, "NOISY_APT_TRACE_LINE") && !strings.Contains(termStr, "NOISY_SYSTEMD_LINE") && strings.Contains(termStr, "100%") &&
		len(stepLines) == 2 && table.StringDisplayWidth(stepLines[0]) == table.StringDisplayWidth(stepLines[1]) && sErr == nil && st.Mode().Perm() == 0600 && strings.Contains(string(rawLog), "NOISY_APT_TRACE_LINE"), "StepProgress")
	fsp := tui.NewStepProgress(tui.New(strings.NewReader(""), &failOut), 3, failLog, false)
	defer fsp.Close()
	chk(t, errors.Is(fsp.RunStep(t.Context(), "部署 Caddy 网关", func(w *tui.CaptureBuffer) error {
		for i := 1; i <= 40; i++ {
			_, _ = fmt.Fprintf(w, "step output line %02d\n", i)
		}
		_, _ = fmt.Fprintln(w, "FATAL_CAUSE_PORT_443_CONFLICT")
		return wantErr
	}), wantErr), "RunStep err")
	for _, w := range []string{"✕", "部署 Caddy 网关", "FATAL_CAUSE_PORT_443_CONFLICT", "boom", failLog} {
		chk(t, strings.Contains(failOut.String(), w), w)
	}
}
