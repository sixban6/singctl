// 文件职责：提供零重依赖 Clack 风格现代终端交互微组件（竖向导轨、宽字符对齐卡片、掩码输入、方向键单选、旋转加载与倒计时确认）。
package tui

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"singctl/internal/common/table"
)

const (
	ansiReset        = "\x1b[0m"
	ansiBold         = "\x1b[1m"
	ansiDim          = "\x1b[2m"
	ansiRed          = "\x1b[31m"
	ansiGreen        = "\x1b[32m"
	ansiYellow       = "\x1b[33m"
	ansiCyan         = "\x1b[36m"
	ansiBrightRed    = "\x1b[1;91m"
	ansiBrightGreen  = "\x1b[1;92m"
	ansiBrightYellow = "\x1b[1;93m"
	ansiBrightCyan   = "\x1b[1;96m"
	ansiBgRedWhite   = "\x1b[1;41;97m"
)

// SelectOption 描述单选控件中的一项候选。
type SelectOption struct {
	Label string
	Hint  string
}

// CountdownAction 表示 Deployment Summary Card 倒计时确认结果。
type CountdownAction string

const (
	ActionProceed CountdownAction = "proceed"
	ActionEdit    CountdownAction = "edit"
	ActionQuit    CountdownAction = "quit"
)

// UI 提供并发安全、自动适应 TTY 与管道退化的 Clack 风格终端交互原语。
type UI struct {
	In      io.Reader
	Out     io.Writer
	Color   bool
	RawTTY  bool
	NoDelay bool
	Width   int

	reader *bufio.Reader
	mu     sync.Mutex
}

// New 创建终端 UI 实例，自动检测 TTY 色彩能力、Raw 键盘能力及终端列宽。
func New(in io.Reader, out io.Writer) *UI {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	inFile, inIsFile := in.(*os.File)
	outFile, outIsFile := out.(*os.File)

	outTTY := outIsFile && isTerminalFD(int(outFile.Fd()))
	inTTY := inIsFile && isTerminalFD(int(inFile.Fd()))
	colorEnabled := outTTY && os.Getenv("NO_COLOR") == "" && !strings.EqualFold(os.Getenv("TERM"), "dumb")

	width := 80
	if outTTY {
		width = terminalWidthFD(int(outFile.Fd()))
	}

	return &UI{
		In:     in,
		Out:    out,
		Color:  colorEnabled,
		RawTTY: outTTY && inTTY,
		Width:  width,
		reader: bufio.NewReader(in),
	}
}

// MaskSecret 对密钥或 Token 执行头尾保留掩码脱敏，防止屏幕录像/肩窥泄露。
func MaskSecret(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= 6 {
		return "••••••"
	}
	if len(runes) <= 8 {
		return strings.Repeat("•", len(runes))
	}
	return string(runes[:4]) + "••••••" + string(runes[len(runes)-4:])
}

func (u *UI) style(code, text string) string {
	if !u.Color || text == "" || code == "" {
		return text
	}
	return code + text + ansiReset
}

// Highlight 使用高对比度亮黄粗体强调需要重点关注的凭证或选项。
func (u *UI) Highlight(text string) string {
	return u.style(ansiBrightYellow, text)
}

// Danger 使用高对比度亮红粗体强调高风险或不可逆操作提示。
func (u *UI) Danger(text string) string {
	return u.style(ansiBrightRed, text)
}

// NoticeStep 输出醒目的亮黄色决策节点，提醒用户此处需要仔细核对或选择。
func (u *UI) NoticeStep(title string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiBrightYellow, "◆"), u.style(ansiBrightYellow, title))
}

func (u *UI) readLine() (string, bool) {
	if u.reader == nil {
		u.reader = bufio.NewReader(u.In)
	}
	line, err := u.reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", false
	}
	return strings.TrimSpace(line), true
}

func (u *UI) inFD() (int, *os.File, bool) {
	f, ok := u.In.(*os.File)
	if !ok || !u.RawTTY {
		return -1, nil, false
	}
	return int(f.Fd()), f, true
}

// Link 返回支持现代终端点击跳转的 OSC 8 超链接，并在纯文本环境下退化为普通 URL。
func (u *UI) Link(label, url string) string {
	cleanURL := strings.TrimSpace(url)
	cleanLabel := strings.TrimSpace(label)
	if cleanURL == "" {
		return cleanLabel
	}
	if u.Color && u.RawTTY {
		disp := cmp.Or(cleanLabel, cleanURL)
		return fmt.Sprintf("\x1b]8;;%s\x07%s\x1b]8;;\x07", cleanURL, disp)
	}
	if cleanLabel == "" || cleanLabel == cleanURL {
		return cleanURL
	}
	return fmt.Sprintf("%s (%s)", cleanLabel, cleanURL)
}

// Banner 渲染 Clack 风格顶部引导头与纵线起笔。
func (u *UI) Banner(title, subtitle string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.Out)
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan+ansiBold, "╭─"), u.style(ansiBold, title))
	if strings.TrimSpace(subtitle) != "" {
		fmt.Fprintf(u.Out, "%s  %s\n", u.style(ansiDim, "│"), u.style(ansiDim, subtitle))
	}
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

// Step 输出正在进行中的步骤节点。
func (u *UI) Step(title string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title))
}

// Done 输出已完成的绿色菱形节点及其精简详情行。
func (u *UI) Done(title string, details ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiGreen, "◆"), title)
	for _, d := range details {
		if strings.TrimSpace(d) != "" {
			fmt.Fprintf(u.Out, "%s  %s\n", u.style(ansiDim, "│"), u.style(ansiDim, d))
		}
	}
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

// Warn 输出就地告警节点（▲）。
func (u *UI) Warn(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiYellow, "▲"), u.style(ansiYellow, msg))
}

// Error 输出导轨内红字就地错误提示（✕）。
func (u *UI) Error(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s  %s\n", u.style(ansiDim, "│"), u.style(ansiRed, "✕ "+msg))
}

func (u *UI) renderBoxStyled(linePrefix, borderColor, badge, badgeColor, titleColor, title string, contents []string) {
	plainHeader := title
	styledHeader := u.style(titleColor, title)
	if strings.TrimSpace(badge) != "" {
		plainHeader = badge + " " + title
		styledHeader = u.style(badgeColor, badge) + " " + u.style(titleColor, title)
	}

	maxContentW := 44
	titleW := table.StringDisplayWidth(plainHeader)
	if tw := titleW + 6; tw > maxContentW {
		maxContentW = tw
	}
	for _, c := range contents {
		if w := table.StringDisplayWidth(c) + 4; w > maxContentW {
			maxContentW = w
		}
	}
	maxCap := max(u.Width-table.StringDisplayWidth(linePrefix)-2, 52)
	if !u.RawTTY && maxCap < 100 {
		maxCap = 100
	}
	if maxCap < titleW+6 {
		maxCap = titleW + 6
	}
	if maxContentW > maxCap {
		maxContentW = maxCap
	}

	dashCount := max(maxContentW-titleW-3, 2)
	top := u.style(borderColor, "╭─ ") + styledHeader + u.style(borderColor, " "+strings.Repeat("─", dashCount)+"╮")
	bottom := u.style(borderColor, "╰"+strings.Repeat("─", maxContentW)+"╯")
	leftWall := u.style(borderColor, "│")
	rightWall := u.style(borderColor, "│")

	fmt.Fprintln(u.Out, linePrefix+top)
	for _, c := range contents {
		clipped := table.TruncateWidth(c, maxContentW-4)
		padded := table.PadString("  "+clipped, maxContentW, table.AlignLeft)
		fmt.Fprintln(u.Out, linePrefix+leftWall+padded+rightWall)
	}
	fmt.Fprintln(u.Out, linePrefix+bottom)
}

// Callout 在步骤导轨内部绘制圆角精简引导卡片。
func (u *UI) Callout(title string, lines ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", ansiDim, "", "", ansiBold, title, lines)
}

// WarnCallout 绘制高对比度亮黄边框「必核对」提示卡片。
func (u *UI) WarnCallout(title string, lines ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", ansiBrightYellow, "[必核对]", ansiBrightYellow, ansiBrightYellow, title, lines)
}

// DangerCallout 绘制高对比度红底白字徽标 + 亮红边框「高危/错误诊断」卡片。
func (u *UI) DangerCallout(title string, lines ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", ansiBrightRed, "[高危]", ansiBgRedWhite, ansiBrightRed, title, lines)
}

// SummaryCard 绘制挂在 Clack 导轨下、东亚宽字符严格对齐的方案总览/交付凭证卡片。
func (u *UI) SummaryCard(title string, rows [][2]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	keyW := 10
	for _, r := range rows {
		if kw := table.StringDisplayWidth(r[0]); kw > keyW {
			keyW = kw
		}
	}
	lines := make([]string, 0, len(rows))
	for _, r := range rows {
		k := table.PadString(r[0], keyW, table.AlignLeft)
		lines = append(lines, k+"  "+r[1])
	}
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", ansiCyan, "", "", ansiBold, title, lines)
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

// CopyableBlock 绘制无竖边框的独立分享链接区块，确保长链接三击整行复制绝不带走边框或前缀字符。
func (u *UI) CopyableBlock(title string, rows [][2]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◆"), u.style(ansiBold, title))
	for _, r := range rows {
		if strings.TrimSpace(r[1]) == "" {
			continue
		}
		fmt.Fprintf(u.Out, "%s  %s\n", u.style(ansiDim, "│"), u.style(ansiBold, "• "+r[0]))
		fmt.Fprintf(u.Out, "     %s\n", r[1])
	}
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

// Outro 输出 Clack 导轨结束尾笔。
func (u *UI) Outro(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s\n\n", u.style(ansiBrightGreen, "╰─ "+msg))
}

// Spin 执行耗时检查并在 TTY 终端上原地展示 Braille 旋转动画。
func (u *UI) Spin(ctx context.Context, msg string, fn func() error) error {
	if fn == nil {
		return nil
	}
	if !u.RawTTY {
		return fn()
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		idx := 0
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		for {
			u.mu.Lock()
			fmt.Fprintf(u.Out, "\r\x1b[2K%s %s", u.style(ansiCyan, frames[idx%len(frames)]), msg)
			u.mu.Unlock()
			idx++
			select {
			case <-done:
				u.mu.Lock()
				fmt.Fprint(u.Out, "\r\x1b[2K")
				u.mu.Unlock()
				return
			case <-ctx.Done():
				u.mu.Lock()
				fmt.Fprint(u.Out, "\r\x1b[2K")
				u.mu.Unlock()
				return
			case <-ticker.C:
			}
		}
	})

	err := fn()
	close(done)
	wg.Wait()
	return err
}

// PromptSecret 安全读取密钥/Token 输入（RawTTY 下实时掩码并支持 Ctrl+R 切换明文预览）。
func (u *UI) PromptSecret(label, defaultHint string) (string, bool) {
	promptText := label
	if strings.TrimSpace(defaultHint) != "" {
		promptText += fmt.Sprintf(" [%s]", defaultHint)
	}
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, promptText))

	fd, inFile, hasRaw := u.inFD()
	if hasRaw {
		if restore, err := enableRawModeFD(fd); err == nil {
			defer restore()
			var runes []rune
			reveal := false
			redraw := func() {
				disp := MaskSecret(string(runes))
				hint := "(Ctrl+R 显示明文 · Enter 确认)"
				if reveal {
					disp = string(runes)
					hint = "(Ctrl+R 恢复掩码)"
				}
				fmt.Fprintf(u.Out, "\r\x1b[2K%s  Token: %s  %s", u.style(ansiDim, "│"), disp, u.style(ansiDim, hint))
			}
			redraw()
			buf := make([]byte, 256)
			for {
				n, rErr := inFile.Read(buf)
				if rErr != nil || n == 0 {
					fmt.Fprintln(u.Out)
					return "", false
				}
				for i := 0; i < n; i++ {
					b := buf[i]
					switch b {
					case '\r', '\n':
						fmt.Fprintln(u.Out)
						return strings.TrimSpace(string(runes)), true
					case 0x03, 0x04: // Ctrl+C / Ctrl+D
						fmt.Fprintln(u.Out)
						return "", false
					case 0x12: // Ctrl+R toggle reveal
						reveal = !reveal
					case 0x15: // Ctrl+U clear line
						runes = runes[:0]
					case 0x7f, 0x08: // Backspace
						if len(runes) > 0 {
							runes = runes[:len(runes)-1]
						}
					case 0x1b: // Skip ANSI escape sequences
						if i+1 < n && buf[i+1] == '[' {
							i += 2
							for i < n && (buf[i] < 0x40 || buf[i] > 0x7e) {
								i++
							}
						}
					default:
						if b >= 0x20 {
							r, size := utf8.DecodeRune(buf[i:n])
							if r != utf8.RuneError || size == 1 {
								runes = append(runes, r)
							}
							i += size - 1
						}
					}
				}
				redraw()
			}
		}
	}

	fmt.Fprintf(u.Out, "%s  Token: ", u.style(ansiDim, "│"))
	val, ok := u.readLine()
	if !ok {
		return "", false
	}
	return val, true
}

// PromptLine 读取普通单行文本输入（直接回车返回 defaultVal）。
func (u *UI) PromptLine(label, defaultVal string) (string, bool) {
	if strings.TrimSpace(defaultVal) != "" {
		fmt.Fprintf(u.Out, "%s %s %s: ", u.style(ansiCyan, "◇"), u.style(ansiBold, label), u.style(ansiDim, fmt.Sprintf("[回车默认: %s]", defaultVal)))
	} else {
		fmt.Fprintf(u.Out, "%s %s: ", u.style(ansiCyan, "◇"), u.style(ansiBold, label))
	}
	val, ok := u.readLine()
	if !ok {
		return defaultVal, false
	}
	if val == "" {
		return defaultVal, true
	}
	return val, true
}

// PromptSelect 呈现方向键单选列表（非 TTY 自动平滑退化为数字选择）。
func (u *UI) PromptSelect(title string, options []SelectOption, defaultIdx int) (int, bool) {
	if len(options) == 0 {
		return 0, false
	}
	if defaultIdx < 0 || defaultIdx >= len(options) {
		defaultIdx = 0
	}

	fd, inFile, hasRaw := u.inFD()
	if hasRaw {
		if restore, err := enableRawModeFD(fd); err == nil {
			defer restore()
			cur := defaultIdx
			fmt.Fprintf(u.Out, "%s %s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title), u.style(ansiDim, "(↑/↓ 选择，Enter 确认)"))
			renderOpts := func() {
				for i, opt := range options {
					marker := u.style(ansiDim, "○")
					lbl := opt.Label
					if i == cur {
						marker = u.style(ansiGreen, "●")
						lbl = u.style(ansiBold, opt.Label)
					}
					hint := ""
					if strings.TrimSpace(opt.Hint) != "" {
						hint = "  " + u.style(ansiDim, opt.Hint)
					}
					fmt.Fprintf(u.Out, "%s  %s [%d] %s%s\r\n", u.style(ansiDim, "│"), marker, i+1, lbl, hint)
				}
			}
			renderOpts()
			buf := make([]byte, 32)
			for {
				n, rErr := inFile.Read(buf)
				if rErr != nil || n == 0 {
					return cur, false
				}
				handled := false
				for i := 0; i < n; i++ {
					b := buf[i]
					switch {
					case b == '\r' || b == '\n':
						return cur, true
					case b == 0x03 || b == 0x04:
						return defaultIdx, false
					case b == 'k' || b == 'K':
						cur = (cur - 1 + len(options)) % len(options)
						handled = true
					case b == 'j' || b == 'J':
						cur = (cur + 1) % len(options)
						handled = true
					case b >= '1' && b <= '9':
						idx := int(b - '1')
						if idx < len(options) {
							return idx, true
						}
					case b == 0x1b && i+2 < n && buf[i+1] == '[':
						switch buf[i+2] {
						case 'A':
							cur = (cur - 1 + len(options)) % len(options)
							handled = true
						case 'B':
							cur = (cur + 1) % len(options)
							handled = true
						}
						i += 2
					}
				}
				if handled {
					fmt.Fprintf(u.Out, "\x1b[%dA", len(options))
					for range options {
						fmt.Fprint(u.Out, "\x1b[2K\n")
					}
					fmt.Fprintf(u.Out, "\x1b[%dA", len(options))
					renderOpts()
				}
			}
		}
	}

	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title))
	for i, opt := range options {
		mark := " "
		if i == defaultIdx {
			mark = "●"
		}
		hint := ""
		if strings.TrimSpace(opt.Hint) != "" {
			hint = "  (" + opt.Hint + ")"
		}
		fmt.Fprintf(u.Out, "│  %s [%d] %s%s\n", mark, i+1, opt.Label, hint)
	}
	for {
		fmt.Fprintf(u.Out, "│  请输入编号 [1-%d, 回车默认 %d]: ", len(options), defaultIdx+1)
		raw, ok := u.readLine()
		if !ok {
			return defaultIdx, false
		}
		if raw == "" {
			return defaultIdx, true
		}
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= len(options) {
			return n - 1, true
		}
		u.Error(fmt.Sprintf("请输入 1 到 %d 之间的编号", len(options)))
	}
}

// CountdownConfirm 展示 3 秒自动继续提示条，并允许按 Enter 立即继续、按 e 编辑高级项或按 q 仅保存退出。
func (u *UI) CountdownConfirm(ctx context.Context, seconds int, promptLabel string) CountdownAction {
	if seconds <= 0 {
		seconds = 3
	}
	fd, inFile, hasRaw := u.inFD()
	if hasRaw {
		if u.NoDelay {
			fmt.Fprintf(u.Out, "\n%s %s\n", u.style(ansiCyan, "▶"), promptLabel)
			return ActionProceed
		}
		if restore, err := enableRawModeFD(fd); err == nil {
			defer restore()
			fmt.Fprintln(u.Out)
			deadline := time.Now().Add(time.Duration(seconds) * time.Second)
			lastRem := -1
			buf := make([]byte, 16)
			for {
				rem := max(int(time.Until(deadline).Round(200*time.Millisecond)/time.Second)+1, 0)
				if time.Now().After(deadline) || rem == 0 {
					fmt.Fprintf(u.Out, "\r\x1b[2K%s %s\n", u.style(ansiGreen, "▶"), promptLabel+"...")
					return ActionProceed
				}
				if rem != lastRem {
					lastRem = rem
					fmt.Fprintf(u.Out, "\r\x1b[2K%s %s后%s  %s · %s · %s",
						u.style(ansiCyan, "▶"),
						u.style(ansiBrightYellow, fmt.Sprintf("%ds ", rem)),
						promptLabel,
						u.style(ansiBrightGreen, "[Enter] 立即开始"),
						u.style(ansiBrightCyan, "[e] 自定义高级项"),
						u.style(ansiBrightRed, "[q] 仅保存退出"))
				}
				select {
				case <-ctx.Done():
					fmt.Fprintln(u.Out)
					return ActionQuit
				default:
				}
				if pollReadableFD(fd, 100) {
					n, _ := inFile.Read(buf)
					for i := range n {
						switch buf[i] {
						case '\r', '\n':
							fmt.Fprintln(u.Out)
							return ActionProceed
						case 'e', 'E':
							fmt.Fprintln(u.Out)
							return ActionEdit
						case 'q', 'Q', 0x03:
							fmt.Fprintln(u.Out)
							return ActionQuit
						}
					}
				}
			}
		}
	}

	fmt.Fprintf(u.Out, "\n▶ %ds 后%s  [Enter] 立即开始 · [e] 自定义高级项 · [q] 仅保存退出: ", seconds, promptLabel)
	raw, ok := u.readLine()
	if !ok {
		return ActionProceed
	}
	switch strings.ToLower(raw) {
	case "e", "edit":
		return ActionEdit
	case "q", "quit", "n", "no":
		return ActionQuit
	default:
		return ActionProceed
	}
}
