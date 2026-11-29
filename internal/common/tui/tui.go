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
	ansiReset, ansiBold, ansiDim             = "\x1b[0m", "\x1b[1m", "\x1b[2m"
	ansiRed, ansiGreen, ansiYellow, ansiCyan = "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[36m"
	ansiBrightRed, ansiBrightGreen           = "\x1b[1;91m", "\x1b[1;92m"
	ansiBrightYellow, ansiBrightCyan         = "\x1b[1;93m", "\x1b[1;96m"
	ansiBgRedWhite                           = "\x1b[1;41;97m"
)

type SelectOption struct{ Label, Hint string }
type CountdownAction string

const (
	ActionProceed CountdownAction = "proceed"
	ActionEdit    CountdownAction = "edit"
	ActionQuit    CountdownAction = "quit"
)

type UI struct {
	In                     io.Reader
	Out                    io.Writer
	Color, RawTTY, NoDelay bool
	Width                  int
	reader                 *bufio.Reader
	mu                     sync.Mutex
}

func New(in io.Reader, out io.Writer) *UI {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	inFile, inOK := in.(*os.File)
	outFile, outOK := out.(*os.File)
	outTTY, inTTY := outOK && isTerminalFD(int(outFile.Fd())), inOK && isTerminalFD(int(inFile.Fd()))
	width := 80
	if outTTY {
		width = terminalWidthFD(int(outFile.Fd()))
	}
	return &UI{
		In: in, Out: out, Color: outTTY && os.Getenv("NO_COLOR") == "" && !strings.EqualFold(os.Getenv("TERM"), "dumb"),
		RawTTY: outTTY && inTTY, Width: width, reader: bufio.NewReader(in),
	}
}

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

func (u *UI) Highlight(text string) string { return u.style(ansiBrightYellow, text) }
func (u *UI) Danger(text string) string    { return u.style(ansiBrightRed, text) }
func (u *UI) printf(format string, args ...any) {
	u.mu.Lock()
	fmt.Fprintf(u.Out, format, args...)
	u.mu.Unlock()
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

func (u *UI) withRawTTY(fn func(fd int, f *os.File)) bool {
	f, ok := u.In.(*os.File)
	if !ok || !u.RawTTY {
		return false
	}
	fd := int(f.Fd())
	restore, err := enableRawModeFD(fd)
	if err != nil {
		return false
	}
	defer restore()
	fn(fd, f)
	return true
}

func (u *UI) Link(label, url string) string {
	cleanURL, cleanLabel := strings.TrimSpace(url), strings.TrimSpace(label)
	if cleanURL == "" {
		return cleanLabel
	}
	if u.Color && u.RawTTY {
		return fmt.Sprintf("\x1b]8;;%s\x07%s\x1b]8;;\x07", cleanURL, cmp.Or(cleanLabel, cleanURL))
	}
	if cleanLabel == "" || cleanLabel == cleanURL {
		return cleanURL
	}
	return fmt.Sprintf("%s (%s)", cleanLabel, cleanURL)
}

func (u *UI) NoticeStep(title string) {
	u.printf("%s %s\n", u.style(ansiBrightYellow, "◆"), u.style(ansiBrightYellow, title))
}
func (u *UI) Step(title string) {
	u.printf("%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title))
}
func (u *UI) Warn(msg string) {
	u.printf("%s %s\n", u.style(ansiYellow, "▲"), u.style(ansiYellow, msg))
}
func (u *UI) Error(msg string) {
	u.printf("%s  %s\n", u.style(ansiDim, "│"), u.style(ansiRed, "✕ "+msg))
}
func (u *UI) Outro(msg string) { u.printf("%s\n\n", u.style(ansiBrightGreen, "╰─ "+msg)) }

func (u *UI) Banner(title, subtitle string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "\n%s %s\n", u.style(ansiCyan+ansiBold, "╭─"), u.style(ansiBold, title))
	if strings.TrimSpace(subtitle) != "" {
		fmt.Fprintf(u.Out, "%s  %s\n", u.style(ansiDim, "│"), u.style(ansiDim, subtitle))
	}
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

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

func (u *UI) renderBoxStyled(linePrefix, borderColor, badge, badgeColor, titleColor, title string, contents []string) {
	plainHeader, styledHeader := title, u.style(titleColor, title)
	if strings.TrimSpace(badge) != "" {
		plainHeader, styledHeader = badge+" "+title, u.style(badgeColor, badge)+" "+u.style(titleColor, title)
	}
	titleW := table.StringDisplayWidth(plainHeader)
	maxW := max(44, titleW+6)
	for _, c := range contents {
		maxW = max(maxW, table.StringDisplayWidth(c)+4)
	}
	maxCap := max(u.Width-table.StringDisplayWidth(linePrefix)-2, 52)
	if !u.RawTTY && maxCap < 100 {
		maxCap = 100
	}
	maxW = min(maxW, max(maxCap, titleW+6))
	wall := u.style(borderColor, "│")
	fmt.Fprintln(u.Out, linePrefix+u.style(borderColor, "╭─ ")+styledHeader+u.style(borderColor, " "+strings.Repeat("─", max(maxW-titleW-3, 2))+"╮"))
	for _, c := range contents {
		fmt.Fprintln(u.Out, linePrefix+wall+table.PadString("  "+table.TruncateWidth(c, maxW-4), maxW, table.AlignLeft)+wall)
	}
	fmt.Fprintln(u.Out, linePrefix+u.style(borderColor, "╰"+strings.Repeat("─", maxW)+"╯"))
}

func (u *UI) calloutStyled(borderColor, badge, badgeColor, titleColor, title string, lines []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", borderColor, badge, badgeColor, titleColor, title, lines)
}

func (u *UI) Callout(title string, lines ...string) {
	u.calloutStyled(ansiDim, "", "", ansiBold, title, lines)
}
func (u *UI) WarnCallout(title string, lines ...string) {
	u.calloutStyled(ansiBrightYellow, "[必核对]", ansiBrightYellow, ansiBrightYellow, title, lines)
}
func (u *UI) DangerCallout(title string, lines ...string) {
	u.calloutStyled(ansiBrightRed, "[高危]", ansiBgRedWhite, ansiBrightRed, title, lines)
}

func (u *UI) SummaryCard(title string, rows [][2]string) {
	keyW := 10
	for _, r := range rows {
		keyW = max(keyW, table.StringDisplayWidth(r[0]))
	}
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = table.PadString(r[0], keyW, table.AlignLeft) + "  " + r[1]
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.renderBoxStyled(u.style(ansiDim, "│")+"  ", ansiCyan, "", "", ansiBold, title, lines)
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

func (u *UI) CopyableBlock(title string, rows [][2]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◆"), u.style(ansiBold, title))
	for _, r := range rows {
		if strings.TrimSpace(r[1]) != "" {
			fmt.Fprintf(u.Out, "%s  %s\n     %s\n", u.style(ansiDim, "│"), u.style(ansiBold, "• "+r[0]), r[1])
		}
	}
	fmt.Fprintln(u.Out, u.style(ansiDim, "│"))
}

var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (u *UI) runSpinner(ctx context.Context, interval time.Duration, renderLine func(frame string) string) func() {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for idx := 0; ; idx++ {
			u.printf("\r\x1b[2K%s", renderLine(spinFrames[idx%len(spinFrames)]))
			select {
			case <-done:
				u.printf("\r\x1b[2K")
				return
			case <-ctx.Done():
				u.printf("\r\x1b[2K")
				return
			case <-ticker.C:
			}
		}
	})
	return func() { close(done); wg.Wait() }
}

func (u *UI) Spin(ctx context.Context, msg string, fn func() error) error {
	if fn == nil {
		return nil
	}
	if !u.RawTTY {
		return fn()
	}
	stop := u.runSpinner(ctx, 80*time.Millisecond, func(f string) string { return u.style(ansiCyan, f) + " " + msg })
	err := fn()
	stop()
	return err
}

func (u *UI) PromptSecret(label, defaultHint string) (string, bool) {
	if strings.TrimSpace(defaultHint) != "" {
		label += " [" + defaultHint + "]"
	}
	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, label))
	var out string
	var ok bool
	if u.withRawTTY(func(_ int, inFile *os.File) {
		var runes []rune
		reveal, buf := false, make([]byte, 256)
		redraw := func() {
			disp, hint := MaskSecret(string(runes)), "(Ctrl+R 显示明文 · Enter 确认)"
			if reveal {
				disp, hint = string(runes), "(Ctrl+R 恢复掩码)"
			}
			fmt.Fprintf(u.Out, "\r\x1b[2K%s  Token: %s  %s", u.style(ansiDim, "│"), disp, u.style(ansiDim, hint))
		}
		redraw()
		for {
			n, rErr := inFile.Read(buf)
			if rErr != nil || n == 0 {
				fmt.Fprintln(u.Out)
				return
			}
			for i := 0; i < n; i++ {
				switch b := buf[i]; b {
				case '\r', '\n':
					fmt.Fprintln(u.Out)
					out, ok = strings.TrimSpace(string(runes)), true
					return
				case 0x03, 0x04:
					fmt.Fprintln(u.Out)
					return
				case 0x12:
					reveal = !reveal
				case 0x15:
					runes = runes[:0]
				case 0x7f, 0x08:
					if len(runes) > 0 {
						runes = runes[:len(runes)-1]
					}
				case 0x1b:
					if i+1 < n && buf[i+1] == '[' {
						for i += 2; i < n && (buf[i] < 0x40 || buf[i] > 0x7e); i++ {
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
	}) {
		return out, ok
	}
	fmt.Fprintf(u.Out, "%s  Token: ", u.style(ansiDim, "│"))
	return u.readLine()
}

func (u *UI) PromptLine(label, defaultVal string) (string, bool) {
	if strings.TrimSpace(defaultVal) != "" {
		fmt.Fprintf(u.Out, "%s %s %s: ", u.style(ansiCyan, "◇"), u.style(ansiBold, label), u.style(ansiDim, "[回车默认: "+defaultVal+"]"))
	} else {
		fmt.Fprintf(u.Out, "%s %s: ", u.style(ansiCyan, "◇"), u.style(ansiBold, label))
	}
	val, ok := u.readLine()
	if !ok {
		return defaultVal, false
	}
	return cmp.Or(val, defaultVal), true
}

func (u *UI) PromptSelect(title string, options []SelectOption, defaultIdx int) (int, bool) {
	if len(options) == 0 {
		return 0, false
	}
	if defaultIdx < 0 || defaultIdx >= len(options) {
		defaultIdx = 0
	}
	sel, ok := defaultIdx, false
	if u.withRawTTY(func(_ int, inFile *os.File) {
		cur, buf := defaultIdx, make([]byte, 32)
		fmt.Fprintf(u.Out, "%s %s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title), u.style(ansiDim, "(↑/↓ 选择，Enter 确认)"))
		renderOpts := func() {
			for i, opt := range options {
				marker, lbl, hint := u.style(ansiDim, "○"), opt.Label, ""
				if i == cur {
					marker, lbl = u.style(ansiGreen, "●"), u.style(ansiBold, opt.Label)
				}
				if strings.TrimSpace(opt.Hint) != "" {
					hint = "  " + u.style(ansiDim, opt.Hint)
				}
				fmt.Fprintf(u.Out, "%s  %s [%d] %s%s\r\n", u.style(ansiDim, "│"), marker, i+1, lbl, hint)
			}
		}
		renderOpts()
		for {
			n, rErr := inFile.Read(buf)
			if rErr != nil || n == 0 {
				sel = cur
				return
			}
			handled := false
			for i := 0; i < n; i++ {
				switch b := buf[i]; {
				case b == '\r' || b == '\n':
					sel, ok = cur, true
					return
				case b == 0x03 || b == 0x04:
					return
				case b == 'k' || b == 'K':
					cur, handled = (cur-1+len(options))%len(options), true
				case b == 'j' || b == 'J':
					cur, handled = (cur+1)%len(options), true
				case b >= '1' && b <= '9':
					if idx := int(b - '1'); idx < len(options) {
						sel, ok = idx, true
						return
					}
				case b == 0x1b && i+2 < n && buf[i+1] == '[':
					if buf[i+2] == 'A' {
						cur, handled = (cur-1+len(options))%len(options), true
					} else if buf[i+2] == 'B' {
						cur, handled = (cur+1)%len(options), true
					}
					i += 2
				}
			}
			if handled {
				fmt.Fprintf(u.Out, "\x1b[%dA%s\x1b[%dA", len(options), strings.Repeat("\x1b[2K\n", len(options)), len(options))
				renderOpts()
			}
		}
	}) {
		return sel, ok
	}

	fmt.Fprintf(u.Out, "%s %s\n", u.style(ansiCyan, "◇"), u.style(ansiBold, title))
	for i, opt := range options {
		mark, hint := " ", ""
		if i == defaultIdx {
			mark = "●"
		}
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

func (u *UI) CountdownConfirm(ctx context.Context, seconds int, promptLabel string) CountdownAction {
	if seconds <= 0 {
		seconds = 3
	}
	if u.RawTTY && u.NoDelay {
		fmt.Fprintf(u.Out, "\n%s %s\n", u.style(ansiCyan, "▶"), promptLabel)
		return ActionProceed
	}
	act := ActionProceed
	if u.withRawTTY(func(fd int, inFile *os.File) {
		fmt.Fprintln(u.Out)
		deadline, lastRem, buf := time.Now().Add(time.Duration(seconds)*time.Second), -1, make([]byte, 16)
		for {
			rem := max(int(time.Until(deadline).Round(200*time.Millisecond)/time.Second)+1, 0)
			if time.Now().After(deadline) || rem == 0 {
				fmt.Fprintf(u.Out, "\r\x1b[2K%s %s...\n", u.style(ansiGreen, "▶"), promptLabel)
				return
			}
			if rem != lastRem {
				lastRem = rem
				fmt.Fprintf(u.Out, "\r\x1b[2K%s %s后%s  %s · %s · %s",
					u.style(ansiCyan, "▶"), u.style(ansiBrightYellow, fmt.Sprintf("%ds ", rem)), promptLabel,
					u.style(ansiBrightGreen, "[Enter] 立即开始"), u.style(ansiBrightCyan, "[e] 自定义高级项"), u.style(ansiBrightRed, "[q] 仅保存退出"))
			}
			if ctx.Err() != nil {
				fmt.Fprintln(u.Out)
				act = ActionQuit
				return
			}
			if pollReadableFD(fd, 100) {
				n, _ := inFile.Read(buf)
				for i := range n {
					switch buf[i] {
					case '\r', '\n':
						fmt.Fprintln(u.Out)
						return
					case 'e', 'E':
						fmt.Fprintln(u.Out)
						act = ActionEdit
						return
					case 'q', 'Q', 0x03:
						fmt.Fprintln(u.Out)
						act = ActionQuit
						return
					}
				}
			}
		}
	}) {
		return act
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
