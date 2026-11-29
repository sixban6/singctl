// 文件职责：提供安装部署多阶段实时进度条、静默输出捕获环形缓冲及失败日志自动爆出。
package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/table"
)

var stripProgressCtrlRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]`)

type CaptureBuffer struct {
	mu       sync.Mutex
	maxLines int
	lines    []string
	partial  strings.Builder
	mirror   io.Writer
}

func NewCaptureBuffer(maxLines int, mirror io.Writer) *CaptureBuffer {
	if maxLines <= 0 {
		maxLines = 120
	}
	return &CaptureBuffer{maxLines: maxLines, mirror: mirror}
}

func (cb *CaptureBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.mirror != nil {
		_, _ = cb.mirror.Write(p)
	}
	cleaned := strings.ReplaceAll(strings.ReplaceAll(stripProgressCtrlRe.ReplaceAllString(string(p), ""), "\r\n", "\n"), "\r", "\n")
	for _, b := range []byte(cleaned) {
		if b == '\n' {
			cb.flushLineLocked()
		} else if b >= 0x20 || b == '\t' {
			cb.partial.WriteByte(b)
		}
	}
	return len(p), nil
}

func (cb *CaptureBuffer) flushLineLocked() {
	line := strings.TrimSpace(cb.partial.String())
	cb.partial.Reset()
	if line == "" {
		return
	}
	cb.lines = append(cb.lines, line)
	if len(cb.lines) > cb.maxLines {
		cb.lines = cb.lines[len(cb.lines)-cb.maxLines:]
	}
}

func (cb *CaptureBuffer) LastLine() string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cur := strings.TrimSpace(cb.partial.String()); cur != "" {
		return cur
	}
	if len(cb.lines) == 0 {
		return ""
	}
	return cb.lines[len(cb.lines)-1]
}

func (cb *CaptureBuffer) Tail(n int) []string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if n <= 0 {
		return nil
	}
	start := max(len(cb.lines)-n, 0)
	out := append([]string(nil), cb.lines[start:]...)
	if cur := strings.TrimSpace(cb.partial.String()); cur != "" {
		out = append(out, cur)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

type StepProgress struct {
	ui        *UI
	total     int
	current   int
	verbose   bool
	logPath   string
	logFile   *os.File
	startedAt time.Time
	mu        sync.Mutex
}

func NewStepProgress(ui *UI, total int, logPath string, verbose bool) *StepProgress {
	if total <= 0 {
		total = 1
	}
	sp := &StepProgress{ui: ui, total: total, verbose: verbose, logPath: strings.TrimSpace(logPath), startedAt: time.Now()}
	if sp.logPath != "" && os.MkdirAll(filepath.Dir(sp.logPath), 0700) == nil {
		if f, err := os.OpenFile(sp.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			_ = os.Chmod(sp.logPath, 0600)
			sp.logFile = f
		}
	}
	return sp
}

func (sp *StepProgress) Close() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.logFile != nil {
		err := sp.logFile.Close()
		sp.logFile = nil
		return err
	}
	return nil
}

func formatElapsed(d time.Duration) string { return fmt.Sprintf("%.1fs", max(d.Seconds(), 0)) }

func renderBar(cur, total int) (string, int) {
	total = max(total, 1)
	cur = max(0, min(cur, total))
	const width = 20
	filled := cur * width / total
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]", cur * 100 / total
}

func (sp *StepProgress) RunStep(ctx context.Context, label string, fn func(out *CaptureBuffer) error) error {
	if fn == nil {
		return nil
	}
	sp.current++
	idx, started := min(sp.current, sp.total), time.Now()
	var mirror io.Writer
	switch {
	case sp.verbose && sp.logFile != nil:
		mirror = io.MultiWriter(sp.ui.Out, sp.logFile)
	case sp.verbose:
		mirror = sp.ui.Out
	case sp.logFile != nil:
		mirror = sp.logFile
	}
	capBuf := NewCaptureBuffer(120, mirror)
	if sp.logFile != nil {
		_, _ = fmt.Fprintf(sp.logFile, "\n===== [%d/%d] %s =====\n", idx, sp.total, label)
	}
	if sp.verbose {
		sp.ui.Step(fmt.Sprintf("[%d/%d] %s", idx, sp.total, label))
	}

	var stopSpin func()
	if !sp.verbose && sp.ui.RawTTY {
		bar, pct := renderBar(idx-1, sp.total)
		stopSpin = sp.ui.runSpinner(ctx, 90*time.Millisecond, func(frame string) string {
			elapsedStr := formatElapsed(time.Since(started))
			base := fmt.Sprintf("│  %s [%d/%d] %s  %s %3d%% %s", frame, idx, sp.total, label, bar, pct, elapsedStr)
			line := fmt.Sprintf("%s  %s [%d/%d] %s  %s %3d%% %s",
				sp.ui.style(ansiDim, "│"), sp.ui.style(ansiBrightCyan, frame), idx, sp.total, label,
				sp.ui.style(ansiCyan, bar), pct, sp.ui.style(ansiDim, elapsedStr))
			last, maxW := capBuf.LastLine(), max(sp.ui.Width-2, 48)
			if last == "" {
				return table.TruncateWidth(line, maxW)
			}
			if rem := maxW - table.StringDisplayWidth(base) - 2; rem > 8 {
				return line + "  " + sp.ui.style(ansiDim, table.TruncateWidth(last, rem))
			}
			return table.TruncateWidth(base, maxW)
		})
	}

	err := fn(capBuf)
	if stopSpin != nil {
		stopSpin()
	}
	elapsedStr := formatElapsed(time.Since(started))
	if err != nil {
		sp.ui.printf("%s  %s %s\n", sp.ui.style(ansiBrightRed, "│"), sp.ui.style(ansiBrightRed, "✕"),
			sp.ui.style(ansiBrightRed, fmt.Sprintf("[%d/%d] %s 失败 (%s)", idx, sp.total, label, elapsedStr)))
		sp.ui.DangerCallout("安装失败 · 错误诊断", sp.ui.Danger("原因: "+err.Error()), "完整日志与最后关键输出见下方（未截断，可直接复制）")
		sp.ui.mu.Lock()
		if tailLines := capBuf.Tail(30); len(tailLines) > 0 {
			fmt.Fprintf(sp.ui.Out, "%s  %s\n", sp.ui.style(ansiBrightRed, "│"), sp.ui.style(ansiBrightYellow, "最近关键输出 (最多显示最后 30 行):"))
			for _, tl := range tailLines {
				fmt.Fprintf(sp.ui.Out, "%s    %s\n", sp.ui.style(ansiBrightRed, "│"), tl)
			}
		}
		if sp.logPath != "" {
			fmt.Fprintf(sp.ui.Out, "%s  %s %s\n", sp.ui.style(ansiBrightRed, "│"), sp.ui.style(ansiBold, "完整日志 (0600):"), sp.logPath)
		}
		fmt.Fprintln(sp.ui.Out, sp.ui.style(ansiBrightRed, "│"))
		sp.ui.mu.Unlock()
		return err
	}

	paddedLabel := table.PadString(fmt.Sprintf("[%d/%d] %s", idx, sp.total, label), 36, table.AlignLeft)
	sp.ui.printf("%s  %s %s  %s\n", sp.ui.style(ansiDim, "│"), sp.ui.style(ansiBrightGreen, "✓"), paddedLabel, sp.ui.style(ansiDim, fmt.Sprintf("%6s", elapsedStr)))
	return nil
}

func (sp *StepProgress) Finish(summaryLabel string) {
	totalBar, _ := renderBar(sp.total, sp.total)
	sp.ui.printf("%s %s  %s 100%% %s\n%s\n",
		sp.ui.style(ansiBrightGreen, "◆"), sp.ui.style(ansiBold, summaryLabel),
		sp.ui.style(ansiGreen, totalBar), sp.ui.style(ansiDim, fmt.Sprintf("(共耗时 %s)", formatElapsed(time.Since(sp.startedAt)))),
		sp.ui.style(ansiDim, "│"))
}
