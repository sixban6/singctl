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

// CaptureBuffer 在静默部署阶段并发安全地捕获子命令输出尾部，并可选同步持久化至日志文件。
type CaptureBuffer struct {
	mu       sync.Mutex
	maxLines int
	lines    []string
	partial  strings.Builder
	mirror   io.Writer
}

// NewCaptureBuffer 创建环形输出捕获缓冲（maxLines 默认 120）。
func NewCaptureBuffer(maxLines int, mirror io.Writer) *CaptureBuffer {
	if maxLines <= 0 {
		maxLines = 120
	}
	return &CaptureBuffer{
		maxLines: maxLines,
		mirror:   mirror,
	}
}

// Write 实现 io.Writer，将原始输出写入底层镜像并按行清洗保留最新尾部摘要。
func (cb *CaptureBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.mirror != nil {
		_, _ = cb.mirror.Write(p)
	}

	cleaned := stripProgressCtrlRe.ReplaceAllString(string(p), "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	for _, b := range []byte(cleaned) {
		if b == '\n' {
			cb.flushLineLocked()
			continue
		}
		if b >= 0x20 || b == '\t' {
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

// LastLine 返回最新一条非空输出摘要。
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

// Tail 返回最多最后 n 行非空输出（包含尚未换行的尾部内容）。
func (cb *CaptureBuffer) Tail(n int) []string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if n <= 0 {
		return nil
	}
	total := len(cb.lines)
	start := 0
	if total > n {
		start = total - n
	}
	out := make([]string, 0, total-start+1)
	out = append(out, cb.lines[start:]...)
	if cur := strings.TrimSpace(cb.partial.String()); cur != "" {
		out = append(out, cur)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// StepProgress 编排多步骤静默部署的实时进度条、耗时显示与失败诊断爆出。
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

// NewStepProgress 初始化多步骤进度控制器（非 verbose 模式下自动创建 0600 部署日志）。
func NewStepProgress(ui *UI, total int, logPath string, verbose bool) *StepProgress {
	if total <= 0 {
		total = 1
	}
	sp := &StepProgress{
		ui:        ui,
		total:     total,
		verbose:   verbose,
		logPath:   strings.TrimSpace(logPath),
		startedAt: time.Now(),
	}
	if sp.logPath != "" {
		if err := os.MkdirAll(filepath.Dir(sp.logPath), 0700); err == nil {
			if f, err := os.OpenFile(sp.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
				_ = os.Chmod(sp.logPath, 0600)
				sp.logFile = f
			}
		}
	}
	return sp
}

// Close 关闭底层部署日志文件句柄。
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

func formatElapsed(d time.Duration) string {
	sec := max(d.Seconds(), 0)
	return fmt.Sprintf("%.1fs", sec)
}

func renderBar(cur, total int) (string, int) {
	if total <= 0 {
		total = 1
	}
	if cur < 0 {
		cur = 0
	}
	if cur > total {
		cur = total
	}
	pct := cur * 100 / total
	const width = 20
	filled := cur * width / total
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]", pct
}

// RunStep 执行单个部署步骤；成功折叠为简洁完成行，失败立即爆出错误原因及最后 30 行输出。
func (sp *StepProgress) RunStep(ctx context.Context, label string, fn func(out *CaptureBuffer) error) error {
	if fn == nil {
		return nil
	}
	sp.current++
	idx := min(sp.current, sp.total)
	started := time.Now()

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

	var (
		done chan struct{}
		wg   sync.WaitGroup
	)
	if !sp.verbose && sp.ui.RawTTY {
		done = make(chan struct{})
		bar, pct := renderBar(idx-1, sp.total)
		wg.Go(func() {
			frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
			fi := 0
			ticker := time.NewTicker(90 * time.Millisecond)
			defer ticker.Stop()
			render := func() {
				elapsedStr := formatElapsed(time.Since(started))
				line := fmt.Sprintf("%s  %s [%d/%d] %s  %s %3d%% %s",
					sp.ui.style(ansiDim, "│"),
					sp.ui.style(ansiBrightCyan, frames[fi%len(frames)]), idx, sp.total, label,
					sp.ui.style(ansiCyan, bar), pct, sp.ui.style(ansiDim, elapsedStr))
				if last := capBuf.LastLine(); last != "" {
					line += "  " + sp.ui.style(ansiDim, last)
				}
				maxW := max(sp.ui.Width-2, 48)
				if w := table.StringDisplayWidth(line); w > maxW {
					// 先剥离尾部摘要按可见宽度安全裁切，保证单行刷新绝不折行残影
					base := fmt.Sprintf("│  %s [%d/%d] %s  %s %3d%% %s",
						frames[fi%len(frames)], idx, sp.total, label, bar, pct, elapsedStr)
					rem := maxW - table.StringDisplayWidth(base) - 2
					if rem > 8 {
						if last := capBuf.LastLine(); last != "" {
							line = fmt.Sprintf("%s  %s [%d/%d] %s  %s %3d%% %s  %s",
								sp.ui.style(ansiDim, "│"),
								sp.ui.style(ansiBrightCyan, frames[fi%len(frames)]), idx, sp.total, label,
								sp.ui.style(ansiCyan, bar), pct, sp.ui.style(ansiDim, elapsedStr),
								sp.ui.style(ansiDim, table.TruncateWidth(last, rem)))
						}
					} else {
						line = table.TruncateWidth(base, maxW)
					}
				}
				sp.ui.mu.Lock()
				fmt.Fprintf(sp.ui.Out, "\r\x1b[2K%s", line)
				sp.ui.mu.Unlock()
				fi++
			}
			render()
			for {
				select {
				case <-done:
					sp.ui.mu.Lock()
					fmt.Fprint(sp.ui.Out, "\r\x1b[2K")
					sp.ui.mu.Unlock()
					return
				case <-ctx.Done():
					sp.ui.mu.Lock()
					fmt.Fprint(sp.ui.Out, "\r\x1b[2K")
					sp.ui.mu.Unlock()
					return
				case <-ticker.C:
					render()
				}
			}
		})
	}

	err := fn(capBuf)
	if done != nil {
		close(done)
		wg.Wait()
	}

	elapsedStr := formatElapsed(time.Since(started))

	if err != nil {
		sp.ui.mu.Lock()
		fmt.Fprintf(sp.ui.Out, "%s  %s %s\n",
			sp.ui.style(ansiBrightRed, "│"),
			sp.ui.style(ansiBrightRed, "✕"),
			sp.ui.style(ansiBrightRed, fmt.Sprintf("[%d/%d] %s 失败 (%s)", idx, sp.total, label, elapsedStr)))
		sp.ui.mu.Unlock()

		diag := []string{
			sp.ui.Danger("原因: " + err.Error()),
			"完整日志与最后关键输出见下方（未截断，可直接复制）",
		}
		sp.ui.DangerCallout("安装失败 · 错误诊断", diag...)

		sp.ui.mu.Lock()
		tailLines := capBuf.Tail(30)
		if len(tailLines) > 0 {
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

	tagLabel := fmt.Sprintf("[%d/%d] %s", idx, sp.total, label)
	paddedLabel := table.PadString(tagLabel, 36, table.AlignLeft)
	durCol := fmt.Sprintf("%6s", elapsedStr)

	sp.ui.mu.Lock()
	fmt.Fprintf(sp.ui.Out, "%s  %s %s  %s\n",
		sp.ui.style(ansiDim, "│"),
		sp.ui.style(ansiBrightGreen, "✓"),
		paddedLabel,
		sp.ui.style(ansiDim, durCol))
	sp.ui.mu.Unlock()
	return nil
}

// Finish 输出全部阶段完成的总进度汇总节点并维持左侧 Clack 导轨连续不断。
func (sp *StepProgress) Finish(summaryLabel string) {
	totalBar, _ := renderBar(sp.total, sp.total)
	totalDur := formatElapsed(time.Since(sp.startedAt))
	sp.ui.mu.Lock()
	fmt.Fprintf(sp.ui.Out, "%s %s  %s 100%% %s\n",
		sp.ui.style(ansiBrightGreen, "◆"),
		sp.ui.style(ansiBold, summaryLabel),
		sp.ui.style(ansiGreen, totalBar),
		sp.ui.style(ansiDim, fmt.Sprintf("(共耗时 %s)", totalDur)))
	fmt.Fprintln(sp.ui.Out, sp.ui.style(ansiDim, "│"))
	sp.ui.mu.Unlock()
}
