// 文件职责：提供终端对齐美化输出的深度体检报告格式化器 FormatText（零外部宽度表依赖）。
package doctor

import (
	"cmp"
	"fmt"
	"strings"
	"unicode"
)

var statusIcons, statusBadges = map[Status]string{StatusPass: "[✓]", StatusWarn: "[!]", StatusFail: "[✗]"}, map[Status]string{StatusPass: "PASS", StatusWarn: "WARN", StatusFail: "FAIL"}

func FormatText(r Report) string {
	var b strings.Builder
	const bar = "════════════════════════════════════════════════════════════════════"
	const sep = "────────────────────────────────────────────────────────────────────"
	badge := cmp.Or(statusBadges[r.Overall], "SKIP")
	fmt.Fprintf(&b, "%s\n                   SingCtl 全链路深度体检报告\n%s\n  综合评分: %d / 100  |  状态: %s  |  耗时: %dms\n  体检时间: %s  |  通过 %d · 警告 %d · 失败 %d · 跳过 %d\n%s\n",
		bar, bar, r.Score, badge, r.DurationMs, cmp.Or(r.CheckedAt, "-"), r.Passed, r.Warnings, r.Failed, r.Skipped, sep)
	titleColWidth := 24
	for _, c := range r.Checks {
		if w := displayWidth(cmp.Or(c.Title, c.ID)); w > titleColWidth {
			titleColWidth = min(w, 34)
		}
	}
	for _, c := range r.Checks {
		icon := cmp.Or(statusIcons[c.Status], "[-]")
		fmt.Fprintf(&b, "  %s %s  %s (%dms)\n", icon, padRightWidth(cmp.Or(c.Title, c.ID), titleColWidth), c.Summary, c.DurationMs)
		if c.Detail != "" {
			fmt.Fprintf(&b, "      ├─ 详情: %s\n", c.Detail)
		}
		if c.Advice != "" {
			fmt.Fprintf(&b, "      ├─ 建议: %s\n", c.Advice)
		}
		if c.FixAction != "" {
			fmt.Fprintf(&b, "      └─ 快捷修复: %s [--fix %s]\n", cmp.Or(c.FixLabel, "一键修复"), c.FixAction)
		}
	}
	b.WriteString(bar + "\n")
	return b.String()
}
func padRightWidth(s string, width int) string {
	if w := displayWidth(s); w < width {
		return s + strings.Repeat(" ", width-w)
	}
	return s
}
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if isWideRune(r) {
			w += 2
		} else {
			w++
		}
	}
	return w
}
func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) || r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) || (r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0xFE10 && r <= 0xFE19) || (r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) || (r >= 0x20000 && r <= 0x3FFFD)
}
