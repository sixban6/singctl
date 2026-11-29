// 文件职责：提供终端 ANSI 色彩安全剥离宽度计算、东亚宽字符对齐表格渲染与宽字符安全截断工具。
package table

import (
	"regexp"
	"strings"

	"github.com/mattn/go-runewidth"
)

var ansiRegex = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]`)

type Alignment int

const (
	AlignLeft Alignment = iota
	AlignCenter
	AlignRight
)

func StringDisplayWidth(s string) int {
	return runewidth.StringWidth(ansiRegex.ReplaceAllString(s, ""))
}

func TruncateWidth(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	clean := ansiRegex.ReplaceAllString(s, "")
	if runewidth.StringWidth(clean) <= maxWidth {
		return s
	}
	if maxWidth <= 3 {
		return runewidth.Truncate(clean, maxWidth, "")
	}
	return runewidth.Truncate(clean, maxWidth, "...")
}

func PadString(s string, targetWidth int, align Alignment) string {
	w := StringDisplayWidth(s)
	if w >= targetWidth {
		return s
	}
	pad := targetWidth - w
	switch align {
	case AlignRight:
		return strings.Repeat(" ", pad) + s
	case AlignCenter:
		left := pad / 2
		return strings.Repeat(" ", left) + s + strings.Repeat(" ", pad-left)
	default:
		return s + strings.Repeat(" ", pad)
	}
}

type Table struct {
	Headers []string
	Rows    [][]string
	Aligns  []Alignment
}

func New(headers ...string) *Table {
	return &Table{Headers: headers, Rows: [][]string{}, Aligns: make([]Alignment, len(headers))}
}

func (t *Table) AddRow(cells ...string) {
	row := make([]string, len(t.Headers))
	copy(row, cells)
	t.Rows = append(t.Rows, row)
}

func (t *Table) SetAlign(colIdx int, align Alignment) {
	if colIdx >= 0 && colIdx < len(t.Aligns) {
		t.Aligns[colIdx] = align
	}
}

func writeBorder(sb *strings.Builder, colWidths []int, left, mid, right string) {
	sb.WriteString(left)
	for i, w := range colWidths {
		sb.WriteString(strings.Repeat("─", w))
		if i < len(colWidths)-1 {
			sb.WriteString(mid)
		}
	}
	sb.WriteString(right + "\n")
}

func (t *Table) Render() string {
	colCount := len(t.Headers)
	if colCount == 0 {
		return ""
	}
	colWidths := make([]int, colCount)
	for i, h := range t.Headers {
		colWidths[i] = max(colWidths[i], StringDisplayWidth(h))
	}
	for _, row := range t.Rows {
		for i := range min(colCount, len(row)) {
			colWidths[i] = max(colWidths[i], StringDisplayWidth(row[i]))
		}
	}
	for i := range colWidths {
		colWidths[i] += 2
	}

	var sb strings.Builder
	writeBorder(&sb, colWidths, "┌", "┬", "┐")
	sb.WriteString("│")
	for i, h := range t.Headers {
		sb.WriteString(" " + PadString(h, colWidths[i]-2, AlignCenter) + " │")
	}
	sb.WriteString("\n")
	writeBorder(&sb, colWidths, "├", "┼", "┤")
	for _, row := range t.Rows {
		sb.WriteString("│")
		for i := range colCount {
			val, align := "", AlignLeft
			if i < len(row) {
				val = row[i]
			}
			if i < len(t.Aligns) {
				align = t.Aligns[i]
			}
			sb.WriteString(" " + PadString(val, colWidths[i]-2, align) + " │")
		}
		sb.WriteString("\n")
	}
	writeBorder(&sb, colWidths, "└", "┴", "┘")
	return sb.String()
}
