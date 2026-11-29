// 文件职责：验证 table 终端表格的 ANSI 色彩剥离宽度计算、东亚宽字符对齐与宽字符安全截断。
package table_test

import (
	"strings"
	"testing"

	"singctl/internal/common/table"
)

func TestTableRender_AnsiWidth_TruncateAndOSC8(t *testing.T) {
	tbl := table.New("节点", "状态", "延迟")
	tbl.SetAlign(0, table.AlignLeft)
	tbl.SetAlign(1, table.AlignCenter)
	tbl.SetAlign(2, table.AlignRight)
	tbl.AddRow("node-alpha", "\x1b[32m🟢 正常\x1b[0m", "12ms")
	tbl.AddRow("node-beta", "🟡 待检", "128ms")
	lines := strings.Split(strings.TrimSpace(tbl.Render()), "\n")
	for i, l := range lines {
		if len(lines) != 6 || table.StringDisplayWidth(l) != table.StringDisplayWidth(lines[0]) {
			t.Fatalf("line %d/%d mismatch: %s", i, len(lines), l)
		}
	}
	got := table.TruncateWidth("这是一个很长的中文节点名称测试", 10)
	osc8BEL, osc8ST := "\x1b]8;;https://dash.cloudflare.com/profile/api-tokens\x07dash.cloudflare.com\x1b]8;;\x07", "\x1b]8;;https://example.com/very/long/path\x1b\\panel\x1b]8;;\x1b\\"
	if table.StringDisplayWidth(got) > 10 || !strings.HasSuffix(got, "...") || table.TruncateWidth("short", 10) != "short" ||
		table.StringDisplayWidth(osc8BEL) != len("dash.cloudflare.com") || table.StringDisplayWidth(osc8ST) != len("panel") ||
		table.StringDisplayWidth(table.PadString(osc8BEL, 24, table.AlignLeft)) != 24 || table.TruncateWidth(osc8BEL, 20) != osc8BEL {
		t.Fatal("TruncateWidth/OSC8 failed")
	}
}
