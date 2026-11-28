// 文件职责：Rocky/RHEL 宿主 firewalld inet filter_INPUT 透明代理标记放行与清理钩子。
package singbox

import (
	"context"
	"strings"

	"singctl/internal/platform/fwtx"
)

const firewalldTProxyComment = "singctl-tproxy"

// SyncFirewalldTProxyPassThrough 在存在 firewalld inet 表时注入或清理 TProxy 标记放行规则（mark 0x1/0x2）。
func SyncFirewalldTProxyPassThrough(ctx context.Context, runner fwtx.Runner, enable bool) {
	if runner == nil {
		runner = fwtx.ExecRunner{}
	}
	out, err := runner.RunStdin(ctx, "", "nft", "-a", "list", "chain", "inet", "firewalld", "filter_INPUT")
	if err != nil || !strings.Contains(string(out), "chain filter_INPUT") {
		return
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.Contains(line, firewalldTProxyComment) {
			continue
		}
		if _, after, ok := strings.Cut(line, "# handle "); ok {
			if fields := strings.Fields(after); len(fields) > 0 {
				_, _ = runner.RunStdin(ctx, "", "nft", "delete", "rule", "inet", "firewalld", "filter_INPUT", "handle", fields[0])
			}
		}
	}
	if !enable {
		return
	}
	_, _ = runner.RunStdin(ctx, "", "nft", "insert", "rule", "inet", "firewalld", "filter_INPUT",
		"meta", "mark", "0x1", "accept", "comment", `"`+firewalldTProxyComment+`"`)
	_, _ = runner.RunStdin(ctx, "", "nft", "insert", "rule", "inet", "firewalld", "filter_INPUT",
		"meta", "mark", "0x2", "accept", "comment", `"`+firewalldTProxyComment+`"`)
}
