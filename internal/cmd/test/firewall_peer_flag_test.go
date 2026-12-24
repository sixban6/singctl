// 文件职责：验证 fw reconcile 与 fw sync-f2b 支持可重复 --peer-ip 参数供舰队同步传入对端白名单。
package cmd_test

import (
	"testing"

	"singctl/internal/cmd"
)

func TestFirewallCmd_PeerIPFlags(t *testing.T) {
	t.Parallel()
	fwCmd := cmd.NewFirewallCmd()

	for _, sub := range []string{"reconcile", "sync-f2b"} {
		found, _, err := fwCmd.Find([]string{sub})
		if err != nil || found == nil || found.Name() != sub {
			t.Fatalf("subcommand %q not found: found=%v err=%v", sub, found, err)
		}
		f := found.Flags().Lookup("peer-ip")
		if f == nil {
			t.Fatalf("fw %s missing --peer-ip flag", sub)
		}
		if err := found.Flags().Parse([]string{"--peer-ip", "192.0.2.10", "--peer-ip", "198.51.100.20"}); err != nil {
			t.Fatalf("fw %s failed to parse repeatable --peer-ip: %v", sub, err)
		}
		if got := f.Value.String(); got != "[192.0.2.10,198.51.100.20]" {
			t.Fatalf("fw %s --peer-ip value = %q, want [192.0.2.10,198.51.100.20]", sub, got)
		}
	}
}
