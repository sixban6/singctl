// 文件职责：覆盖 RFC2544 金丝雀 IP 忽略、nftables flush 保留永久黑名单、IPv6 CIDR 永久封禁与 ensure_nft.sh v2 模板校验测试。
package sniff_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/constant"
	"singctl/internal/sniff"
	"singctl/internal/testkit"
)

func TestIsIgnoredInternalIP_CanaryWithoutBreakingRFC5737(t *testing.T) {
	t.Parallel()

	if !sniff.IsIgnoredInternalIP(constant.Fail2banCanaryIP) {
		t.Fatalf("RFC 2544 canary %s must be ignored by sniff radar", constant.Fail2banCanaryIP)
	}
	for _, pubDoc := range []string{"192.0.2.10", "198.51.100.20", "203.0.113.30"} {
		if sniff.IsIgnoredInternalIP(pubDoc) {
			t.Fatalf("RFC 5737 test fixture %s must NOT be treated as internal", pubDoc)
		}
	}
}

func TestBuildNFTBlockScripts_FlushPreservesForeverAndSupportsIPv6(t *testing.T) {
	t.Parallel()

	flushScript, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{{Action: sniff.NFTActionFlushAll}})
	testkit.AssertNoErr(t, err)
	for _, want := range []string{
		"flush set inet security blocklist_ip4",
		"flush set inet security blocklist_ip6",
		"flush set inet security ssh_rate_v4",
		"flush set inet security ssh_rate_v6",
	} {
		if !strings.Contains(flushScript, want) {
			t.Fatalf("flushScript missing %q:\n%s", want, flushScript)
		}
	}
	if strings.Contains(flushScript, "blocklist_ip4_forever") || strings.Contains(flushScript, "blocklist_ip6_forever") {
		t.Fatalf("flushScript MUST NOT wipe forever threat feeds:\n%s", flushScript)
	}

	remoteFlush := sniff.BuildRemoteNFTFlushScript()
	if strings.Contains(remoteFlush, "blocklist_ip4_forever") || !strings.Contains(remoteFlush, "ssh_rate_v4") {
		t.Fatalf("remoteFlush mismatch:\n%s", remoteFlush)
	}

	v6CIDR, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{
		{Action: sniff.NFTActionBlockCIDR, Target: "2001:db8:abcd::/48", IsIPv4: false},
	})
	testkit.AssertNoErr(t, err)
	if !strings.Contains(v6CIDR, "add element inet security blocklist_ip6_forever { 2001:db8:abcd::/48 }") {
		t.Fatalf("expected IPv6 CIDR forever rule, got:\n%s", v6CIDR)
	}

	unblockIP := sniff.BuildRemoteNFTUnblockScript("203.0.113.55", false, true)
	if !strings.Contains(unblockIP, "ssh_rate_v4") {
		t.Fatalf("remote unblock must clear ssh_rate_v4:\n%s", unblockIP)
	}

	blockOptionsScript, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{
		{Action: sniff.NFTActionBlockIP, Target: "203.0.113.55", IsIPv4: true, Timeout: time.Hour},
	})
	testkit.AssertNoErr(t, err)
	if !strings.Contains(blockOptionsScript, "timeout 3600s") {
		t.Fatalf("expected 3600s timeout, got:\n%s", blockOptionsScript)
	}
}

func TestEnsureNFTScript_PrefersSingctlPathAndV2Sets(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "scripts", "ensure_nft.sh"))
	testkit.AssertNoErr(t, err)
	s := string(raw)
	for _, want := range []string{
		"/etc/singctl/sec_block.nft",
		"/etc/sing-box/sec_block.nft",
		"add table inet security",
		"flush table inet security",
		"set whitelist_ip6",
		"set blocklist_ip6_forever",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("ensure_nft.sh missing %q", want)
		}
	}
}
