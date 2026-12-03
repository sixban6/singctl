// 文件职责：以表驱动黑盒测试覆盖 AuditConfig 同人多设备分组的增改、一键关联、解绑解散、删除、边界注入防护、深拷贝与 YAML 往返。
package config_test

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestAuditConfig_UpsertPersonGroup_ValidationAndLimits(t *testing.T) {
	t.Parallel()

	t.Run("nil_receiver", func(t *testing.T) {
		var a *config.AuditConfig
		if _, err := a.UpsertPersonGroup("", "Alice", []string{"192.168.1.10", "192.168.1.11"}); err == nil {
			t.Fatal("expected error for nil AuditConfig receiver")
		}
	})

	cases := []struct {
		name    string
		id      string
		pName   string
		ips     []string
		wantErr bool
		wantLen int
	}{
		{name: "valid_two_ipv4", pName: " 成员甲 ", ips: []string{"192.168.1.10", "192.168.1.11"}, wantLen: 2},
		{name: "valid_dedup_and_unmap_v4_mapped", pName: "Alice", ips: []string{"192.168.1.10", "::ffff:192.168.1.10", " 192.168.1.11 "}, wantLen: 2},
		{name: "valid_ipv6_unicast", pName: "IPv6成员", ips: []string{"fd00::10", "fd00::11"}, wantLen: 2},
		{name: "valid_32_runes_cjk", pName: strings.Repeat("甲", 32), ips: []string{"192.168.1.10", "192.168.1.11"}, wantLen: 2},
		{name: "valid_16_devices", pName: "多设备用户", ips: makeTestIPs(10, 16), wantLen: 16},
		{name: "reject_empty_name", pName: "   ", ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
		{name: "reject_33_runes_name", pName: strings.Repeat("a", 33), ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
		{name: "reject_control_char_newline", pName: "Alice\nBob", ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
		{name: "reject_control_char_nul", pName: "Alice\x00", ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
		{name: "reject_control_char_tab", pName: "Alice\t1", ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
		{name: "reject_single_ip", pName: "OnlyOne", ips: []string{"192.168.1.10"}, wantErr: true},
		{name: "reject_duplicate_collapses_to_one", pName: "Dup", ips: []string{"192.168.1.10", "192.168.1.10"}, wantErr: true},
		{name: "reject_17_devices", pName: "TooMany", ips: makeTestIPs(10, 17), wantErr: true},
		{name: "reject_cidr", pName: "CIDR", ips: []string{"192.168.1.0/24", "192.168.1.11"}, wantErr: true},
		{name: "reject_hostname_injection", pName: "Inject", ips: []string{"192.168.1.10;rm -rf /", "192.168.1.11"}, wantErr: true},
		{name: "reject_loopback", pName: "Loopback", ips: []string{"127.0.0.1", "192.168.1.11"}, wantErr: true},
		{name: "reject_unspecified", pName: "Unspec", ips: []string{"0.0.0.0", "192.168.1.11"}, wantErr: true},
		{name: "reject_multicast", pName: "Mcast", ips: []string{"224.0.0.1", "192.168.1.11"}, wantErr: true},
		{name: "reject_scoped_ipv6", pName: "Scoped", ips: []string{"fe80::1%eth0", "192.168.1.11"}, wantErr: true},
		{name: "reject_empty_ip_item", pName: "BlankItem", ips: []string{"192.168.1.10", "", "192.168.1.11"}, wantErr: true},
		{name: "reject_bad_id_injection", id: "../evil;id", pName: "BadID", ips: []string{"192.168.1.10", "192.168.1.11"}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var a config.AuditConfig
			got, err := a.UpsertPersonGroup(tc.id, tc.pName, tc.ips)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got group %+v", got)
				}
				if len(a.Persons) != 0 {
					t.Fatalf("failed upsert must not mutate Persons: %+v", a.Persons)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.HasPrefix(got.ID, "p_") {
				t.Fatalf("expected stable p_ prefix ID, got %q", got.ID)
			}
			if got.Name != strings.TrimSpace(tc.pName) {
				t.Fatalf("got name %q, want %q", got.Name, strings.TrimSpace(tc.pName))
			}
			if len(got.DeviceIPs) != tc.wantLen {
				t.Fatalf("got %d IPs (%v), want %d", len(got.DeviceIPs), got.DeviceIPs, tc.wantLen)
			}
		})
	}
}

func TestAuditConfig_UpsertPersonGroup_MoveDissolveUpdateAndMaxGroups(t *testing.T) {
	t.Parallel()

	var a config.AuditConfig
	g1, err := a.UpsertPersonGroup("", "成员甲", []string{"192.168.1.10", "192.168.1.11"})
	testkit.AssertNoErr(t, err)
	g2, err := a.UpsertPersonGroup("", "成员乙", []string{"192.168.1.20", "192.168.1.21", "192.168.1.22"})
	testkit.AssertNoErr(t, err)

	// 稳定 ID：同一组 IPs 在独立配置中生成相同 p_... ID
	var mirror config.AuditConfig
	g1Mirror, err := mirror.UpsertPersonGroup("", "成员甲", []string{"192.168.1.11", "192.168.1.10"})
	testkit.AssertNoErr(t, err)
	if g1.ID != g1Mirror.ID {
		t.Fatalf("expected deterministic stable ID for same IP set, got %q vs %q", g1.ID, g1Mirror.ID)
	}

	// 按 ID 原地更新名称和设备，同时从 g2 抢走 192.168.1.20（g2 剩 2 台仍存活）
	g1Updated, err := a.UpsertPersonGroup(g1.ID, "成员甲-改名", []string{"192.168.1.10", "192.168.1.11", "192.168.1.20"})
	testkit.AssertNoErr(t, err)
	if g1Updated.ID != g1.ID || g1Updated.Name != "成员甲-改名" || len(g1Updated.DeviceIPs) != 3 {
		t.Fatalf("unexpected updated g1: %+v", g1Updated)
	}
	if len(a.Persons) != 2 || len(a.Persons[1].DeviceIPs) != 2 || slices.Contains(a.Persons[1].DeviceIPs, "192.168.1.20") {
		t.Fatalf("expected g2 shrunk to 2 IPs without .20, got %+v", a.Persons)
	}

	// 新建 g3 抢走 g2 的 192.168.1.21，导致 g2 仅剩 1 台自动解散
	g3, err := a.UpsertPersonGroup("", "成员丙", []string{"192.168.1.21", "192.168.1.30"})
	testkit.AssertNoErr(t, err)
	if len(a.Persons) != 2 {
		t.Fatalf("expected g2 auto-dissolved leaving 2 groups, got %+v", a.Persons)
	}
	if slices.ContainsFunc(a.Persons, func(p config.AuditPersonGroup) bool { return p.ID == g2.ID }) {
		t.Fatalf("expected g2 %q dissolved, still present in %+v", g2.ID, a.Persons)
	}
	if !slices.ContainsFunc(a.Persons, func(p config.AuditPersonGroup) bool { return p.ID == g3.ID }) {
		t.Fatalf("expected g3 %q present in %+v", g3.ID, a.Persons)
	}

	// 返回值切片修改不应污染内部状态
	g3.DeviceIPs[0] = "198.51.100.99"
	if slices.Contains(a.Persons[1].DeviceIPs, "198.51.100.99") {
		t.Fatal("mutating returned AuditPersonGroup.DeviceIPs leaked into AuditConfig")
	}

	// 最大分组数 32 校验（以及超限时保持原状不破坏）
	var full config.AuditConfig
	for i := range config.MaxAuditPersonGroups {
		ipA := fmt.Sprintf("192.0.2.%d", i*2+1)
		ipB := fmt.Sprintf("192.0.2.%d", i*2+2)
		if _, err := full.UpsertPersonGroup("", fmt.Sprintf("U%d", i+1), []string{ipA, ipB}); err != nil {
			t.Fatalf("group %d unexpected err: %v", i+1, err)
		}
	}
	if _, err := full.UpsertPersonGroup("", "Overflow", []string{"198.51.100.1", "198.51.100.2"}); err == nil {
		t.Fatal("expected error exceeding MaxAuditPersonGroups (32)")
	}
	if len(full.Persons) != config.MaxAuditPersonGroups {
		t.Fatalf("expected %d groups untouched after overflow, got %d", config.MaxAuditPersonGroups, len(full.Persons))
	}
}

func TestAuditConfig_LinkUnbindDelete(t *testing.T) {
	t.Parallel()

	var a config.AuditConfig

	// 1. 两个未归属设备一键关联，自动命名 "成员 1"
	p1, err := a.LinkPersonDevices("192.168.1.10", "192.168.1.11", "")
	testkit.AssertNoErr(t, err)
	if p1.Name != "成员 1" || !slices.Equal(p1.DeviceIPs, []string{"192.168.1.10", "192.168.1.11"}) {
		t.Fatalf("unexpected p1: %+v", p1)
	}

	// 2. 幂等再次关联同一对设备（无新名）保持不变
	p1Again, err := a.LinkPersonDevices("192.168.1.11", "192.168.1.10", "")
	testkit.AssertNoErr(t, err)
	if p1Again.ID != p1.ID || p1Again.Name != "成员 1" || len(p1Again.DeviceIPs) != 2 {
		t.Fatalf("idempotent link changed group: %+v", p1Again)
	}

	// 3. 将第三台设备挂入已有分组并更新名称
	p1Joined, err := a.LinkPersonDevices("192.168.1.10", "192.168.1.12", "小王")
	testkit.AssertNoErr(t, err)
	if p1Joined.ID != p1.ID || p1Joined.Name != "小王" || !slices.Equal(p1Joined.DeviceIPs, []string{"192.168.1.10", "192.168.1.11", "192.168.1.12"}) {
		t.Fatalf("expected join+rename, got %+v", p1Joined)
	}

	// 4. 创建第二个分组（自动命名应为 "成员 1"，因为 "小王" 不占 "成员 1"，或指定名称）
	p2, err := a.LinkPersonDevices("192.168.1.20", "192.168.1.21", "小李")
	testkit.AssertNoErr(t, err)
	if len(a.Persons) != 2 || p2.Name != "小李" {
		t.Fatalf("unexpected second group: %+v", a.Persons)
	}

	// 5. 关联两个不同分组中的设备 -> 合并两个分组并解散旧组
	merged, err := a.LinkPersonDevices("192.168.1.10", "192.168.1.20", "")
	testkit.AssertNoErr(t, err)
	if len(a.Persons) != 1 || merged.ID != p1.ID || merged.Name != "小王" || len(merged.DeviceIPs) != 5 {
		t.Fatalf("expected merged group with 5 IPs, got %+v (all=%+v)", merged, a.Persons)
	}

	// 6. 非法自关联与无效 IP
	if _, err := a.LinkPersonDevices("192.168.1.10", "192.168.1.10", ""); err == nil {
		t.Fatal("expected error linking same IP to itself")
	}
	if _, err := a.LinkPersonDevices("bad-ip", "192.168.1.10", ""); err == nil {
		t.Fatal("expected error for invalid ipA")
	}

	// 7. UnbindPersonDevice：支持一次传主 IP + associatedIps（漂移安全），先缩容再解散
	if !a.UnbindPersonDevice("192.168.1.20", "192.168.1.21", "192.168.1.12") {
		t.Fatal("expected UnbindPersonDevice to return true")
	}
	if len(a.Persons) != 1 || !slices.Equal(a.Persons[0].DeviceIPs, []string{"192.168.1.10", "192.168.1.11"}) {
		t.Fatalf("expected 2 IPs remaining, got %+v", a.Persons)
	}
	// 再次解绑其中 1 台 -> 剩 1 台自动解散
	if !a.UnbindPersonDevice("192.168.1.10") {
		t.Fatal("expected UnbindPersonDevice dissolve to return true")
	}
	if len(a.Persons) != 0 || !a.IsEmpty() {
		t.Fatalf("expected group dissolved and AuditConfig.IsEmpty()=true, got %+v", a.Persons)
	}
	// 幂等解绑不存在的 IP
	if a.UnbindPersonDevice("192.168.1.99") {
		t.Fatal("expected false for unbound IP")
	}

	// 8. DeletePersonGroup
	gDel, err := a.UpsertPersonGroup("", "待删除", []string{"192.168.1.40", "192.168.1.41"})
	testkit.AssertNoErr(t, err)
	if a.IsEmpty() {
		t.Fatal("AuditConfig with Persons must not report IsEmpty()")
	}
	if a.DeletePersonGroup("p_nonexistent") {
		t.Fatal("expected false deleting nonexistent ID")
	}
	if !a.DeletePersonGroup(gDel.ID) {
		t.Fatal("expected true deleting existing group")
	}
	if len(a.Persons) != 0 || !a.IsEmpty() {
		t.Fatalf("expected empty after delete, got %+v", a.Persons)
	}
}

func TestConfig_AuditPersons_CloneYAMLRoundtripAndKnownKeys(t *testing.T) {
	t.Parallel()

	// 1. 测试 knownYAMLKeys 冒号补空格预处理（无空格 persons: / device_ips: / name: / id:）
	raw := `subs:
  - name: "main"
    url: ""
audit:
  persons:
    - id:"p_test1"
      name:"张三"
      device_ips:["192.168.1.50","192.168.1.51"]
`
	cfg, cfgPath := loadFromYAML(t, raw)
	if len(cfg.Audit.Persons) != 1 || cfg.Audit.Persons[0].ID != "p_test1" || cfg.Audit.Persons[0].Name != "张三" ||
		!slices.Equal(cfg.Audit.Persons[0].DeviceIPs, []string{"192.168.1.50", "192.168.1.51"}) {
		t.Fatalf("unexpected loaded Persons: %+v", cfg.Audit.Persons)
	}

	// 2. Clone() 深拷贝隔离（修改克隆体切片与元素不得污染原对象）
	cloned := cfg.Clone()
	cloned.Audit.Persons[0].Name = "被篡改"
	cloned.Audit.Persons[0].DeviceIPs[0] = "198.51.100.1"
	if cfg.Audit.Persons[0].Name != "张三" || cfg.Audit.Persons[0].DeviceIPs[0] != "192.168.1.50" {
		t.Fatalf("Clone() leaked mutation into original config: %+v", cfg.Audit.Persons)
	}

	// 3. Save/Load 0600 往返 + 清空后 AST 正确移除 audit.persons
	outPath := filepath.Join(t.TempDir(), "singctl.yaml")
	reloaded := saveAndReload0600(t, outPath, cfg)
	if len(reloaded.Audit.Persons) != 1 || !slices.Equal(reloaded.Audit.Persons[0].DeviceIPs, []string{"192.168.1.50", "192.168.1.51"}) {
		t.Fatalf("unexpected reloaded Persons: %+v", reloaded.Audit.Persons)
	}
	reloaded.Audit.DeletePersonGroup("p_test1")
	afterDel := saveAndReload0600(t, outPath, reloaded)
	if len(afterDel.Audit.Persons) != 0 {
		t.Fatalf("expected Persons cleared on disk after delete, got %+v", afterDel.Audit.Persons)
	}
	if strings.Contains(readFileStr(t, outPath), "device_ips") {
		t.Fatalf("expected stale device_ips removed from saved YAML:\n%s", readFileStr(t, outPath))
	}
	_ = cfgPath
}

func makeTestIPs(start, count int) []string {
	out := make([]string, 0, count)
	for i := range count {
		out = append(out, fmt.Sprintf("192.168.1.%d", start+i))
	}
	return out
}
