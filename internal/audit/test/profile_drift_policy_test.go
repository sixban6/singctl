// 文件职责：TDD 回归测试高置信度跨 IP 漂移策略自动跟随（Tailscale 白/黑名单 + 仅国内直连）、同网段/阈值/一次性幂等护栏及并发冲突/手动拆分可逆自动撤销。
package audit_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
)

func seedDriftPairCollector(t *testing.T, cfg *config.Config, oldIP, newIP string) (*audit.Collector, func([]mockConn), func(time.Time), time.Time) {
	t.Helper()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	c, _, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(7*time.Hour))

	// 噪底设备，保证稀有长尾域名仅出现在 oldIP / newIP（DF=2）
	emitProfileSequence(t, setNow, setConns, c, dayBase, 6*60, 15, "192.168.27.99", []string{"api.bilibili.com"}, 8*1024, 150*1024)

	hostsOld := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "szshort.weixin.qq.com", "music.163.com", "sf1-cdn-tos.bytegoofy.com", "mesu.apple.com",
		"update01.rarecdn.example.net", "sub1.uniquepool.example.org",
	}
	hostsNew := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "szshort.weixin.qq.com", "music.163.com", "sf1-cdn-tos.bytegoofy.com", "mesu.apple.com",
		"update01.rarecdn.example.net", "sub2.uniquepool.example.org",
	}
	emitProfileSequence(t, setNow, setConns, c, dayBase, 7*60+10, 30, oldIP, hostsOld, 16*1024, 240*1024)
	emitProfileSequence(t, setNow, setConns, c, dayBase, 10*60, 40, newIP, hostsNew, 16*1024, 240*1024)
	setNow(dayBase.Add(10*time.Hour + 41*time.Minute))
	return c, setConns, setNow, dayBase
}

func TestDriftPolicyFollow_AllowlistDenylistDirectAndCIDRGuards(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "kid-ios", IP: "192.168.27.143"}},
		},
		Audit: config.AuditConfig{
			DirectDevices: []string{"192.168.27.143"},
		},
		Tailscale: config.TailscaleConfig{
			P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled: true,
				LocalRules: []config.TailscaleLocalSubnetRule{
					{CIDR: "192.168.29.0/24", Scope: config.TailscaleScopeAll},
					{CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.27.143", "192.168.27.179"}},
				},
			},
		},
	}

	c, _, _, _ := seedDriftPairCollector(t, cfg, "192.168.27.143", "192.168.27.220")
	snap := c.EvaluateIdentityDrift(cfg)
	chk(t, snap != nil && len(snap.Links) == 1 && snap.Links[0].Confidence >= 90, "expected >=90% auto link", snap)

	plan := audit.PlanDriftPolicySync(cfg, snap)
	chk(t, !plan.IsEmpty() && len(plan.Grants) == 2 && len(plan.Revocations) == 0, "expected ts_local_rule + direct_device grants", plan)

	res := audit.ApplyDriftPolicyPlan(cfg, plan)
	chk(t, res.ConfigChanged && res.P2PChanged && res.DirectChanged, "both p2p and direct_devices must change", res)
	chk(t, slices.Contains(cfg.Tailscale.P2PAssist.LocalRules[1].Devices, "192.168.27.220"), "new IP added to 27.0/24 allowlist", cfg.Tailscale.P2PAssist.LocalRules[1].Devices)
	chk(t, len(cfg.Tailscale.P2PAssist.LocalRules[0].Devices) == 0, "scope:all rule must stay untouched", cfg.Tailscale.P2PAssist.LocalRules[0])
	chk(t, cfg.Audit.IsDeviceDirect("192.168.27.220"), "new IP added to direct_devices", cfg.Audit.DirectDevices)

	chk(t, c.CommitDriftPolicySync(res.AppliedGrants, res.ConsumedRevocations), "commit grants")

	// 一次性幂等与尊重手动删除：用户随后从 allowlist 手动删除 .220 后，不应被重新强行加回
	cfg.Tailscale.P2PAssist.LocalRules[1].Devices = []string{"192.168.27.143", "192.168.27.179"}
	snap2 := c.EvaluateIdentityDrift(cfg)
	plan2 := audit.PlanDriftPolicySync(cfg, snap2)
	chk(t, plan2.IsEmpty(), "already-granted policy must NOT re-add after manual removal", plan2)

	// MergeDeviceIdentities 将已有 auto 连边升格为 manual 时必须保留 PolicyGrants
	chk(t, c.MergeDeviceIdentities("192.168.27.220", "192.168.27.143") == nil, "manual upgrade")
	ov := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
	assertNoJSONNullsInValue(t, ov)
	var peerBadges []string
	for _, d := range ov.Devices {
		if d.DeviceIP == "192.168.27.220" && len(d.MergedPeers) == 1 {
			peerBadges = d.MergedPeers[0].PolicyBadges
		}
	}
	chk(t, slices.Contains(peerBadges, "Tailscale 白名单") && slices.Contains(peerBadges, "仅国内直连"), "policyBadges missing", peerBadges)

	// 跨子网保护 + denylist 支持 + p2p_assist disabled 保护
	cfgDenylist := &config.Config{
		Tailscale: config.TailscaleConfig{
			P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled: true,
				LocalRules: []config.TailscaleLocalSubnetRule{
					{CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeDenylist, Devices: []string{"192.168.27.10"}},
				},
			},
		},
	}
	crossSnap := &audit.IdentityDriftSnapshot{
		Links: []audit.IdentityDriftLink{
			{PrimaryIP: "192.168.29.20", AliasIP: "192.168.27.10", Source: "auto", Confidence: 96},
			{PrimaryIP: "192.168.27.21", AliasIP: "192.168.27.10", Source: "auto", Confidence: 96},
		},
	}
	denyPlan := audit.PlanDriftPolicySync(cfgDenylist, crossSnap)
	chk(t, len(denyPlan.Grants) == 1 && denyPlan.Grants[0].Grant.TargetIP == "192.168.27.21" && denyPlan.Grants[0].Grant.Scope == config.TailscaleScopeDenylist, "must only inherit same-CIDR denylist", denyPlan)

	cfgDenylist.Tailscale.P2PAssist.Enabled = false
	chk(t, audit.PlanDriftPolicySync(cfgDenylist, crossSnap).IsEmpty(), "disabled p2p_assist must not generate ts_local_rule grant")
}

func TestDriftPolicyFollow_ThresholdGuardsAndReversibleRevocation(t *testing.T) {
	t.Parallel()
	// 1. 置信度阈值（默认 90%，<90% 的 auto 联结不跟随；manual 连边跟随；policy_follow=false 拦截；autoThreshold=93 时取 max=93）
	baseCfg := &config.Config{
		Audit: config.AuditConfig{DirectDevices: []string{"192.168.1.50"}},
	}
	snapAuto88 := &audit.IdentityDriftSnapshot{
		Links: []audit.IdentityDriftLink{{PrimaryIP: "192.168.1.51", AliasIP: "192.168.1.50", Source: "auto", Confidence: 88}},
	}
	chk(t, audit.PlanDriftPolicySync(baseCfg, snapAuto88).IsEmpty(), "88% auto link must NOT follow 90% default threshold")

	snapAuto90 := &audit.IdentityDriftSnapshot{
		Links: []audit.IdentityDriftLink{{PrimaryIP: "192.168.1.51", AliasIP: "192.168.1.50", Source: "auto", Confidence: 90}},
	}
	chk(t, len(audit.PlanDriftPolicySync(baseCfg, snapAuto90).Grants) == 1, "90% auto link must follow")

	cfgStrict := baseCfg.Clone()
	cfgStrict.Audit.ProfileMerge.AutoThreshold = 93
	chk(t, audit.PlanDriftPolicySync(cfgStrict, snapAuto90).IsEmpty(), "90% must not follow when auto_threshold=93 raises effective policy floor")

	cfgOff := baseCfg.Clone()
	cfgOff.Audit.ProfileMerge.SetPolicyFollow(false)
	snapManual := &audit.IdentityDriftSnapshot{
		Links: []audit.IdentityDriftLink{{PrimaryIP: "192.168.1.51", AliasIP: "192.168.1.50", Source: "manual", Confidence: 100}},
	}
	chk(t, audit.PlanDriftPolicySync(cfgOff, snapManual).IsEmpty(), "policy_follow=false must suppress even manual grants")
	chk(t, len(audit.PlanDriftPolicySync(baseCfg, snapManual).Grants) == 1, "manual link must follow when policy_follow=true")

	// 2. 并发同时在线自动拆开 -> 产生 PendingRevocations -> 在关闭 policy_follow 时依然强制撤销自动跟随 IP，并保留原设备 IP
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "dev", IP: "192.168.27.143"}},
		},
		Audit: config.AuditConfig{DirectDevices: []string{"192.168.27.143"}},
		Tailscale: config.TailscaleConfig{
			P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled:    true,
				LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.27.143"}}},
			},
		},
	}
	c, setConns, setNow, dayBase := seedDriftPairCollector(t, cfg, "192.168.27.143", "192.168.27.220")
	snap := c.EvaluateIdentityDrift(cfg)
	plan := audit.PlanDriftPolicySync(cfg, snap)
	applyRes := audit.ApplyDriftPolicyPlan(cfg, plan)
	chk(t, applyRes.ConfigChanged && c.CommitDriftPolicySync(applyRes.AppliedGrants, applyRes.ConsumedRevocations), "apply initial follow")

	// 注入 >= 2 分钟并发重叠，触发 auto-split
	for i := range 3 {
		ts := dayBase.Add(19*time.Hour + time.Duration(i)*time.Minute)
		setNow(ts)
		setConns([]mockConn{
			sMC(fmt.Sprintf("ov-a-%d", i), "192.168.27.143", "203.0.113.50", "v26-dy.douyinvod.com", 12*1024, 180*1024, ts),
			sMC(fmt.Sprintf("ov-b-%d", i), "192.168.27.220", "203.0.113.50", "v26-dy.douyinvod.com", 12*1024, 180*1024, ts),
		})
		chk(t, c.SampleActiveConnections(t.Context()), "sample concurrent overlap")
	}

	// 即使把 policy_follow 设为 false，撤销队列依然必须生效
	cfg.Audit.ProfileMerge.SetPolicyFollow(false)
	snapSplit := c.EvaluateIdentityDrift(cfg)
	chk(t, len(snapSplit.Links) == 0 && len(snapSplit.PendingRevocations) == 2, "concurrent conflict must split and queue 2 revocations", snapSplit)

	revPlan := audit.PlanDriftPolicySync(cfg, snapSplit)
	revRes := audit.ApplyDriftPolicyPlan(cfg, revPlan)
	chk(t, revRes.ConfigChanged && revRes.P2PChanged && revRes.DirectChanged, "revocation must remove auto-followed policies", revRes)
	chk(t, !slices.Contains(cfg.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.220") && slices.Contains(cfg.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.143"), "only .220 revoked from allowlist", cfg.Tailscale.P2PAssist.LocalRules[0].Devices)
	chk(t, !cfg.Audit.IsDeviceDirect("192.168.27.220") && cfg.Audit.IsDeviceDirect("192.168.27.143"), "only .220 revoked from direct_devices", cfg.Audit.DirectDevices)
	chk(t, c.CommitDriftPolicySync(revRes.AppliedGrants, revRes.ConsumedRevocations), "consume revocations")
	chk(t, len(c.EvaluateIdentityDrift(cfg).PendingRevocations) == 0, "revocation queue drained")

	// Scope 变更安全护栏：若用户将 allowlist 改成了 denylist，旧的 allowlist 撤销请求不应误删 denylist 中的 IP
	cfgScopeChanged := &config.Config{
		Tailscale: config.TailscaleConfig{
			P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled:    true,
				LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeDenylist, Devices: []string{"192.168.27.220"}}},
			},
		},
	}
	scopeSnap := &audit.IdentityDriftSnapshot{
		PendingRevocations: []audit.IdentityPolicyRevocation{{
			IdentityPolicyGrant: audit.IdentityPolicyGrant{
				Kind: audit.DriftPolicyKindTSLocalRule, TargetIP: "192.168.27.220", CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeAllowlist,
			},
			Reason: "manual_split",
		}},
	}
	scopeRes := audit.ApplyDriftPolicyPlan(cfgScopeChanged, audit.PlanDriftPolicySync(cfgScopeChanged, scopeSnap))
	chk(t, !scopeRes.P2PChanged && slices.Contains(cfgScopeChanged.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.220") && len(scopeRes.ConsumedRevocations) == 1, "scope mismatch must consume revocation without removing denylist IP", scopeRes)
}
