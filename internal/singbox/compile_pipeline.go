// 文件职责：负责 sing-box 配置生成后的分阶段强类型编译流水线调度与单树内存状态复用（*sboption.Document）。
package singbox

import (
	"fmt"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox/sboption"
)

type CompileDoc struct {
	initialRaw                   string
	doc                          *sboption.Document
	dirty, isIOS                 bool
	platform                     string
	unmarshalCount, marshalCount int
}
type CompileStage struct {
	Name      string
	AppliesTo func(g *ConfigGenerator, doc *CompileDoc) bool
	Apply     func(g *ConfigGenerator, doc *CompileDoc) error
}

func NewCompileDoc(initialJSON, platform string) *CompileDoc {
	return &CompileDoc{initialRaw: initialJSON, platform: platform, isIOS: platform == PlatformIOS}
}
func (d *CompileDoc) EnsureDoc() (*sboption.Document, error) {
	if d.doc != nil {
		return d.doc, nil
	}
	parsed, err := sboption.ParseDocument([]byte(d.initialRaw))
	if err != nil {
		return nil, err
	}
	d.unmarshalCount++
	d.doc = parsed
	return d.doc, nil
}
func (d *CompileDoc) MarkDirty()          { d.dirty = true }
func (d *CompileDoc) IsIOS() bool         { return d.isIOS }
func (d *CompileDoc) UnmarshalCount() int { return d.unmarshalCount }
func (d *CompileDoc) MarshalCount() int   { return d.marshalCount }
func docMutateStage(errPrefix string, fn func(*ConfigGenerator, *sboption.Document, *CompileDoc) (bool, error)) func(*ConfigGenerator, *CompileDoc) error {
	return func(g *ConfigGenerator, doc *CompileDoc) error {
		d, err := doc.EnsureDoc()
		if err != nil {
			if errPrefix != "" {
				return fmt.Errorf("%s: %w", errPrefix, err)
			}
			return err
		}
		changed, err := fn(g, d, doc)
		if err != nil {
			return err
		}
		if changed {
			doc.dirty = true
		}
		return nil
	}
}
func docBoolStage(errPrefix string, fn func(*ConfigGenerator, *sboption.Document, *CompileDoc) bool) func(*ConfigGenerator, *CompileDoc) error {
	return docMutateStage(errPrefix, func(g *ConfigGenerator, d *sboption.Document, doc *CompileDoc) (bool, error) {
		return fn(g, d, doc), nil
	})
}

var defaultConfigCompileStages = []CompileStage{
	{Name: "deduplicate_outbounds", AppliesTo: func(g *ConfigGenerator, _ *CompileDoc) bool {
		return g == nil || g.config == nil || !g.config.IsDirectAuditMode()
	},
		Apply: docMutateStage("dedup: invalid JSON", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) (bool, error) {
			return deduplicateOutboundsInDoc(d)
		})},
	{Name: "inject_groups", AppliesTo: func(g *ConfigGenerator, _ *CompileDoc) bool {
		return g != nil && (g.config == nil || !g.config.IsDirectAuditMode())
	},
		Apply: docMutateStage("", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) (bool, error) {
			return g.injectGroupsInDoc(d)
		})},
	{Name: "inject_custom_rules", AppliesTo: func(g *ConfigGenerator, _ *CompileDoc) bool { return g != nil && hasAnyCustomRules(g.config) },
		Apply: docMutateStage("failed to parse config JSON for custom rules", func(g *ConfigGenerator, d *sboption.Document, doc *CompileDoc) (bool, error) {
			return true, applyCustomRulesToDoc(g.config, d, doc.platform)
		})},
	{Name: "canonicalize_ruleset_urls",
		Apply: docBoolStage("", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			return RewriteLegacyRuleSetURLsInDoc(d)
		})},
	{Name: "inject_traffic_routing", AppliesTo: func(g *ConfigGenerator, _ *CompileDoc) bool {
		return g != nil && g.config != nil && !g.config.IsDirectAuditMode()
	},
		Apply: docBoolStage("", func(g *ConfigGenerator, d *sboption.Document, doc *CompileDoc) bool {
			applyTrafficRoutingToDoc(d, g.config.TrafficRouting, g.config.CustomRules, doc.platform)
			return true
		})},
	{Name: "apply_ipv6_mode",
		Apply: docMutateStage("", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) (bool, error) {
			mode := config.GatewayIPv6Off
			if g != nil && g.config != nil {
				mode = g.config.Gateway.EffectiveIPv6Mode()
			}
			return true, applyIPv6ModeToDoc(d, mode)
		})},
	{Name: "inject_dns_bypass_guard", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return !doc.isIOS },
		Apply: docBoolStage("", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			var cfg *config.Config
			if g != nil {
				cfg = g.config
			}
			return ApplyDNSBypassGuardToDoc(d, cfg)
		})},
	{Name: "inject_private_ptr_block", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return !doc.isIOS },
		Apply: docBoolStage("", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			return ensurePrivatePTRBlockRulesInDoc(d)
		})},
	{Name: "prune_low_memory_rulesets", AppliesTo: func(g *ConfigGenerator, doc *CompileDoc) bool {
		return !doc.isIOS && g != nil && g.EffectiveLowMemory()
	},
		Apply: docBoolStage("", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			return pruneLowMemoryRuleSetsInDoc(d)
		})},
	{Name: "inject_adblock_whitelist", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return !doc.isIOS },
		Apply: docBoolStage("", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			var cfg *config.Config
			if g != nil {
				cfg = g.config
			}
			return ApplyAdBlockWhitelistToDoc(d, nil, EffectiveAdBlockWhitelist(cfg))
		})},
	{Name: "relocate_tmp_cache_file", AppliesTo: func(g *ConfigGenerator, doc *CompileDoc) bool {
		return doc.platform == "linux" && !doc.isIOS && g != nil && g.ShouldUseTmpCacheFile()
	}, Apply: docBoolStage("", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
		return relocateTmpCacheFileInDoc(d)
	})},
	{Name: "inject_local_dns", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return doc.platform == "linux" },
		Apply: docBoolStage("failed to parse config JSON for local DNS injection", func(g *ConfigGenerator, d *sboption.Document, doc *CompileDoc) bool {
			return injectLocalDNSInDoc(g, d, doc.platform)
		})},
	{Name: "inject_home_domain_dns", AppliesTo: func(g *ConfigGenerator, doc *CompileDoc) bool {
		return doc.platform == "linux" && !doc.isIOS && g != nil && g.config != nil && g.config.HomeDomain.IsEnabled() && len(g.config.HomeDomain.Devices) > 0
	}, Apply: docBoolStage("failed to parse config JSON for home domain DNS injection", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
		return ensureHomeDomainRulesInDoc(d, g.config.HomeDomain.EffectiveSuffix(), "")
	})},
	{Name: "normalize_client_log_level",
		Apply: docBoolStage("failed to parse config JSON for log level normalization", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			return NormalizeClientLogLevelInDoc(d)
		})},
	{Name: "harden_client_clash_api", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return !doc.isIOS },
		Apply: docMutateStage("failed to parse config JSON for Clash API hardening", func(_ *ConfigGenerator, d *sboption.Document, _ *CompileDoc) (bool, error) {
			return HardenClientClashAPIInDoc(d)
		})},
	{Name: "adapt_ios_config", AppliesTo: func(_ *ConfigGenerator, doc *CompileDoc) bool { return doc.isIOS },
		Apply: docBoolStage("ios adapt: parse config JSON", func(g *ConfigGenerator, d *sboption.Document, _ *CompileDoc) bool {
			mirrorURL := ""
			if g != nil && g.config != nil {
				mirrorURL = g.config.GitHub.MirrorURL
			}
			adaptIOSConfigInDoc(d, mirrorURL, constant.SingBoxTargetTemplateVersion)
			return true
		})},
}

func DefaultCompileStages() []CompileStage {
	out := make([]CompileStage, len(defaultConfigCompileStages))
	copy(out, defaultConfigCompileStages)
	return out
}
func RunCompileStages(g *ConfigGenerator, doc *CompileDoc, stages []CompileStage) error {
	if _, err := doc.EnsureDoc(); err != nil {
		return err
	}
	for _, stage := range stages {
		if (stage.AppliesTo != nil && !stage.AppliesTo(g, doc)) || stage.Apply == nil {
			continue
		}
		if err := stage.Apply(g, doc); err != nil {
			return fmt.Errorf("compile stage %s: %w", stage.Name, err)
		}
	}
	return nil
}
func (g *ConfigGenerator) RunCompilePipeline(initialJSON, platform string, extraStages ...CompileStage) (string, error) {
	resolved, err := ResolvePlatform(platform)
	if err != nil {
		return "", err
	}
	doc := NewCompileDoc(initialJSON, resolved)
	if err := RunCompileStages(g, doc, defaultConfigCompileStages); err != nil {
		return "", err
	}
	if len(extraStages) > 0 {
		if err := RunCompileStages(g, doc, extraStages); err != nil {
			return "", err
		}
	}
	parsedDoc, err := doc.EnsureDoc()
	if err != nil {
		return "", err
	}
	return parsedDoc.MarshalPretty()
}
