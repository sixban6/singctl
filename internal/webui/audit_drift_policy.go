// 文件职责：提供 WebUI 手动合并、拆分与策略开关变更后的跨 IP 策略即时跟随与可逆撤销编排。
package webui

import (
	"context"
	"errors"
	"runtime"
	"strings"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/tailscale"
)

var errWebUIDriftNoChange = errors.New("webui drift policy: no config change")

func (s *Server) syncDriftPoliciesAfterAction(ctx context.Context) string {
	if s == nil {
		return ""
	}
	baseCfg := s.readConfigOrEmpty()
	collector := s.activeAuditCollector(baseCfg)
	snap := collector.EvaluateIdentityDrift(baseCfg)
	if audit.PlanDriftPolicySync(baseCfg, snap).IsEmpty() {
		return ""
	}

	var applyRes audit.DriftPolicyApplyResult
	_, txErr := s.updateConfigTx(configTxOptions{
		InvalidateIOS: true,
		SaveErrPrefix: "同步跨 IP 漂移策略失败: ",
		LiveApply: func(cfg *config.Config) error {
			if applyRes.P2PChanged {
				shouldApplyFW := (runtime.GOOS == "linux" && s.fw4Available()) || s.opts.TailscaleP2PForTest != nil
				if shouldApplyFW && cfg.Tailscale.P2PAssist.Enabled {
					if _, rErr := s.tailscaleP2PController().Reconcile(ctx, cfg.Tailscale.P2PAssist); rErr != nil {
						return rErr
					}
				}
			}
			if applyRes.DirectChanged {
				if runtime.GOOS == "linux" || strings.TrimSpace(s.opts.SingBoxConfigPath) != "" {
					if _, _, sErr := s.newAuditEnforcer(cfg).SyncDirectDevicesLive(ctx, applyRes.DirectChangedIPs); sErr != nil {
						logger.Warn("[DriftPolicy] WebUI 热同步 sing-box 直连列表失败: %v", sErr)
					}
				}
			}
			return nil
		},
	}, func(cfg *config.Config) error {
		plan := audit.PlanDriftPolicySync(cfg, snap)
		if plan.IsEmpty() {
			return errWebUIDriftNoChange
		}
		applyRes = audit.ApplyDriftPolicyPlan(cfg, plan)
		if !applyRes.ConfigChanged {
			return errWebUIDriftNoChange
		}
		if applyRes.P2PChanged && cfg.Tailscale.P2PAssist.Enabled {
			normP2P, err := tailscale.NormalizeAndValidateP2PAssistConfig(cfg.Tailscale.P2PAssist)
			if err != nil {
				return err
			}
			cfg.Tailscale.P2PAssist = normP2P
		}
		return nil
	})
	if txErr != nil {
		if errors.Is(txErr, errWebUIDriftNoChange) {
			if len(applyRes.AppliedGrants) > 0 || len(applyRes.ConsumedRevocations) > 0 {
				collector.CommitDriftPolicySync(applyRes.AppliedGrants, applyRes.ConsumedRevocations)
			}
			return ""
		}
		logger.Warn("[DriftPolicy] WebUI 策略联动异常: %v", txErr)
		return ""
	}

	collector.CommitDriftPolicySync(applyRes.AppliedGrants, applyRes.ConsumedRevocations)
	s.invalidateAuditCache()
	_ = daemon.NotifyReload()
	return audit.FormatDriftPolicySummary(applyRes)
}
