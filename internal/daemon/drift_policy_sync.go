// 文件职责：实现高置信度跨 IP 漂移策略自动跟随与冲突自动撤销的守护进程后台编排。
package daemon

import (
	"context"
	"errors"
	"runtime"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/tailscale"
)

const defaultDriftPolicySyncInterval = 60 * time.Second

var errDriftPolicyNoConfigChange = errors.New("drift policy sync: no config changes")

// DriftPolicyDeps 允许单元测试显式注入 P2P 与 DirectDevices 热重载替身。
type DriftPolicyDeps struct {
	ReconcileP2P      func(ctx context.Context, p2pCfg config.TailscaleP2PAssistConfig) error
	SyncDirectDevices func(ctx context.Context, cfg *config.Config, changedIPs []string) error
}

// DriftPolicySyncResult 描述单次守护进程漂移策略跟随同步的结果。
type DriftPolicySyncResult struct {
	Synced        bool
	P2PReconciled bool
	DirectSynced  bool
	Summary       string
}

// SyncDriftPoliciesOnce 检查高置信度漂移连边与待撤销队列，原子更新 singctl.yaml 并热重载受影响的 P2P 防火墙与 sing-box。
func (d *Daemon) SyncDriftPoliciesOnce(ctx context.Context) DriftPolicySyncResult {
	var out DriftPolicySyncResult
	if d == nil || d.cfgStore == nil {
		return out
	}
	if ctx == nil {
		ctx = d.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.driftSyncRunMu.Lock()
	defer d.driftSyncRunMu.Unlock()

	collector := d.auditCollector
	if collector == nil {
		collector = audit.NewCollector(d.currentConfig())
		d.auditCollector = collector
	}
	cfg := d.currentConfig()
	snap := collector.EvaluateIdentityDrift(cfg)
	if audit.PlanDriftPolicySync(cfg, snap).IsEmpty() {
		return out
	}

	var applyRes audit.DriftPolicyApplyResult
	var updatedCfg *config.Config
	err := d.cfgStore.Update(func(c *config.Config) error {
		plan := audit.PlanDriftPolicySync(c, snap)
		if plan.IsEmpty() {
			return errDriftPolicyNoConfigChange
		}
		applyRes = audit.ApplyDriftPolicyPlan(c, plan)
		if !applyRes.ConfigChanged {
			return errDriftPolicyNoConfigChange
		}
		if applyRes.P2PChanged && c.Tailscale.P2PAssist.Enabled {
			normP2P, normErr := tailscale.NormalizeAndValidateP2PAssistConfig(c.Tailscale.P2PAssist)
			if normErr != nil {
				return normErr
			}
			c.Tailscale.P2PAssist = normP2P
		}
		updatedCfg = c.Clone()
		return nil
	})
	if err != nil {
		if errors.Is(err, errDriftPolicyNoConfigChange) {
			// 若配置已手工对齐但连边尚未记录/队列尚未清理，仍提交元数据避免重复扫描
			if len(applyRes.AppliedGrants) > 0 || len(applyRes.ConsumedRevocations) > 0 {
				collector.CommitDriftPolicySync(applyRes.AppliedGrants, applyRes.ConsumedRevocations)
			}
			return out
		}
		logger.Warn("[DriftPolicy] 保存漂移跟随策略失败: %v", err)
		return out
	}

	collector.CommitDriftPolicySync(applyRes.AppliedGrants, applyRes.ConsumedRevocations)
	out.Synced = true

	if applyRes.P2PChanged && updatedCfg != nil {
		if d.driftPolicyDeps != nil && d.driftPolicyDeps.ReconcileP2P != nil {
			if rErr := d.driftPolicyDeps.ReconcileP2P(ctx, updatedCfg.Tailscale.P2PAssist); rErr != nil {
				logger.Warn("[DriftPolicy] 热更新 Tailscale P2P 防火墙失败: %v", rErr)
			} else {
				out.P2PReconciled = true
			}
		} else if (runtime.GOOS == "linux" || d.p2pCtrl != nil) && updatedCfg.Tailscale.P2PAssist.Enabled {
			d.ReconcileTailscaleP2POnce(ctx, true)
			out.P2PReconciled = true
		}
	}

	if applyRes.DirectChanged && updatedCfg != nil {
		if d.driftPolicyDeps != nil && d.driftPolicyDeps.SyncDirectDevices != nil {
			if sErr := d.driftPolicyDeps.SyncDirectDevices(ctx, updatedCfg, applyRes.DirectChangedIPs); sErr != nil {
				logger.Warn("[DriftPolicy] 热同步 sing-box 仅国内直连列表失败: %v", sErr)
			} else {
				out.DirectSynced = true
			}
		} else if runtime.GOOS == "linux" {
			enforcer := audit.NewEnforcer(updatedCfg, d.configPath)
			if _, _, sErr := enforcer.SyncDirectDevicesLive(ctx, applyRes.DirectChangedIPs); sErr != nil {
				logger.Warn("[DriftPolicy] 热同步 sing-box 仅国内直连列表失败: %v", sErr)
			} else {
				out.DirectSynced = true
			}
		}
	}

	out.Summary = audit.FormatDriftPolicySummary(applyRes)
	if out.Summary != "" {
		logger.Info("[DriftPolicy] %s", out.Summary)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
			Action:  "DRIFT_POLICY_SYNC",
			Healthy: true,
			Summary: out.Summary,
		})
		d.emitNotify(notify.Event{
			Type:     notify.EventAuditHighRisk,
			Severity: notify.SeverityInfo,
			DedupKey: "drift-policy:" + out.Summary,
			Title:    "跨 IP 漂移策略已自动同步",
			Body:     out.Summary,
		})
	}
	return out
}

func (d *Daemon) maybeSyncDriftPoliciesAsync(force bool) {
	if d == nil {
		return
	}
	now := time.Now()
	d.driftPolicyMu.Lock()
	due := force || d.lastDriftPolicySyncAt.IsZero() || now.Sub(d.lastDriftPolicySyncAt) >= defaultDriftPolicySyncInterval
	if due {
		d.lastDriftPolicySyncAt = now
	}
	d.driftPolicyMu.Unlock()
	if !due {
		return
	}
	d.runAsyncBounded(&d.driftPolicySyncing, 10*time.Second, func(ctx context.Context) {
		_ = d.SyncDriftPoliciesOnce(ctx)
	})
}
