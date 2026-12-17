// 文件职责：实现自愈流水线防火墙与 Fail2ban 探测、恢复（含自升级后调谐新二进制）及通知事件派发。
package heal

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/notify"
	"singctl/internal/updater"
)

type FirewallLayerStatus struct {
	Enabled         bool   `json:"enabled"`
	KernelActive    bool   `json:"kernelActive"`
	RuleFileExists  bool   `json:"ruleFileExists"`
	UnitFailed      bool   `json:"unitFailed,omitempty"`
	TemplateVersion int    `json:"templateVersion,omitempty"`
	Drifted         bool   `json:"drifted"`
	SSHRateLimit    bool   `json:"sshRateLimit"`
	Fail2banActive  bool   `json:"fail2banActive"`
	Fail2banDrifted bool   `json:"fail2banDrifted,omitempty"`
	Healthy         bool   `json:"healthy"`
	Reason          string `json:"reason,omitempty"`
}

func scanFirewallLayer(ctx context.Context, cfg *config.Config) *FirewallLayerStatus {
	fw := firewall.InspectQuickStatusWith(ctx, nil)
	f2b := firewall.InspectFail2ban(ctx, firewall.Fail2banDeps{
		DetectSSHPorts: func(c context.Context) []int { return firewall.DetectEffectiveSSHPorts(c, cfg) },
	})
	if !fw.Supported && !f2b.Installed {
		return nil
	}
	fwDrift := firewall.EvaluateDrift(fw, cfg)
	st := &FirewallLayerStatus{
		Enabled:         fw.Enabled,
		KernelActive:    fw.KernelActive,
		RuleFileExists:  fw.RuleFileExists,
		UnitFailed:      fw.UnitFailed,
		TemplateVersion: fw.TemplateVersion,
		Drifted:         fwDrift,
		SSHRateLimit:    fw.SSHRateLimitActive,
		Fail2banActive:  f2b.ServiceActive && f2b.JailActive,
		Fail2banDrifted: f2b.Installed && f2b.Drifted,
		Healthy:         (!fw.Enabled || !fwDrift) && (!f2b.Installed || !f2b.Drifted),
	}
	switch {
	case fw.Enabled && (fw.UnitFailed || !fw.RuleFileExists || !fw.KernelActive):
		st.Reason = "安全防火墙规则丢失或 systemd 单元失效"
	case fw.Enabled && fwDrift:
		st.Reason = "安全防火墙模板存在漂移，待同步至 v2"
	case f2b.Installed && f2b.Drifted:
		st.Reason = cmp.Or(f2b.DriftReason, "fail2ban SSH 监狱端口或内核跳转规则异常")
	}
	return st
}

func defaultReconcileFirewallForHeal(ctx context.Context, cfg *config.Config, singctlUpdated bool, deps Deps) (firewall.ReconcileResult, error) {
	if singctlUpdated {
		exePath, err := updater.ResolveExecutablePath()
		if err == nil && exePath != "" {
			if _, stErr := os.Stat(exePath); stErr == nil {
				out, runErr := runCmdTimed(ctx, deps, 20*time.Second, nil, exePath, "fw", "reconcile", "--if-managed")
				if runErr != nil {
					return firewall.ReconcileResult{}, fmt.Errorf("%v (%s)", runErr, truncateText(string(out), 160))
				}
				var parsed firewall.ReconcileResult
				if json.Unmarshal(out, &parsed) == nil {
					return parsed, nil
				}
				return firewall.ReconcileResult{Applied: true}, nil
			}
		}
	}
	_ = cfg
	return firewall.Reconcile(ctx, firewall.ReconcileOptions{OnlyIfManaged: true, ServiceMgr: deps.ServiceMgr})
}

func stepHealFirewallLayer(ctx context.Context, st *healRunState) {
	var res firewall.ReconcileResult
	var err error
	if st.deps.ReconcileFirewall != nil {
		res, err = st.deps.ReconcileFirewall(ctx, st.cfg, st.singctlUpdated)
	} else {
		res, err = defaultReconcileFirewallForHeal(ctx, st.cfg, st.singctlUpdated, st.deps)
	}
	if err != nil {
		st.recordAction(LayerActionDetail{Layer: "security", Target: "firewall", Message: "安全防火墙自愈修复失败: " + err.Error()})
		emitHealSecurityNotify(st, notify.SeverityCritical, false, "fw-reconcile", "安全防火墙自愈修复失败", err.Error())
		return
	}
	if res.Applied {
		msg := "安全防火墙已同步至 Template v2 并校验通过"
		if res.RecoveredMissingOrFailed {
			msg = "已自动重建丢失的 sec_block.nft 并恢复 singctl-firewall.service 运行"
		}
		st.recordAction(LayerActionDetail{Layer: "security", Target: "firewall", Success: true, Updated: true, Message: msg})
		if res.RecoveredMissingOrFailed {
			emitHealSecurityNotify(st, notify.SeverityWarn, true, "fw-reconcile", "已自动恢复安全防火墙防护", msg)
		}
	}
}

func stepHealFail2banLayer(ctx context.Context, st *healRunState) {
	var res firewall.Fail2banSyncResult
	var err error
	if st.deps.SyncFail2ban != nil {
		res, err = st.deps.SyncFail2ban(ctx, st.cfg)
	} else {
		res, err = firewall.SyncFail2banIfNeeded(ctx, st.cfg)
	}
	if err != nil {
		st.recordAction(LayerActionDetail{Layer: "security", Target: "fail2ban", Message: "Fail2ban SSH 监狱自愈失败: " + err.Error()})
		emitHealSecurityNotify(st, notify.SeverityCritical, false, "f2b-sync", "Fail2ban SSH 防护自愈失败", err.Error())
		return
	}
	if res.Updated {
		msg := fmt.Sprintf("Fail2ban sshd 监狱已同步端口 %v (%s 内核链路已校验)", res.Ports, res.Backend)
		st.recordAction(LayerActionDetail{Layer: "security", Target: "fail2ban", Success: true, Updated: true, Message: msg})
		emitHealSecurityNotify(st, notify.SeverityWarn, true, "f2b-sync", "已同步 Fail2ban SSH 防护", msg)
	}
}

func emitHealSecurityNotify(st *healRunState, sev notify.Severity, resolved bool, key, title, body string) {
	ev := notify.Event{
		Type:      notify.EventWatchdogHeal,
		Severity:  sev,
		DedupKey:  key,
		Title:     title,
		Body:      body,
		Resolved:  resolved,
		Timestamp: time.Now(),
	}
	if st.deps.NotifyEmit != nil {
		st.deps.NotifyEmit(ev)
		return
	}
	if st.cfg != nil && st.cfg.Notify.Enabled {
		d := notify.NewDispatcher(notify.OptionsFromConfig(st.cfg.Notify), notify.DispatcherDeps{})
		d.Start(context.Background())
		_, _ = d.Emit(ev)
		d.Close()
	}
}
