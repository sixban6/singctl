package fleet

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"singctl/internal/heal"
	"strings"
	"time"
)

type FleetHealOptions struct {
	CheckOnly, AllowReboot, EnableTimers      bool
	Schedule                                  string
	TargetIDs                                 []string
	RebootRecoveryTimeout, RebootPollInterval time.Duration
}
type FleetHealNodeResult struct {
	ID                      string                   `json:"id"`
	Name                    string                   `json:"name"`
	Success                 bool                     `json:"success"`
	Posture                 string                   `json:"posture"`
	Summary                 string                   `json:"summary"`
	RebootRequired          bool                     `json:"rebootRequired"`
	Rebooted                bool                     `json:"rebooted,omitempty"`
	DoctorScoreAfterReboot  int                      `json:"doctorScoreAfterReboot,omitempty"`
	CircuitBroken           bool                     `json:"circuitBroken,omitempty"`
	SkippedByCircuitBreaker bool                     `json:"skippedByCircuitBreaker,omitempty"`
	Actions                 []heal.LayerActionDetail `json:"actions,omitempty"`
}
type FleetHealReport struct {
	CheckedAt          string                `json:"checkedAt"`
	TotalNodes         int                   `json:"totalNodes"`
	HealthyNodes       int                   `json:"healthyNodes"`
	RebootedNodes      int                   `json:"rebootedNodes"`
	CircuitBreakerHit  bool                  `json:"circuitBreakerHit"`
	CircuitBreakerNote string                `json:"circuitBreakerNote,omitempty"`
	Results            []FleetHealNodeResult `json:"results"`
}

func (m *Manager) HealFleet(ctx context.Context, opts FleetHealOptions) (FleetHealReport, error) {
	nodes, err := m.Store.List()
	if err != nil {
		return FleetHealReport{}, err
	}
	selected := selectFleetNodes(nodes, opts.TargetIDs, true)
	report := FleetHealReport{CheckedAt: time.Now().Format(time.RFC3339), TotalNodes: len(selected), Results: make([]FleetHealNodeResult, len(selected))}
	if len(selected) == 0 {
		return report, nil
	}
	runner := m.runner()
	report.Results = runBoundedFleetFanout(selected, 6, func(node Node) FleetHealNodeResult { return m.runRemoteHealOnce(ctx, runner, node, opts) })
	if !opts.CheckOnly && opts.AllowReboot {
		var rebootQueue []int
		for i, r := range report.Results {
			if r.Success && r.RebootRequired {
				rebootQueue = append(rebootQueue, i)
			}
		}
		recoveryTimeout, pollInterval := cmp.Or(opts.RebootRecoveryTimeout, 3*time.Minute), cmp.Or(opts.RebootPollInterval, 5*time.Second)
		tripBreaker := func(qPos, resIdx int, note, summary string) {
			report.CircuitBreakerHit, report.CircuitBreakerNote = true, note
			report.Results[resIdx].Success, report.Results[resIdx].CircuitBroken, report.Results[resIdx].Summary = false, true, summary
			for _, remIdx := range rebootQueue[qPos+1:] {
				report.Results[remIdx].SkippedByCircuitBreaker = true
				report.Results[remIdx].Summary += " | 因前序节点熔断已暂停重启以保障全网可用性"
			}
		}
		for qPos, resIdx := range rebootQueue {
			node := selected[resIdx]
			rCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, _, rErr := runner(rCtx, node, "nohup sh -c 'sleep 1 && (systemctl reboot || reboot)' </dev/null >/dev/null 2>&1 & echo SINGCTL_REBOOT_TRIGGERED")
			cancel()
			if rErr != nil {
				tripBreaker(qPos, resIdx,
					fmt.Sprintf("子节点 [%s (%s)] 触发滚动重启指令失败 (%v)，已触发熔断中止剩余 %d 台节点重启", node.Name, node.ID, rErr, len(rebootQueue)-qPos-1),
					report.Results[resIdx].Summary+" | 重启指令下发失败: "+rErr.Error())
				break
			}
			recoveredScore, ok := m.waitForNodeHealthyAfterReboot(ctx, node, pollInterval, recoveryTimeout)
			if !ok {
				tripBreaker(qPos, resIdx,
					fmt.Sprintf("子节点 [%s (%s)] 重启后在 %s 内未恢复健康达标，已触发安全熔断中止剩余 %d 台节点重启！", node.Name, node.ID, recoveryTimeout.Round(time.Second), len(rebootQueue)-qPos-1),
					fmt.Sprintf("滚动重启后未在 %s 内恢复健康，已触发全网熔断保护", recoveryTimeout.Round(time.Second)))
				break
			}
			report.RebootedNodes++
			res := &report.Results[resIdx]
			res.Rebooted, res.RebootRequired, res.Posture, res.DoctorScoreAfterReboot = true, false, heal.PostureHealthy, recoveredScore
			res.Summary = fmt.Sprintf("%s → 滚动重启生效新内核并恢复健康 (%d/100)", res.Summary, recoveredScore)
			_ = m.syncNodeObj(ctx, node)
		}
	}
	for _, r := range report.Results {
		if r.Success && (r.Posture == heal.PostureHealthy || (!r.RebootRequired && r.Posture == "")) {
			report.HealthyNodes++
		}
	}
	return report, nil
}
func (m *Manager) runRemoteHealOnce(ctx context.Context, runner RunnerFunc, node Node, opts FleetHealOptions) FleetHealNodeResult {
	callTimeout := 6 * time.Minute
	if opts.CheckOnly {
		callTimeout = 45 * time.Second
	}
	cCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	flags := []string{"--json", "--trigger", "fleet"}
	if opts.CheckOnly {
		flags = append(flags, "--check")
	}
	if opts.EnableTimers {
		flags = append(flags, "--enable-timer")
		if s := strings.TrimSpace(opts.Schedule); s != "" && heal.ValidateSchedule(s) == nil {
			flags = append(flags, fmt.Sprintf("--schedule %q", s))
		}
	}
	script := fmt.Sprintf("export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\"\nif ! singctl sr heal --help >/dev/null 2>&1; then\n  singctl update self >/dev/null 2>&1 || true\nfi\nsingctl sr heal %s\nprintf \"\\nSINGCTL_VER=%%s\\n\" \"$(singctl version 2>&1 | tr '\\n' ' ' || true)\"\n", strings.Join(flags, " "))
	out, rtt, err := runner(cCtx, node, script)
	if err != nil {
		return FleetHealNodeResult{ID: node.ID, Name: node.Name, Posture: "error", Summary: "远端安全自愈执行失败: " + err.Error()}
	}
	verStr := parseSingctlVersionRaw(extractKVVal(out, "SINGCTL_VER="))
	markSeen := func(syncNow bool) {
		_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) {
			n.Online, n.LastError = true, ""
			if rtt > 0 {
				n.LatencyMs = rtt
			}
			n.SingctlVersion = cmp.Or(verStr, n.SingctlVersion)
			if syncNow {
				n.LastSyncAt = time.Now().Format(time.RFC3339)
			}
		})
	}
	jsonRaw := extractLastJSONObject(out)
	if jsonRaw == "" {
		if verStr != "" {
			markSeen(false)
		}
		return FleetHealNodeResult{ID: node.ID, Name: node.Name, Success: true, Posture: heal.PostureHealthy, Summary: cmp.Or(truncateLine(out, 140), "远端执行完成")}
	}
	var rr heal.RunResult
	if jErr := json.Unmarshal([]byte(jsonRaw), &rr); jErr != nil {
		return FleetHealNodeResult{ID: node.ID, Name: node.Name, Posture: "error", Summary: "解析远端自愈报告失败: " + jErr.Error()}
	}
	if verStr == "" {
		for _, comp := range rr.Status.Core.Components {
			if comp.Name == "singctl" {
				if v := strings.TrimSpace(comp.CurrentVersion); v != "" && v != "未知" && v != "未安装" {
					if !strings.HasPrefix(v, "v") && v != "dev" {
						v = "v" + v
					}
					verStr = v
				}
				break
			}
		}
	}
	markSeen(!opts.CheckOnly && rr.Execution.Success)
	return FleetHealNodeResult{ID: node.ID, Name: node.Name, Success: rr.Execution.Success, Posture: rr.Status.Posture, Summary: rr.Execution.Summary, RebootRequired: rr.Status.Kernel.RebootRequired, Actions: rr.Execution.Actions}
}
func (m *Manager) waitForNodeHealthyAfterReboot(ctx context.Context, node Node, pollInterval, timeout time.Duration) (int, bool) {
	select {
	case <-ctx.Done():
		return 0, false
	case <-time.After(min(2*pollInterval, 8*time.Second)):
	}
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		if docRes := m.doctorNodeObjWithRunner(ctx, node, m.freshRunner()); docRes.Success && (docRes.DoctorScore >= 80 || docRes.DoctorScore == 0) {
			return cmp.Or(docRes.DoctorScore, 100), true
		}
		select {
		case <-ctx.Done():
			return 0, false
		case <-time.After(pollInterval):
		}
	}
	return 0, false
}
func extractLastJSONObject(s string) string {
	s = strings.TrimSpace(s)
	end := strings.LastIndexByte(s, '}')
	if end < 0 {
		return ""
	}
	depth, inStr, escaped := 0, false, false
	for i := 0; i <= end; i++ {
		ch := s[i]
		if inStr {
			escaped = !escaped && ch == '\\'
			if !escaped && ch == '"' {
				inStr = false
			}
			continue
		}
		if ch == '"' {
			inStr = true
			continue
		}
		if ch == '{' {
			if depth == 0 {
				cand := s[i : end+1]
				var probe map[string]any
				if json.Unmarshal([]byte(cand), &probe) == nil && probe["status"] != nil {
					return cand
				}
			}
			depth++
		} else if ch == '}' && depth > 0 {
			depth--
		}
	}
	if start := strings.IndexByte(s, '{'); start >= 0 && start < end {
		return s[start : end+1]
	}
	return ""
}
