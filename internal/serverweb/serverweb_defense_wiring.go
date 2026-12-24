// 文件职责：装配服务端慢扫检测引擎、10 分钟周期巡检及携带舰队对端白名单的本机防火墙/fail2ban 同步辅助。
package serverweb

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/sniff"
)

const (
	slowScanPatrolInterval = 10 * time.Minute
	localSSHAuthTimeout    = 5 * time.Second
	localSSHAuthMaxBytes   = 262144
)

var defaultLocalSSHAuthFiles = []string{"/var/log/auth.log", "/var/log/secure"}

func defaultRunLocalSSHJournal(ctx context.Context) ([]byte, error) {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, bin, "-u", "ssh", "-u", "sshd", "--since", "-1 hour", "-n", "500", "-o", "short-iso", "--no-pager").Output()
}

// ReadLocalSSHAuthLogs 优先读取本机 ssh/sshd journalctl（5s 超时），为空或 "-- No entries --" 或失败时回退 auth.log/secure。
func ReadLocalSSHAuthLogs(ctx context.Context, runJournal func(context.Context) ([]byte, error), authFiles []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rCtx, cancel := context.WithTimeout(ctx, localSSHAuthTimeout)
	defer cancel()
	if runJournal == nil {
		runJournal = defaultRunLocalSSHJournal
	}
	if out, err := runJournal(rCtx); err == nil {
		text := strings.TrimSpace(string(out))
		if text != "" && !strings.Contains(text, "-- No entries --") {
			return text, nil
		}
	}
	if len(authFiles) == 0 {
		authFiles = defaultLocalSSHAuthFiles
	}
	for _, path := range authFiles {
		if raw, err := sniff.ReadTailBytes(path, localSSHAuthMaxBytes); err == nil && len(raw) > 0 {
			return string(raw), nil
		}
	}
	return "", nil
}

func (s *Server) collectFleetPeerIPs() []string {
	if s == nil || s.fleet == nil {
		return nil
	}
	return s.fleet.PeerIPs("")
}

func (s *Server) wireSlowScanEngine(initialCfg *config.Config) {
	if s == nil || s.sniff == nil {
		return
	}
	dailyCap := 0
	if initialCfg != nil {
		dailyCap = initialCfg.Firewall.SSHDailyLimit
	}
	s.sniff.SetSlowScanEngine(sniff.NewSlowScanEngine(sniff.SlowScanOptions{
		FilePath:    resolveStateFilePath("", s.opts.ConfigPath, ".serverweb_ssh_slowscan.json"),
		Mode:        sniff.ModeObserve,
		DailySSHCap: dailyCap,
		ProtectedIPs: func() []string {
			return s.collectProtectedIPs(context.Background())
		},
		AntiLockout: func(ip string) error {
			return firewall.AntiLockoutCheck(ip, false, s.buildAntiLockoutCtx(nil, s.readConfigOrNil()))
		},
		OnAlert: func(_ context.Context, sig sniff.ThreatSignal) {
			msg := fmt.Sprintf("检测到 SSH 慢扫/超限威胁 [类型=%s, 24h事件=%d, 无效账号=%d, 节点=%d, 动作=%s]",
				sig.ThreatType, sig.Events24h, sig.DistinctInvalidUsers, sig.NodeCount, sig.ActionTaken)
			logger.Warn("%s (ip=%s)", msg, sig.IP)
			if s.audit != nil {
				s.audit.Record(sig.IP, msg)
			}
		},
		LocalAuthReader: func(ctx context.Context) (string, error) {
			if s.sniff == nil || !s.sniff.IsSystemProbeEnabled() {
				return "", nil
			}
			if custom := s.snapshotDeps().LocalAuthReader; custom != nil {
				return custom(ctx)
			}
			return ReadLocalSSHAuthLogs(ctx, nil, nil)
		},
		HarvestFunc: func(ctx context.Context) error {
			if s.sniff == nil {
				return nil
			}
			return s.sniff.HarvestRemoteForSlowScan(ctx)
		},
	}))
}

func (s *Server) startSlowScanPatrol(ctx context.Context, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if s == nil || s.sniff == nil || interval <= 0 {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if eng := s.sniff.SlowScanEngine(); eng != nil {
					_, _ = eng.RunPatrolOnce(ctx)
				}
			}
		}
	}()
	return done
}

func (s *Server) syncLocalFirewallAndF2BWithPeers(ctx context.Context, cfg *config.Config, callerIP string) {
	peers := s.collectFleetPeerIPs()
	if len(peers) > 0 {
		_, _ = firewall.Reconcile(ctx, firewall.ReconcileOptions{
			OnlyIfManaged:  true,
			CallerIP:       callerIP,
			ExtraWhitelist: peers,
			ConfigPath:     s.opts.ConfigPath,
		})
	} else {
		_ = firewall.SyncDiskRuleset(ctx, cfg, callerIP)
	}
	_, _ = firewall.SyncFail2banWithPeers(ctx, cfg, peers)
}
