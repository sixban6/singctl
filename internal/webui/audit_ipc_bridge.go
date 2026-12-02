// 文件职责：桥接 WebUI 与守护进程 Unix Socket Audit IPC（优先远程调用、缺失或断连时透明降级本地 Collector 并按需懒加载）。
package webui

import (
	"context"
	"errors"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
)

const auditIPCReloadNotifyTimeout = 300 * time.Millisecond

func (s *Server) collectAuditReport(ctx context.Context, cfg *config.Config, opts audit.CollectOptions) *audit.Report {
	if s.auditIPC != nil {
		if rep, err := s.auditIPC.Collect(ctx, opts); err == nil && rep != nil {
			return rep
		}
	}
	return s.activeAuditCollector(cfg).CollectWithConfig(ctx, cfg, opts)
}

func (s *Server) buildHouseOverview(ctx context.Context, cfg *config.Config, rng audit.DeviceProfileRange) *audit.HouseProfileOverview {
	if s.auditIPC != nil {
		if ov, err := s.auditIPC.BuildHouseProfileOverview(ctx, rng); err == nil && ov != nil {
			return ov
		}
	}
	return s.activeAuditCollector(cfg).BuildHouseProfileOverview(ctx, cfg, rng)
}

func (s *Server) buildDeviceProfile(ctx context.Context, cfg *config.Config, deviceIP string, rng audit.DeviceProfileRange) *audit.DeviceProfileReport {
	if s.auditIPC != nil {
		if prof, err := s.auditIPC.BuildDeviceProfile(ctx, deviceIP, rng); err == nil && prof != nil {
			return prof
		}
	}
	return s.activeAuditCollector(cfg).BuildDeviceProfile(ctx, cfg, deviceIP, rng)
}

func (s *Server) clearDeviceProfile(ctx context.Context, cfg *config.Config, deviceIP string) bool {
	if s.auditIPC != nil {
		cleared, err := s.auditIPC.ClearDeviceProfile(ctx, deviceIP)
		if err == nil {
			return cleared
		}
		if !errors.Is(err, audit.ErrIPCUnavailable) {
			return false
		}
	}
	return s.activeAuditCollector(cfg).ClearDeviceProfile(deviceIP)
}

func (s *Server) mergeDeviceIdentities(ctx context.Context, cfg *config.Config, primaryIP, aliasIP string) error {
	if s.auditIPC != nil {
		err := s.auditIPC.MergeDeviceIdentities(ctx, primaryIP, aliasIP)
		if err == nil || !errors.Is(err, audit.ErrIPCUnavailable) {
			return err
		}
	}
	return s.activeAuditCollector(cfg).MergeDeviceIdentities(primaryIP, aliasIP)
}

func (s *Server) splitDeviceIdentities(ctx context.Context, cfg *config.Config, ipA, ipB string) bool {
	if s.auditIPC != nil {
		ok, err := s.auditIPC.SplitDeviceIdentities(ctx, ipA, ipB)
		if err == nil {
			return ok
		}
		if !errors.Is(err, audit.ErrIPCUnavailable) {
			return false
		}
	}
	return s.activeAuditCollector(cfg).SplitDeviceIdentities(ipA, ipB)
}

func (s *Server) reclassifyProfiles(ctx context.Context, cfg *config.Config) int {
	if s.auditIPC != nil {
		updated, err := s.auditIPC.ReclassifyProfiles(ctx)
		if err == nil {
			return updated
		}
		if !errors.Is(err, audit.ErrIPCUnavailable) {
			return 0
		}
	}
	return s.activeAuditCollector(cfg).ReclassifyProfiles()
}

func (s *Server) closeAuditConnections(ctx context.Context, cfg *config.Config, req audit.CloseConnectionsRequest) (audit.CloseConnectionsResult, error) {
	if s.auditIPC != nil {
		res, err := s.auditIPC.CloseConnections(ctx, req)
		if err == nil || !errors.Is(err, audit.ErrIPCUnavailable) {
			return res, err
		}
	}
	return s.activeAuditCollector(cfg).CloseConnections(ctx, req)
}

func (s *Server) evaluateIdentityDrift(ctx context.Context, cfg *config.Config) *audit.IdentityDriftSnapshot {
	if s.auditIPC != nil {
		if snap, err := s.auditIPC.EvaluateIdentityDrift(ctx); err == nil && snap != nil {
			return snap
		}
	}
	return s.activeAuditCollector(cfg).EvaluateIdentityDrift(cfg)
}

func (s *Server) commitDriftPolicySync(ctx context.Context, cfg *config.Config, applied []audit.DriftPolicyPlannedGrant, consumed []audit.IdentityPolicyRevocation) bool {
	if s.auditIPC != nil {
		changed, err := s.auditIPC.CommitDriftPolicySync(ctx, applied, consumed)
		if err == nil {
			return changed
		}
		if !errors.Is(err, audit.ErrIPCUnavailable) {
			return false
		}
	}
	return s.activeAuditCollector(cfg).CommitDriftPolicySync(applied, consumed)
}

func (s *Server) notifyAuditConfigReload(ctx context.Context) {
	if s == nil || s.auditIPC == nil {
		return
	}
	base := ctx
	if base == nil || base.Err() != nil {
		base = context.Background()
	}
	rCtx, cancel := context.WithTimeout(base, auditIPCReloadNotifyTimeout)
	defer cancel()
	_ = s.auditIPC.NotifyConfigReload(rCtx)
}
