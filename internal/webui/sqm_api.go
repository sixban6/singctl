// 文件职责：提供客户端 WebUI SQM/CAKE 智能队列状态查询、Bufferbloat 一键测速评估、事务开启/回滚及守护自愈逻辑。
package webui

import (
	"context"
	"net/http"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/sqm"
)

type sqmConfigPutRequest struct {
	Enabled      bool   `json:"enabled"`
	Interface    string `json:"interface"`
	UploadKbps   int    `json:"uploadKbps"`
	DownloadKbps int    `json:"downloadKbps"`
	Qdisc        string `json:"qdisc"`
	DiffServ     string `json:"diffserv"`
	LinkLayer    string `json:"linkLayer"`
	Overhead     int    `json:"overhead"`
	NAT          *bool  `json:"nat"`
	AckFilter    *bool  `json:"ackFilter"`
}

func (s *Server) sqmService() *sqm.Service {
	if s != nil && s.opts.SQMServiceForTest != nil {
		return s.opts.SQMServiceForTest
	}
	if s != nil && s.sqmSvc != nil {
		return s.sqmSvc
	}
	return sqm.NewService(sqm.Deps{})
}

func (s *Server) sqmQuickSummary() sqm.QuickSummary {
	return s.sqmService().QuickStatus(s.readConfigOrEmpty().SQM)
}

func (s *Server) invalidateSQMCache() {
	if s.sqmCache != nil {
		s.sqmCache.Invalidate()
	}
	if s.statusCache != nil {
		s.statusCache.Invalidate()
	}
}

func (s *Server) sqmStatusLoader(ctx context.Context) (*sqm.StatusReport, error) {
	st := s.sqmService().Status(ctx, s.readConfigOrEmpty().SQM)
	return &st, nil
}

func (s *Server) handleSQMStatusGet(r *http.Request) (any, error) {
	if s.sqmCache != nil && r.URL.Query().Get("fresh") != "1" {
		if st, err := s.sqmCache.Get(r.Context()); err == nil && st != nil {
			return st, nil
		}
	}
	st := s.sqmService().Status(r.Context(), s.readConfigOrEmpty().SQM)
	return &st, nil
}

func (s *Server) handleSQMConfigPut(r *http.Request, req sqmConfigPutRequest) (any, error) {
	svc := s.sqmService()
	next := config.SQMConfig{
		Enabled:      req.Enabled,
		Interface:    strings.TrimSpace(req.Interface),
		UploadKbps:   req.UploadKbps,
		DownloadKbps: req.DownloadKbps,
		Qdisc:        strings.TrimSpace(req.Qdisc),
		DiffServ:     strings.TrimSpace(req.DiffServ),
		LinkLayer:    strings.TrimSpace(req.LinkLayer),
		Overhead:     req.Overhead,
		NAT:          req.NAT,
		AckFilter:    req.AckFilter,
	}
	if req.Enabled {
		if err := sqm.ValidateConfig(next); err != nil {
			return nil, httpx.BadRequest("SQM 配置校验失败: " + err.Error())
		}
	}

	s.sqmApplyMu.Lock()
	defer s.sqmApplyMu.Unlock()

	var applyRes sqm.ApplyResult
	_, err := s.updateConfigTx(configTxOptions{
		SaveErrPrefix: "保存 SQM 配置失败: ",
		LiveApply: func(cfg *config.Config) error {
			applyCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			res, aErr := svc.Apply(applyCtx, cfg.SQM)
			if aErr != nil {
				return aErr
			}
			applyRes = res
			return nil
		},
	}, func(cfg *config.Config) error {
		if !req.Enabled && next.Interface == "" && next.UploadKbps == 0 && next.DownloadKbps == 0 && next.Qdisc == "" && next.DiffServ == "" && next.LinkLayer == "" && next.Overhead == 0 && next.NAT == nil && next.AckFilter == nil {
			cfg.SQM = config.SQMConfig{}
			return nil
		}
		cfg.SQM = next.Clone()
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.invalidateSQMCache()
	return map[string]any{
		"ok":       true,
		"message":  applyRes.Message,
		"warnings": applyRes.Warnings,
		"status":   applyRes.Status,
	}, nil
}

func (s *Server) handleSQMProbePost(r *http.Request, body struct {
	WANInterface     string `json:"wanInterface"`
	PlanUploadMbps   int    `json:"planUploadMbps"`
	PlanDownloadMbps int    `json:"planDownloadMbps"`
}) (any, error) {
	if body.PlanUploadMbps < 0 || body.PlanUploadMbps > 10000 || body.PlanDownloadMbps < 0 || body.PlanDownloadMbps > 10000 {
		return nil, httpx.BadRequest("签约宽带带宽范围应为 0 ~ 10000 Mbps")
	}
	cfg := s.readConfigOrEmpty().SQM.Clone()
	if iface := strings.TrimSpace(body.WANInterface); iface != "" {
		cfg.Interface = iface
	}
	probeCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	rep, err := s.sqmService().Probe(probeCtx, cfg, sqm.ProbeOptions{
		WANInterface:     cfg.Interface,
		PlanUploadMbps:   body.PlanUploadMbps,
		PlanDownloadMbps: body.PlanDownloadMbps,
	})
	if err != nil {
		return nil, httpx.BadRequest("Bufferbloat 膨胀实测失败: " + err.Error())
	}
	return map[string]any{
		"ok":     true,
		"report": rep,
	}, nil
}

func (s *Server) ensureSQMRuntimeWithContext(ctx context.Context) {
	cfg := s.readConfigOrEmpty().SQM
	if !cfg.Enabled {
		return
	}
	tCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	applied, warns := s.sqmService().EnsureRuntime(tCtx, cfg)
	if len(warns) > 0 {
		logger.Warn("[SQM] 开机同步 CAKE 流控规则告警: %s", strings.Join(warns, "; "))
	} else if applied {
		logger.Info("[SQM] 已在接口 %s 自动恢复 CAKE 智能队列管理", cfg.Interface)
	}
}
