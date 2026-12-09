// 文件职责：提供客户端 WebUI 高精度 Chrony NTP 授时状态查询、按需启用/配置/关闭事务与立即校准/测偏接口。
package webui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/ntp"
)

type ntpConfigPutRequest struct {
	Enabled       bool     `json:"enabled"`
	Profile       string   `json:"profile"`
	Servers       []string `json:"servers"`
	EnableNTS     bool     `json:"enableNts"`
	ServeLAN      *bool    `json:"serveLan"`
	DHCPOption42  bool     `json:"dhcpOption42"`
	InterceptLAN  bool     `json:"interceptLan"`
	MinSources    int      `json:"minSources"`
	MaxDelayMs    int      `json:"maxDelayMs"`
	MaxDelayRatio float64  `json:"maxDelayRatio"`
}

func (s *Server) ntpService() *ntp.Service {
	if s != nil && s.opts.NTPServiceForTest != nil {
		return s.opts.NTPServiceForTest
	}
	if s != nil && s.ntpSvc != nil {
		return s.ntpSvc
	}
	return ntp.NewService(ntp.Deps{})
}

func (s *Server) ntpQuickSummary() ntp.QuickSummary {
	return s.ntpService().QuickStatus(s.readConfigOrEmpty().NTP)
}

func (s *Server) invalidateNTPCache() {
	if s.ntpCache != nil {
		s.ntpCache.Invalidate()
	}
	if s.statusCache != nil {
		s.statusCache.Invalidate()
	}
}

func (s *Server) ntpStatusLoader(ctx context.Context) (*ntp.StatusReport, error) {
	st := s.ntpService().Status(ctx, s.readConfigOrEmpty().NTP)
	return &st, nil
}

func (s *Server) handleNTPStatusGet(r *http.Request) (any, error) {
	if s.ntpCache != nil && r.URL.Query().Get("fresh") != "1" {
		if st, err := s.ntpCache.Get(r.Context()); err == nil && st != nil {
			return st, nil
		}
	}
	st := s.ntpService().Status(r.Context(), s.readConfigOrEmpty().NTP)
	return &st, nil
}

func (s *Server) handleNTPConfigPut(r *http.Request, req ntpConfigPutRequest) (any, error) {
	svc := s.ntpService()
	if !svc.QuickSupported() {
		return nil, httpx.BadRequest(ntp.ErrUnsupported.Error())
	}

	next := config.NTPConfig{
		Enabled:       req.Enabled,
		Profile:       strings.TrimSpace(req.Profile),
		Servers:       req.Servers,
		EnableNTS:     req.EnableNTS,
		ServeLAN:      req.ServeLAN,
		DHCPOption42:  req.DHCPOption42,
		InterceptLAN:  req.InterceptLAN,
		MinSources:    req.MinSources,
		MaxDelayMs:    req.MaxDelayMs,
		MaxDelayRatio: req.MaxDelayRatio,
	}
	if req.Enabled {
		if err := ntp.ValidateConfig(next); err != nil {
			return nil, httpx.BadRequest("NTP 配置校验失败: " + err.Error())
		}
	}

	s.ntpApplyMu.Lock()
	defer s.ntpApplyMu.Unlock()

	var applyRes ntp.ApplyResult
	_, err := s.updateConfigTx(configTxOptions{
		SaveErrPrefix: "保存 NTP 配置失败: ",
		LiveApply: func(cfg *config.Config) error {
			applyCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			res, aErr := svc.Apply(applyCtx, cfg.NTP)
			if aErr != nil {
				return aErr
			}
			applyRes = res
			return nil
		},
	}, func(cfg *config.Config) error {
		if !req.Enabled && next.Profile == "" && len(next.Servers) == 0 && !next.EnableNTS && next.ServeLAN == nil && !next.DHCPOption42 && !next.InterceptLAN && next.MinSources == 0 && next.MaxDelayMs == 0 && next.MaxDelayRatio == 0 {
			cfg.NTP = config.NTPConfig{}
			return nil
		}
		cfg.NTP = next.Clone()
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.invalidateNTPCache()
	return map[string]any{
		"ok":       true,
		"message":  applyRes.Message,
		"warnings": applyRes.Warnings,
		"status":   applyRes.Status,
	}, nil
}

func (s *Server) handleNTPSyncPost(r *http.Request, _ struct{}) (any, error) {
	svc := s.ntpService()
	if err := svc.ForceSync(r.Context()); err != nil {
		if errors.Is(err, ntp.ErrUnsupported) || errors.Is(err, ntp.ErrNotRunning) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("立即校准失败: " + err.Error())
	}
	s.invalidateNTPCache()
	st := svc.Status(r.Context(), s.readConfigOrEmpty().NTP)
	return map[string]any{"ok": true, "message": "已向 Chrony 下发立即步进校准指令 (makestep)", "status": st}, nil
}

func (s *Server) handleNTPProbePost(r *http.Request, _ struct{}) (any, error) {
	probe, err := s.ntpService().ProbeClock(r.Context(), s.readConfigOrEmpty().NTP)
	if err != nil {
		return nil, httpx.BadRequest("公网 SNTP 测偏失败: " + err.Error())
	}
	return map[string]any{"ok": true, "probe": probe}, nil
}

func (s *Server) ensureNTPRedirectWithContext(ctx context.Context) {
	cfg := s.readConfigOrEmpty().NTP
	if !cfg.Enabled || !cfg.EffectiveServeLAN() || !cfg.InterceptLAN {
		return
	}
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	applied, warns := s.ntpService().EnsureLANIntercept(tCtx, cfg)
	if len(warns) > 0 {
		logger.Warn("[NTP] 启动同步局域网 UDP 123 透明重定向规则告警: %s", strings.Join(warns, "; "))
	} else if applied {
		logger.Info("[NTP] 已自动恢复局域网 UDP 123 透明授时重定向规则")
	}
}
