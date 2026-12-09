// 文件职责：提供服务端 WebUI Tailscale DERP 中继开关、参数校验、Caddy L4 同步与证书续签 HTTP 接口。
package serverweb

import (
	"fmt"
	"net/http"
	"strings"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/deploy"
)

func (s *Server) derpManager() *deploy.DerpManager {
	s.mu.RLock()
	if s.derp != nil {
		mgr := s.derp
		s.mu.RUnlock()
		return mgr
	}
	deps := s.deps.DerpDeps
	s.mu.RUnlock()

	fallbackRunner := s.activeCmdRunner()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.derp == nil {
		var d deploy.DerpDeps
		if deps != nil {
			d = *deps
		}
		if d.CmdRunner == nil {
			d.CmdRunner = fallbackRunner
		}
		s.derp = deploy.NewDerpManager(d)
	}
	return s.derp
}

func (s *Server) handleGetDerp(r *http.Request) (any, error) {
	cfg := s.readConfigOrNil()
	return s.derpManager().Status(r.Context(), cfg), nil
}

func (s *Server) handleUpdateDerp(r *http.Request, body config.ServerDerpConfig) (any, error) {
	cfg, err := s.loadMutableConfig()
	if err != nil {
		cfg = &config.Config{}
	}
	cfg.Server.Derp = body.Clone()
	if err := deploy.ValidateDerpConfig(cfg); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}

	var res deploy.DerpApplyResult
	if cfg.Server.Derp.Enabled {
		res, err = s.derpManager().Apply(r.Context(), cfg)
	} else {
		res, err = s.derpManager().Disable(r.Context(), cfg)
	}
	if err != nil {
		return nil, httpx.Internal("应用 DERP 配置失败: " + err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存 DERP 配置失败: " + err.Error())
	}
	s.invalidateStatusCaches()
	action := "启用并配置 Tailscale DERP 中继 (" + strings.TrimSpace(cfg.Server.Derp.Domain) + ")"
	if !cfg.Server.Derp.Enabled {
		action = "关闭 Tailscale DERP 中继"
	}
	s.recordAudit(r, action)
	return res, nil
}

func (s *Server) handleRenewDerpCert(r *http.Request) (any, error) {
	cfg := s.readConfigOrNil()
	st, err := s.derpManager().RenewCert(r.Context(), cfg)
	if err != nil {
		return nil, httpx.BadRequest(fmt.Sprintf("续签 DERP 证书失败: %v", err))
	}
	s.recordAudit(r, "手动续签 Tailscale DERP 证书")
	return st, nil
}
