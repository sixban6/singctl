// 文件职责：提供 OpenWrt VLAN 子网隔离与 Wi-Fi 体检/调优/高并发底盘加速 HTTP 控制器（接入 Safe Commit 保险丝）。
package webui

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/common/socktune"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/safecommit"
	"singctl/internal/vlan"
	"singctl/internal/wifiopt"
)

const defaultNetworkAsyncReloadDelay = 600 * time.Millisecond

func (s *Server) vlanAsyncReloadDelay() (time.Duration, bool) {
	if s.opts.VLANAsyncReloadDelayForTest != nil {
		d := *s.opts.VLANAsyncReloadDelayForTest
		return d, d > 0
	}
	if s.opts.VLANServiceForTest != nil {
		return 0, false
	}
	return defaultNetworkAsyncReloadDelay, true
}

func (s *Server) scheduleVLANAsyncReload(reqCtx context.Context, svc *vlan.Service, delay time.Duration, opts vlan.ReloadOptions) {
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), 35*time.Second)
	go func() {
		defer cancel()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-bgCtx.Done():
			return
		case <-timer.C:
		}
		s.vlanApplyMu.Lock()
		defer s.vlanApplyMu.Unlock()
		if err := svc.ReloadWithOptions(bgCtx, opts); err != nil {
			logger.Warn("[VLAN] 延迟异步重载 OpenWrt 网络服务失败: %v", err)
		}
	}()
}

func (s *Server) vlanService() *vlan.Service {
	if s.opts.VLANServiceForTest != nil {
		return s.opts.VLANServiceForTest
	}
	sideIP := ""
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil && !cfg.Gateway.IsSideRouter() {
		sideIP = strings.TrimSpace(cfg.Gateway.SideRouterIP)
	}
	return vlan.NewService(vlan.Env{SideRouterIP: sideIP})
}

func vlanSnapshotFiles() map[string]string {
	return map[string]string{
		"uci_network": "/etc/config/network", "uci_dhcp": "/etc/config/dhcp",
		"uci_wireless": "/etc/config/wireless", "uci_firewall": "/etc/config/firewall",
		"vlan_proxy_bypass": constant.VLANProxyBypassFile, "vlan_dns_bypass": constant.VLANDNSBypassFile,
		"vlan_side_routes": constant.VLANSideRoutesFile,
	}
}

func callerIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) handleVLANOverviewGet(r *http.Request) (any, error) {
	ov, err := s.vlanService().Overview(r.Context(), callerIPFromRequest(r))
	if err != nil {
		return nil, httpx.Internal("读取 VLAN 拓扑概览失败: " + err.Error())
	}
	return ov, nil
}

func (s *Server) handleVLANWifiSecretGet(w http.ResponseWriter, r *http.Request) {
	sec, err := s.vlanService().WirelessSecret(r.Context(), strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		switch {
		case errors.Is(err, vlan.ErrInvalidSegmentID):
			httpx.WriteError(w, httpx.BadRequest(err.Error()))
		case errors.Is(err, vlan.ErrSegmentNotFound):
			httpx.WriteError(w, httpx.NotFound(err.Error()))
		default:
			httpx.WriteError(w, httpx.Internal("读取 Wi-Fi 密钥失败: "+err.Error()))
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, sec)
}

func (s *Server) handleVLANPreviewPost(r *http.Request, req vlan.SaveSegmentRequest) (any, error) {
	res, err := s.vlanService().PreviewSave(r.Context(), callerIPFromRequest(r), req)
	if err != nil {
		return nil, httpx.Internal("生成 VLAN 变更预览失败: " + err.Error())
	}
	return res, nil
}

func (s *Server) commitVLANMutation(w http.ResponseWriter, r *http.Request, ttlSec int, reason string, run func(*vlan.Service, string) (*vlan.ApplyResult, error)) {
	caller, svc := callerIPFromRequest(r), s.vlanService()
	s.vlanApplyMu.Lock()
	scState, scErr := s.armSafeCommitWithExtraSnapshots(r.Context(), ttlSec, reason, vlanSnapshotFiles())
	if scErr != nil {
		s.vlanApplyMu.Unlock()
		if errors.Is(scErr, safecommit.ErrInvalidTTL) {
			httpx.WriteError(w, httpx.BadRequest(scErr.Error()))
		} else {
			httpx.WriteError(w, httpx.Internal("武装防失联安全回滚保险丝失败，已中止写入: "+scErr.Error()))
		}
		return
	}
	res, err := run(svc, caller)
	if err != nil {
		s.vlanApplyMu.Unlock()
		httpx.WriteError(w, httpx.Internal(err.Error()))
		return
	}
	delay, async := s.vlanAsyncReloadDelay()
	if !async {
		if rErr := svc.ReloadWithOptions(r.Context(), res.ReloadOpts); rErr != nil {
			s.vlanApplyMu.Unlock()
			httpx.WriteError(w, httpx.Internal("重载 OpenWrt 网络服务失败: "+rErr.Error()))
			return
		}
	}
	ov, _ := svc.Overview(r.Context(), caller)
	s.vlanApplyMu.Unlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok": res.OK, "segmentId": res.SegmentID, "plainSummary": res.PlainSummary, "uciCommands": res.UCICommands,
		"warnings": res.Warnings, "upstreamRouteHint": res.UpstreamRouteHint,
		"safeCommitToken": scState.Token, "safeCommitTtlSec": scState.TTLSec,
		"safeCommit": s.safeCommitStatusPayload(s.readConfigOrEmpty()), "overview": ov,
	})
	if async {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		s.scheduleVLANAsyncReload(r.Context(), svc, delay, res.ReloadOpts)
	}
}

func (s *Server) handleVLANApplyPost(w http.ResponseWriter, r *http.Request) {
	req, ok := httpx.DecodeBody[vlan.SaveSegmentRequest](w, r, httpx.DefaultMaxBodyBytes, false, "", nil)
	if !ok {
		return
	}
	preview, err := s.vlanService().PreviewSave(r.Context(), callerIPFromRequest(r), req)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("预检 VLAN 变更失败: "+err.Error()))
		return
	}
	if !preview.Valid {
		httpx.WriteError(w, httpx.BadRequest(cmp.Or(strings.Join(preview.Errors, "；"), "VLAN 配置校验未通过")))
		return
	}
	s.commitVLANMutation(w, r, req.TTLSec, "VLAN 子网变更: "+cmp.Or(strings.TrimSpace(req.DisplayName), strings.TrimSpace(req.ID)), func(svc *vlan.Service, caller string) (*vlan.ApplyResult, error) {
		res, err := svc.CommitSave(r.Context(), caller, req)
		if err != nil {
			return nil, errors.New("应用 VLAN 配置失败: " + err.Error())
		}
		return res, nil
	})
}

func (s *Server) handleVLANDeletePreviewPost(r *http.Request, body struct {
	ID string `json:"id"`
}) (any, error) {
	res, err := s.vlanService().PreviewDelete(r.Context(), callerIPFromRequest(r), body.ID)
	if err != nil {
		return nil, httpx.Internal("生成 VLAN 删除预览失败: " + err.Error())
	}
	return res, nil
}

func (s *Server) handleVLANDelete(w http.ResponseWriter, r *http.Request) {
	segID := strings.TrimSpace(r.PathValue("id"))
	preview, err := s.vlanService().PreviewDelete(r.Context(), callerIPFromRequest(r), segID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("预检 VLAN 删除失败: "+err.Error()))
		return
	}
	if !preview.Valid {
		httpx.WriteError(w, httpx.BadRequest(cmp.Or(strings.Join(preview.Errors, "；"), "不允许删除该网络分段")))
		return
	}
	s.commitVLANMutation(w, r, 0, "删除 VLAN 子网: "+segID, func(svc *vlan.Service, caller string) (*vlan.ApplyResult, error) {
		res, err := svc.CommitDelete(r.Context(), caller, segID)
		if err != nil {
			return nil, errors.New("删除 VLAN 子网失败: " + err.Error())
		}
		return res, nil
	})
}

func (s *Server) wifiAsyncReloadDelay() (time.Duration, bool) {
	if s.opts.WifiAsyncReloadDelayForTest != nil {
		d := *s.opts.WifiAsyncReloadDelayForTest
		return d, d > 0
	}
	if s.opts.WifiOptServiceForTest != nil {
		return 0, false
	}
	return defaultNetworkAsyncReloadDelay, true
}

func (s *Server) scheduleWifiAsyncReload(reqCtx context.Context, svc *wifiopt.Service, delay time.Duration, prep *wifiopt.PreparedReload, scToken string) {
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), 45*time.Second)
	go func() {
		defer cancel()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-bgCtx.Done():
			return
		case <-timer.C:
		}
		s.wifiApplyMu.Lock()
		defer s.wifiApplyMu.Unlock()
		if _, err := svc.ExecutePreparedReload(bgCtx, prep); err != nil {
			logger.Warn("[WiFiOpt] 延迟异步重载无线并校验网桥失败（已自动回滚原无线配置）: %v", err)
			if scToken != "" {
				_, _ = s.safeCommitManager().Confirm(scToken)
			}
		}
		s.invalidateWifiCache()
	}()
}

func (s *Server) wifiOptService() *wifiopt.Service {
	if s.opts.WifiOptServiceForTest != nil {
		return s.opts.WifiOptServiceForTest
	}
	if s.wifiOptSvc == nil {
		s.wifiOptSvc = wifiopt.NewService(wifiopt.Env{})
	}
	return s.wifiOptSvc
}

func (s *Server) invalidateWifiCache() {
	if s.wifiCache != nil {
		s.wifiCache.Invalidate()
	}
	if s.statusCache != nil {
		s.statusCache.Invalidate()
	}
}

func (s *Server) wifiOverviewLoader(ctx context.Context) (*wifiopt.Overview, error) {
	return s.wifiOptService().Overview(ctx)
}

func (s *Server) handleWifiOverviewGet(r *http.Request) (any, error) {
	if s.wifiCache != nil && r.URL.Query().Get("fresh") != "1" {
		if ov, err := s.wifiCache.Get(r.Context()); err == nil && ov != nil {
			return ov, nil
		}
	}
	ov, err := s.wifiOptService().Overview(r.Context())
	if err != nil {
		return nil, httpx.Internal("读取 Wi-Fi 状态与体检信息失败: " + err.Error())
	}
	return ov, nil
}

func (s *Server) handleWifiScanPost(r *http.Request) (any, error) {
	res, err := s.wifiOptService().Scan(r.Context())
	if err != nil {
		if errors.Is(err, wifiopt.ErrUnsupported) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("扫描周边无线信道失败: " + err.Error())
	}
	return res, nil
}

func (s *Server) handleWifiRetestPost(r *http.Request) (any, error) {
	ov, err := s.wifiOptService().RetestStats(r.Context())
	if err != nil {
		return nil, httpx.Internal("实时重测 Wi-Fi 丢包与错帧失败: " + err.Error())
	}
	s.invalidateWifiCache()
	return ov, nil
}

func (s *Server) handleWifiApplyPost(w http.ResponseWriter, r *http.Request) {
	req, ok := httpx.DecodeBody[wifiopt.ApplyRequest](w, r, httpx.DefaultMaxBodyBytes, false, "", nil)
	if !ok {
		return
	}
	svc := s.wifiOptService()
	if req.DryRun {
		res, err := svc.Apply(r.Context(), req)
		if err != nil {
			writeWifiApplyError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
		return
	}
	preReq := req
	preReq.DryRun = true
	preview, err := svc.Apply(r.Context(), preReq)
	if err != nil {
		writeWifiApplyError(w, err)
		return
	}
	if len(preview.Changes) == 0 {
		ov, _ := svc.Overview(r.Context())
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"ok": true, "action": req.Action, "summary": preview.Summary, "changes": preview.Changes, "reloaded": false, "overview": ov,
		})
		return
	}
	s.wifiApplyMu.Lock()
	scState, scErr := s.armSafeCommitWithExtraSnapshots(r.Context(), req.TTLSec, "Wi-Fi 安全调优: "+cmp.Or(strings.TrimSpace(req.Action), "optimize"), map[string]string{"uci_wireless": "/etc/config/wireless"})
	if scErr != nil {
		s.wifiApplyMu.Unlock()
		if errors.Is(scErr, safecommit.ErrInvalidTTL) {
			httpx.WriteError(w, httpx.BadRequest(scErr.Error()))
		} else {
			httpx.WriteError(w, httpx.Internal("武装防失联安全回滚保险丝失败，已中止写入: "+scErr.Error()))
		}
		return
	}
	res, prep, err := svc.CommitWithoutReload(r.Context(), req)
	if err != nil {
		_, _ = s.safeCommitManager().Confirm(scState.Token)
		s.invalidateWifiCache()
		s.wifiApplyMu.Unlock()
		writeWifiApplyError(w, err)
		return
	}
	delay, async := s.wifiAsyncReloadDelay()
	if !async && prep != nil {
		waitMs, rErr := svc.ExecutePreparedReload(r.Context(), prep)
		if rErr != nil {
			_, _ = s.safeCommitManager().Confirm(scState.Token)
			s.invalidateWifiCache()
			s.wifiApplyMu.Unlock()
			writeWifiApplyError(w, rErr)
			return
		}
		res.Reloaded, res.BridgeVerified, res.BridgeWaitMs = true, true, waitMs
		res.Summary = "已成功应用无线优化，全部射频与网桥已就绪。"
	}
	s.invalidateWifiCache()
	ov, _ := svc.Overview(r.Context())
	s.wifiApplyMu.Unlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok": res.OK, "action": res.Action, "summary": res.Summary, "changes": res.Changes,
		"reloaded": res.Reloaded || async, "asyncReload": async && prep != nil,
		"bridgeVerified": res.BridgeVerified, "bridgeWaitMs": res.BridgeWaitMs, "warnings": res.Warnings,
		"safeCommitToken": scState.Token, "safeCommitTtlSec": scState.TTLSec,
		"safeCommit": s.safeCommitStatusPayload(s.readConfigOrEmpty()), "overview": ov,
	})
	if async && prep != nil {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		s.scheduleWifiAsyncReload(r.Context(), svc, delay, prep, scState.Token)
	}
}

func (s *Server) handleChassisGet(r *http.Request) (any, error) {
	return s.wifiOptService().InspectChassis(r.Context()), nil
}

func (s *Server) handleWifiChassisPost(r *http.Request, req wifiopt.ChassisApplyRequest) (any, error) {
	res, err := s.wifiOptService().ApplyChassis(r.Context(), req)
	if err != nil {
		if errors.Is(err, wifiopt.ErrInvalidRequest) || errors.Is(err, wifiopt.ErrUnsupported) || errors.Is(err, socktune.ErrReadOnlyKernel) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("应用高并发底盘加速失败: " + err.Error())
	}
	s.invalidateWifiCache()
	return res, nil
}

func writeWifiApplyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wifiopt.ErrInvalidRequest), errors.Is(err, wifiopt.ErrUnsupported),
		errors.Is(err, wifiopt.ErrRadioNotFound), errors.Is(err, wifiopt.ErrInterfaceNotFound):
		httpx.WriteError(w, httpx.BadRequest(err.Error()))
	default:
		httpx.WriteError(w, httpx.Internal(err.Error()))
	}
}
