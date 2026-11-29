// 文件职责：提供 Safe Commit 安全回滚保险丝、OOM 免疫保护与一键深度体检快捷修复 HTTP 接口。
package webui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/doctor"
	"singctl/internal/firewall"
	"singctl/internal/notify"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/vlan"
	"singctl/internal/wifiopt"
)

type safeCommitConfigDTO struct {
	DefaultTTLSec       int  `json:"defaultTtlSec"`
	ProtectTailscaleOOM bool `json:"protectTailscaleOom"`
}

func safeCommitConfigFrom(cfg *config.Config) safeCommitConfigDTO {
	if cfg == nil {
		return safeCommitConfigDTO{DefaultTTLSec: constant.SafeCommitDefaultTTLSec, ProtectTailscaleOOM: true}
	}
	return safeCommitConfigDTO{DefaultTTLSec: cfg.SafeCommit.EffectiveTTLSec(), ProtectTailscaleOOM: cfg.SafeCommit.IsProtectTailscaleOOM()}
}

func (s *Server) safeCommitProcRoot() string { return strings.TrimSpace(s.opts.SafeCommitProcRoot) }

func (s *Server) safeCommitManager() *safecommit.Manager {
	s.safeCommitMu.Lock()
	defer s.safeCommitMu.Unlock()
	if s.safeCommitMgr != nil {
		return s.safeCommitMgr
	}
	ops := safecommit.RollbackOps{
		StopSingBox: func(context.Context) error {
			s.invalidateConfigStore()
			return singbox.New(s.readConfigOrEmpty()).Stop()
		},
		StartOrReloadSingBox: func(ctx context.Context) error {
			s.invalidateConfigStore()
			sbPath := s.sbConfigPath()
			if raw, err := os.ReadFile(sbPath); err == nil && len(raw) > 0 {
				_ = singbox.SyncSandboxWorkConfig(ctx, sbPath, s.sbWorkConfigPath(), string(raw), ".rollback.tmp")
			}
			sb := singbox.New(s.readConfigOrEmpty())
			if daemon.IsSingBoxRunning() {
				_ = sb.Stop()
			}
			return sb.Start()
		},
		DisableFirewall: func(context.Context) error { return firewall.Disable() },
		ReloadFirewall: func(context.Context) error {
			s.invalidateConfigStore()
			return firewall.EnableWithOptions(firewall.OptionsFromConfig(s.readConfigOrEmpty(), ""), true)
		},
		ReloadDNS: func(ctx context.Context, engine string) error {
			s.invalidateConfigStore()
			reg := s.newDNSRegistry(s.readConfigOrEmpty())
			eng, ok := reg.Get(engine)
			if !ok || eng == nil {
				eng = reg.ActiveEngine()
			}
			if eng == nil || !eng.IsInstalled() {
				return nil
			}
			if err := eng.SyncCommonConfig(ctx); err != nil {
				return err
			}
			return eng.Restart(ctx)
		},
		ReloadOpenWrtNetwork: vlan.ReloadOpenWrtNetwork, ReloadOpenWrtWireless: wifiopt.ReloadOpenWrtWireless,
		OnRolledBack: s.onSafeCommitRolledBack,
	}
	if s.opts.SafeCommitRollbackOps != nil {
		custom := *s.opts.SafeCommitRollbackOps
		userCB := custom.OnRolledBack
		custom.OnRolledBack = func(rec safecommit.RollbackRecord) {
			if userCB != nil {
				userCB(rec)
			}
			s.onSafeCommitRolledBack(rec)
		}
		ops = custom
	}
	s.safeCommitMgr = safecommit.NewManager(safecommit.ManagerOptions{
		StateDir: strings.TrimSpace(s.opts.SafeCommitStateDir), ProcRoot: s.safeCommitProcRoot(),
		NowFunc: s.opts.NowFunc, SpawnWatcher: s.opts.SafeCommitSpawnWatcher,
		KillWatcher: s.opts.SafeCommitKillWatcher, RollbackOps: ops,
	})
	return s.safeCommitMgr
}

func (s *Server) onSafeCommitRolledBack(rec safecommit.RollbackRecord) {
	s.invalidateConfigStore()
	s.invalidateIOSCache()
	s.invalidateClashCache()
	_ = daemon.NotifyReload()
	if cfg := s.readConfigOrEmpty(); s.notifier != nil {
		s.notifier.UpdateOptions(notify.OptionsFromConfig(cfg.Notify))
		body := fmt.Sprintf("触发方式: %s | 变更原因: %s | 动作数: %d", cmp.Or(rec.Trigger, "manual"), cmp.Or(rec.Reason, "未说明"), len(rec.Actions))
		if rec.Error != "" {
			body += " | 部分错误: " + rec.Error
		}
		s.notifier.Emit(notify.Event{
			Type: notify.EventSafeCommitRollback, Severity: notify.SeverityCritical,
			DedupKey: cmp.Or(rec.Token, "safecommit"), Title: "Safe Commit 安全回滚已触发", Body: body,
		})
	}
}

type safeCommitStatusResponse struct {
	safecommit.StatusReport
	Config safeCommitConfigDTO `json:"config"`
}

func (s *Server) safeCommitStatusPayload(cfg *config.Config) safeCommitStatusResponse {
	return safeCommitStatusResponse{StatusReport: s.safeCommitManager().Status(), Config: safeCommitConfigFrom(cfg)}
}

func (s *Server) armSafeCommit(ctx context.Context, ttlSec int, reason string) (*safecommit.State, error) {
	return s.armSafeCommitWithExtraSnapshots(ctx, ttlSec, reason, nil)
}

func (s *Server) armSafeCommitWithExtraSnapshots(ctx context.Context, ttlSec int, reason string, extraSnapshots map[string]string) (*safecommit.State, error) {
	cfg := s.readConfigOrEmpty()
	effectiveTTL := ttlSec
	if effectiveTTL <= 0 {
		effectiveTTL = cfg.SafeCommit.EffectiveTTLSec()
	}
	if effectiveTTL < constant.SafeCommitMinTTLSec || effectiveTTL > constant.SafeCommitMaxTTLSec {
		return nil, fmt.Errorf("%w: got %d", safecommit.ErrInvalidTTL, ttlSec)
	}
	snapshots := make(map[string]string, 4+len(extraSnapshots))
	addSnap := func(name, path string) {
		if trimmed := strings.TrimSpace(path); trimmed != "" {
			if filepath.IsAbs(trimmed) {
				snapshots[name] = filepath.Clean(trimmed)
			} else if abs, err := filepath.Abs(trimmed); err == nil {
				snapshots[name] = abs
			}
		}
	}
	addSnap("singctl.yaml", configPathFor(s))
	addSnap("sing-box.json", s.sbConfigPath())
	addSnap("smartdns.conf", s.smartDNSConfigFilePath())
	addSnap("adguard.yaml", s.adguardConfigFilePath())
	for name, path := range extraSnapshots {
		addSnap(name, path)
	}
	var sbRunning, fwActive bool
	if s.opts.SafeCommitBaselineForTest != nil {
		sbRunning, fwActive = s.opts.SafeCommitBaselineForTest()
	} else {
		sbRunning = daemon.IsSingBoxRunning()
		qs := firewall.InspectQuickStatus()
		fwActive = qs.KernelActive || qs.Enabled
	}
	dnsEngine := ""
	if active := s.newDNSRegistry(cfg).ActiveEngine(); active != nil {
		dnsEngine = active.ID()
	}
	return s.safeCommitManager().Arm(ctx, safecommit.ArmRequest{
		TTLSec: effectiveTTL, Reason: strings.TrimSpace(reason), SingBoxWasRunning: sbRunning,
		FirewallWasActive: fwActive, DNSEngine: dnsEngine, SnapshotFiles: snapshots,
	})
}

func (s *Server) handleSafeCommitStatusGet(_ *http.Request) (any, error) {
	return s.safeCommitStatusPayload(s.readConfigOrEmpty()), nil
}

func (s *Server) handleSafeCommitArmPost(r *http.Request, body struct {
	TTLSec int    `json:"ttlSec"`
	Reason string `json:"reason"`
}) (any, error) {
	if _, err := s.armSafeCommit(r.Context(), body.TTLSec, body.Reason); err != nil {
		if errors.Is(err, safecommit.ErrInvalidTTL) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("启动安全回滚保险丝失败: " + err.Error())
	}
	return map[string]any{"ok": true, "status": s.safeCommitStatusPayload(s.readConfigOrEmpty())}, nil
}

func (s *Server) handleSafeCommitConfirmPost(_ *http.Request, body struct {
	Token string `json:"token"`
}) (any, error) {
	confirmed, err := s.safeCommitManager().Confirm(body.Token)
	if err != nil {
		if errors.Is(err, safecommit.ErrTokenMismatch) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("确认解除保险丝失败: " + err.Error())
	}
	return map[string]any{"ok": true, "confirmed": confirmed, "status": s.safeCommitStatusPayload(s.readConfigOrEmpty())}, nil
}

func (s *Server) handleSafeCommitRollbackPost(r *http.Request, body struct {
	Trigger string `json:"trigger"`
}) (any, error) {
	rec, err := s.safeCommitManager().Rollback(r.Context(), cmp.Or(strings.TrimSpace(body.Trigger), "manual"))
	if rec == nil && err == nil {
		return nil, httpx.BadRequest("当前没有激活的安全回滚保险丝")
	}
	if rec == nil && err != nil {
		return nil, httpx.Internal("执行安全回滚失败: " + err.Error())
	}
	return map[string]any{"ok": rec.Success, "record": rec, "status": s.safeCommitStatusPayload(s.readConfigOrEmpty())}, nil
}

func (s *Server) handleSafeCommitOOMProtectPost(_ *http.Request, _ struct{}) (any, error) {
	st, err := safecommit.ProtectTailscaledOOM(s.safeCommitProcRoot())
	if err != nil {
		return map[string]any{"ok": false, "tailscaleOom": st, "error": err.Error()}, nil
	}
	return map[string]any{"ok": true, "tailscaleOom": st}, nil
}

func (s *Server) handleSafeCommitConfigPut(_ *http.Request, body safeCommitConfigDTO) (any, error) {
	if body.DefaultTTLSec < constant.SafeCommitMinTTLSec || body.DefaultTTLSec > constant.SafeCommitMaxTTLSec {
		return nil, httpx.BadRequest(safecommit.ErrInvalidTTL.Error())
	}
	updatedCfg, err := s.updateConfigTx(configTxOptions{SaveErrPrefix: "保存安全回滚配置失败: "}, func(cfg *config.Config) error {
		cfg.SafeCommit.DefaultTTLSec = body.DefaultTTLSec
		cfg.SafeCommit.SetProtectTailscaleOOM(body.ProtectTailscaleOOM)
		return nil
	})
	if err != nil {
		return nil, err
	}
	procRoot := s.safeCommitProcRoot()
	var oomStatus safecommit.OOMShieldStatus
	if body.ProtectTailscaleOOM && (runtime.GOOS == "linux" || procRoot != "") {
		oomStatus, _ = safecommit.ProtectTailscaledOOM(procRoot)
	} else {
		oomStatus = safecommit.InspectTailscaledOOM(procRoot)
	}
	return map[string]any{"ok": true, "config": safeCommitConfigFrom(updatedCfg), "tailscaleOom": oomStatus}, nil
}

var allowedDoctorFixActions = map[string]bool{
	"protect-tailscale-oom": true, "sync-dns-local": true, "sync-smartdns-ipv6": true, "disable-flow-offload": true,
}

func (s *Server) doctorRunner() *doctor.Runner {
	if s.opts.DoctorRunner != nil {
		return s.opts.DoctorRunner
	}
	return doctor.NewDefaultRunner()
}

func (s *Server) quickFixSyncDNSLocal(ctx context.Context, cfg *config.Config) (string, error) {
	dnsPort, dnsEnabled := 5353, true
	if cfg != nil {
		dnsPort, dnsEnabled = cfg.DNS.GetDNSPort(), cfg.DNS.IsEnabled()
	}
	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	useExternal := false
	if dnsEnabled {
		if s.opts.LocalDNSProbeDNSForTest != nil {
			useExternal = s.opts.LocalDNSProbeDNSForTest(localAddr, 800*time.Millisecond) == nil
		} else {
			useExternal = doctor.ProbeLocalDNS(ctx, localAddr) == nil
		}
	}
	syncFn := s.opts.LocalDNSSyncSingBoxDNSLocalForTest
	if syncFn == nil {
		syncFn = singbox.SyncLiveSingBoxDNSLocal
	}
	changed, err := syncFn(ctx, s.sbConfigPath(), s.sbWorkConfigPath(), useExternal, dnsPort)
	if err != nil {
		return "", err
	}
	if useExternal {
		if changed {
			return fmt.Sprintf("已将 sing-box dns_local 同步至本地防劫持 DNS (127.0.0.1:%d) 并强制关闭内置缓存", dnsPort), nil
		}
		return fmt.Sprintf("sing-box dns_local 已指向本地防劫持 DNS (127.0.0.1:%d)，配置合规无需变更", dnsPort), nil
	}
	if changed {
		return "本地防劫持 DNS 未监听，已将 sing-box dns_local 切换为运营商/基础公网 DNS 兜底并关闭内置缓存", nil
	}
	return "sing-box dns_local 已处于安全公网 DNS 兜底合规状态", nil
}

func (s *Server) quickFixSyncSmartDNSIPv6(ctx context.Context, cfg *config.Config) (string, error) {
	sdEng, ok := s.newDNSRegistry(cfg).Get(constant.DNSEngineSmartDNS)
	if !ok || sdEng == nil || !sdEng.IsInstalled() {
		return "", errors.New("未检测到已安装的 SmartDNS 引擎")
	}
	if err := sdEng.SyncCommonConfig(ctx); err != nil {
		return "", err
	}
	mode := config.GatewayIPv6Off
	if cfg != nil {
		mode = cfg.Gateway.EffectiveIPv6Mode()
	}
	return fmt.Sprintf("已按 gateway.ipv6_mode=%s 同步 SmartDNS force-AAAA-SOA 策略", mode), nil
}

func (s *Server) buildDoctorEnv(cfg *config.Config) *doctor.Env {
	var env *doctor.Env
	if s.opts.DoctorEnvForTest != nil {
		env = s.opts.DoctorEnvForTest(cfg)
	}
	if env == nil {
		env = &doctor.Env{
			Config: cfg, ConfigPath: configPathFor(s), SingBoxConfigPath: s.sbConfigPath(),
			SmartDNSConfPath: s.smartDNSConfigFilePath(), AdGuardConfPath: s.adguardConfigFilePath(), ProcRoot: s.safeCommitProcRoot(),
		}
	}
	if env.Config == nil {
		env.Config = cfg
	}
	procRoot := cmp.Or(strings.TrimSpace(env.ProcRoot), s.safeCommitProcRoot())
	defaults := map[string]func(context.Context) (string, error){
		"protect-tailscale-oom": func(context.Context) (string, error) {
			st, err := safecommit.ProtectTailscaledOOM(procRoot)
			if err != nil {
				return "", err
			}
			return cmp.Or(st.Message, "已为 tailscaled 开启 OOM 免疫保护"), nil
		},
		"sync-dns-local":     func(ctx context.Context) (string, error) { return s.quickFixSyncDNSLocal(ctx, cfg) },
		"sync-smartdns-ipv6": func(ctx context.Context) (string, error) { return s.quickFixSyncSmartDNSIPv6(ctx, cfg) },
	}
	if s.opts.FlowOffloadApplyForTest != nil || s.opts.DoctorEnvForTest == nil {
		defaults["disable-flow-offload"] = func(ctx context.Context) (string, error) {
			res, err := s.applyGatewayFlowOffload(ctx, cfg, false)
			if err != nil {
				return "", err
			}
			return res.Message, nil
		}
	}
	if env.QuickFixHandlers == nil {
		env.QuickFixHandlers = defaults
	} else {
		for k, fn := range defaults {
			if _, exists := env.QuickFixHandlers[k]; !exists {
				env.QuickFixHandlers[k] = fn
			}
		}
	}
	return env
}

func (s *Server) handleDoctorRun(r *http.Request) (any, error) {
	return s.doctorRunner().Run(r.Context(), s.buildDoctorEnv(s.readConfigOrEmpty())), nil
}

func (s *Server) handleDoctorFixPost(r *http.Request, body struct {
	Action string `json:"action"`
}) (any, error) {
	action := strings.TrimSpace(body.Action)
	if !allowedDoctorFixActions[action] {
		return nil, httpx.BadRequest(fmt.Sprintf("不支持或非法的快捷修复动作: %q", action))
	}
	msg, err := s.doctorRunner().Fix(r.Context(), s.buildDoctorEnv(s.readConfigOrEmpty()), action)
	if err != nil {
		if errors.Is(err, safecommit.ErrTailscaledNotFound) {
			return nil, httpx.BadRequest(err.Error())
		}
		return nil, httpx.Internal("快捷修复执行失败: " + err.Error())
	}
	return map[string]any{"ok": true, "action": action, "message": msg}, nil
}
