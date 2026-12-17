// 文件职责：提供受管服务启停重载、平滑自升级、实时日志 SSE 流与配置文件两阶段原子预检回滚编辑接口。
package serverweb

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/component"
	"singctl/internal/deploy"
	"singctl/internal/updater"
)

func (s *Server) handleServiceAction(r *http.Request, body struct {
	Service string `json:"service"`
	Action  string `json:"action"`
}) (any, error) {
	action, service := strings.ToLower(strings.TrimSpace(body.Action)), strings.ToLower(strings.TrimSpace(body.Service))
	if action != "start" && action != "stop" && action != "restart" && action != "reload" {
		return nil, httpx.BadRequest("不支持的动作: " + action)
	}
	mgr := s.serviceMgr()
	if service == "all" {
		for _, comp := range deploy.ServerRegistry().All() {
			_ = mgr.Restart(context.Background(), comp.UnitName())
		}
	} else {
		comp, err := deploy.ServerRegistry().Resolve(service)
		if err != nil {
			return nil, httpx.BadRequest("未知服务: " + service)
		}
		if cmdErr := comp.ExecuteServiceAction(context.Background(), action, mgr, s.activeCmdRunner(), s.resolveServiceConfigPath(comp.ID(), "")); cmdErr != nil {
			return nil, httpx.Internal(fmt.Sprintf("执行 %s %s 失败: %v", service, action, cmdErr))
		}
	}
	s.invalidateStatusCaches()
	s.recordAudit(r, fmt.Sprintf("执行服务操作 [%s -> %s]", service, action))
	return map[string]string{"message": fmt.Sprintf("服务 %s 动作 %s 执行成功", service, action)}, nil
}

func (s *Server) handleCheckServiceUpdate(r *http.Request) (any, error) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	if service == "" {
		return nil, httpx.BadRequest("缺少检查目标服务名称 (service)")
	}
	res, err := deploy.CheckComponentUpdate(service, s.readConfigOrNil())
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if res.Component == "singctl" && (res.CurrentVersion == "" || res.CurrentVersion == "unknown") && s.opts.Version != "" {
		curr := strings.TrimPrefix(strings.TrimSpace(s.opts.Version), "v")
		res.CurrentVersion = curr
		res.HasUpdate = deploy.IsNewerVersion(curr, res.LatestVersion)
		if res.HasUpdate {
			res.Message = fmt.Sprintf("发现 SingCtl 新版本: v%s (当前: v%s)", res.LatestVersion, curr)
		} else {
			res.Message = fmt.Sprintf("SingCtl 主程序与 SubHub 已是最新版本 (v%s)", curr)
		}
	}
	return res, nil
}

func (s *Server) handleUpgradeService(r *http.Request, body struct {
	Service string `json:"service"`
}) (any, error) {
	target := strings.ToLower(strings.TrimSpace(body.Service))
	if target == "" {
		return nil, httpx.BadRequest("缺少升级目标服务名称")
	}
	cfg := s.readConfigOrNil()
	if target == "singctl" || target == "subhub" || target == "substore" {
		mirror := ""
		if cfg != nil {
			mirror = cfg.GitHub.MirrorURL
		}
		oldVer := cmp.Or(strings.TrimPrefix(strings.TrimSpace(s.opts.Version), "v"), deploy.GetInstalledSubhubVersion())
		if checkRes, _ := deploy.CheckComponentUpdate("singctl", cfg); checkRes != nil && checkRes.LatestVersion != "" && !deploy.IsNewerVersion(oldVer, checkRes.LatestVersion) {
			msg := fmt.Sprintf("SingCtl 当前已是最新版本 (v%s)，无需重复更新", oldVer)
			return map[string]any{"message": msg, "results": []*deploy.UpgradeResult{{
				Component: "singctl", DisplayName: "SingCtl 主程序 (WebUI + SubHub)",
				OldVersion: oldVer, NewVersion: oldVer, Message: msg, Updated: false,
			}}}, nil
		}
		if err := updater.New(mirror, "").UpdateSelf(s.opts.ConfigPath, oldVer); err != nil {
			return nil, httpx.Internal("SingCtl 自更新失败: " + err.Error())
		}
		if exePath, eErr := updater.ResolveExecutablePath(); eErr == nil && exePath != "" {
			rCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			_ = exec.CommandContext(rCtx, exePath, "fw", "reconcile", "--if-managed", "-c", s.opts.ConfigPath).Run()
			_ = exec.CommandContext(rCtx, exePath, "fw", "sync-f2b", "-c", s.opts.ConfigPath).Run()
			cancel()
		}
		newVer := deploy.GetInstalledSubhubVersion()
		if checkServiceRunning("singctl-sub") {
			_ = s.serviceMgr().Restart(context.Background(), "singctl-sub")
		}
		msg := fmt.Sprintf("SingCtl 已平滑升级至 %s，后台面板将在 1 秒后自动热重启", cmp.Or(newVer, "最新版"))
		s.invalidateStatusCaches()
		s.recordAudit(r, fmt.Sprintf("平滑自升级 SingCtl 主程序 [%s -> %s]", oldVer, cmp.Or(newVer, "latest")))
		time.AfterFunc(1200*time.Millisecond, func() { _ = RestartService() })
		return map[string]any{"message": msg, "willRestartUI": true, "results": []*deploy.UpgradeResult{{
			Component: "singctl", DisplayName: "SingCtl 主程序 (WebUI + SubHub)",
			OldVersion: oldVer, NewVersion: cmp.Or(newVer, oldVer), Message: msg, Updated: true,
		}}}, nil
	}
	results, err := deploy.UpgradeComponent(target, cfg)
	if err != nil {
		return nil, httpx.Internal("组件升级失败: " + err.Error())
	}
	msg := "组件已成功平滑更新"
	if len(results) == 1 {
		msg = results[0].Message
	} else if len(results) > 1 {
		msg = fmt.Sprintf("已成功平滑更新 %d 个核心服务组件", len(results))
	}
	s.invalidateStatusCaches()
	s.recordAudit(r, fmt.Sprintf("平滑升级组件 [%s]", target))
	return map[string]any{"message": msg, "results": results}, nil
}

func (s *Server) handleAction(_ *http.Request, body struct {
	Action string `json:"action"`
}) (any, error) {
	targetName, ok := strings.CutPrefix(strings.TrimSpace(body.Action), "restart-")
	if !ok {
		return nil, httpx.BadRequest("未知操作: " + body.Action)
	}
	comp, err := deploy.ServerRegistry().Resolve(targetName)
	if err != nil {
		return nil, httpx.BadRequest("未知操作: " + body.Action)
	}
	_ = comp.ExecuteServiceAction(context.Background(), "restart", s.serviceMgr(), s.activeCmdRunner(), "")
	s.invalidateStatusCaches()
	return map[string]string{"message": "操作执行成功"}, nil
}

func (s *Server) handleServiceLogs(r *http.Request) (any, error) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	lines := 100
	if n, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("lines"))); err == nil && n > 0 && n <= 500 {
		lines = n
	}
	logCtx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	args := []string{"--since", "-24h", "-n", strconv.Itoa(lines), "--no-pager"}
	if comp, err := deploy.ServerRegistry().Resolve(service); err == nil {
		args = append([]string{"-u", comp.UnitName()}, args...)
	}
	output, err := exec.CommandContext(logCtx, "journalctl", args...).CombinedOutput()
	if err != nil && len(output) == 0 {
		return map[string]any{"service": service, "logs": fmt.Sprintf("读取日志失败或无日志: %v", err)}, nil
	}
	return map[string]any{"service": service, "logs": string(output)}, nil
}

func (s *Server) handleLogsSSE(w http.ResponseWriter, r *http.Request) {
	comp, err := deploy.ServerRegistry().Resolve(cmp.Or(strings.TrimSpace(r.URL.Query().Get("service")), "singbox"))
	if err != nil {
		http.Error(w, "invalid service", http.StatusBadRequest)
		return
	}
	flusher, ok := startServerSSE(w, false)
	if !ok {
		return
	}
	cmd := exec.CommandContext(r.Context(), "journalctl", "-u", comp.UnitName(), "-n", "80", "-f", "--no-pager")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(w, "data: 读取日志失败: %v\n\n", err)
		flusher.Flush()
		return
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(w, "data: 启动日志进程失败: %v\n\n", err)
		flusher.Flush()
		return
	}
	for sc := bufio.NewScanner(stdout); sc.Scan(); {
		fmt.Fprintf(w, "data: %s\n\n", sc.Text())
		flusher.Flush()
	}
	_ = cmd.Wait()
}

func (s *Server) resolveConfigurableTarget(service, badMsg string) (component.Configurable, component.ConfigTarget, error) {
	comp, err := deploy.ServerRegistry().Resolve(service)
	if err != nil {
		return nil, component.ConfigTarget{}, httpx.BadRequest(badMsg)
	}
	cfgComp, ok := comp.(component.Configurable)
	if !ok {
		return nil, component.ConfigTarget{}, httpx.BadRequest(badMsg)
	}
	target, err := cfgComp.ResolveConfigTarget(s.resolveServiceConfigPath(comp.ID(), ""))
	if err != nil {
		return nil, component.ConfigTarget{}, httpx.Internal(err.Error())
	}
	return cfgComp, target, nil
}

func (s *Server) handleServiceConfig(r *http.Request) (any, error) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	_, target, err := s.resolveConfigurableTarget(service, "未知服务配置")
	if err != nil {
		return nil, err
	}
	content, rErr := os.ReadFile(target.PrimaryPath)
	if rErr != nil {
		return nil, httpx.NotFound(fmt.Sprintf("无法读取配置文件 %s: %v", target.PrimaryPath, rErr))
	}
	return map[string]any{"service": service, "path": target.PrimaryPath, "content": string(content)}, nil
}

// WriteConfigBackup 以 0600 权限备份历史配置文件并仅保留最近 3 份快照。
func WriteConfigBackup(path string, content []byte) error {
	bak := fmt.Sprintf("%s.%d.bak", path, time.Now().UnixNano())
	if err := os.WriteFile(bak, content, 0600); err != nil {
		return err
	}
	if err := os.Chmod(bak, 0600); err != nil {
		return err
	}
	matches, _ := filepath.Glob(path + ".*.bak")
	if st, err := os.Stat(path + ".bak"); err == nil && !st.IsDir() {
		matches = append(matches, path+".bak")
	}
	sort.Slice(matches, func(i, j int) bool {
		si, ei := os.Stat(matches[i])
		sj, ej := os.Stat(matches[j])
		if ei == nil && ej == nil && !si.ModTime().Equal(sj.ModTime()) {
			return si.ModTime().After(sj.ModTime())
		}
		return matches[i] > matches[j]
	})
	for i := 3; i < len(matches); i++ {
		_ = os.Remove(matches[i])
	}
	return nil
}

func (s *Server) handleUpdateServiceConfig(r *http.Request, body struct {
	Service string `json:"service"`
	Content string `json:"content"`
}) (any, error) {
	service, content := strings.TrimSpace(body.Service), strings.TrimSpace(body.Content)
	if content == "" {
		return nil, httpx.BadRequest("配置内容不能为空")
	}
	cfgComp, target, err := s.resolveConfigurableTarget(service, "不支持编辑此服务配置: "+service)
	if err != nil {
		return nil, err
	}
	if valErr := cfgComp.ValidateConfig(r.Context(), content, s.activeCmdRunner(), s.snapshotDeps().SingBoxBin); valErr != nil {
		return nil, httpx.BadRequest(valErr.Error())
	}
	oldBytes, hadOld := os.ReadFile(target.PrimaryPath)
	if hadOld == nil {
		_ = WriteConfigBackup(target.PrimaryPath, oldBytes)
	}
	oldMirrors := make(map[string][]byte, len(target.MirrorPaths))
	for _, mp := range target.MirrorPaths {
		if b, mErr := os.ReadFile(mp); mErr == nil {
			oldMirrors[mp] = b
		}
	}
	if err := fsx.WriteAtomic(target.PrimaryPath, []byte(content), target.FileMode); err != nil {
		return nil, httpx.Internal("保存配置文件失败: " + err.Error())
	}
	for _, mp := range target.MirrorPaths {
		if _, exists := oldMirrors[mp]; exists {
			_ = fsx.WriteAtomic(mp, []byte(content), target.FileMode)
		}
	}
	cfgComp.ApplyOwnership(target.PrimaryPath)
	if reloadErr := cfgComp.ReloadAfterSave(context.Background(), target.PrimaryPath, s.serviceMgr(), s.activeCmdRunner(), s.canRunSystemctl()); reloadErr != nil && hadOld == nil {
		_ = fsx.WriteAtomic(target.PrimaryPath, oldBytes, target.FileMode)
		for mp, prev := range oldMirrors {
			_ = fsx.WriteAtomic(mp, prev, target.FileMode)
		}
		_ = cfgComp.ReloadAfterSave(context.Background(), target.PrimaryPath, s.serviceMgr(), s.activeCmdRunner(), s.canRunSystemctl())
		return nil, httpx.Internal(fmt.Sprintf("服务 %s 重载失败 (%v)，已自动回滚至原配置确保不断连", service, reloadErr))
	}
	s.recordAudit(r, fmt.Sprintf("修改并保存 %s 服务配置", service))
	return map[string]string{"message": fmt.Sprintf("服务 %s 配置文件已通过预检、安全保存并重新加载", service)}, nil
}
