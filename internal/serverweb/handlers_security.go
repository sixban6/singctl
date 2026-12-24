// 文件职责：提供网络回程诊断、BBR/SNI/Token 变更、证书检视、伪装抗探测评估、嗅探雷达与加密灾备快照导出/恢复接口。
package serverweb

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/cryptobak"
	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/doctor"
	"singctl/internal/firewall"
	"singctl/internal/fleet"
	"singctl/internal/gfw"
	"singctl/internal/logger"
	"singctl/internal/netdiag"
	"singctl/internal/sniff"

	"gopkg.in/yaml.v3"
)

const (
	backupFormatVersion = "SINGCTL-BAK-V1"
	maxBackupUploadSize = httpx.DefaultMaxBodyBytes
)

// EncryptedBackupEnvelope 加密灾备快照外层信封（复用 common/cryptobak.Envelope）。
type EncryptedBackupEnvelope = cryptobak.Envelope

// BackupPayload 描述服务端全量灾备快照明文载荷结构。
type BackupPayload struct {
	Version       string            `json:"version"`
	ExportedAt    string            `json:"exportedAt"`
	SingctlYAML   string            `json:"singctlYaml,omitempty"`
	FleetYAML     string            `json:"fleetYaml,omitempty"`
	FleetKeys     map[string][]byte `json:"fleetKeys,omitempty"`
	SubStoreJSON  string            `json:"subStoreJson,omitempty"`
	SubStoreKey   string            `json:"subStoreKey,omitempty"`
	MasterSSHPriv []byte            `json:"masterSshPriv,omitempty"`
	MasterSSHPub  []byte            `json:"masterSshPub,omitempty"`
	MtlsFiles     map[string][]byte `json:"mtlsFiles,omitzero"`
}

func EncryptBackupBundle(passphrase string, payload BackupPayload) ([]byte, error) {
	return cryptobak.Encrypt(backupFormatVersion, passphrase, payload)
}

func DecryptBackupBundle(passphrase string, rawEnvelope []byte) (*BackupPayload, error) {
	return cryptobak.Decrypt[BackupPayload](backupFormatVersion, passphrase, rawEnvelope)
}

func (s *Server) handleNetReturn(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	summary, err := netdiag.RunReturnRoute(ctx, 3)
	if err != nil {
		return nil, httpx.Internal("三网回程测试失败: " + err.Error())
	}
	return summary, nil
}

func (s *Server) handleWarpDiagnose(_ *http.Request) (any, error) {
	return deploy.DiagnoseWARP(), nil
}

func (s *Server) handleInspectCerts(r *http.Request) (any, error) {
	force := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	var certs []CertHealth
	if force {
		certs = deploy.InspectServerCerts(s.readConfigOrNil())
		s.caches.certs.Set(certs)
	} else {
		certs = s.getCachedCerts()
	}
	return map[string]any{"certs": certs}, nil
}

func (s *Server) handleRegeneratePath(r *http.Request) (any, error) {
	newPath := config.GenerateRandomAdminPath()
	cfg, err := s.mutateConfig("保存新随机路径失败: ", func(cfg *config.Config) error {
		cfg.Server.WebAdmin.Path = newPath
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.gatewayToken = config.DeriveGatewayToken(newPath)
	s.mu.Unlock()
	if err := deploy.DeployCaddy(cfg); err != nil {
		logger.Warn("重新应用 Caddyfile 警告: %v", err)
	}
	subDomain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain())
	s.recordAudit(r, fmt.Sprintf("重新生成随机安全管理路径为 [%s]", newPath))
	return map[string]any{
		"message":  "全新隐蔽访问路径已生成并生效",
		"path":     newPath,
		"httpsUrl": fmt.Sprintf("https://%s%s/", subDomain, newPath),
	}, nil
}

func (s *Server) handleRegenerateMaskSite(r *http.Request) (any, error) {
	meta, err := deploy.RegenerateMaskSite()
	if err != nil {
		return nil, httpx.Internal("重新生成伪装站点失败: " + err.Error())
	}
	s.recordAudit(r, "重新生成随机伪装站")
	return map[string]any{
		"message": fmt.Sprintf("已成功重新生成伪装博客：%s（作者：%s，主题：%s）", meta.BlogTitle, meta.AuthorName, meta.Category),
		"meta":    meta,
	}, nil
}

func (s *Server) handleUpdateSNI(r *http.Request, body struct {
	SNI string `json:"sni"`
}) (any, error) {
	sni := strings.TrimSpace(body.SNI)
	if sni == "" {
		return nil, httpx.BadRequest("SNI 域名不能为空")
	}
	cfg, err := s.mutateConfig("保存配置失败: ", func(cfg *config.Config) error {
		cfg.Server.Sni = sni
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := deploy.DeployCaddy(cfg); err != nil {
		logger.Warn("更新 Caddy SNI 警告: %v", err)
	}
	if sbs, err := deploy.NewSingBoxServer(cfg); err == nil {
		_ = sbs.LoadExistingCredentials()
		_ = sbs.DeploySingbox()
		_ = deploy.NewSubstore(cfg, "").UpdateSubstoreConfig(sbs)
	}
	s.recordAudit(r, fmt.Sprintf("更新 Reality SNI 伪装域名为 [%s]", cfg.Server.Sni))
	return map[string]string{
		"message": "Reality SNI 已成功更新为 " + cfg.Server.Sni + " 并自动重载服务与订阅",
		"sni":     cfg.Server.Sni,
	}, nil
}

func (s *Server) handleEnableBBR(r *http.Request) (any, error) {
	if err := deploy.EnableBBR(); err != nil {
		return nil, httpx.Internal("启用 TCP BBR 失败: " + err.Error())
	}
	s.recordAudit(r, "启用 Google TCP BBR 加速")
	return map[string]any{
		"message": "Google TCP BBR 拥塞控制算法已成功开启并立即生效",
		"bbr":     isBBREnabled(),
	}, nil
}

func (s *Server) handleUpdateCFToken(r *http.Request, body struct {
	Token string `json:"token"`
}) (any, error) {
	token := strings.TrimSpace(body.Token)
	if token == "" {
		return nil, httpx.BadRequest("Cloudflare Token 不能为空")
	}
	cfg, err := s.mutateConfig("保存配置失败: ", func(cfg *config.Config) error {
		cfg.Server.CFDNSKey = token
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := deploy.RotateCloudflareToken(cfg); err != nil {
		return nil, httpx.Internal("轮换 Token 失败: " + err.Error())
	}
	s.recordAudit(r, "轮换 Cloudflare API Token")
	return map[string]string{"message": "Cloudflare Token 已成功更新并重载 Caddy"}, nil
}

func (s *Server) handleDoctor(_ *http.Request) (any, error) {
	return doctor.RunServerDoctor(s.readConfigOrNil()), nil
}

func (s *Server) handleUnlockDiagnose(_ *http.Request) (any, error) {
	return doctor.CheckMediaUnlock(), nil
}

type camouflagePreset struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Domain string `json:"domain"`
	SNI    string `json:"sni"`
}

func (s *Server) resolveLocalCamouflageDefaults(ctx context.Context) (ip, domain, sni string) {
	if cfg, _ := s.getConfigSnapshot(150 * time.Millisecond); cfg != nil {
		domain = cmp.Or(cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain())
		sni = cfg.Server.Sni
		ip = strings.TrimSpace(cfg.Server.ServerIP)
	}
	if ip == "" && domain != "" {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if ips, err := net.DefaultResolver.LookupHost(rCtx, domain); err == nil && len(ips) > 0 {
			ip = ips[0]
		}
		cancel()
	}
	return cmp.Or(ip, "127.0.0.1"), domain, sni
}

func (s *Server) handleCamouflageDefaults(r *http.Request) (any, error) {
	ip, domain, sni := s.resolveLocalCamouflageDefaults(r.Context())
	presets := []camouflagePreset{{ID: "local", Name: "本机节点 (当前网关)", IP: ip, Domain: domain, SNI: sni}}
	if s.fleet != nil && s.fleet.Store != nil {
		if nodes, err := s.fleet.Store.ListPublic(); err == nil {
			for _, n := range nodes {
				if strings.TrimSpace(n.Host) != "" {
					presets = append(presets, camouflagePreset{ID: n.ID, Name: cmp.Or(n.Name, n.ID), IP: n.Host, Domain: n.Domain, SNI: sni})
				}
			}
		}
	}
	return map[string]any{"ip": ip, "domain": domain, "sni": sni, "ports": "80,443", "presets": presets}, nil
}

func (s *Server) handleCamouflageProbe(r *http.Request, body struct {
	IP         string `json:"ip"`
	Domain     string `json:"domain"`
	SNI        string `json:"sni"`
	Ports      string `json:"ports"`
	TimeoutSec int    `json:"timeoutSec"`
}) (any, error) {
	defaultIP, defaultDomain, defaultSNI := s.resolveLocalCamouflageDefaults(r.Context())
	targetIP, targetDomain, targetSNI := strings.TrimSpace(body.IP), strings.TrimSpace(body.Domain), strings.TrimSpace(body.SNI)
	if targetIP == "" {
		targetIP, targetDomain, targetSNI = defaultIP, cmp.Or(targetDomain, defaultDomain), cmp.Or(targetSNI, defaultSNI)
	}
	if net.ParseIP(targetIP) == nil {
		rCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		ips, err := net.DefaultResolver.LookupHost(rCtx, targetIP)
		cancel()
		if err != nil || len(ips) == 0 {
			return nil, httpx.BadRequest(fmt.Sprintf("无法解析目标地址 %q: %v", targetIP, err))
		}
		targetDomain, targetIP = cmp.Or(targetDomain, targetIP), ips[0]
	}
	var ports []int
	for pStr := range strings.SplitSeq(cmp.Or(strings.TrimSpace(body.Ports), "80,443"), ",") {
		if pStr = strings.TrimSpace(pStr); pStr == "" {
			continue
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, httpx.BadRequest("无效的端口号: " + pStr)
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	timeoutSec := min(max(body.TimeoutSec, 4), 10)
	if body.TimeoutSec <= 0 {
		timeoutSec = 4
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec*4)*time.Second)
	defer cancel()
	rep, err := gfw.NewDetector(gfw.ProbeOptions{
		IP: targetIP, Ports: ports, SNI: targetSNI, Domain: targetDomain, Timeout: time.Duration(timeoutSec) * time.Second,
	}).Run(ctx)
	if err != nil {
		return nil, httpx.Internal("伪装与抗探测评估执行失败: " + err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("执行伪装与抗探测评估 [目标=%s, 域名=%s, 风险分=%d/100]", targetIP, cmp.Or(targetDomain, "-"), rep.TotalScore))
	return rep, nil
}

func (s *Server) collectProtectedIPs(ctx context.Context) []string {
	var out []string
	if localIP, _, _ := s.resolveLocalCamouflageDefaults(ctx); localIP != "" && localIP != "127.0.0.1" {
		out = append(out, localIP)
	}
	if s.fleet != nil && s.fleet.Store != nil {
		if nodes, err := s.fleet.Store.ListPublic(); err == nil {
			for _, n := range nodes {
				if h := strings.TrimSpace(n.Host); h != "" {
					out = append(out, h)
				}
			}
		}
	}
	return out
}

func (s *Server) handleGetSniffers(r *http.Request) (any, error) {
	nodeScope := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "all")
	forceRefresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	if s.sniff == nil {
		return SniffSummary{SelectedNode: nodeScope, Threats: []sniff.ThreatSignal{}, TopIPs: []SniffIPStat{}, TopSubnets: []SniffSubnetStat{}, TopCountries: []SniffCountryStat{}}, nil
	}
	protected := s.collectProtectedIPs(r.Context())
	if clientIP := s.getClientIPAndSeedGeo(r); clientIP != "" && clientIP != "loopback-direct" {
		protected = append(protected, clientIP)
	}
	if len(protected) > 0 {
		s.sniff.MarkTrustedClientIPs(protected...)
	}
	var activeProxyClients []string
	if s.telemetry != nil {
		activeProxyClients = s.telemetry.Collect(r.Context()).ActiveClientIPs
	}
	return s.sniff.SnapshotForNode(r.Context(), nodeScope, forceRefresh, activeProxyClients...), nil
}

func (s *Server) handleBlockSniffer(r *http.Request, body struct {
	Target     string `json:"target"`
	IP         string `json:"ip"`
	Node       string `json:"node"`
	ViewNode   string `json:"viewNode"`
	TTL        string `json:"ttl"`
	Scope      string `json:"scope"`
	KillActive bool   `json:"killActive"`
	Reason     string `json:"reason"`
}) (any, error) {
	rawTarget := cmp.Or(strings.TrimSpace(body.Target), strings.TrimSpace(body.IP))
	if rawTarget == "" {
		return nil, httpx.BadRequest("请提供要封禁的 IP 地址或 /24 网段")
	}
	if s.sniff == nil {
		return nil, httpx.Internal("嗅探追踪器未初始化")
	}
	nodeScope := cmp.Or(strings.TrimSpace(body.Node), "all")
	scope := strings.TrimSpace(body.Scope)
	isCluster := scope == "cluster" || nodeScope == "all"
	viewScope := cmp.Or(strings.TrimSpace(body.ViewNode), nodeScope)
	ttl := strings.TrimSpace(body.TTL)
	if ttl == "" {
		if strings.Contains(rawTarget, "/") {
			ttl = "forever"
		} else {
			ttl = "7d"
		}
	}
	ttlSec, perm, err := firewall.ParseBanTTL(ttl)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	guard := s.buildAntiLockoutCtx(r, s.readConfigOrNil())
	if err := firewall.AntiLockoutCheck(rawTarget, perm, guard); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	valScope := "dynamic"
	if perm {
		valScope = "forever"
	}
	normTarget, _, vErr := firewall.ValidateBanTarget(rawTarget, valScope, guard.AdminIP, guard.Config)
	if vErr != nil {
		return nil, httpx.BadRequest(vErr.Error())
	}
	isCIDR := strings.Contains(normTarget, "/")
	reason := cmp.Or(strings.TrimSpace(body.Reason), "嗅探雷达手动拉黑")

	var (
		appliedNodes int
		killed       int
		results      []fleet.ConnClusterOpItem
		remoteOKIDs  []string
	)
	if isCluster || nodeScope == "local" {
		if err := s.applyLocalBanWithConfig(r.Context(), normTarget, ttl, guard); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		appliedNodes++
		if !isCIDR && !perm && s.limiter != nil {
			s.limiter.BanManual(normTarget, time.Duration(ttlSec)*time.Second, reason)
		}
		if body.KillActive && !isCIDR {
			if addr, aErr := netip.ParseAddr(normTarget); aErr == nil {
				killed, _ = s.resolveTerminator().KillPeer(r.Context(), addr.Unmap().String())
			}
		}
		if isCluster && s.connCluster != nil {
			results = s.connCluster.BroadcastAction(r.Context(), "ban", deploy.ConnBanReq{
				Target: normTarget, TTL: ttl, Scope: "local", KillActive: body.KillActive, Reason: reason,
			})
			for _, it := range results {
				if it.Success {
					appliedNodes++
					remoteOKIDs = append(remoteOKIDs, it.ID)
				}
			}
		}
		s.sniff.RecordManualBlockState(normTarget, nodeScope, remoteOKIDs, isCIDR)
	} else {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		if _, err := s.connCluster.ExecNodeAction(r.Context(), nodeScope, "ban", deploy.ConnBanReq{
			Target: normTarget, TTL: ttl, KillActive: body.KillActive, Reason: reason,
		}); err != nil {
			return nil, httpx.BadRequest("子节点封禁失败: " + err.Error())
		}
		appliedNodes = 1
		s.sniff.RecordManualBlockState(normTarget, nodeScope, []string{nodeScope}, isCIDR)
	}

	s.invalidateConnectionCaches(nodeScope)
	scopeDesc := "节点 " + nodeScope
	switch {
	case isCluster:
		scopeDesc = "全集群"
	case nodeScope == "local":
		scopeDesc = "本机网关"
	}
	applied := max(1, appliedNodes)
	s.recordAudit(r, fmt.Sprintf("手动拉黑外部嗅探源 [%s] (范围: %s, TTL: %s, 强杀连接: %d, 生效主机: %d 台)", normTarget, scopeDesc, ttl, killed, applied))
	resp := map[string]any{
		"message":       fmt.Sprintf("已成功封禁嗅探目标 [%s]（生效范围: %s，TTL: %s，共 %d 台主机已同步防火墙黑名单）", normTarget, scopeDesc, ttl, applied),
		"target":        normTarget,
		"ttl":           ttl,
		"scope":         cmp.Or(scope, nodeScope),
		"killedSockets": killed,
		"appliedNodes":  applied,
		"summary":       s.sniff.SnapshotForNode(r.Context(), viewScope, false),
	}
	if len(results) > 0 {
		resp["results"] = results
	}
	return resp, nil
}

// BuildBackupPayload 收集主控配置、舰队清单与密钥、SubHub 聚合源及 mTLS 保险库构建待加密快照。
func (s *Server) BuildBackupPayload() BackupPayload {
	p := BackupPayload{
		Version:    cmp.Or(s.opts.Version, "1.0"),
		ExportedAt: time.Now().Format(time.RFC3339),
		FleetKeys:  make(map[string][]byte),
	}
	if s.opts.ConfigPath != "" {
		if raw, err := os.ReadFile(s.opts.ConfigPath); err == nil {
			p.SingctlYAML = string(raw)
		}
		cfgDir := filepath.Dir(s.opts.ConfigPath)
		p.MasterSSHPriv, _ = os.ReadFile(filepath.Join(cfgDir, "master_ed25519"))
		p.MasterSSHPub, _ = os.ReadFile(filepath.Join(cfgDir, "master_ed25519.pub"))
	}
	if s.fleet != nil && s.fleet.Store != nil {
		if s.fleet.Store.FilePath != "" {
			if raw, err := os.ReadFile(s.fleet.Store.FilePath); err == nil {
				p.FleetYAML = string(raw)
			}
		}
		if entries, err := os.ReadDir(s.fleet.Store.KeysDir); s.fleet.Store.KeysDir != "" && err == nil {
			for _, ent := range entries {
				base := filepath.Base(ent.Name())
				if ent.IsDir() || base == "" || strings.HasPrefix(base, ".") {
					continue
				}
				if kData, err := os.ReadFile(filepath.Join(s.fleet.Store.KeysDir, base)); err == nil {
					p.FleetKeys[base] = kData
				}
			}
		}
	}
	if s.subStore != nil {
		if s.subStore.FilePath != "" {
			if raw, err := os.ReadFile(s.subStore.FilePath); err == nil {
				p.SubStoreJSON = string(raw)
			}
		}
		if key, err := s.subStore.GetKey(); err == nil && key != "" {
			p.SubStoreKey = key
		}
	}
	if mtlsBundle := deploy.LoadMtlsBundleFromVault(); len(mtlsBundle) > 0 {
		p.MtlsFiles = mtlsBundle
	}
	return p
}

func (s *Server) handleBackupExport(r *http.Request, body struct {
	Passphrase string `json:"passphrase"`
}) (any, error) {
	passphrase := strings.TrimSpace(body.Passphrase)
	if len(passphrase) < 8 {
		return nil, httpx.BadRequest("为保障密钥安全，备份加密口令长度至少需要 8 位字符")
	}
	payload := s.BuildBackupPayload()
	if payload.SingctlYAML == "" && payload.FleetYAML == "" && payload.SubStoreJSON == "" {
		return nil, httpx.NotFound("当前无可导出的主控配置或舰队数据")
	}
	encryptedBytes, err := EncryptBackupBundle(passphrase, payload)
	if err != nil {
		return nil, httpx.Internal("生成加密快照失败: " + err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("导出主控与舰队 AES-256-GCM 加密灾备快照 (含私钥=%d 把)", len(payload.FleetKeys)))
	return map[string]any{
		"message":       "加密灾备快照已在内存生成，请妥善保管快照文件与解密口令",
		"filename":      fmt.Sprintf("singctl-master-backup-%s.enc.json", time.Now().Format("20060102-150405")),
		"data":          string(encryptedBytes),
		"hasSingctlCfg": payload.SingctlYAML != "",
		"hasFleet":      payload.FleetYAML != "",
		"fleetKeyCount": len(payload.FleetKeys),
		"hasSubStore":   payload.SubStoreJSON != "",
	}, nil
}

func backupAndRestoreFile(path string, content []byte, errPrefix string) error {
	if old, err := os.ReadFile(path); err == nil {
		_ = WriteConfigBackup(path, old)
	}
	if err := fsx.WriteAtomic0600(path, content); err != nil {
		return fmt.Errorf("%s: %w", errPrefix, err)
	}
	return nil
}

func (s *Server) handleBackupRestore(r *http.Request, body struct {
	Passphrase string `json:"passphrase"`
	Data       string `json:"data"`
}) (any, error) {
	passphrase, rawData := strings.TrimSpace(body.Passphrase), strings.TrimSpace(body.Data)
	if len(passphrase) < 8 || rawData == "" {
		return nil, httpx.BadRequest("请提供完整的加密快照内容与至少 8 位解密口令")
	}
	payload, err := DecryptBackupBundle(passphrase, []byte(rawData))
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	for _, chk := range []struct {
		raw, label string
		isJSON     bool
	}{
		{payload.SingctlYAML, "singctl.yaml", false},
		{payload.FleetYAML, "fleet.yaml", false},
		{payload.SubStoreJSON, "SubHub 订阅数据", true},
	} {
		if chk.raw == "" {
			continue
		}
		if chk.isJSON {
			var v json.RawMessage
			err = json.Unmarshal([]byte(chk.raw), &v)
		} else {
			var v map[string]any
			err = yaml.Unmarshal([]byte(chk.raw), &v)
		}
		if err != nil {
			return nil, httpx.BadRequest(fmt.Sprintf("快照中的 %s 格式非法: %v", chk.label, err))
		}
	}

	var restored []string
	if len(payload.MtlsFiles) > 0 {
		if err := deploy.SaveMtlsBundleToVault(payload.MtlsFiles); err != nil {
			return nil, httpx.Internal("恢复 Web 终端 mTLS 证书失败: " + err.Error())
		}
		_, _, _ = deploy.EnsureCaddyMtlsTrustPool("")
		restored = append(restored, "Web终端mTLS证书")
	}
	if payload.SingctlYAML != "" && s.opts.ConfigPath != "" {
		if err := backupAndRestoreFile(s.opts.ConfigPath, []byte(payload.SingctlYAML), "恢复 singctl.yaml 失败"); err != nil {
			return nil, httpx.Internal(err.Error())
		}
		restored = append(restored, "主控配置")
		cfgDir := filepath.Dir(s.opts.ConfigPath)
		for _, f := range []struct {
			name string
			data []byte
		}{{"master_ed25519", payload.MasterSSHPriv}, {"master_ed25519.pub", payload.MasterSSHPub}} {
			if len(f.data) > 0 {
				_ = fsx.WriteAtomic0600(filepath.Join(cfgDir, f.name), f.data)
			}
		}
		s.InvalidateConfigCache()
		if cfg, err := s.loadMutableConfig(); err == nil && cfg != nil {
			if deploy.UpgradeLegacyMtlsConfig(cfg) {
				_ = s.saveConfig(cfg)
			} else {
				s.updateConfigCache(cfg)
			}
			s.mu.Lock()
			s.opts.Username = cmp.Or(cfg.Server.GetWebAdminUsername(), s.opts.Username)
			if p := cfg.Server.GetWebAdminPassword(); p != "" {
				s.opts.Password = p
			}
			s.gatewayToken = config.DeriveGatewayToken(cfg.Server.GetWebAdminPath())
			s.mu.Unlock()
			s.invalidateStatusCaches()
			if cErr := deploy.SyncCaddyfile(cfg); cErr != nil {
				logger.Warn("灾备恢复后同步 Caddyfile 提示: %v", cErr)
			}
		}
	}
	if s.fleet != nil && s.fleet.Store != nil {
		if len(payload.FleetKeys) > 0 && s.fleet.Store.KeysDir != "" {
			_ = os.MkdirAll(s.fleet.Store.KeysDir, 0700)
			_ = os.Chmod(s.fleet.Store.KeysDir, 0700)
			for rawName, kBytes := range payload.FleetKeys {
				if safeName, err := fleet.SanitizeKeyFilename(rawName); err == nil {
					_ = fsx.WriteAtomic0600(filepath.Join(s.fleet.Store.KeysDir, safeName), kBytes)
				}
			}
		}
		if payload.FleetYAML != "" && s.fleet.Store.FilePath != "" {
			rewritten := fleet.RewriteRestoredKeyPaths(payload.FleetYAML, s.fleet.Store.KeysDir, payload.FleetKeys)
			if err := backupAndRestoreFile(s.fleet.Store.FilePath, []byte(rewritten), "恢复 fleet.yaml 失败"); err != nil {
				return nil, httpx.Internal(err.Error())
			}
			restored = append(restored, fmt.Sprintf("舰队清单与密钥(%d)", len(payload.FleetKeys)))
		}
	}
	if s.subStore != nil {
		if payload.SubStoreJSON != "" && s.subStore.FilePath != "" {
			if err := backupAndRestoreFile(s.subStore.FilePath, []byte(payload.SubStoreJSON), "恢复 SubHub 订阅配置失败"); err != nil {
				return nil, httpx.Internal(err.Error())
			}
			restored = append(restored, "聚合订阅池")
		}
		if key := strings.TrimSpace(payload.SubStoreKey); key != "" && s.subStore.DataDir != "" {
			_ = fsx.WriteAtomic0600(filepath.Join(s.subStore.DataDir, "key"), []byte(key+"\n"))
			if cfg := s.readConfigOrNil(); cfg != nil {
				_ = deploy.SyncCaddyfile(cfg)
			}
		}
	}
	summary := cmp.Or(strings.Join(restored, "、"), "无变更项")
	s.recordAudit(r, fmt.Sprintf("从加密灾备快照成功恢复 [%s]", summary))
	return map[string]any{"message": fmt.Sprintf("加密灾备快照已成功恢复：%s", summary), "restoredItems": restored}, nil
}
