// 文件职责：提供客户端网关配置 V2 加密灾备包导出、离线规则集打包校验、跨硬件智能自适配与全事务原子回滚恢复接口。
package webui

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"singctl/internal/common/cryptobak"
	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/singbox"

	"gopkg.in/yaml.v3"
)

const (
	clientBackupFormatVersion          = "SINGCTL-CLIENT-BAK-V2"
	maxClientBackupUploadSize          = 16 * 1024 * 1024
	maxRuleSetArchiveUncompressedBytes = 32 * 1024 * 1024
	maxRuleSetArchiveFiles             = 200
	lowMemorySkippedRuleSetFile        = "geosite-ad2.srs"
	lowMemorySkippedRuleSetHashFile    = "geosite-ad2.srs.sha256"
)

type ClientBackupEnvelope = cryptobak.Envelope

type ClientBackupPayload struct {
	Version           string `json:"version"`
	ExportedAt        string `json:"exportedAt"`
	SingctlYAML       string `json:"singctlYaml,omitempty"`
	GroupsYAML        string `json:"groupsYaml,omitempty"`
	AdGuardYAML       string `json:"adguardYaml,omitempty"`
	SmartDNSConf      string `json:"smartdnsConf,omitempty"`
	SingBoxConfigJSON string `json:"singboxConfigJson,omitempty"`
	SingBoxBaseJSON   string `json:"singboxBaseJson,omitempty"`
	RuleSetsTarGz     []byte `json:"ruleSetsTarGz,omitempty"`
	RuleSetCount      int    `json:"ruleSetCount,omitempty"`
}

func EncryptClientBackupBundle(passphrase string, payload ClientBackupPayload) ([]byte, error) {
	return cryptobak.Encrypt(clientBackupFormatVersion, passphrase, payload)
}

func DecryptClientBackupBundle(passphrase string, rawEnvelope []byte) (*ClientBackupPayload, error) {
	return cryptobak.Decrypt[ClientBackupPayload](clientBackupFormatVersion, passphrase, rawEnvelope)
}

func (s *Server) ruleSetCacheDir() string {
	if customSB := strings.TrimSpace(s.opts.SingBoxConfigPath); customSB != "" {
		return filepath.Join(filepath.Dir(customSB), "rule_sets")
	}
	return singbox.RuleSetCacheDir()
}

func readOptionalText(p string) string {
	if p == "" {
		return ""
	}
	b, _ := os.ReadFile(p)
	return string(b)
}

func (s *Server) handleClientBackupExport(_ *http.Request, body struct {
	Passphrase      string `json:"passphrase"`
	IncludeRuleSets *bool  `json:"includeRuleSets,omitempty"`
}) (any, error) {
	passphrase := strings.TrimSpace(body.Passphrase)
	if len(passphrase) < 8 {
		return nil, httpx.BadRequest("为保障订阅与凭据安全，加密口令长度至少需要 8 位字符")
	}
	includeRuleSets := body.IncludeRuleSets == nil || *body.IncludeRuleSets

	s.cfgMu.Lock()
	cfgPath, sbPath := configPathFor(s), s.sbConfigPath()
	payload := ClientBackupPayload{
		Version: cmp.Or(s.opts.Version, "1.0"), ExportedAt: time.Now().Format(time.RFC3339),
		SingctlYAML: readOptionalText(cfgPath), GroupsYAML: readOptionalText(config.GroupsPathForConfig(cfgPath)),
		AdGuardYAML: readOptionalText(s.adguardConfigFilePath()), SmartDNSConf: readOptionalText(s.smartDNSConfigFilePath()),
	}
	if sbPath != "" {
		payload.SingBoxConfigJSON = readOptionalText(sbPath)
		if baseRaw, err := singbox.LoadBaseSnapshot(sbPath); err == nil && strings.TrimSpace(baseRaw) != "" {
			payload.SingBoxBaseJSON = baseRaw
		}
	}
	var packErr error
	if includeRuleSets {
		payload.RuleSetsTarGz, payload.RuleSetCount, packErr = packRuleSetsTarGz(s.ruleSetCacheDir())
	}
	s.cfgMu.Unlock()

	if packErr != nil {
		return nil, httpx.Internal("打包离线规则集失败: " + packErr.Error())
	}
	if payload.SingctlYAML == "" && payload.GroupsYAML == "" && payload.AdGuardYAML == "" && payload.SmartDNSConf == "" &&
		payload.SingBoxConfigJSON == "" && payload.SingBoxBaseJSON == "" && len(payload.RuleSetsTarGz) == 0 {
		return nil, httpx.NotFound("当前无可导出的网关配置数据")
	}
	encryptedBytes, err := EncryptClientBackupBundle(passphrase, payload)
	if err != nil {
		return nil, httpx.Internal("生成加密快照失败: " + err.Error())
	}
	return map[string]any{
		"ok": true, "message": "网关加密备份快照已生成，请妥善保管文件与解密口令",
		"filename": fmt.Sprintf("singctl-client-backup-%s.enc.json", time.Now().Format("20060102-150405")),
		"data":     string(encryptedBytes),
		"summary": map[string]any{
			"hasSingctlCfg": payload.SingctlYAML != "", "hasGroups": payload.GroupsYAML != "",
			"hasAdGuard": payload.AdGuardYAML != "", "hasSmartDNS": payload.SmartDNSConf != "",
			"hasSingBox": payload.SingBoxConfigJSON != "", "hasSingBoxBase": payload.SingBoxBaseJSON != "",
			"ruleSetCount": payload.RuleSetCount,
		},
	}, nil
}

func validateClientBackupPayload(p *ClientBackupPayload) ([]ruleSetArchiveEntry, error) {
	if p.SingctlYAML != "" {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(p.SingctlYAML), &m); err != nil {
			return nil, fmt.Errorf("快照中的 singctl.yaml 格式非法: %w", err)
		}
		var cfg config.Config
		if err := yaml.Unmarshal([]byte(p.SingctlYAML), &cfg); err != nil {
			return nil, fmt.Errorf("快照中的 singctl.yaml 结构非法: %w", err)
		}
	}
	if p.GroupsYAML != "" {
		if _, err := config.ParseGroupsYAML([]byte(p.GroupsYAML)); err != nil {
			return nil, fmt.Errorf("快照中的 groups.yaml 校验失败: %w", err)
		}
	}
	if p.AdGuardYAML != "" {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(p.AdGuardYAML), &m); err != nil {
			return nil, fmt.Errorf("快照中的 AdGuardHome.yaml 格式非法: %w", err)
		}
	}
	if p.SmartDNSConf != "" && strings.ContainsRune(p.SmartDNSConf, '\x00') {
		return nil, fmt.Errorf("快照中的 smartdns.conf 包含非法空字节")
	}
	for _, jc := range []struct{ raw, name string }{{p.SingBoxConfigJSON, "sing-box config.json"}, {p.SingBoxBaseJSON, ".config.json.singctl-base"}} {
		if jc.raw != "" {
			var obj map[string]any
			if err := json.Unmarshal([]byte(jc.raw), &obj); err != nil {
				return nil, fmt.Errorf("快照中的 %s 格式非法: %w", jc.name, err)
			}
		}
	}
	return parseAndValidateRuleSetsTarGz(p.RuleSetsTarGz)
}

func (s *Server) isTargetLowMemory(cfg *config.Config) bool {
	if cfg != nil {
		if norm, ok := config.NormalizeLowMemoryMode(string(cfg.LowMemory)); ok {
			if norm == config.LowMemoryOn {
				return true
			}
			if norm == config.LowMemoryOff {
				return false
			}
		}
	}
	if s != nil && s.opts.LowMemoryMode != nil {
		return *s.opts.LowMemoryMode
	}
	ram := sysinfo.TotalRAMBytes()
	if s != nil && s.opts.AdGuardMemInfoForTest != nil {
		ram = s.opts.AdGuardMemInfoForTest().TotalBytes
	}
	return cfg.EffectiveLowMemory(ram)
}

func hasRegularFile(binPath string) bool {
	if binPath == "" {
		return false
	}
	info, err := os.Stat(binPath)
	return err == nil && !info.IsDir()
}

func (s *Server) previewTargetConfig(singctlYAML string) *config.Config {
	if strings.TrimSpace(singctlYAML) != "" {
		var cfg config.Config
		if yaml.Unmarshal([]byte(singctlYAML), &cfg) == nil {
			return &cfg
		}
	}
	if snap, err := s.loadConfigSnapshot(); err == nil && snap != nil {
		return snap
	}
	return &config.Config{}
}

func (s *Server) handleClientBackupRestore(r *http.Request, body struct{ Passphrase, Data string }) (any, error) {
	passphrase, rawData := strings.TrimSpace(body.Passphrase), strings.TrimSpace(body.Data)
	if len(passphrase) < 8 || rawData == "" {
		return nil, httpx.BadRequest("请提供完整的加密快照内容与至少 8 位解密口令")
	}
	payload, err := DecryptClientBackupBundle(passphrase, []byte(rawData))
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	rsEntries, err := validateClientBackupPayload(payload)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfgPath := configPathFor(s)
	gPath := config.GroupsPathForConfig(cfgPath)
	sbPath, sbWorkPath, rsDir := s.sbConfigPath(), s.sbWorkConfigPath(), s.ruleSetCacheDir()

	tx := newRestoreTransaction(s)
	defer tx.rollbackIfNeeded()
	var restoredItems, adaptations []string
	targetLowMem := s.isTargetLowMemory(s.previewTargetConfig(payload.SingctlYAML))

	restoredRSCount, skippedHeavyRS, writtenRS, rsErr := applyRuleSetEntriesToDir(tx, rsDir, rsEntries, targetLowMem)
	if rsErr != nil {
		return nil, httpx.Internal(rsErr.Error())
	}
	if restoredRSCount > 0 {
		restoredItems = append(restoredItems, fmt.Sprintf("离线规则集 (%d 项)", restoredRSCount))
	}
	restoreSimple := func(content, path, name, itemLabel string, ensureParent bool, writeFn func(string, []byte) error) (bool, error) {
		if content == "" || path == "" {
			return false, nil
		}
		if ensureParent {
			if err := tx.ensureDir(filepath.Dir(path)); err != nil {
				return false, fmt.Errorf("创建 %s 配置目录失败: %w", name, err)
			}
		}
		if err := tx.snapshotFile(path); err != nil {
			return false, fmt.Errorf("快照现有 %s 失败: %w", name, err)
		}
		if err := backupConfig(path); err != nil {
			return false, fmt.Errorf("备份现有 %s 失败: %w", name, err)
		}
		if err := writeFn(path, []byte(content)); err != nil {
			return false, fmt.Errorf("写入 %s 失败: %w", name, err)
		}
		restoredItems = append(restoredItems, itemLabel)
		return true, nil
	}

	if okSingctl, rErr := restoreSimple(payload.SingctlYAML, cfgPath, "singctl.yaml", "主配置 (singctl.yaml)", false, fsx.WriteAtomic0600); rErr != nil {
		return nil, httpx.Internal(rErr.Error())
	} else if okSingctl {
		s.invalidateConfigStore()
	}
	if _, rErr := restoreSimple(payload.GroupsYAML, gPath, "groups.yaml", "分组编排 (groups.yaml)", false, func(p string, d []byte) error {
		_, err := config.SaveGroupsFile(p, d)
		return err
	}); rErr != nil {
		return nil, httpx.Internal(rErr.Error())
	}

	loadedCfg, cfgErr := s.loadConfigSnapshot()
	if cfgErr != nil || loadedCfg == nil {
		loadedCfg = &config.Config{}
		loadedCfg.SetSourcePath(cfgPath)
	}
	targetLowMem = s.isTargetLowMemory(loadedCfg)

	adguardRestored, rErr := restoreSimple(payload.AdGuardYAML, s.adguardConfigFilePath(), "AdGuardHome.yaml", "AdGuard Home", true, fsx.WriteAtomic0600)
	if rErr != nil {
		return nil, httpx.Internal(rErr.Error())
	}
	smartDNSRestored, rErr := restoreSimple(payload.SmartDNSConf, s.smartDNSConfigFilePath(), "smartdns.conf", "SmartDNS", true, fsx.WriteAtomic0600)
	if rErr != nil {
		return nil, httpx.Internal(rErr.Error())
	}
	if payload.SingBoxBaseJSON != "" && sbPath != "" {
		basePath := singbox.BaseSnapshotPath(sbPath)
		if err := tx.ensureDir(filepath.Dir(basePath)); err != nil {
			return nil, httpx.Internal("创建 sing-box 基线目录失败: " + err.Error())
		}
		if err := tx.snapshotFile(basePath); err != nil {
			return nil, httpx.Internal("快照现有 .singctl-base 失败: " + err.Error())
		}
		if err := singbox.SaveBaseSnapshot(sbPath, payload.SingBoxBaseJSON); err != nil {
			return nil, httpx.Internal("写入 .config.json.singctl-base 失败: " + err.Error())
		}
		restoredItems = append(restoredItems, "三路合并基线 (.singctl-base)")
	}

	didPruneAd2InConfig := false
	hasAGHBin, hasSDBin := hasRegularFile(s.adguardBinPath()), hasRegularFile(s.smartDNSBinPath())
	if sbPath != "" {
		existingSB, sbReadErr := os.ReadFile(sbPath)
		hasLiveSB := sbReadErr == nil && strings.TrimSpace(string(existingSB)) != ""
		targetJSON := cmp.Or(strings.TrimSpace(payload.SingBoxConfigJSON), strings.TrimSpace(string(existingSB)))
		if !hasLiveSB && strings.TrimSpace(payload.SingBoxConfigJSON) == "" {
			targetJSON = ""
		}
		if targetJSON != "" {
			if hasLiveSB && strings.TrimSpace(payload.SingBoxConfigJSON) != "" {
				targetJSON = preserveLiveClashSecret(string(existingSB), targetJSON)
			}
			noExternalDNS := !hasAGHBin && !(hasSDBin && (loadedCfg.DNS.GetEngine() == constant.DNSEngineSmartDNS || payload.SmartDNSConf != ""))
			adaptedJSON, didFallbackDoH, didPruneAd2, adaptErr := adaptSingBoxJSONForTarget(targetJSON, rsDir, writtenRS, noExternalDNS, targetLowMem)
			if adaptErr != nil {
				return nil, httpx.BadRequest(adaptErr.Error())
			}
			didPruneAd2InConfig = didPruneAd2
			if didFallbackDoH {
				adaptations = append(adaptations, "目标机未安装可用的外部本地 DNS 引擎（AdGuard Home / SmartDNS），已自动将 dns_local 安全回退为宿主机运营商/基础公网 DNS 兜底（已关闭乐观缓存）")
			}
			if didPruneAd2 {
				if skippedHeavyRS {
					adaptations = append(adaptations, "目标机处于低内存模式，已自动剥离重型广告规则集 geosite-ad2 并跳过落盘以节省内存与闪存")
				} else {
					adaptations = append(adaptations, "目标机处于低内存模式，已自动剥离重型广告规则集 geosite-ad2 以节省内存")
				}
			}
			gc, _, _ := config.LoadGroupsFile(gPath)
			recompiled, _, compErr := singbox.RecompileLiveConfigWithGroups(adaptedJSON, loadedCfg, gc, "")
			if compErr != nil {
				return nil, httpx.BadRequest("使用恢复策略重编译 sing-box 配置失败: " + compErr.Error())
			}
			if err := tx.ensureDir(filepath.Dir(sbPath)); err != nil {
				return nil, httpx.Internal("创建 sing-box 配置目录失败: " + err.Error())
			}
			if err := tx.snapshotFile(sbPath); err != nil {
				return nil, httpx.Internal("快照现有 sing-box 配置失败: " + err.Error())
			}
			if sbWorkPath != "" {
				_ = tx.snapshotFile(sbWorkPath)
			}
			if hasLiveSB {
				if applyErr := singbox.ApplyLiveSingBoxConfig(r.Context(), sbPath, sbWorkPath, recompiled, "backup-restore"); applyErr != nil {
					return nil, httpx.BadRequest("sing-box 校验或热重载失败: " + applyErr.Error())
				}
				restoredItems = append(restoredItems, "sing-box 策略热重载")
			} else {
				if err := singbox.ValidateAndReplaceSingBoxConfig(r.Context(), sbPath, recompiled, ".restore.tmp"); err != nil {
					return nil, httpx.BadRequest("快照中的 sing-box 配置校验失败: " + err.Error())
				}
				if sbWorkPath != "" {
					if err := singbox.SyncSandboxWorkConfig(r.Context(), sbPath, sbWorkPath, recompiled, ".restore.tmp"); err != nil {
						return nil, httpx.BadRequest("同步 sing-box 沙盒配置失败: " + err.Error())
					}
				}
				singbox.ReloadSingBoxProcess()
				restoredItems = append(restoredItems, "sing-box 配置")
			}
			if baseRaw, bErr := singbox.LoadBaseSnapshot(sbPath); bErr == nil && strings.TrimSpace(baseRaw) != "" {
				if adaptedBase, _, _, aErr := adaptSingBoxJSONForTarget(baseRaw, rsDir, writtenRS, noExternalDNS, targetLowMem); aErr == nil {
					if updatedBase, _, uErr := singbox.RecompileLiveConfigWithGroups(adaptedBase, loadedCfg, gc, ""); uErr == nil {
						_ = singbox.SaveBaseSnapshot(sbPath, updatedBase)
					}
				}
			}
		}
	}
	if skippedHeavyRS && !didPruneAd2InConfig {
		adaptations = append(adaptations, "目标机处于低内存模式，已跳过将重型规则集 geosite-ad2.srs 写入闪存")
	}
	tx.commit()
	if adguardRestored && !s.opts.SkipAdGuardProbeForTest && hasAGHBin {
		if rErr := s.newAdGuardManager(loadedCfg).Restart(); rErr != nil {
			logger.Warn("恢复备份后重启 AdGuard Home 提示: %v", rErr)
		}
	}
	if smartDNSRestored && !s.opts.SkipAdGuardProbeForTest && hasSDBin {
		if sdEng, ok := s.newDNSRegistry(loadedCfg).Get(constant.DNSEngineSmartDNS); ok {
			if rErr := sdEng.Restart(r.Context()); rErr != nil {
				logger.Warn("恢复备份后重启 SmartDNS 提示: %v", rErr)
			}
		}
	}
	s.invalidateIOSCache()
	_ = daemon.NotifyReload()
	return map[string]any{
		"ok": true, "message": fmt.Sprintf("已成功从加密快照恢复：%s", cmp.Or(strings.Join(restoredItems, "、"), "无变更项")),
		"restoredItems": restoredItems, "ruleSetCount": restoredRSCount, "adaptations": adaptations,
	}, nil
}

type ruleSetArchiveEntry struct {
	Name string
	Data []byte
}

func isValidRuleSetArchiveFileName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "..") || strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	if filepath.IsAbs(name) || filepath.Base(name) != name || filepath.Clean(name) != name {
		return false
	}
	return name == "manifest.json" || (strings.HasSuffix(name, ".srs") && len(name) > 4) || (strings.HasSuffix(name, ".sha256") && len(name) > 7)
}

func packRuleSetsTarGz(dir string) ([]byte, int, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, 0, nil
	}
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var names []string
	for _, de := range dirEntries {
		if name := de.Name(); isValidRuleSetArchiveFileName(name) {
			if info, err := os.Lstat(filepath.Join(dir, name)); err == nil && info.Mode().IsRegular() {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, 0, nil
	}
	slices.Sort(names)
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	var totalBytes int64
	fileCount, srsCount := 0, 0
	for _, name := range names {
		if fileCount >= maxRuleSetArchiveFiles {
			break
		}
		fullPath := filepath.Join(dir, name)
		info, err := os.Lstat(fullPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		if totalBytes+int64(len(data)) > maxRuleSetArchiveUncompressedBytes {
			return nil, 0, fmt.Errorf("离线规则集总体积超过 32MB 上限")
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: info.ModTime().UTC()}); err != nil {
			return nil, 0, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, 0, err
		}
		totalBytes += int64(len(data))
		fileCount++
		if strings.HasSuffix(name, ".srs") {
			srsCount++
		}
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	if err := gzw.Close(); err != nil {
		return nil, 0, err
	}
	if fileCount == 0 {
		return nil, 0, nil
	}
	return buf.Bytes(), srsCount, nil
}

func parseAndValidateRuleSetsTarGz(archive []byte) ([]ruleSetArchiveEntry, error) {
	if len(archive) == 0 {
		return nil, nil
	}
	gzr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("规则集归档 gzip 格式非法: %w", err)
	}
	defer gzr.Close()
	tr, seen := tar.NewReader(gzr), make(map[string]bool)
	var entries []ruleSetArchiveEntry
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("规则集归档 tar 结构损坏: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("规则集归档包含非普通文件条目 (%s, type=%d)，已拒绝", hdr.Name, hdr.Typeflag)
		}
		if !isValidRuleSetArchiveFileName(hdr.Name) {
			return nil, fmt.Errorf("规则集归档包含非法路径或未授权扩展名: %s", hdr.Name)
		}
		if seen[hdr.Name] {
			return nil, fmt.Errorf("规则集归档包含重复文件条目: %s", hdr.Name)
		}
		seen[hdr.Name] = true
		if len(entries)+1 > maxRuleSetArchiveFiles {
			return nil, fmt.Errorf("规则集归档文件数量超过上限 (%d)", maxRuleSetArchiveFiles)
		}
		remaining := maxRuleSetArchiveUncompressedBytes - totalBytes
		if hdr.Size < 0 || hdr.Size > remaining {
			return nil, fmt.Errorf("规则集归档解压总大小超过 32MB 上限")
		}
		data, readErr := io.ReadAll(io.LimitReader(tr, remaining+1))
		if readErr != nil {
			return nil, fmt.Errorf("读取规则集归档条目 %s 失败: %w", hdr.Name, readErr)
		}
		if int64(len(data)) > remaining {
			return nil, fmt.Errorf("规则集归档解压总大小超过 32MB 上限")
		}
		if hdr.Name == "manifest.json" {
			var checkManifest map[string]any
			if err := json.Unmarshal(data, &checkManifest); err != nil {
				return nil, fmt.Errorf("规则集归档中的 manifest.json 格式非法: %w", err)
			}
		}
		totalBytes += int64(len(data))
		entries = append(entries, ruleSetArchiveEntry{Name: hdr.Name, Data: data})
	}
	return entries, nil
}

func alignLocalRuleSetPathsJSON(rawJSON, ruleSetDir string, writtenFiles map[string]bool) string {
	if strings.TrimSpace(rawJSON) == "" || strings.TrimSpace(ruleSetDir) == "" || len(writtenFiles) == 0 {
		return rawJSON
	}
	var root map[string]any
	if json.Unmarshal([]byte(rawJSON), &root) != nil || root == nil {
		return rawJSON
	}
	route, _ := root["route"].(map[string]any)
	if route == nil {
		return rawJSON
	}
	arr, _ := route["rule_set"].([]any)
	changed := false
	for _, raw := range arr {
		entry, ok := raw.(map[string]any)
		if !ok || entry["type"] != "local" {
			continue
		}
		p, _ := entry["path"].(string)
		if base := filepath.Base(strings.TrimSpace(p)); base != "" && writtenFiles[base] {
			if desired := filepath.Join(ruleSetDir, base); p != desired {
				entry["path"], changed = desired, true
			}
		}
	}
	if !changed {
		return rawJSON
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return rawJSON
	}
	return string(out) + "\n"
}

type fileRollbackEntry struct {
	path    string
	existed bool
	data    []byte
	perm    os.FileMode
}

type restoreTransaction struct {
	srv         *Server
	committed   bool
	seenPaths   map[string]bool
	files       []fileRollbackEntry
	createdDirs []string
}

func newRestoreTransaction(s *Server) *restoreTransaction {
	return &restoreTransaction{srv: s, seenPaths: make(map[string]bool)}
}

func (tx *restoreTransaction) snapshotFile(path string) error {
	clean := strings.TrimSpace(path)
	if clean == "" || tx.seenPaths[clean] {
		return nil
	}
	tx.seenPaths[clean] = true
	info, err := os.Stat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			tx.files = append(tx.files, fileRollbackEntry{path: clean})
			return nil
		}
		return err
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return err
	}
	tx.files = append(tx.files, fileRollbackEntry{path: clean, existed: true, data: data, perm: cmp.Or(info.Mode().Perm(), os.FileMode(0600))})
	return nil
}

func (tx *restoreTransaction) ensureDir(dir string) error {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return nil
	}
	if _, err := os.Stat(clean); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(clean, 0755); err != nil {
		return err
	}
	tx.createdDirs = append(tx.createdDirs, clean)
	return nil
}

func (tx *restoreTransaction) commit() { tx.committed = true }

func (tx *restoreTransaction) rollbackIfNeeded() {
	if tx.committed {
		return
	}
	for i := len(tx.files) - 1; i >= 0; i-- {
		f := tx.files[i]
		if f.existed {
			_ = os.MkdirAll(filepath.Dir(f.path), 0755)
			if fsx.WriteAtomic(f.path, f.data, f.perm) != nil {
				_ = os.WriteFile(f.path, f.data, f.perm)
				_ = os.Chmod(f.path, f.perm)
			}
		} else {
			_ = os.Remove(f.path)
		}
	}
	for i := len(tx.createdDirs) - 1; i >= 0; i-- {
		_ = os.Remove(tx.createdDirs[i])
	}
	if tx.srv != nil {
		tx.srv.invalidateConfigStore()
		tx.srv.invalidateIOSCache()
	}
}

func applyRuleSetEntriesToDir(tx *restoreTransaction, dir string, entries []ruleSetArchiveEntry, lowMemory bool) (restoredSRS int, skippedHeavy bool, writtenFiles map[string]bool, err error) {
	if len(entries) == 0 || strings.TrimSpace(dir) == "" {
		return 0, false, nil, nil
	}
	if err = tx.ensureDir(dir); err != nil {
		return 0, false, nil, fmt.Errorf("创建规则集缓存目录失败: %w", err)
	}
	writtenFiles = make(map[string]bool, len(entries))
	for _, entry := range entries {
		if lowMemory && (entry.Name == lowMemorySkippedRuleSetFile || entry.Name == lowMemorySkippedRuleSetHashFile) {
			if entry.Name == lowMemorySkippedRuleSetFile {
				skippedHeavy = true
			}
			continue
		}
		dstPath := filepath.Join(dir, entry.Name)
		if err = tx.snapshotFile(dstPath); err != nil {
			return 0, skippedHeavy, writtenFiles, fmt.Errorf("快照现有规则集 %s 失败: %w", entry.Name, err)
		}
		if err = fsx.WriteAtomic0600(dstPath, entry.Data); err != nil {
			return 0, skippedHeavy, writtenFiles, fmt.Errorf("写入离线规则集 %s 失败: %w", entry.Name, err)
		}
		writtenFiles[entry.Name] = true
		if strings.HasSuffix(entry.Name, ".srs") {
			restoredSRS++
		}
	}
	return restoredSRS, skippedHeavy, writtenFiles, nil
}

func isDNSLocalPointingToLocalAdGuard(rawJSON string) bool {
	var doc struct {
		DNS *struct {
			Servers []struct{ Tag, Server string } `json:"servers"`
		} `json:"dns"`
	}
	if json.Unmarshal([]byte(rawJSON), &doc) != nil || doc.DNS == nil {
		return false
	}
	for _, srv := range doc.DNS.Servers {
		if srv.Tag == "dns_local" && strings.TrimSpace(srv.Server) == "127.0.0.1" {
			return true
		}
	}
	return false
}

func preserveLiveClashSecret(existingJSON, targetJSON string) string {
	var curRoot, dstRoot map[string]any
	if json.Unmarshal([]byte(existingJSON), &curRoot) != nil || curRoot == nil {
		return targetJSON
	}
	cExp, _ := curRoot["experimental"].(map[string]any)
	cClash, _ := cExp["clash_api"].(map[string]any)
	curSecret, _ := cClash["secret"].(string)
	if curSecret = strings.TrimSpace(curSecret); curSecret == "" {
		return targetJSON
	}
	if json.Unmarshal([]byte(targetJSON), &dstRoot) != nil || dstRoot == nil {
		return targetJSON
	}
	dExp, _ := dstRoot["experimental"].(map[string]any)
	if dExp == nil {
		dExp = map[string]any{}
		dstRoot["experimental"] = dExp
	}
	if dClash, _ := dExp["clash_api"].(map[string]any); dClash == nil {
		dClash = make(map[string]any, len(cClash))
		for k, v := range cClash {
			dClash[k] = v
		}
		dExp["clash_api"] = dClash
	} else {
		dClash["secret"] = curSecret
	}
	if dSvcs, ok := dstRoot["services"].([]any); ok {
		for _, item := range dSvcs {
			if svc, ok := item.(map[string]any); ok {
				if typ, _ := svc["type"].(string); strings.EqualFold(strings.TrimSpace(typ), "api") {
					if _, has := svc["secret"]; has {
						svc["secret"] = curSecret
					}
				}
			}
		}
	}
	b, err := json.MarshalIndent(dstRoot, "", "  ")
	if err != nil {
		return targetJSON
	}
	return string(b) + "\n"
}

func adaptSingBoxJSONForTarget(rawJSON, ruleSetDir string, writtenRS map[string]bool, noAdGuard, lowMemory bool) (adapted string, didFallbackDoH, didPruneAd2 bool, err error) {
	adapted = alignLocalRuleSetPathsJSON(rawJSON, ruleSetDir, writtenRS)
	if noAdGuard {
		wasLocalExternal := isDNSLocalPointingToLocalAdGuard(adapted)
		patched, changed, pErr := singbox.PatchDNSLocalJSON(adapted, false, 0)
		if pErr != nil {
			return "", false, false, fmt.Errorf("跨机自适配回退运营商/基础公网 DNS 失败: %w", pErr)
		}
		if changed {
			adapted, didFallbackDoH = patched, wasLocalExternal
		}
	}
	if lowMemory {
		pruned, changed, pErr := singbox.PruneLowMemoryRuleSetsJSON(adapted)
		if pErr != nil {
			return "", didFallbackDoH, false, fmt.Errorf("低内存自适配裁剪 geosite-ad2 失败: %w", pErr)
		}
		if changed {
			adapted, didPruneAd2 = pruned, true
		}
	}
	return adapted, didFallbackDoH, didPruneAd2, nil
}
