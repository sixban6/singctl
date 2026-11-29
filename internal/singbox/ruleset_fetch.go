// 文件职责：负责规则集并发下载与镜像竞速、URL 规范化、内容校验、manifest 持久化及原子写回原语。
package singbox

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/constant"
	log "singctl/internal/logger"
	rssnapshot "singctl/internal/singbox/ruleset_snapshot"
	"singctl/internal/singbox/sboption"
	"strings"
	"sync"
	"time"
)

const metaCubeXDouyinRuleSetURL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/douyin.srs"

var (
	legacyRuleSetPrefixes = []string{
		"https://github.com/sixban6/rulesets/raw/refs/heads/main/rule/",
		"https://github.com/sixban6/rulesets/raw/main/rule/",
		"https://raw.githubusercontent.com/sixban6/rulesets/main/rule/",
		"https://raw.githubusercontent.com/sixban6/rulesets/refs/heads/main/rule/",
	}
	legacyRuleSetFileTargets = map[string]string{"direct_cn.srs": constant.RuleSetReleaseBaseURL + "/direct_cn.srs", "hok.srs": constant.RuleSetReleaseBaseURL + "/hok.srs", "wx_shortvideo.srs": constant.RuleSetReleaseBaseURL + "/wx_video.srs", "douyin.srs": metaCubeXDouyinRuleSetURL}
)

// CanonicalizeRuleSetURL 将历史自定义规则集链接规范化为权威下载地址。
func CanonicalizeRuleSetURL(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return rawURL, false
	}
	prefix, inner := "", trimmed
	if idx := strings.LastIndex(trimmed, "https://"); idx > 0 {
		prefix, inner = trimmed[:idx], trimmed[idx:]
	}
	for _, legacyPrefix := range legacyRuleSetPrefixes {
		if rest, ok := strings.CutPrefix(inner, legacyPrefix); ok {
			if target, exists := legacyRuleSetFileTargets[rest]; exists {
				return prefix + target, true
			}
			return rawURL, false
		}
	}
	return rawURL, false
}

// RewriteLegacyRuleSetURLsInDoc 将强类型配置树中所有旧版自定义规则集链接原地规范化为权威地址。
func RewriteLegacyRuleSetURLsInDoc(doc *sboption.Document) bool {
	if doc == nil || doc.Route == nil || len(doc.Route.RuleSet) == 0 {
		return false
	}
	changed := false
	for i := range doc.Route.RuleSet {
		if rawURL := strings.TrimSpace(doc.Route.RuleSet[i].URL); rawURL != "" {
			if rewritten, ok := CanonicalizeRuleSetURL(rawURL); ok {
				doc.Route.RuleSet[i].URL = rewritten
				changed = true
			}
		}
	}
	return changed
}

type fetchOutcome struct {
	ok, cached, aborted bool
	err                 error
}
type ruleSetTask struct {
	idx              int
	tag, url, format string
	entry            map[string]any
	wasMissingLocal  bool
}

func isCacheFresh(path, format string, manifest ruleSetManifest, tag string, ttl time.Duration) bool {
	if ttl <= 0 || !cachedFileValid(path, format) {
		return false
	}
	meta, ok := manifest[tag]
	if !ok || meta.UpdatedAt == "" {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339, meta.UpdatedAt)
	if err != nil {
		return false
	}
	if time.Since(updatedAt) < ttl {
		return true
	}
	if fi, err := os.Stat(path); err == nil && fi.ModTime().After(updatedAt.Add(time.Minute)) && time.Since(fi.ModTime()) < ttl {
		meta.UpdatedAt = fi.ModTime().UTC().Format(time.RFC3339)
		manifest[tag] = meta
		return true
	}
	return false
}

type fetchBreaker struct {
	mu                                sync.Mutex
	abortCtx                          context.Context
	cancelAbort                       context.CancelFunc
	primaryCtx                        context.Context
	cancelPrimary                     context.CancelFunc
	silent                            bool
	failStreak, primaryFailStreak     int
	aborted, primaryBroken, fbWorking bool
}

func newFetchBreaker(silent bool) *fetchBreaker {
	abortCtx, cancelAbort := context.WithCancel(context.Background())
	primaryCtx, cancelPrimary := context.WithCancel(abortCtx)
	return &fetchBreaker{abortCtx: abortCtx, cancelAbort: cancelAbort, primaryCtx: primaryCtx, cancelPrimary: cancelPrimary, silent: silent}
}
func (b *fetchBreaker) close()          { b.cancelPrimary(); b.cancelAbort() }
func (b *fetchBreaker) isAborted() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.aborted }
func (b *fetchBreaker) candidateState() (bool, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.primaryBroken, b.fbWorking
}
func (b *fetchBreaker) markFallbackWorking() { b.mu.Lock(); b.fbWorking = true; b.mu.Unlock() }
func (b *fetchBreaker) noteResult(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok {
		b.failStreak = 0
		return
	}
	if b.failStreak++; b.failStreak >= breakerThreshold && !b.aborted {
		b.aborted = true
		b.cancelAbort()
		if !b.silent {
			log.Warn("⚠️ 网络不可用（GitHub/镜像均无法访问），跳过剩余规则集下载，将回退本地缓存")
		}
	}
}
func (b *fetchBreaker) notePrimary(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok {
		b.primaryFailStreak = 0
		return
	}
	if !b.aborted {
		if b.primaryFailStreak++; !b.primaryBroken && b.primaryFailStreak >= primaryFailThreshold {
			b.primaryBroken = true
			b.cancelPrimary()
			if !b.silent {
				log.Warn("⚠️ 镜像源响应异常，已自动切换为直连优先下载")
			}
		}
	}
}
func fetchRuleSets(tasks []ruleSetTask, opts LocalizeOptions, manifest ruleSetManifest) (map[int]fetchOutcome, bool) {
	results := make(map[int]fetchOutcome, len(tasks))
	var pending []ruleSetTask
	for _, t := range tasks {
		if isCacheFresh(cacheFilePath(opts.CacheDir, t.tag, t.format), t.format, manifest, t.tag, opts.CacheTTL) {
			results[t.idx] = fetchOutcome{ok: true, cached: true}
			continue
		}
		pending = append(pending, t)
	}
	if len(pending) == 0 {
		return results, false
	}
	if !opts.Silent {
		log.Info("正在同步规则集缓存 (需更新 %d/%d 个)...", len(pending), len(tasks))
	}
	br := newFetchBreaker(opts.Silent)
	defer br.close()
	var mu, manMu sync.Mutex
	setOutcome := func(idx int, res fetchOutcome) { mu.Lock(); results[idx] = res; mu.Unlock() }
	sem := make(chan struct{}, opts.Workers)
	var wg sync.WaitGroup
	for _, t := range pending {
		wg.Go(func() {
			fail := func(err error) { setOutcome(t.idx, fetchOutcome{aborted: br.isAborted(), err: err}) }
			if br.isAborted() {
				fail(fmt.Errorf("network aborted"))
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			if br.isAborted() {
				fail(fmt.Errorf("network aborted"))
				return
			}
			data, err := downloadRuleSet(br, t.url, t.format, opts)
			if br.isAborted() && err != nil {
				fail(err)
				return
			}
			br.noteResult(err == nil)
			if err != nil {
				setOutcome(t.idx, fetchOutcome{err: err})
				return
			}
			if err := atomicWriteFile(cacheFilePath(opts.CacheDir, t.tag, t.format), data, 0644); err != nil {
				setOutcome(t.idx, fetchOutcome{err: err})
				return
			}
			manMu.Lock()
			meta := manifest[t.tag]
			meta.UpdatedAt = time.Now().Format(time.RFC3339)
			manifest[t.tag] = meta
			_ = saveManifest(opts.CacheDir, manifest)
			manMu.Unlock()
			setOutcome(t.idx, fetchOutcome{ok: true})
		})
	}
	wg.Wait()
	wasAborted := br.isAborted()
	if wasAborted && !opts.Silent {
		log.Warn("⚠️ 规则集下载被熔断跳过，重启将继续使用本地缓存（如存在）")
	}
	return results, wasAborted
}
func downloadRuleSet(br *fetchBreaker, rawURL, format string, opts LocalizeOptions) ([]byte, error) {
	cands := fetchCandidates(rawURL, opts.MirrorURL)
	hasFallback := len(cands) > 1
	type candItem struct {
		url       string
		isPrimary bool
	}
	var items []candItem
	if hasFallback {
		if broken, fbWorking := br.candidateState(); broken {
			for _, u := range cands[1:] {
				items = append(items, candItem{url: u})
			}
			if !fbWorking {
				items = append(items, candItem{url: cands[0], isPrimary: true})
			}
		}
	}
	if len(items) == 0 {
		for i, u := range cands {
			items = append(items, candItem{url: u, isPrimary: hasFallback && i == 0})
		}
	}
	var lastErr error
	for _, item := range items {
		if br.isAborted() {
			return nil, fmt.Errorf("network aborted")
		}
		reqCtx := br.abortCtx
		if item.isPrimary {
			reqCtx = br.primaryCtx
		}
		req, err := http.NewRequestWithContext(cmp.Or(reqCtx, context.Background()), http.MethodGet, item.url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "singctl-rule-set-cache")
		resp, err := opts.Client.Do(req)
		if err == nil {
			body, rErr := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetSize+1))
			resp.Body.Close()
			switch {
			case rErr != nil:
				err = fmt.Errorf("read body: %w", rErr)
			case resp.StatusCode != http.StatusOK:
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			default:
				err = validateRuleSet(body, format)
			}
			if err == nil {
				if item.isPrimary {
					br.notePrimary(true)
				} else if hasFallback {
					br.markFallbackWorking()
				}
				return body, nil
			}
		}
		if br.isAborted() {
			return nil, fmt.Errorf("network aborted")
		}
		if item.isPrimary {
			br.notePrimary(false)
		}
		lastErr = fmt.Errorf("%s: %w", redactURL(item.url), err)
	}
	return nil, lastErr
}
func fetchCandidates(rawURL, mirror string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	add(rawURL)
	trimmed := strings.TrimSuffix(mirror, "/")
	if trimmed != "" && strings.HasPrefix(rawURL, trimmed+"/") {
		add(strings.TrimPrefix(rawURL, trimmed+"/"))
	} else if trimmed != "" && isGitHubURL(rawURL) {
		add(trimmed + "/" + rawURL)
	}
	return out
}
func isGitHubURL(u string) bool {
	return strings.Contains(u, "github.com") || strings.Contains(u, "githubusercontent.com") ||
		strings.Contains(u, "github.io") || strings.Contains(u, "githubassets.com")
}
func isSRSMagic(b []byte) bool {
	return bytes.HasPrefix(b, []byte(srsMagic)) || bytes.HasPrefix(b, []byte(legacySRSMagic))
}
func validateRuleSet(data []byte, format string) error {
	if len(data) == 0 {
		return fmt.Errorf("empty content")
	}
	if format == "source" {
		if !json.Valid(data) {
			return fmt.Errorf("invalid source-format rule set (not JSON)")
		}
		return nil
	}
	if !isSRSMagic(data) {
		return fmt.Errorf("invalid binary rule set (missing %q/%q magic)", srsMagic, legacySRSMagic)
	}
	return nil
}
func copyRuleSetEntry(src map[string]any) map[string]any { return maps.Clone(src) }
func localizeEntry(entry map[string]any, path string) {
	for k := range entry {
		if k != "tag" && k != "format" {
			delete(entry, k)
		}
	}
	entry["type"], entry["path"] = "local", path
}
func sanitizeKeptRemoteEntry(entry map[string]any, hasDefaultHTTPClient bool) {
	if hasDefaultHTTPClient {
		delete(entry, "download_detour")
		return
	}
	if detour, _ := entry["download_detour"].(string); strings.EqualFold(detour, "direct") || strings.EqualFold(detour, "DirectConn") || strings.EqualFold(detour, "#DC") {
		delete(entry, "download_detour")
	}
}
func sanitizeRootHTTPClients(cfg map[string]any) bool {
	rawHC, ok := cfg["http_clients"].([]any)
	if !ok || len(rawHC) == 0 {
		return false
	}
	changed := false
	for _, item := range rawHC {
		if hc, ok := item.(map[string]any); ok && hc != nil {
			if detour, _ := hc["detour"].(string); isEmptyDirectRawOutboundTag(cfg["outbounds"], strings.TrimSpace(detour)) {
				delete(hc, "detour")
				changed = true
			}
		}
	}
	return changed
}
func isEmptyDirectRawOutboundTag(rawOutbounds any, targetTag string) bool {
	if targetTag == "" {
		return true
	}
	arr, ok := rawOutbounds.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := ob["tag"].(string)
		typ, _ := ob["type"].(string)
		if strings.TrimSpace(tag) != targetTag || !strings.EqualFold(strings.TrimSpace(typ), "direct") {
			continue
		}
		for k := range ob {
			if k != "type" && k != "tag" {
				return false
			}
		}
		return true
	}
	return false
}
func revertMissingLocalToRemote(entry map[string]any, url, format string) {
	delete(entry, "path")
	delete(entry, "download_detour")
	entry["type"], entry["url"] = "remote", url
	if format != "" {
		entry["format"] = format
	}
}
func RecordRuleSetManifest(cacheDir, tag, url, format string) {
	if tag == "" || url == "" {
		return
	}
	cacheDir, format = cmp.Or(cacheDir, RuleSetCacheDir()), cmp.Or(format, "binary")
	_ = os.MkdirAll(cacheDir, 0755)
	manifest := loadManifest(cacheDir)
	meta := manifest[tag]
	meta.URL, meta.Format, meta.UpdatedAt = url, format, time.Now().Format(time.RFC3339)
	if meta.Original == nil {
		meta.Original = map[string]any{"tag": tag, "type": "remote", "format": format, "url": url}
	}
	manifest[tag] = meta
	_ = saveManifest(cacheDir, manifest)
}
func replaceMapEntry(dst, src map[string]any) { clear(dst); maps.Copy(dst, src) }
func cacheFilePath(cacheDir, tag, format string) string {
	ext := ".srs"
	if format == "source" {
		ext = ".json"
	}
	return filepath.Join(cacheDir, sanitizeTag(tag)+ext)
}
func sanitizeTag(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return cmp.Or(b.String(), "ruleset")
}
func tryRestoreRuleSetFromSnapshot(snap *rssnapshot.Snapshot, tag, url, format, destPath string) bool {
	if snap == nil {
		return false
	}
	snapTag, _, snapFormat, ok := snap.Lookup(tag, url)
	if !ok || snapFormat != format || snap.ExtractToFile(snapTag, destPath, 0644) != nil {
		return false
	}
	if !cachedFileValid(destPath, snapFormat) {
		_ = os.Remove(destPath)
		return false
	}
	return true
}
func cachedFileValid(path, format string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 {
		return false
	}
	if format == "source" {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	magic := make([]byte, len(legacySRSMagic))
	if _, err := io.ReadFull(f, magic); err != nil {
		return false
	}
	return isSRSMagic(magic)
}
func manifestPath(cacheDir string) string { return filepath.Join(cacheDir, manifestFileName) }
func loadManifest(cacheDir string) ruleSetManifest {
	m := ruleSetManifest{}
	if data, err := os.ReadFile(manifestPath(cacheDir)); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	return m
}
func saveManifest(cacheDir string, m ruleSetManifest) error {
	if len(m) == 0 {
		return nil
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(manifestPath(cacheDir), data, 0644)
}
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return fsx.WriteAtomic(path, data, mode)
}
func configFileMode(path string) os.FileMode {
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		return fi.Mode().Perm()
	}
	return 0600
}
func mutateConfigFile(configPath string, opts LocalizeOptions, transform func(string, LocalizeOptions) (string, RuleSetStats, error)) (bool, RuleSetStats, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return false, RuleSetStats{}, fmt.Errorf("read config file: %w", err)
	}
	out, stats, err := transform(string(data), opts)
	if err != nil {
		return false, stats, err
	}
	if out == string(data) || !stats.HasLocalChange() {
		return false, stats, nil
	}
	if err := atomicWriteFile(configPath, []byte(out), configFileMode(configPath)); err != nil {
		return false, stats, fmt.Errorf("write config file: %w", err)
	}
	return true, stats, nil
}
func redactURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		if j := strings.Index(u[i+3:], "/"); j >= 0 {
			return u[:i+3+j] + "/…"
		}
	}
	return u
}
