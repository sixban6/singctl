// 文件职责：提供 sing-box 规则集本地缓存目录管理、声明式离线本地化与缓存刷新/回退对外契约。
package singbox

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	log "singctl/internal/logger"
	rssnapshot "singctl/internal/singbox/ruleset_snapshot"
	"sort"
	"strings"
	"time"
)

const (
	defaultFetchTimeout    = 8 * time.Second
	defaultWorkers         = 6
	maxRuleSetSize         = 64 << 20
	DefaultRuleSetCacheTTL = 24 * time.Hour
	legacySRSMagic         = "RULE"
	srsMagic               = "SRS"
	manifestFileName       = "manifest.json"
	breakerThreshold       = 4
	primaryFailThreshold   = 2
)

type LocalizeOptions struct {
	MirrorURL, CacheDir  string
	Client               *http.Client
	Workers              int
	CacheTTL             time.Duration
	OfflineFirst, Silent bool
}

func (o LocalizeOptions) withDefaults() LocalizeOptions {
	o.CacheDir = cmp.Or(o.CacheDir, RuleSetCacheDir())
	if o.Client == nil {
		o.Client = &http.Client{Timeout: defaultFetchTimeout, Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 4 * time.Second}).DialContext, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second}}
	}
	if o.Workers <= 0 {
		o.Workers = defaultWorkers
	}
	return o
}

type RuleSetStats struct {
	Remote, Localized, Cached, Fallback, Snapshot, Kept, Refreshed int
	Aborted                                                        bool
}

func (s RuleSetStats) HasLocalChange() bool {
	return s.Localized > 0 || s.Fallback > 0 || s.Snapshot > 0 || s.Kept > 0
}

type ruleSetManifest map[string]ruleSetMeta
type ruleSetMeta struct {
	URL       string         `json:"url"`
	Format    string         `json:"format,omitempty"`
	UpdatedAt string         `json:"updated_at,omitempty"`
	Original  map[string]any `json:"original,omitempty"`
}

func RuleSetCacheDir() string { return filepath.Join(constant.SingBoxConfigDir, "rule_sets") }
func iterRuleSetEntries(arr []any, fn func(idx int, entry map[string]any, typ, tag, format, url string)) {
	for i, raw := range arr {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := entry["tag"].(string)
		if tag == "" {
			continue
		}
		typ, _ := entry["type"].(string)
		format, _ := entry["format"].(string)
		url, _ := entry["url"].(string)
		fn(i, entry, typ, tag, cmp.Or(format, "binary"), url)
	}
}
func canonicalizeMetaURL(meta *ruleSetMeta, url string) (string, bool) {
	rewritten, changed := CanonicalizeRuleSetURL(url)
	if !changed {
		return url, false
	}
	meta.URL = rewritten
	if meta.Original != nil {
		meta.Original["url"] = rewritten
	}
	return rewritten, true
}
func parseRouteRuleSetDoc(data []byte) (map[string]any, map[string]any, []any, error) {
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, nil, err
	}
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		return cfg, nil, nil, nil
	}
	arr, _ := route["rule_set"].([]any)
	return cfg, route, arr, nil
}
func LocalizeRuleSets(jsonStr string, opts LocalizeOptions) (string, RuleSetStats, error) {
	opts = opts.withDefaults()
	var stats RuleSetStats
	cfg, route, arr, err := parseRouteRuleSetDoc([]byte(jsonStr))
	if err != nil {
		return jsonStr, stats, fmt.Errorf("ruleset localize: invalid JSON: %w", err)
	}
	if route == nil {
		return jsonStr, stats, nil
	}
	sanitizedHC := sanitizeRootHTTPClients(cfg)
	dhc, _ := route["default_http_client"].(string)
	hasDefaultHC := strings.TrimSpace(dhc) != ""
	manifest, snap := loadManifest(opts.CacheDir), rssnapshot.Load()
	var tasks []ruleSetTask
	activeTags := make(map[string]struct{}, len(arr))
	cleanCacheDir := filepath.Clean(opts.CacheDir)
	repairedLocalOnDisk := false
	iterRuleSetEntries(arr, func(i int, entry map[string]any, typ, tag, format, url string) {
		activeTags[tag] = struct{}{}
		if typ == "local" {
			path, _ := entry["path"].(string)
			if path == "" {
				path = cacheFilePath(opts.CacheDir, tag, format)
			} else if filepath.Clean(filepath.Dir(path)) == cleanCacheDir {
				if base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)); base != "" {
					activeTags[base] = struct{}{}
				}
			}
			if cachedFileValid(path, format) {
				return
			}
			meta := manifest[tag]
			if tryRestoreRuleSetFromSnapshot(snap, tag, meta.URL, format, path) {
				stats.Snapshot++
				repairedLocalOnDisk = true
				entry["path"] = path
				if !opts.Silent {
					log.Info("📦 检测到本地规则集文件缺失 (%s)，已从内置离线快照自动恢复: %s", tag, path)
				}
				return
			}
			dlURL := meta.URL
			if dlURL == "" && meta.Original != nil {
				dlURL, _ = meta.Original["url"].(string)
			}
			if u, changed := canonicalizeMetaURL(&meta, dlURL); changed {
				dlURL, manifest[tag] = u, meta
			}
			if dlURL != "" {
				if !opts.Silent {
					log.Warn("⚠️ 检测到本地规则集文件缺失 (%s)，正在尝试从远程重新下载恢复...", tag)
				}
				tasks = append(tasks, ruleSetTask{idx: i, tag: tag, url: dlURL, format: format, entry: entry, wasMissingLocal: true})
			}
			return
		}
		if typ != "remote" || url == "" {
			return
		}
		if rewritten, changed := CanonicalizeRuleSetURL(url); changed {
			url, entry["url"] = rewritten, rewritten
		}
		stats.Remote++
		tasks = append(tasks, ruleSetTask{idx: i, tag: tag, url: url, format: format, entry: entry})
	})
	if len(tasks) == 0 {
		pruneOrphanRuleSetsLogged(opts, activeTags)
		if repairedLocalOnDisk || sanitizedHC {
			if out, err := json.Marshal(cfg); err == nil {
				return string(out), stats, nil
			}
		}
		return jsonStr, stats, nil
	}
	if err := os.MkdirAll(opts.CacheDir, 0755); err != nil {
		return jsonStr, stats, fmt.Errorf("ruleset localize: create cache dir failed: %w", err)
	}
	for _, t := range tasks {
		meta := manifest[t.tag]
		meta.URL, meta.Format = t.url, t.format
		if meta.Original == nil && !t.wasMissingLocal {
			meta.Original = copyRuleSetEntry(t.entry)
		}
		manifest[t.tag] = meta
	}
	netTasks := tasks
	if opts.OfflineFirst {
		netTasks = netTasks[:0]
		for _, t := range tasks {
			path := cacheFilePath(opts.CacheDir, t.tag, t.format)
			if cachedFileValid(path, t.format) {
				stats.Localized++
				stats.Cached++
				localizeEntry(t.entry, path)
			} else if tryRestoreRuleSetFromSnapshot(snap, t.tag, t.url, t.format, path) {
				stats.Snapshot++
				localizeEntry(t.entry, path)
			} else {
				netTasks = append(netTasks, t)
			}
		}
	}
	if len(netTasks) > 0 {
		results, aborted := fetchRuleSets(netTasks, opts, manifest)
		stats.Aborted = aborted
		for _, t := range netTasks {
			path, res := cacheFilePath(opts.CacheDir, t.tag, t.format), results[t.idx]
			switch {
			case res.ok:
				stats.Localized++
				if res.cached {
					stats.Cached++
				}
				localizeEntry(t.entry, path)
			case !opts.OfflineFirst && cachedFileValid(path, t.format):
				stats.Fallback++
				localizeEntry(t.entry, path)
				if !opts.Silent && !res.aborted {
					log.Warn("⚠️ 规则集 %q 下载失败(%v)，已回退本地缓存: %s", t.tag, res.err, path)
				}
			case !opts.OfflineFirst && tryRestoreRuleSetFromSnapshot(snap, t.tag, t.url, t.format, path):
				stats.Snapshot++
				localizeEntry(t.entry, path)
				if !opts.Silent && !res.aborted {
					log.Warn("📦 规则集 %q 下载失败且无缓存，已使用程序内置快照兑底: %s", t.tag, path)
				}
			default:
				stats.Kept++
				if t.wasMissingLocal {
					revertMissingLocalToRemote(t.entry, t.url, t.format)
				} else {
					sanitizeKeptRemoteEntry(t.entry, hasDefaultHC)
				}
				if !opts.Silent && !res.aborted {
					msg := "⚠️ 规则集 %q 下载失败且无任何兑底(%v)，保留远程引用"
					if opts.OfflineFirst {
						msg = "⚠️ 自定义规则集 %q 下载失败且无内置快照(%v)，保留远程引用"
					}
					log.Warn(msg, t.tag, res.err)
				}
			}
		}
	}
	if err := saveManifest(opts.CacheDir, manifest); err != nil && !opts.Silent {
		log.Warn("ruleset manifest save failed: %v", err)
	}
	pruneOrphanRuleSetsLogged(opts, activeTags)
	out, err := json.Marshal(cfg)
	if err != nil {
		return jsonStr, stats, fmt.Errorf("ruleset localize: re-marshal failed: %w", err)
	}
	return string(out), stats, nil
}
func pruneOrphanRuleSetsLogged(opts LocalizeOptions, activeTags map[string]struct{}) {
	if len(activeTags) == 0 {
		return
	}
	if removed, freed := PruneOrphanRuleSetFiles(opts.CacheDir, activeTags); removed > 0 && !opts.Silent {
		log.Info("🧹 已自动回收 %d 个孤立规则集缓存文件（释放 %s）", removed, sysinfo.FormatBytes(freed))
	}
}
func PruneOrphanRuleSetFiles(cacheDir string, activeTags map[string]struct{}) (removed int, freedBytes int64) {
	cleanDir := strings.TrimSpace(cacheDir)
	if cleanDir == "" || len(activeTags) == 0 {
		return 0, 0
	}
	activeBases := make(map[string]struct{}, len(activeTags)*2)
	for rawTag := range activeTags {
		if tag := strings.TrimSpace(rawTag); tag != "" {
			activeBases[tag], activeBases[sanitizeTag(tag)] = struct{}{}, struct{}{}
		}
	}
	if len(activeBases) == 0 {
		return 0, 0
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return 0, 0
	}
	for _, entry := range entries {
		if entry.IsDir() || !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		ext := filepath.Ext(name)
		if strings.EqualFold(name, manifestFileName) || (strings.ToLower(ext) != ".srs" && strings.ToLower(ext) != ".json") {
			continue
		}
		if _, keep := activeBases[strings.TrimSuffix(name, ext)]; keep {
			continue
		}
		info, _ := entry.Info()
		if os.Remove(filepath.Join(cleanDir, name)) == nil {
			removed++
			if info != nil {
				freedBytes += info.Size()
			}
		}
	}
	manifest := loadManifest(cleanDir)
	manifestChanged := false
	for tag := range manifest {
		_, keepRaw := activeBases[tag]
		_, keepSan := activeBases[sanitizeTag(tag)]
		if !keepRaw && !keepSan {
			delete(manifest, tag)
			manifestChanged = true
		}
	}
	if manifestChanged {
		if len(manifest) == 0 {
			_ = os.Remove(manifestPath(cleanDir))
		} else {
			_ = saveManifest(cleanDir, manifest)
		}
	}
	return removed, freedBytes
}
func LocalizeConfigFile(configPath string, opts LocalizeOptions) (bool, RuleSetStats, error) {
	return mutateConfigFile(configPath, opts, LocalizeRuleSets)
}
func RefreshConfigCache(configPath string, opts LocalizeOptions) (bool, RuleSetStats, error) {
	return mutateConfigFile(configPath, opts, func(data string, o LocalizeOptions) (string, RuleSetStats, error) {
		o = o.withDefaults()
		origTypes := ruleSetTypes(data)
		out, stats, err := LocalizeRuleSets(data, o)
		if err != nil {
			return data, stats, err
		}
		_, route, arr, err := parseRouteRuleSetDoc([]byte(out))
		if err != nil || route == nil {
			return out, stats, nil
		}
		manifest := loadManifest(o.CacheDir)
		var tasks []ruleSetTask
		iterRuleSetEntries(arr, func(_ int, _ map[string]any, typ, tag, format, _ string) {
			if typ != "local" || origTypes[tag] != "local" {
				return
			}
			meta, ok := manifest[tag]
			if !ok || meta.URL == "" {
				return
			}
			if _, changed := canonicalizeMetaURL(&meta, meta.URL); changed {
				meta.UpdatedAt = ""
				manifest[tag] = meta
			}
			tasks = append(tasks, ruleSetTask{idx: len(tasks), tag: tag, url: meta.URL, format: format})
		})
		if len(tasks) > 0 && os.MkdirAll(o.CacheDir, 0755) == nil {
			results, aborted := fetchRuleSets(tasks, o, manifest)
			stats.Aborted = stats.Aborted || aborted
			for _, t := range tasks {
				if res := results[t.idx]; res.ok {
					if res.cached {
						stats.Cached++
					} else {
						stats.Refreshed++
					}
				} else if !o.Silent && !res.aborted {
					log.Warn("⚠️ 规则集 %q 刷新失败(%v)，继续使用现有缓存", t.tag, res.err)
				}
			}
			_ = saveManifest(o.CacheDir, manifest)
		}
		return out, stats, nil
	})
}
func NeedsCacheRefresh(configPath string, opts LocalizeOptions) bool {
	opts = opts.withDefaults()
	ttl := cmp.Or(opts.CacheTTL, DefaultRuleSetCacheTTL)
	data, err := os.ReadFile(configPath)
	if err != nil {
		return false
	}
	_, _, arr, err := parseRouteRuleSetDoc(data)
	if err != nil || len(arr) == 0 {
		return false
	}
	manifest := loadManifest(opts.CacheDir)
	need := false
	iterRuleSetEntries(arr, func(_ int, _ map[string]any, typ, tag, format, _ string) {
		if need {
			return
		}
		if typ == "remote" {
			need = true
			return
		}
		if typ == "local" && manifest[tag].URL != "" && !isCacheFresh(cacheFilePath(opts.CacheDir, tag, format), format, manifest, tag, ttl) {
			need = true
		}
	})
	return need
}
func ruleSetTypes(jsonStr string) map[string]string {
	types := map[string]string{}
	_, _, arr, _ := parseRouteRuleSetDoc([]byte(jsonStr))
	iterRuleSetEntries(arr, func(_ int, _ map[string]any, typ, tag, _, _ string) { types[tag] = typ })
	return types
}

type RuleSetCacheEntry struct {
	Tag, URL, Format, UpdatedAt, File string
	FileOK, InSnapshot                bool
}

func CacheStatus(opts LocalizeOptions) []RuleSetCacheEntry {
	opts = opts.withDefaults()
	manifest, snap := loadManifest(opts.CacheDir), rssnapshot.Load()
	entries := make([]RuleSetCacheEntry, 0, len(manifest)+snap.Count())
	seen := map[string]bool{}
	for tag, meta := range manifest {
		format := cmp.Or(meta.Format, "binary")
		path := cacheFilePath(opts.CacheDir, tag, format)
		_, _, _, inSnap := snap.Lookup(tag, "")
		entries = append(entries, RuleSetCacheEntry{Tag: tag, URL: meta.URL, Format: format, UpdatedAt: meta.UpdatedAt, File: path, FileOK: cachedFileValid(path, format), InSnapshot: inSnap})
		seen[tag] = true
	}
	for _, tag := range snap.Tags() {
		if seen[tag] {
			continue
		}
		if mTag, mURL, mFormat, ok := snap.Lookup(tag, ""); ok {
			entries = append(entries, RuleSetCacheEntry{Tag: mTag, URL: mURL, Format: mFormat, File: "(仅内置快照)", InSnapshot: true})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Tag < entries[j].Tag })
	return entries
}
func RevertAndClearCache(configPath string, opts LocalizeOptions) (int, error) {
	opts = opts.withDefaults()
	data, err := os.ReadFile(configPath)
	if err != nil {
		return 0, fmt.Errorf("read config file: %w", err)
	}
	cfg, route, arr, err := parseRouteRuleSetDoc(data)
	if err != nil {
		return 0, fmt.Errorf("parse config file: %w", err)
	}
	if route == nil || len(arr) == 0 {
		return 0, nil
	}
	manifest, reverted := loadManifest(opts.CacheDir), 0
	iterRuleSetEntries(arr, func(_ int, entry map[string]any, typ, tag, _, _ string) {
		if typ == "local" {
			if meta, ok := manifest[tag]; ok && meta.Original != nil {
				replaceMapEntry(entry, meta.Original)
				reverted++
			}
		}
	})
	if reverted > 0 {
		out, err := json.Marshal(cfg)
		if err != nil {
			return reverted, fmt.Errorf("re-marshal config: %w", err)
		}
		if err := atomicWriteFile(configPath, out, configFileMode(configPath)); err != nil {
			return reverted, fmt.Errorf("write config file: %w", err)
		}
	}
	if err := os.RemoveAll(opts.CacheDir); err != nil {
		return reverted, fmt.Errorf("remove cache dir: %w", err)
	}
	return reverted, nil
}
