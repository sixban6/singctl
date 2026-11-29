// 文件职责：负责 SubHub 本地/远程订阅源目录（sub-store.json）的 mtime 内存缓存读取、CRUD 变更、集合聚合解析与订阅路径密钥管理。
package subhub

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sixban6/singgen/pkg/model"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"singctl/internal/common/fsx"
	"singctl/internal/constant"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	DefaultCollectionName = "all"
	MaxRemoteSubBytes     = 8 * 1024 * 1024 // 8 MiB
	maxRemoteSubBytes     = MaxRemoteSubBytes
	UAV2rayNG             = "v2rayNG/1.8.19"
	UAShadowrocket        = "Shadowrocket/2078 CFNetwork/1496.0.7 Darwin/23.5.0"
	UAClashMeta           = "clash.meta/v1.18.0"
	UASingBox             = "SFA/1.11.0 (sing-box 1.11.0)"
)

var slugSanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

type SourceItem struct {
	Name          string `json:"name"`
	DisplayName   string `json:"displayName"`
	Source        string `json:"source"`
	URL           string `json:"url"`
	Content       string `json:"content"`
	Remark        string `json:"remark"`
	Enabled       bool   `json:"enabled"`
	AutoManaged   bool   `json:"autoManaged"`
	NodeCount     int    `json:"nodeCount"`
	UserAgent     string `json:"userAgent,omitzero"`
	ProxyMode     string `json:"proxyMode,omitzero"`
	EffectiveUA   string `json:"effectiveUa,omitzero"`
	UsedProxy     string `json:"usedProxy,omitzero"`
	LastFetchedAt string `json:"lastFetchedAt,omitzero"`
	LastError     string `json:"lastError,omitzero"`
}
type SourceUpsertInput struct {
	Name             string `json:"name"`
	DisplayName      string `json:"displayName"`
	Source           string `json:"source"`
	URL              string `json:"url"`
	Content          string `json:"content"`
	Remark           string `json:"remark"`
	UserAgent        string `json:"userAgent,omitzero"`
	ProxyMode        string `json:"proxyMode,omitzero"`
	Enabled          *bool  `json:"enabled,omitzero"`
	AllowAutoManaged bool   `json:"-"`
}
type SyncServerNodesInput struct{ NodeDomain, Hy2URI, Hy2Tag, VlessURI, VrTag string }
type ResolvedBundle struct {
	Name  string
	URIs  []string
	Nodes []model.Node
}
type remoteCacheEntry struct {
	URL         string    `json:"url"`
	Body        string    `json:"body"`
	FetchedAt   time.Time `json:"fetchedAt"`
	EffectiveUA string    `json:"effectiveUa,omitzero"`
	UsedProxy   string    `json:"usedProxy,omitzero"`
	LastError   string    `json:"lastError,omitzero"`
}
type Store struct {
	DataDir, FilePath     string
	AllowLoopbackRemote   bool
	WarpProxyAddr         string
	HTTPTimeout, CacheTTL time.Duration
	mu                    sync.RWMutex
	cachedMtime           time.Time
	cachedSize            int64
	cachedDoc             *subStoreDoc
	remoteCacheMtime      time.Time
	remoteCache           map[string]remoteCacheEntry
	lastAttempt           map[string]time.Time
}

func NewStore(dir, filePath string) *Store {
	d, f := cmp.Or(strings.TrimSpace(dir), constant.SubStoreDir), cmp.Or(strings.TrimSpace(filePath), constant.SubStoreFile)
	if dir != "" && filePath == "" {
		f = filepath.Join(d, "sub-store.json")
	}
	s := &Store{DataDir: d, FilePath: f, WarpProxyAddr: DefaultWarpProxyAddr, HTTPTimeout: 12 * time.Second, CacheTTL: 10 * time.Minute, remoteCache: make(map[string]remoteCacheEntry), lastAttempt: make(map[string]time.Time)}
	s.loadRemoteCacheFromDisk()
	return s
}
func (s *Store) keyFilePath() string     { return filepath.Join(s.DataDir, "key") }
func (s *Store) remoteCachePath() string { return filepath.Join(s.DataDir, ".remote_cache.json") }
func (s *Store) GetKey() (string, error) {
	data, err := os.ReadFile(s.keyFilePath())
	if err != nil {
		return "", err
	}
	if key := strings.TrimSpace(string(data)); key != "" {
		return key, nil
	}
	return "", errors.New("subscription key file is empty")
}
func (s *Store) EnsureKey() (string, error) {
	if key, err := s.GetKey(); err == nil && key != "" {
		return key, nil
	}
	return s.RotateKey()
}
func (s *Store) RotateKey() (string, error) {
	if err := os.MkdirAll(s.DataDir, 0700); err != nil {
		return "", fmt.Errorf("create subhub data dir: %w", err)
	}
	buf := make([]byte, 13)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random key: %w", err)
	}
	key := hex.EncodeToString(buf)
	if err := fsx.WriteAtomic0600(s.keyFilePath(), []byte(key)); err != nil {
		return "", fmt.Errorf("write key file: %w", err)
	}
	return key, nil
}
func isAutoManagedName(name string) bool {
	return name == "auto_generated_hy2" || name == "auto_generated_vless"
}
func (s *Store) readDocLocked() (*subStoreDoc, error) {
	st, err := os.Stat(s.FilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newEmptySubStoreDoc(), nil
		}
		return nil, err
	}
	if s.cachedDoc != nil && st.ModTime().Equal(s.cachedMtime) && st.Size() == s.cachedSize {
		return s.cachedDoc.Clone(), nil
	}
	raw, err := os.ReadFile(s.FilePath)
	if err != nil {
		return nil, err
	}
	doc := newEmptySubStoreDoc()
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.FilePath, err)
		}
	}
	s.cachedDoc, s.cachedMtime, s.cachedSize = doc, st.ModTime(), st.Size()
	return doc.Clone(), nil
}
func (s *Store) writeDocLocked(doc *subStoreDoc) error {
	mode := os.FileMode(0600)
	if st, err := os.Stat(s.FilePath); err == nil {
		mode = st.Mode().Perm()
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", s.FilePath, err)
	}
	if err := fsx.WriteAtomic(s.FilePath, out, mode); err != nil {
		return fmt.Errorf("write %s: %w", s.FilePath, err)
	}
	if st, err := os.Stat(s.FilePath); err == nil {
		s.cachedDoc, s.cachedMtime, s.cachedSize = doc.Clone(), st.ModTime(), st.Size()
	}
	return nil
}
func (s *Store) SyncAutoServerNodes(in SyncServerNodesInput) error {
	if strings.TrimSpace(s.FilePath) == "" {
		return errors.New("sub-store file path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(s.FilePath), 0700); err != nil {
		return fmt.Errorf("create sub-store directory: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existingBytes, err := os.ReadFile(s.FilePath); err == nil && len(existingBytes) > 0 {
		_ = fsx.WriteAtomic0600(s.FilePath+".bak", existingBytes)
	}
	doc, err := s.readDocLocked()
	if err != nil {
		doc = newEmptySubStoreDoc()
	}
	upsertAutoSub := func(targetName, displayName, uri, remark, tag, scheme string) {
		if idx := slices.IndexFunc(doc.Subs, func(r subRecord) bool { return r.Name == targetName }); idx >= 0 {
			doc.Subs[idx].Content = MergeServerNodeContent(doc.Subs[idx].Content, uri, in.NodeDomain, tag, scheme)
			doc.Subs[idx].DisplayName, doc.Subs[idx].Source = displayName, cmp.Or(doc.Subs[idx].Source, "local")
			return
		}
		doc.Subs = append(doc.Subs, subRecord{Name: targetName, DisplayName: displayName, Source: "local", Content: strings.TrimSpace(uri), Remark: remark})
	}
	upsertAutoSub("auto_generated_hy2", "Hysteria2 Auto", in.Hy2URI, "Auto-generated Hysteria 2 Subscription", in.Hy2Tag, "hysteria2")
	upsertAutoSub("auto_generated_vless", "VLESS Reality Auto", in.VlessURI, "Auto-generated VLESS+Reality Subscription", in.VrTag, "vless")
	cleanedSubs, seenSubNames := make([]subRecord, 0, len(doc.Subs)), make(map[string]bool, len(doc.Subs))
	for _, sub := range doc.Subs {
		if sub.Name == "auto_generated_tuic" || sub.Name == "auto_generated_anytls" || (sub.Name != "" && seenSubNames[sub.Name]) {
			continue
		}
		if sub.Name != "" {
			seenSubNames[sub.Name] = true
		}
		cleanedSubs = append(cleanedSubs, sub)
	}
	doc.Subs = cleanedSubs
	doc.Collections = ReconcileAllCollection(doc.Collections, []string{"auto_generated_hy2", "auto_generated_vless"})
	for i := range doc.Collections {
		kept := make([]string, 0, len(doc.Collections[i].Subscriptions))
		for _, sn := range doc.Collections[i].Subscriptions {
			if seenSubNames[sn] && !slices.Contains(kept, sn) {
				kept = append(kept, sn)
			}
		}
		doc.Collections[i].Subscriptions = kept
	}
	return s.writeDocLocked(doc)
}
func countParsedNodes(ctx context.Context, payload string) int {
	if strings.TrimSpace(payload) == "" {
		return 0
	}
	nodes, uris := ParseRawSubscriptionPayload(ctx, []byte(payload))
	return max(len(nodes), len(uris))
}
func recordToSourceItem(sub subRecord, cache remoteCacheEntry) SourceItem {
	srcType := sub.effectiveSourceType()
	item := SourceItem{Name: sub.Name, DisplayName: cmp.Or(sub.DisplayName, sub.Name), Source: srcType, URL: sub.URL, Content: sub.Content, Remark: sub.Remark, Enabled: sub.isEnabled(), AutoManaged: isAutoManagedName(sub.Name)}
	if srcType == "remote" {
		item.UserAgent, item.ProxyMode = sub.fetchOptions()
		item.EffectiveUA, item.UsedProxy, item.LastError = cache.EffectiveUA, cache.UsedProxy, cache.LastError
		if !cache.FetchedAt.IsZero() {
			item.LastFetchedAt = cache.FetchedAt.UTC().Format(time.RFC3339)
		}
		item.NodeCount = countParsedNodes(context.Background(), cache.Body)
	} else {
		item.NodeCount = countParsedNodes(context.Background(), sub.Content)
	}
	return item
}
func (s *Store) ListSources() ([]SourceItem, error) {
	s.mu.Lock()
	doc, err := s.readDocLocked()
	var cacheSnapshot map[string]remoteCacheEntry
	if err == nil {
		s.reloadRemoteCacheLocked()
		cacheSnapshot = maps.Clone(s.remoteCache)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	items := make([]SourceItem, 0, len(doc.Subs))
	for _, sub := range doc.Subs {
		items = append(items, recordToSourceItem(sub, cacheSnapshot[strings.TrimSpace(sub.URL)]))
	}
	return items, nil
}
func (s *Store) UpsertSource(ctx context.Context, in SourceUpsertInput) (*SourceItem, error) {
	displayName, name := strings.TrimSpace(in.DisplayName), strings.TrimSpace(in.Name)
	if name == "" && displayName != "" {
		name = cmp.Or(strings.Trim(slugSanitizeRe.ReplaceAllString(strings.ToLower(displayName), "-"), "-"), fmt.Sprintf("sub-%d", time.Now().Unix()))
	}
	if name == "" {
		return nil, errors.New("订阅名称不能为空")
	}
	if isAutoManagedName(name) && !in.AllowAutoManaged && strings.TrimSpace(in.Source) == "remote" {
		return nil, errors.New("系统自动同步节点源不支持改为远程 URL 类型")
	}
	srcType := strings.ToLower(strings.TrimSpace(in.Source))
	if srcType == "" {
		srcType = "local"
		if strings.TrimSpace(in.URL) != "" {
			srcType = "remote"
		}
	}
	if srcType != "local" && srcType != "remote" {
		return nil, fmt.Errorf("不支持的订阅源类型: %s (仅支持 local 或 remote)", srcType)
	}
	rawURL, content, enabled := strings.TrimSpace(in.URL), strings.TrimSpace(in.Content), in.Enabled == nil || *in.Enabled
	prevUA, prevPM := s.existingSubFetchOptions(name)
	uaStrategy, proxyMode := cmp.Or(strings.TrimSpace(in.UserAgent), prevUA, "auto"), normalizeProxyMode(cmp.Or(strings.TrimSpace(in.ProxyMode), prevPM, "auto"))
	if srcType == "remote" {
		if err := s.validateRemoteURL(rawURL); err != nil {
			return nil, err
		}
		if enabled {
			body, err := s.fetchRemoteAdaptive(ctx, rawURL, uaStrategy, proxyMode, true)
			if err != nil {
				return nil, fmt.Errorf("拉取远程订阅验证失败: %w", err)
			}
			if countParsedNodes(ctx, body) == 0 {
				return nil, errors.New("远程订阅内容未解析出任何有效代理节点")
			}
		}
	} else if content == "" && (!isAutoManagedName(name) || in.Enabled == nil) {
		return nil, errors.New("本地节点内容不能为空（请输入 vless://、hysteria2:// 等节点链接）")
	} else if content != "" && countParsedNodes(ctx, content) == 0 {
		return nil, errors.New("未识别到有效的代理节点链接（支持 vless/hysteria2/trojan/vmess/ss/tuic/anytls、Base64、Clash YAML 或 Sing-box JSON）")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.readDocLocked()
	if err != nil {
		return nil, err
	}
	var updatedSub subRecord
	if idx := slices.IndexFunc(doc.Subs, func(r subRecord) bool { return r.Name == name }); idx >= 0 {
		existing := doc.Subs[idx]
		existing.DisplayName, existing.Source = cmp.Or(displayName, existing.DisplayName), srcType
		if srcType == "remote" {
			existing.URL, existing.Content, existing.UserAgent, existing.ProxyMode = rawURL, "", uaStrategy, proxyMode
			if strings.EqualFold(uaStrategy, "auto") {
				existing.LegacyUA = ""
			}
		} else {
			existing.URL = ""
			if content != "" || !isAutoManagedName(name) {
				existing.Content = content
			}
		}
		if in.Remark != "" || !isAutoManagedName(name) {
			existing.Remark = strings.TrimSpace(in.Remark)
		}
		existing.Enabled = new(enabled)
		doc.Subs[idx], updatedSub = existing, existing
	} else {
		updatedSub = subRecord{Name: name, DisplayName: cmp.Or(displayName, name), Source: srcType, URL: rawURL, Content: content, Remark: strings.TrimSpace(in.Remark), Enabled: new(enabled)}
		if srcType == "remote" {
			updatedSub.UserAgent, updatedSub.ProxyMode = uaStrategy, proxyMode
		}
		doc.Subs = append(doc.Subs, updatedSub)
	}
	ensureInAllCollection(doc, name)
	if err := s.writeDocLocked(doc); err != nil {
		return nil, err
	}
	item := recordToSourceItem(updatedSub, s.remoteCache[rawURL])
	return &item, nil
}
func (s *Store) DeleteSource(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("订阅名称不能为空")
	}
	if isAutoManagedName(name) {
		return errors.New("本机自动同步源不可直接删除，如需停用可将其设为禁用")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.readDocLocked()
	if err != nil {
		return err
	}
	beforeLen := len(doc.Subs)
	doc.Subs = slices.DeleteFunc(doc.Subs, func(r subRecord) bool { return r.Name == name })
	if len(doc.Subs) == beforeLen {
		return fmt.Errorf("未找到名为 %q 的订阅源", name)
	}
	for i := range doc.Collections {
		doc.Collections[i].Subscriptions = slices.DeleteFunc(doc.Collections[i].Subscriptions, func(sn string) bool { return sn == name })
	}
	return s.writeDocLocked(doc)
}
func ensureInAllCollection(doc *subStoreDoc, subName string) {
	for i := range doc.Collections {
		if doc.Collections[i].Name == DefaultCollectionName {
			if !slices.Contains(doc.Collections[i].Subscriptions, subName) {
				doc.Collections[i].Subscriptions = append(doc.Collections[i].Subscriptions, subName)
			}
			return
		}
	}
	doc.Collections = append(doc.Collections, collectionRecord{Name: DefaultCollectionName, DisplayName: DefaultCollectionName, Subscriptions: []string{subName}})
}
func (s *Store) loadSubIndex() (map[string]subRecord, []string, []collectionRecord, error) {
	s.mu.Lock()
	doc, err := s.readDocLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, nil, nil, err
	}
	subByName, orderedNames := make(map[string]subRecord, len(doc.Subs)), make([]string, 0, len(doc.Subs))
	for _, sub := range doc.Subs {
		if sub.Name != "" {
			subByName[sub.Name] = sub
			orderedNames = append(orderedNames, sub.Name)
		}
	}
	return subByName, orderedNames, doc.Collections, nil
}
func (s *Store) ResolveCollection(ctx context.Context, collectionName string) (*ResolvedBundle, error) {
	collectionName = cmp.Or(strings.TrimSpace(collectionName), DefaultCollectionName)
	subByName, orderedNames, cols, err := s.loadSubIndex()
	if err != nil {
		return nil, err
	}
	var targetSubNames []string
	foundCol := false
	for _, col := range cols {
		if strings.EqualFold(col.Name, collectionName) {
			foundCol = true
			for _, sn := range col.Subscriptions {
				if sn != "" {
					targetSubNames = append(targetSubNames, sn)
				}
			}
			break
		}
	}
	if !foundCol {
		if !strings.EqualFold(collectionName, DefaultCollectionName) {
			return nil, fmt.Errorf("collection %q not found", collectionName)
		}
		targetSubNames = orderedNames
	}
	return s.resolveSubList(ctx, collectionName, targetSubNames, subByName)
}
func (s *Store) ResolveSubscription(ctx context.Context, subName string) (*ResolvedBundle, error) {
	subByName, _, _, err := s.loadSubIndex()
	if err != nil {
		return nil, err
	}
	if _, ok := subByName[subName]; !ok {
		return nil, fmt.Errorf("subscription %q not found", subName)
	}
	return s.resolveSubList(ctx, subName, []string{subName}, subByName)
}
func (s *Store) resolveSubList(ctx context.Context, bundleName string, names []string, subByName map[string]subRecord) (*ResolvedBundle, error) {
	var allURIs []string
	var allNodes []model.Node
	seenURIs, seenNodeFP, usedTags := make(map[string]bool), make(map[string]bool), make(map[string]int)
	for _, name := range names {
		sub, ok := subByName[name]
		if !ok || !sub.isEnabled() {
			continue
		}
		payload := sub.Content
		if sub.effectiveSourceType() == "remote" {
			uaStrategy, proxyMode := sub.fetchOptions()
			body, err := s.fetchRemoteAdaptive(ctx, strings.TrimSpace(sub.URL), uaStrategy, proxyMode, false)
			if err != nil {
				continue
			}
			payload = body
		}
		if strings.TrimSpace(payload) == "" {
			continue
		}
		nodes, uris := ParseRawSubscriptionPayload(ctx, []byte(payload))
		for _, u := range uris {
			if !seenURIs[u] {
				seenURIs[u] = true
				allURIs = append(allURIs, u)
			}
		}
		for _, node := range nodes {
			fp := nodeFingerprint(node)
			if seenNodeFP[fp] {
				continue
			}
			seenNodeFP[fp] = true
			baseTag := cmp.Or(strings.TrimSpace(node.Tag), fmt.Sprintf("%s-%s-%d", node.Type, node.Addr, node.Port))
			node.Tag = baseTag
			if count := usedTags[baseTag]; count > 0 {
				node.Tag = fmt.Sprintf("%s_%d", baseTag, count)
			}
			usedTags[baseTag]++
			allNodes = append(allNodes, node)
			if synth := NodeToURI(node); synth != "" && len(uris) == 0 && !seenURIs[synth] {
				seenURIs[synth] = true
				allURIs = append(allURIs, synth)
			}
		}
	}
	return &ResolvedBundle{Name: bundleName, URIs: allURIs, Nodes: allNodes}, nil
}
func nodeFingerprint(n model.Node) string {
	n.ID, n.Tag = "", ""
	b, _ := json.Marshal(n)
	return string(b)
}
