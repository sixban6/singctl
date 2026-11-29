// 文件职责：定义 SubHub 持久化文档（subStoreDoc / subRecord / collectionRecord）的强类型保真编解码、零序列化深拷贝与本机自动节点同步。
package subhub

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

type subStoreDoc struct {
	Subs        []subRecord                `json:"subs"`
	Collections []collectionRecord         `json:"collections"`
	Extra       map[string]json.RawMessage `json:"-"`
}

var (
	knownSubStoreDocKeys = map[string]bool{"subs": true, "collections": true}
	knownSubRecordKeys   = map[string]bool{"name": true, "displayName": true, "display-name": true, "source": true, "url": true, "content": true, "remark": true, "enabled": true, "userAgent": true, "ua": true, "proxyMode": true}
	knownCollectionKeys  = map[string]bool{"name": true, "displayName": true, "subscriptions": true, "subs": true}
)

func newEmptySubStoreDoc() *subStoreDoc {
	return &subStoreDoc{Subs: []subRecord{}, Collections: []collectionRecord{}}
}
func unmarshalWithExtra(data []byte, target any, known map[string]bool) (map[string]json.RawMessage, error) {
	if err := json.Unmarshal(data, target); err != nil {
		return nil, err
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, err
	}
	for k := range known {
		delete(rawMap, k)
	}
	if len(rawMap) == 0 {
		return nil, nil
	}
	return rawMap, nil
}
func marshalWithExtra(base any, extra map[string]json.RawMessage, known map[string]bool) ([]byte, error) {
	baseBytes, err := json.Marshal(base)
	if err != nil || len(extra) == 0 {
		return baseBytes, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &merged); err != nil {
		return nil, err
	}
	for k, v := range extra {
		if !known[k] && len(v) > 0 {
			merged[k] = v
		}
	}
	return json.Marshal(merged)
}
func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
func (d *subStoreDoc) UnmarshalJSON(data []byte) error {
	var typed struct {
		Subs        []subRecord        `json:"subs"`
		Collections []collectionRecord `json:"collections"`
	}
	extra, err := unmarshalWithExtra(data, &typed, knownSubStoreDocKeys)
	if err != nil {
		return err
	}
	d.Subs, d.Collections, d.Extra = nonNilSlice(typed.Subs), nonNilSlice(typed.Collections), extra
	return nil
}
func (d subStoreDoc) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(struct {
		Subs        []subRecord        `json:"subs"`
		Collections []collectionRecord `json:"collections"`
	}{nonNilSlice(d.Subs), nonNilSlice(d.Collections)}, d.Extra, knownSubStoreDocKeys)
}
func (d *subStoreDoc) Clone() *subStoreDoc {
	if d == nil {
		return newEmptySubStoreDoc()
	}
	out := &subStoreDoc{Subs: make([]subRecord, len(d.Subs)), Collections: make([]collectionRecord, len(d.Collections)), Extra: cloneRawMessages(d.Extra)}
	for i := range d.Subs {
		out.Subs[i] = d.Subs[i].Clone()
	}
	for i := range d.Collections {
		out.Collections[i] = d.Collections[i].Clone()
	}
	return out
}

type subRecord struct {
	Name        string                     `json:"name"`
	DisplayName string                     `json:"displayName,omitempty"`
	Source      string                     `json:"source,omitempty"`
	URL         string                     `json:"url"`
	Content     string                     `json:"content"`
	Remark      string                     `json:"remark,omitempty"`
	Enabled     *bool                      `json:"enabled,omitempty"`
	UserAgent   string                     `json:"userAgent,omitempty"`
	LegacyUA    string                     `json:"ua,omitempty"`
	ProxyMode   string                     `json:"proxyMode,omitempty"`
	Extra       map[string]json.RawMessage `json:"-"`
}

func (r *subRecord) UnmarshalJSON(data []byte) error {
	var aux struct {
		Name              string `json:"name"`
		DisplayName       string `json:"displayName"`
		LegacyDisplayName string `json:"display-name"`
		Source            string `json:"source"`
		URL               string `json:"url"`
		Content           string `json:"content"`
		Remark            string `json:"remark"`
		Enabled           *bool  `json:"enabled"`
		UserAgent         string `json:"userAgent"`
		LegacyUA          string `json:"ua"`
		ProxyMode         string `json:"proxyMode"`
	}
	extra, err := unmarshalWithExtra(data, &aux, knownSubRecordKeys)
	if err != nil {
		return err
	}
	*r = subRecord{Name: aux.Name, DisplayName: cmp.Or(aux.DisplayName, aux.LegacyDisplayName), Source: aux.Source, URL: aux.URL, Content: aux.Content, Remark: aux.Remark, Enabled: aux.Enabled, UserAgent: aux.UserAgent, LegacyUA: aux.LegacyUA, ProxyMode: aux.ProxyMode, Extra: extra}
	return nil
}
func (r subRecord) MarshalJSON() ([]byte, error) {
	type plain subRecord
	return marshalWithExtra(plain(r), r.Extra, knownSubRecordKeys)
}
func (r subRecord) Clone() subRecord {
	cp := r
	if r.Enabled != nil {
		cp.Enabled = new(*r.Enabled)
	}
	cp.Extra = cloneRawMessages(r.Extra)
	return cp
}
func (r subRecord) isEnabled() bool { return r.Enabled == nil || *r.Enabled }
func (r subRecord) effectiveSourceType() string {
	if r.Source != "" {
		return r.Source
	}
	if strings.TrimSpace(r.URL) != "" {
		return "remote"
	}
	return "local"
}
func (r subRecord) fetchOptions() (string, string) {
	ua := strings.TrimSpace(r.UserAgent)
	if ua == "" && strings.TrimSpace(r.LegacyUA) != "" && !strings.Contains(strings.ToLower(r.LegacyUA), "mozilla/") {
		ua = strings.TrimSpace(r.LegacyUA)
	}
	return cmp.Or(ua, "auto"), normalizeProxyMode(r.ProxyMode)
}

type collectionRecord struct {
	Name          string                     `json:"name"`
	DisplayName   string                     `json:"displayName,omitempty"`
	Subscriptions []string                   `json:"subscriptions"`
	Extra         map[string]json.RawMessage `json:"-"`
}

func (c *collectionRecord) UnmarshalJSON(data []byte) error {
	var aux struct {
		Name          string   `json:"name"`
		DisplayName   string   `json:"displayName"`
		Subscriptions []string `json:"subscriptions"`
		LegacySubs    []string `json:"subs"`
	}
	extra, err := unmarshalWithExtra(data, &aux, knownCollectionKeys)
	if err != nil {
		return err
	}
	subs := aux.Subscriptions
	if len(subs) == 0 && len(aux.LegacySubs) > 0 {
		subs = aux.LegacySubs
	}
	*c = collectionRecord{Name: aux.Name, DisplayName: aux.DisplayName, Subscriptions: nonNilSlice(subs), Extra: extra}
	return nil
}
func (c collectionRecord) MarshalJSON() ([]byte, error) {
	cp := c
	cp.Subscriptions = nonNilSlice(cp.Subscriptions)
	type plain collectionRecord
	return marshalWithExtra(plain(cp), c.Extra, knownCollectionKeys)
}
func (c collectionRecord) Clone() collectionRecord {
	cp := c
	cp.Subscriptions, cp.Extra = slices.Clone(c.Subscriptions), cloneRawMessages(c.Extra)
	return cp
}
func cloneRawMessages(src map[string]json.RawMessage) map[string]json.RawMessage {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]json.RawMessage, len(src))
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

// MergeServerNodeContent 将当前 VPS 的新节点链接幂等合并至多行本地订阅内容中。
func MergeServerNodeContent(existingContent, newURI, nodeDomain, targetTag, expectedScheme string) string {
	newURI = strings.TrimSpace(newURI)
	if newURI == "" {
		return existingContent
	}
	resultLines, seen, replaced := []string{}, make(map[string]bool), false
	addLine := func(l string) {
		if !seen[l] {
			seen[l], resultLines = true, append(resultLines, l)
		}
	}
	for rawLine := range strings.SplitSeq(strings.ReplaceAll(existingContent, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if line == newURI || isURIForServer(line, nodeDomain, targetTag, expectedScheme) {
			if !replaced {
				addLine(newURI)
				replaced = true
			}
		} else {
			addLine(line)
		}
	}
	if !replaced {
		addLine(newURI)
	}
	return strings.Join(resultLines, "\n")
}
func isURIForServer(nodeURI, rawDomain, targetTag, expectedScheme string) bool {
	nodeURI, currentDomain := strings.TrimSpace(nodeURI), strings.ToLower(strings.TrimSpace(rawDomain))
	if nodeURI == "" || currentDomain == "" {
		return false
	}
	if u, err := url.Parse(nodeURI); err == nil {
		if u.Scheme != "" && expectedScheme != "" && !strings.EqualFold(u.Scheme, expectedScheme) {
			return false
		}
		if uHost := strings.ToLower(u.Hostname()); uHost != "" && (uHost == currentDomain || (strings.ToLower(u.Query().Get("sni")) == currentDomain && targetTag != "" && u.Fragment == targetTag)) {
			return true
		}
		if targetTag != "" && u.Fragment == targetTag {
			return true
		}
	}
	lower := strings.ToLower(nodeURI)
	if expectedScheme != "" && !strings.HasPrefix(lower, strings.ToLower(expectedScheme)+"://") {
		return false
	}
	for _, marker := range []string{"@" + currentDomain + ":", "@" + currentDomain + "/", "@" + currentDomain + "?"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return targetTag != "" && (strings.HasSuffix(nodeURI, "#"+targetTag) || strings.Contains(nodeURI, "#"+targetTag+"?"))
}

// ReconcileAllCollection 清理遗留的 "Auto" 集合，并将指定订阅源名称幂等合入 "all" 集合。
func ReconcileAllCollection(cols []collectionRecord, subNames []string) []collectionRecord {
	cleaned, foundAll := make([]collectionRecord, 0, len(cols)+1), false
	for _, col := range cols {
		if col.Name == "Auto" {
			continue
		}
		cp := col.Clone()
		if cp.Name == DefaultCollectionName {
			foundAll = true
			for _, sn := range subNames {
				if sn != "" && !slices.Contains(cp.Subscriptions, sn) {
					cp.Subscriptions = append(cp.Subscriptions, sn)
				}
			}
		}
		cleaned = append(cleaned, cp)
	}
	if !foundAll {
		cleaned = append(cleaned, collectionRecord{Name: DefaultCollectionName, DisplayName: DefaultCollectionName, Subscriptions: slices.Clone(subNames)})
	}
	return cleaned
}
