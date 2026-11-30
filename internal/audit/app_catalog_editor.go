// 文件职责：提供本地自定义应用词典 YAML 的安全校验、原子 0600 合并增删写回与热重载联动。
package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"singctl/internal/common/fsx"
)

// AppCatalogView 描述面向 WebUI 展示的词典统计、自定义覆盖列表与内置应用索引。
type AppCatalogView struct {
	AppCount     int              `json:"appCount"`
	SuffixCount  int              `json:"suffixCount"`
	AliasCount   int              `json:"aliasCount"`
	HasOverride  bool             `json:"hasOverride"`
	OverridePath string           `json:"overridePath"`
	LastError    string           `json:"lastError,omitempty"`
	CustomItems  []AppCatalogItem `json:"customItems"`
	BuiltinApps  []string         `json:"builtinApps"`
}

// AppCatalogUpsertRequest 描述对本地覆盖词典新增或追加域名后缀的请求。
type AppCatalogUpsertRequest struct {
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Infra    *bool    `json:"infra,omitempty"`
	Suffixes []string `json:"suffixes"`
}

// AppCatalogMutationResult 返回词典修改后的最新快照视图。
type AppCatalogMutationResult struct {
	OK      bool           `json:"ok"`
	Message string         `json:"message"`
	View    AppCatalogView `json:"view"`
}

// OverridePath 返回当前词典存储绑定的本地热覆写 YAML 路径。
func (s *AppCatalogStore) OverridePath() string {
	if s == nil {
		return ""
	}
	return s.overridePath
}

// LookupAppSuffixes 返回当前词典快照中属于指定应用（或其别名）的所有域名后缀列表（O(1) 预排序索引）。
func (s *AppCatalogStore) LookupAppSuffixes(appName string) []string {
	if s == nil {
		return nil
	}
	s.maybeRefresh()
	return s.lookupAppSuffixesSnap(s.snap.Load(), appName)
}

func (s *AppCatalogStore) lookupAppSuffixesSnap(snap *compiledAppCatalog, appName string) []string {
	if snap == nil {
		return nil
	}
	target := strings.TrimSpace(appName)
	if target == "" {
		return nil
	}
	if canonical, ok := snap.aliases[target]; ok {
		target = canonical
	}
	list := snap.appSuffixes[strings.ToLower(target)]
	if len(list) == 0 {
		return nil
	}
	return slices.Clone(list)
}

// ExportCatalogView 导出当前词典统计、全部自定义覆写条目及非底座内置应用名列表。
func (s *AppCatalogStore) ExportCatalogView() AppCatalogView {
	if s == nil {
		return AppCatalogView{CustomItems: []AppCatalogItem{}, BuiltinApps: []string{}}
	}
	s.maybeRefresh()
	snap := s.snap.Load()
	if snap == nil {
		snap = newEmptyCompiledCatalog()
	}

	s.mu.Lock()
	hasOverride := s.hasOverride
	overridePath := s.OverridePath()
	lastErr := s.lastErr
	var custom []AppCatalogItem
	if s.overrideFile != nil {
		custom = make([]AppCatalogItem, 0, len(s.overrideFile.Apps))
		for _, it := range s.overrideFile.Apps {
			cp := it
			cp.Aliases = slices.Clone(it.Aliases)
			cp.Suffixes = slices.Clone(it.Suffixes)
			custom = append(custom, cp)
		}
	}
	s.mu.Unlock()
	if custom == nil {
		custom = []AppCatalogItem{}
	}

	builtin := make([]string, 0, len(snap.appMeta))
	for name, meta := range snap.appMeta {
		if !meta.IsInfra {
			builtin = append(builtin, name)
		}
	}
	slices.Sort(builtin)

	var errStr string
	if lastErr != nil {
		errStr = lastErr.Error()
	}
	return AppCatalogView{
		AppCount:     len(snap.appMeta),
		SuffixCount:  len(snap.suffixToApp),
		AliasCount:   len(snap.aliases),
		HasOverride:  hasOverride,
		OverridePath: overridePath,
		LastError:    errStr,
		CustomItems:  custom,
		BuiltinApps:  builtin,
	}
}

func loadExistingOverrideFile(path string) (*AppCatalogFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("未配置本地词典覆写路径")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &AppCatalogFile{Version: 1, Mode: catalogModeMerge}, nil
		}
		return nil, fmt.Errorf("读取自定义词典失败: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return &AppCatalogFile{Version: 1, Mode: catalogModeMerge}, nil
	}
	parsed, pErr := parseAppCatalogFile(raw)
	if pErr != nil {
		return nil, pErr
	}
	if parsed.Version == 0 {
		parsed.Version = 1
	}
	return parsed, nil
}

func validateUpsertCatalogRequest(req AppCatalogUpsertRequest) (string, string, []string, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		return "", "", nil, fmt.Errorf("应用名称不能为空且长度不能超过 64 字符")
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return "", "", nil, fmt.Errorf("应用名称包含非法控制字符")
	}
	cat := AppCategory(strings.ToLower(strings.TrimSpace(req.Category)))
	if cat != "" {
		if _, ok := categoryDisplayLabels[cat]; !ok {
			return "", "", nil, fmt.Errorf("无效的应用品类 %q", req.Category)
		}
	}
	if len(req.Suffixes) == 0 {
		return "", "", nil, fmt.Errorf("请至少提供一个域名后缀")
	}
	seen := make(map[string]struct{}, len(req.Suffixes))
	normSuffixes := make([]string, 0, len(req.Suffixes))
	for _, raw := range req.Suffixes {
		norm, err := normalizeCatalogSuffix(raw)
		if err != nil {
			return "", "", nil, fmt.Errorf("域名后缀格式无效: %w", err)
		}
		if IsProtectedBootstrapDomain(norm) {
			return "", "", nil, fmt.Errorf("受防断网引导基础设施保护，禁止覆盖域名 %s", norm)
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			normSuffixes = append(normSuffixes, norm)
		}
	}
	return name, string(cat), normSuffixes, nil
}

func persistOverrideFileAndReload(s *AppCatalogStore, file *AppCatalogFile) error {
	if file.Version == 0 {
		file.Version = 1
	}
	if file.Mode == "" {
		file.Mode = catalogModeMerge
	}
	encoded, err := yaml.Marshal(file)
	if err != nil {
		return fmt.Errorf("序列化自定义词典失败: %w", err)
	}
	if err := ValidateAppCatalogYAML(encoded); err != nil {
		return err
	}
	if dir := filepath.Dir(s.overridePath); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建词典目录失败: %w", err)
		}
	}
	if err := fsx.WriteAtomic0600(s.overridePath, encoded); err != nil {
		return fmt.Errorf("写入自定义词典失败: %w", err)
	}
	_, reloadErr := s.ReloadIfChanged(true)
	return reloadErr
}

// UpsertOverrideItem 将指定应用及域名后缀合并写入本地热覆写 YAML（0600 原子落盘）并立即热重载生效。
// 若目标后缀已存在于其他自定义条目中，会自动剥离旧归属并迁移到目标应用下。
func (s *AppCatalogStore) UpsertOverrideItem(req AppCatalogUpsertRequest) (AppCatalogMutationResult, error) {
	if s == nil {
		return AppCatalogMutationResult{}, fmt.Errorf("词典存储未初始化")
	}
	name, cat, suffixes, err := validateUpsertCatalogRequest(req)
	if err != nil {
		return AppCatalogMutationResult{}, err
	}
	if strings.TrimSpace(s.overridePath) == "" {
		return AppCatalogMutationResult{}, fmt.Errorf("未配置本地词典覆写路径")
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	file, err := loadExistingOverrideFile(s.overridePath)
	if err != nil {
		return AppCatalogMutationResult{}, err
	}

	movingSet := make(map[string]struct{}, len(suffixes))
	for _, sfx := range suffixes {
		movingSet[sfx] = struct{}{}
	}

	targetIdx := -1
	cleanedApps := make([]AppCatalogItem, 0, len(file.Apps)+1)
	for _, item := range file.Apps {
		if strings.EqualFold(item.Name, name) {
			targetIdx = len(cleanedApps)
			cleanedApps = append(cleanedApps, item)
			continue
		}
		kept := make([]string, 0, len(item.Suffixes))
		for _, sfx := range item.Suffixes {
			if _, moved := movingSet[sfx]; !moved {
				kept = append(kept, sfx)
			}
		}
		item.Suffixes = kept
		if len(item.Suffixes) > 0 || len(item.Aliases) > 0 || item.Category != "" || item.Infra != nil {
			// 若既非目标应用又已没有任何后缀或属性，自动清理空条目
			if len(item.Suffixes) > 0 || len(item.Aliases) > 0 {
				cleanedApps = append(cleanedApps, item)
			}
		}
	}

	if targetIdx >= 0 {
		cur := &cleanedApps[targetIdx]
		if cat != "" {
			cur.Category = cat
		}
		if req.Infra != nil {
			v := *req.Infra
			cur.Infra = &v
		}
		existing := make(map[string]struct{}, len(cur.Suffixes))
		for _, sfx := range cur.Suffixes {
			existing[sfx] = struct{}{}
		}
		for _, sfx := range suffixes {
			if _, ok := existing[sfx]; !ok {
				cur.Suffixes = append(cur.Suffixes, sfx)
				existing[sfx] = struct{}{}
			}
		}
	} else {
		if cat == "" {
			cat = string(AppCategoryOther)
		}
		item := AppCatalogItem{Name: name, Category: cat, Suffixes: suffixes}
		if req.Infra != nil {
			v := *req.Infra
			item.Infra = &v
		}
		cleanedApps = append(cleanedApps, item)
	}
	file.Apps = cleanedApps

	if err := persistOverrideFileAndReload(s, file); err != nil {
		return AppCatalogMutationResult{}, err
	}
	return AppCatalogMutationResult{
		OK:      true,
		Message: fmt.Sprintf("已将 %d 个域名归类至「%s」并热生效", len(suffixes), name),
		View:    s.ExportCatalogView(),
	}, nil
}

// RemoveOverrideItem 从本地覆盖词典中删除指定应用或单个自定义后缀，并立即热重载生效。
func (s *AppCatalogStore) RemoveOverrideItem(name, suffix string) (AppCatalogMutationResult, error) {
	if s == nil {
		return AppCatalogMutationResult{}, fmt.Errorf("词典存储未初始化")
	}
	cleanName := strings.TrimSpace(name)
	cleanSuffix := strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
	if cleanName == "" && cleanSuffix == "" {
		return AppCatalogMutationResult{}, fmt.Errorf("请指定要删除的应用名称或域名后缀")
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	file, err := loadExistingOverrideFile(s.overridePath)
	if err != nil {
		return AppCatalogMutationResult{}, err
	}

	removedCount := 0
	nextApps := make([]AppCatalogItem, 0, len(file.Apps))
	for _, item := range file.Apps {
		nameMatched := cleanName == "" || strings.EqualFold(item.Name, cleanName)
		if nameMatched && cleanSuffix == "" {
			removedCount++
			continue
		}
		if nameMatched && cleanSuffix != "" {
			kept := make([]string, 0, len(item.Suffixes))
			for _, sfx := range item.Suffixes {
				if sfx == cleanSuffix {
					removedCount++
					continue
				}
				kept = append(kept, sfx)
			}
			item.Suffixes = kept
			if len(item.Suffixes) == 0 && len(item.Aliases) == 0 {
				continue
			}
		}
		nextApps = append(nextApps, item)
	}
	if removedCount == 0 {
		return AppCatalogMutationResult{}, fmt.Errorf("未在自定义词典中找到匹配条目")
	}

	if len(nextApps) == 0 {
		if rmErr := os.Remove(s.overridePath); rmErr != nil && !os.IsNotExist(rmErr) {
			return AppCatalogMutationResult{}, fmt.Errorf("清理空自定义词典失败: %w", rmErr)
		}
		_, _ = s.ReloadIfChanged(true)
	} else {
		file.Apps = nextApps
		if err := persistOverrideFileAndReload(s, file); err != nil {
			return AppCatalogMutationResult{}, err
		}
	}
	msg := fmt.Sprintf("已从自定义词典移除「%s」", cleanName)
	if cleanSuffix != "" {
		msg = fmt.Sprintf("已移除自定义域名后缀 %s", cleanSuffix)
	}
	return AppCatalogMutationResult{
		OK:      true,
		Message: msg,
		View:    s.ExportCatalogView(),
	}, nil
}
