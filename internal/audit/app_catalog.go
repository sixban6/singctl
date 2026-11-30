// 文件职责：声明式细粒度应用与品类识别词典（内置 YAML 嵌入基线 + 可选本地 YAML 热覆写 + 无锁原子快照）。
package audit

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"singctl/configs"
	"singctl/internal/constant"
	"singctl/internal/logger"
)

// AppCategory 定义设备画像中的应用大类枚举。
type AppCategory string

const (
	AppCategoryVideo       AppCategory = "video"
	AppCategorySocial      AppCategory = "social"
	AppCategoryAIDev       AppCategory = "ai_dev"
	AppCategoryShopping    AppCategory = "shopping"
	AppCategoryGaming      AppCategory = "gaming"
	AppCategoryMusic       AppCategory = "music"
	AppCategoryGamingMusic AppCategory = "gaming_music" // 向后兼容历史与外部自定义词典
	AppCategorySystem      AppCategory = "system"
	AppCategoryOther       AppCategory = "other"
)

const (
	catalogModeMerge          = "merge"
	catalogModeReplace        = "replace"
	defaultAppCatalogCheckTTL = 5 * time.Second
	maxAppCatalogFileBytes    = 2 << 20 // 2 MiB 安全上限，防止异常超大文件拖慢路由器解析
)

// AppCatalogEntry 描述单个已识别应用的展示名、所属品类及是否属于系统/后台底座。
type AppCatalogEntry struct {
	Name          string
	Category      AppCategory
	CategoryLabel string
	IsInfra       bool
}

type appCategoryMeta struct {
	Category AppCategory
	IsInfra  bool
}

// AppCatalogFile 描述声明式应用识别词典 YAML 文件结构。
type AppCatalogFile struct {
	Version int              `yaml:"version,omitempty"`
	Mode    string           `yaml:"mode,omitempty"` // "" / "merge" (default) | "replace"
	Apps    []AppCatalogItem `yaml:"apps"`
}

// AppCatalogItem 描述词典中单个应用的品类、别名与域名后缀集合。
type AppCatalogItem struct {
	Name     string   `yaml:"name" json:"name"`
	Category string   `yaml:"category,omitempty" json:"category,omitempty"`
	Infra    *bool    `yaml:"infra,omitempty" json:"infra,omitempty"` // 使用指针以支持 merge 模式省略时保留原有 infra 属性
	Aliases  []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Suffixes []string `yaml:"suffixes,omitempty" json:"suffixes,omitempty"`
}

// AppCatalogStats 描述当前词典快照的统计与热重载状态。
type AppCatalogStats struct {
	AppCount     int
	SuffixCount  int
	AliasCount   int
	HasOverride  bool
	OverridePath string
	LastErr      error
}

// AppCatalogOption 定义 AppCatalogStore 的可选构造参数。
type AppCatalogOption func(*appCatalogStoreConfig)

type appCatalogStoreConfig struct {
	baseYAML    []byte
	hasBaseYAML bool
	nowFn       func() time.Time
	checkTTL    time.Duration
}

// WithBaseYAML 指定基础词典 YAML 内容（未设置时默认使用 configs.DefaultAppCatalogYAML）。
func WithBaseYAML(data []byte) AppCatalogOption {
	return func(c *appCatalogStoreConfig) { c.baseYAML, c.hasBaseYAML = data, true }
}

// WithCatalogNowFunc 注入自定义时钟（便于单测确定性验证热重载 TTL 节流）。
func WithCatalogNowFunc(fn func() time.Time) AppCatalogOption {
	return func(c *appCatalogStoreConfig) {
		if fn != nil {
			c.nowFn = fn
		}
	}
}

// WithCatalogCheckTTL 设置覆盖文件 stat 检查节流周期（默认 5 秒）。
func WithCatalogCheckTTL(d time.Duration) AppCatalogOption {
	return func(c *appCatalogStoreConfig) {
		if d > 0 {
			c.checkTTL = d
		}
	}
}

var categoryDisplayLabels = map[AppCategory]string{
	AppCategoryVideo:       "视频娱乐",
	AppCategorySocial:      "社交社区",
	AppCategoryAIDev:       "AI与开发",
	AppCategoryShopping:    "购物生活",
	AppCategoryGaming:      "游戏娱乐",
	AppCategoryMusic:       "音乐播客",
	AppCategoryGamingMusic: "游戏音乐",
	AppCategorySystem:      "系统与底座",
	AppCategoryOther:       "其他网站",
}

// CategoryDisplayLabel 返回应用品类的中文显示名称。
func CategoryDisplayLabel(cat AppCategory) string {
	return cmp.Or(categoryDisplayLabels[cat], "其他网站")
}

type compiledAppCatalog struct {
	suffixToApp map[string]string
	aliases     map[string]string
	appMeta     map[string]appCategoryMeta
	appSuffixes map[string][]string
}

func newEmptyCompiledCatalog() *compiledAppCatalog {
	return &compiledAppCatalog{
		suffixToApp: make(map[string]string),
		aliases:     make(map[string]string),
		appMeta:     make(map[string]appCategoryMeta),
		appSuffixes: make(map[string][]string),
	}
}

func (c *compiledAppCatalog) lookupSuffix(host string) string {
	if c == nil || len(c.suffixToApp) == 0 {
		return ""
	}
	cur := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if cur == "" || net.ParseIP(cur) != nil {
		return ""
	}
	for {
		if app, ok := c.suffixToApp[cur]; ok {
			return app
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return ""
}

func normalizeCatalogSuffix(raw string) (string, error) {
	s := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
	if s == "" {
		return "", fmt.Errorf("empty domain suffix")
	}
	if strings.ContainsAny(s, " \t\r\n/?:@*#\\") || strings.Contains(s, "..") {
		return "", fmt.Errorf("invalid domain suffix %q", raw)
	}
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("invalid domain suffix %q: IP address not allowed", raw)
	}
	return s, nil
}

func normalizeCatalogItem(idx int, item *AppCatalogItem, seenSuffixes map[string]string) error {
	name := strings.TrimSpace(item.Name)
	if name == "" {
		return fmt.Errorf("app catalog entry #%d has empty name", idx)
	}
	item.Name = name

	cat := AppCategory(strings.ToLower(strings.TrimSpace(item.Category)))
	if _, ok := categoryDisplayLabels[cat]; cat != "" && !ok {
		return fmt.Errorf("invalid category %q for app %q", item.Category, name)
	}
	item.Category = string(cat)

	normAliases := item.Aliases[:0]
	for _, a := range item.Aliases {
		if t := strings.TrimSpace(a); t != "" {
			normAliases = append(normAliases, t)
		}
	}
	item.Aliases = normAliases

	normSuffixes := make([]string, 0, len(item.Suffixes))
	for _, rawSuffix := range item.Suffixes {
		norm, err := normalizeCatalogSuffix(rawSuffix)
		if err != nil {
			return fmt.Errorf("app %q invalid suffix: %w", name, err)
		}
		if prevApp, dup := seenSuffixes[norm]; dup {
			return fmt.Errorf("duplicate domain suffix %q (defined in %q and %q)", norm, prevApp, name)
		}
		seenSuffixes[norm] = name
		normSuffixes = append(normSuffixes, norm)
	}
	item.Suffixes = normSuffixes
	return nil
}

func parseAppCatalogFile(data []byte) (*AppCatalogFile, error) {
	var parsed AppCatalogFile
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse app catalog yaml: %w", err)
	}
	if parsed.Version != 0 && parsed.Version != 1 {
		return nil, fmt.Errorf("unsupported app catalog version %d (expected 1)", parsed.Version)
	}
	switch strings.ToLower(strings.TrimSpace(parsed.Mode)) {
	case "", catalogModeMerge:
		parsed.Mode = catalogModeMerge
	case catalogModeReplace:
		parsed.Mode = catalogModeReplace
	default:
		return nil, fmt.Errorf("unsupported app catalog mode %q (expected merge or replace)", parsed.Mode)
	}

	seenSuffixes := make(map[string]string)
	for i := range parsed.Apps {
		if err := normalizeCatalogItem(i, &parsed.Apps[i], seenSuffixes); err != nil {
			return nil, err
		}
	}
	return &parsed, nil
}

func applyCatalogLayer(dst *compiledAppCatalog, layer *AppCatalogFile) {
	if dst == nil || layer == nil {
		return
	}
	for _, item := range layer.Apps {
		meta, exists := dst.appMeta[item.Name]
		if !exists {
			meta = appCategoryMeta{Category: AppCategoryOther}
		}
		if item.Category != "" {
			meta.Category = AppCategory(item.Category)
		}
		if item.Infra != nil {
			meta.IsInfra = *item.Infra
		}
		dst.appMeta[item.Name] = meta
		for _, alias := range item.Aliases {
			if alias != "" && alias != item.Name {
				dst.aliases[alias] = item.Name
			}
		}
		for _, suffix := range item.Suffixes {
			dst.suffixToApp[suffix] = item.Name
		}
	}
}

func compileAppCatalog(base, override *AppCatalogFile) *compiledAppCatalog {
	out := newEmptyCompiledCatalog()
	if override == nil || override.Mode != catalogModeReplace {
		applyCatalogLayer(out, base)
	}
	applyCatalogLayer(out, override)
	for suffix, app := range out.suffixToApp {
		key := strings.ToLower(app)
		out.appSuffixes[key] = append(out.appSuffixes[key], suffix)
	}
	for k, list := range out.appSuffixes {
		slices.Sort(list)
		out.appSuffixes[k] = list
	}
	return out
}

// ValidateAppCatalogYAML 校验声明式应用词典 YAML 的语法、版本、模式、品类及后缀唯一性。
func ValidateAppCatalogYAML(data []byte) error {
	_, err := parseAppCatalogFile(data)
	return err
}

// AppCatalogStore 维护内置声明式词典与可选本地覆盖文件编译后的只读原子快照。
// 热路径 ClassifyApp 完全无锁且不进行 YAML 解析；覆盖文件按 mtime+size 指纹与节流周期自动热重载。
type AppCatalogStore struct {
	baseFile     *AppCatalogFile
	baseSnap     *compiledAppCatalog
	overridePath string
	checkTTL     time.Duration
	nowFn        func() time.Time

	snap              atomic.Pointer[compiledAppCatalog]
	version           atomic.Uint64
	lastCheckUnixNano atomic.Int64

	mu           sync.Mutex
	editMu       sync.Mutex
	overrideFile *AppCatalogFile
	hasOverride  bool
	hasStat      bool
	modTime      time.Time
	size         int64
	lastErr      error
}

// NewAppCatalogStore 构建词典存储实例并加载内置基线及可选本地覆盖文件。
func NewAppCatalogStore(overridePath string, opts ...AppCatalogOption) *AppCatalogStore {
	cfg := appCatalogStoreConfig{nowFn: time.Now, checkTTL: defaultAppCatalogCheckTTL}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	baseData := configs.DefaultAppCatalogYAML
	if cfg.hasBaseYAML {
		baseData = cfg.baseYAML
	}

	s := &AppCatalogStore{
		overridePath: strings.TrimSpace(overridePath),
		checkTTL:     cfg.checkTTL,
		nowFn:        cfg.nowFn,
		baseSnap:     newEmptyCompiledCatalog(),
	}
	if baseFile, err := parseAppCatalogFile(baseData); err != nil {
		s.lastErr = err
		logger.Warn("内置应用词典 YAML 解析失败: %v", err)
	} else {
		s.baseFile = baseFile
		s.baseSnap = compileAppCatalog(baseFile, nil)
	}
	s.snap.Store(s.baseSnap)
	s.version.Store(1)
	if s.overridePath != "" {
		_, _ = s.ReloadIfChanged(true)
	}
	return s
}

// Version 返回当前词典原子快照的单调递增版本号（用于零成本画像缓存失效判定）。
func (s *AppCatalogStore) Version() uint64 {
	if s == nil {
		return 0
	}
	s.maybeRefresh()
	return s.version.Load()
}

func (s *AppCatalogStore) maybeRefresh() {
	if s == nil || s.overridePath == "" {
		return
	}
	if last := s.lastCheckUnixNano.Load(); last > 0 && s.nowFn().UnixNano()-last < int64(s.checkTTL) {
		return
	}
	_, _ = s.ReloadIfChanged(false)
}

func (s *AppCatalogStore) recordOverrideStat(fi os.FileInfo, err error) {
	s.modTime, s.size, s.hasStat, s.lastErr = fi.ModTime(), fi.Size(), true, err
}

func (s *AppCatalogStore) resetOverride() bool {
	had := s.hasOverride
	if s.hasOverride || s.hasStat || s.lastErr != nil {
		s.snap.Store(s.baseSnap)
		s.version.Add(1)
		s.overrideFile = nil
		s.hasOverride, s.hasStat, s.modTime, s.size, s.lastErr = false, false, time.Time{}, 0, nil
	}
	return had
}

// ReloadIfChanged 按 mtime+size 指纹按需热重载本地覆盖文件（force=true 强制重新读取解析）。
// 覆盖文件格式错误或异常超大时自动保留上一份已知有效快照，确保审计识别不中断。
func (s *AppCatalogStore) ReloadIfChanged(force bool) (bool, error) {
	if s == nil {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastCheckUnixNano.Store(s.nowFn().UnixNano())
	if s.overridePath == "" {
		return false, s.lastErr
	}

	fi, statErr := os.Stat(s.overridePath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return s.resetOverride(), nil
		}
		s.lastErr = fmt.Errorf("stat override catalog: %w", statErr)
		return false, s.lastErr
	}
	if !force && s.hasStat && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return false, s.lastErr
	}
	if fi.Size() > maxAppCatalogFileBytes {
		err := fmt.Errorf("override catalog %s size %d exceeds limit %d bytes", s.overridePath, fi.Size(), maxAppCatalogFileBytes)
		s.recordOverrideStat(fi, err)
		logger.Warn("应用词典覆盖文件过大，已保留上次有效快照: %v", err)
		return false, err
	}

	data, readErr := os.ReadFile(s.overridePath)
	if readErr != nil {
		s.lastErr = fmt.Errorf("read override catalog: %w", readErr)
		return false, s.lastErr
	}
	overrideFile, parseErr := parseAppCatalogFile(data)
	if parseErr != nil {
		s.recordOverrideStat(fi, parseErr)
		logger.Warn("应用词典覆盖文件 %s 解析失败，已保留上次有效快照: %v", s.overridePath, parseErr)
		return false, parseErr
	}

	s.snap.Store(compileAppCatalog(s.baseFile, overrideFile))
	s.version.Add(1)
	s.overrideFile = overrideFile
	s.recordOverrideStat(fi, nil)
	s.hasOverride = true
	return true, nil
}

// Stats 返回当前词典快照条目统计及覆盖文件状态。
func (s *AppCatalogStore) Stats() AppCatalogStats {
	if s == nil {
		return AppCatalogStats{}
	}
	snap := s.snap.Load()
	if snap == nil {
		snap = newEmptyCompiledCatalog()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return AppCatalogStats{
		AppCount:     len(snap.appMeta),
		SuffixCount:  len(snap.suffixToApp),
		AliasCount:   len(snap.aliases),
		HasOverride:  s.hasOverride,
		OverridePath: s.overridePath,
		LastErr:      s.lastErr,
	}
}

// ClassifyApp 使用当前词典快照对连接目标执行细粒度应用与品类识别。
func (s *AppCatalogStore) ClassifyApp(target, destIP, ruleStr string, rawHints ...string) AppCatalogEntry {
	fallback := AppCatalogEntry{Category: AppCategoryOther, CategoryLabel: CategoryDisplayLabel(AppCategoryOther)}
	if s == nil {
		return fallback
	}
	s.maybeRefresh()
	snap := s.snap.Load()
	if snap == nil {
		return fallback
	}

	name := cmp.Or(snap.lookupSuffix(target), IdentifyApp(target, destIP, ruleStr, rawHints...))
	if canonical, aliased := snap.aliases[name]; aliased {
		name = canonical
	}
	if name == "" {
		return fallback
	}
	meta, ok := snap.appMeta[name]
	if !ok {
		meta = appCategoryMeta{Category: AppCategoryOther}
	}
	return AppCatalogEntry{
		Name:          name,
		Category:      meta.Category,
		CategoryLabel: CategoryDisplayLabel(meta.Category),
		IsInfra:       meta.IsInfra,
	}
}

var defaultAppCatalogStore = sync.OnceValue(func() *AppCatalogStore {
	return NewAppCatalogStore(constant.AppCatalogOverrideFile)
})

// DefaultAppCatalogStore 返回全局默认应用识别词典存储实例。
func DefaultAppCatalogStore() *AppCatalogStore {
	return defaultAppCatalogStore()
}

// ClassifyApp 对连接目标执行细粒度应用与品类识别（优先具体 App，未命中时无缝回退既有规则集与内置特征）。
func ClassifyApp(target, destIP, ruleStr string, rawHints ...string) AppCatalogEntry {
	return defaultAppCatalogStore().ClassifyApp(target, destIP, ruleStr, rawHints...)
}
