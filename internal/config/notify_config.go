// 文件职责：定义主动推送通知配置模型（NotifyConfig）与远端安全回滚保险丝配置模型（SafeCommitConfig），含脱敏拷贝、密钥保留合并与宽容反序列化。
package config

import (
	"encoding/json"
	"gopkg.in/yaml.v3"
	"net/url"
	"singctl/internal/constant"
	"slices"
	"strings"
)

const (
	NotifyDefaultCooldownMinutes = 15
	NotifyMinCooldownMinutes     = 1
	NotifyMaxCooldownMinutes     = 1440
	NotifyDefaultDailyLimit      = 50
	NotifyMinDailyLimit          = 1
	NotifyMaxDailyLimit          = 1000
	NotifyDefaultBarkServerURL   = "https://api.day.app"
	NotifySecretMask             = "********"
	notifyMaskMarker             = "****"
)

type NotifyEventsConfig struct {
	WatchdogHeal       bool `yaml:"watchdog_heal" json:"watchdogHeal"`
	SafeCommitRollback bool `yaml:"safe_commit_rollback" json:"safeCommitRollback"`
	ResourceGuard      bool `yaml:"resource_guard" json:"resourceGuard"`
	AuditHighRisk      bool `yaml:"audit_high_risk" json:"auditHighRisk"`
	NewDevice          bool `yaml:"new_device" json:"newDevice"`
	SubOrNodeFail      bool `yaml:"sub_or_node_fail" json:"subOrNodeFail"`
	ServerQuotaOrBan   bool `yaml:"server_quota_or_ban" json:"serverQuotaOrBan"`
	explicit           bool `yaml:"-" json:"-"`
}
type TelegramNotifyConfig struct {
	Enabled    bool   `yaml:"enabled,omitempty" json:"enabled"`
	BotToken   string `yaml:"bot_token,omitempty" json:"botToken"`
	ChatID     string `yaml:"chat_id,omitempty" json:"chatId"`
	APIBaseURL string `yaml:"api_base_url,omitempty" json:"apiBaseUrl"`
}
type BarkNotifyConfig struct {
	Enabled   bool   `yaml:"enabled,omitempty" json:"enabled"`
	ServerURL string `yaml:"server_url,omitempty" json:"serverUrl"`
	DeviceKey string `yaml:"device_key,omitempty" json:"deviceKey"`
	Group     string `yaml:"group,omitempty" json:"group"`
}
type FeishuNotifyConfig struct {
	Enabled    bool   `yaml:"enabled,omitempty" json:"enabled"`
	WebhookURL string `yaml:"webhook_url,omitempty" json:"webhookUrl"`
	Secret     string `yaml:"secret,omitempty" json:"secret"`
}
type WeComNotifyConfig struct {
	Enabled    bool   `yaml:"enabled,omitempty" json:"enabled"`
	WebhookURL string `yaml:"webhook_url,omitempty" json:"webhookUrl"`
}
type GenericWebhookConfig struct {
	Enabled     bool   `yaml:"enabled,omitempty" json:"enabled"`
	URL         string `yaml:"url,omitempty" json:"url"`
	HeaderName  string `yaml:"header_name,omitempty" json:"headerName"`
	HeaderValue string `yaml:"header_value,omitempty" json:"headerValue"`
}
type NotifyChannelsConfig struct {
	Telegram TelegramNotifyConfig `yaml:"telegram,omitempty" json:"telegram"`
	Bark     BarkNotifyConfig     `yaml:"bark,omitempty" json:"bark"`
	Feishu   FeishuNotifyConfig   `yaml:"feishu,omitempty" json:"feishu"`
	WeCom    WeComNotifyConfig    `yaml:"wecom,omitempty" json:"wecom"`
	Webhook  GenericWebhookConfig `yaml:"webhook,omitempty" json:"webhook"`
}
type NotifySecretStatus struct {
	TelegramBotToken   bool `json:"telegramBotToken"`
	BarkDeviceKey      bool `json:"barkDeviceKey"`
	FeishuWebhookURL   bool `json:"feishuWebhookUrl"`
	FeishuSecret       bool `json:"feishuSecret"`
	WeComWebhookURL    bool `json:"wecomWebhookUrl"`
	WebhookHeaderValue bool `json:"webhookHeaderValue"`
}
type NotifyConfig struct {
	Enabled         bool                 `yaml:"enabled,omitempty" json:"enabled"`
	CooldownMinutes int                  `yaml:"cooldown_minutes,omitempty" json:"cooldownMinutes"`
	DailyLimit      int                  `yaml:"daily_limit,omitempty" json:"dailyLimit"`
	QuietHours      string               `yaml:"quiet_hours,omitempty" json:"quietHours"`
	Events          NotifyEventsConfig   `yaml:"events,omitempty" json:"events"`
	Channels        NotifyChannelsConfig `yaml:"channels,omitempty" json:"channels"`
}
type SafeCommitConfig struct {
	DefaultTTLSec       int   `yaml:"default_ttl_sec,omitempty" json:"defaultTtlSec"`
	ProtectTailscaleOOM *bool `yaml:"protect_tailscale_oom,omitempty" json:"protectTailscaleOom,omitempty"`
}

func DefaultNotifyEvents() NotifyEventsConfig {
	return NotifyEventsConfig{true, true, true, true, true, true, true, false}
}
func (e NotifyEventsConfig) anyEnabled() bool {
	return e.WatchdogHeal || e.SafeCommitRollback || e.ResourceGuard || e.AuditHighRisk || e.NewDevice || e.SubOrNodeFail || e.ServerQuotaOrBan
}
func (e NotifyEventsConfig) IsZero() bool { return !e.explicit && !e.anyEnabled() }
func (e NotifyEventsConfig) EffectiveEvents() NotifyEventsConfig {
	if e.IsZero() {
		return DefaultNotifyEvents()
	}
	e.explicit = false
	return e
}

type rawNotifyEventsPtr struct {
	WatchdogHeal       *bool `yaml:"watchdog_heal" json:"watchdogHeal"`
	SafeCommitRollback *bool `yaml:"safe_commit_rollback" json:"safeCommitRollback"`
	ResourceGuard      *bool `yaml:"resource_guard" json:"resourceGuard"`
	AuditHighRisk      *bool `yaml:"audit_high_risk" json:"auditHighRisk"`
	NewDevice          *bool `yaml:"new_device" json:"newDevice"`
	SubOrNodeFail      *bool `yaml:"sub_or_node_fail" json:"subOrNodeFail"`
	ServerQuotaOrBan   *bool `yaml:"server_quota_or_ban" json:"serverQuotaOrBan"`
}

func (e *NotifyEventsConfig) applyRawPtr(raw rawNotifyEventsPtr) {
	merged, hasAny := DefaultNotifyEvents(), false
	for _, p := range []struct{ src, dst *bool }{
		{raw.WatchdogHeal, &merged.WatchdogHeal}, {raw.SafeCommitRollback, &merged.SafeCommitRollback},
		{raw.ResourceGuard, &merged.ResourceGuard}, {raw.AuditHighRisk, &merged.AuditHighRisk},
		{raw.NewDevice, &merged.NewDevice}, {raw.SubOrNodeFail, &merged.SubOrNodeFail}, {raw.ServerQuotaOrBan, &merged.ServerQuotaOrBan},
	} {
		if p.src != nil {
			hasAny, *p.dst = true, *p.src
		}
	}
	if !hasAny {
		*e = NotifyEventsConfig{}
		return
	}
	merged.explicit = true
	*e = merged
}
func (e *NotifyEventsConfig) UnmarshalYAML(node *yaml.Node) error {
	var raw rawNotifyEventsPtr
	if err := node.Decode(&raw); err != nil {
		return err
	}
	e.applyRawPtr(raw)
	return nil
}
func (e *NotifyEventsConfig) UnmarshalJSON(data []byte) error {
	var raw rawNotifyEventsPtr
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	e.applyRawPtr(raw)
	return nil
}
func (t TelegramNotifyConfig) HasSecret() bool { return strings.TrimSpace(t.BotToken) != "" }
func (b BarkNotifyConfig) HasSecret() bool     { return strings.TrimSpace(b.DeviceKey) != "" }
func (b BarkNotifyConfig) EffectiveServerURL() string {
	if s := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/"); s != "" {
		return s
	}
	return NotifyDefaultBarkServerURL
}
func (f FeishuNotifyConfig) HasSecret() bool   { return !allBlankStrings(f.WebhookURL, f.Secret) }
func (w WeComNotifyConfig) HasSecret() bool    { return strings.TrimSpace(w.WebhookURL) != "" }
func (g GenericWebhookConfig) HasSecret() bool { return strings.TrimSpace(g.HeaderValue) != "" }
func (c NotifyChannelsConfig) IsZero() bool {
	return !c.Telegram.Enabled && !c.Bark.Enabled && !c.Feishu.Enabled && !c.WeCom.Enabled && !c.Webhook.Enabled &&
		allBlankStrings(c.Telegram.BotToken, c.Telegram.ChatID, c.Telegram.APIBaseURL, c.Bark.ServerURL, c.Bark.DeviceKey, c.Bark.Group,
			c.Feishu.WebhookURL, c.Feishu.Secret, c.WeCom.WebhookURL, c.Webhook.URL, c.Webhook.HeaderName, c.Webhook.HeaderValue)
}
func (n NotifyConfig) EffectiveCooldownMinutes() int {
	return clampPositiveInt(n.CooldownMinutes, NotifyMinCooldownMinutes, NotifyMaxCooldownMinutes, NotifyDefaultCooldownMinutes)
}
func (n NotifyConfig) EffectiveDailyLimit() int {
	return clampPositiveInt(n.DailyLimit, NotifyMinDailyLimit, NotifyMaxDailyLimit, NotifyDefaultDailyLimit)
}
func (n NotifyConfig) EffectiveQuietHours() string         { return strings.TrimSpace(n.QuietHours) }
func (n NotifyConfig) EffectiveEvents() NotifyEventsConfig { return n.Events.EffectiveEvents() }
func (n NotifyConfig) IsEmpty() bool {
	return !n.Enabled && n.CooldownMinutes == 0 && n.DailyLimit == 0 && strings.TrimSpace(n.QuietHours) == "" && n.Events.IsZero() && n.Channels.IsZero()
}
func (n NotifyConfig) IsZero() bool { return n.IsEmpty() }
func (n NotifyConfig) HasSecret() bool {
	return n.Channels.Telegram.HasSecret() || n.Channels.Bark.HasSecret() || n.Channels.Feishu.HasSecret() || n.Channels.WeCom.HasSecret() || n.Channels.Webhook.HasSecret()
}
func (n NotifyConfig) SecretStatus() NotifySecretStatus {
	return NotifySecretStatus{
		TelegramBotToken:   strings.TrimSpace(n.Channels.Telegram.BotToken) != "",
		BarkDeviceKey:      strings.TrimSpace(n.Channels.Bark.DeviceKey) != "",
		FeishuWebhookURL:   strings.TrimSpace(n.Channels.Feishu.WebhookURL) != "",
		FeishuSecret:       strings.TrimSpace(n.Channels.Feishu.Secret) != "",
		WeComWebhookURL:    strings.TrimSpace(n.Channels.WeCom.WebhookURL) != "",
		WebhookHeaderValue: strings.TrimSpace(n.Channels.Webhook.HeaderValue) != "",
	}
}
func IsMaskedSecret(v string) bool {
	s := strings.TrimSpace(v)
	return strings.Contains(s, notifyMaskMarker) || strings.Contains(strings.ToUpper(s), "%2A%2A%2A%2A")
}
func maskSecretValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || IsMaskedSecret(s) {
		return s
	}
	if len(s) < 12 {
		return NotifySecretMask
	}
	return s[:2] + notifyMaskMarker + s[len(s)-2:]
}
func maskWebhookURL(raw string, maskTailPath bool) string {
	s := strings.TrimSpace(raw)
	if s == "" || IsMaskedSecret(s) {
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return maskSecretValue(s)
	}
	var b strings.Builder
	b.WriteString(u.Scheme + "://")
	if u.User != nil {
		b.WriteString(notifyMaskMarker + "@")
	}
	b.WriteString(u.Host)
	maskedPath := u.EscapedPath()
	if u.RawQuery == "" && maskTailPath {
		trimmedEscaped, trimmedRaw := strings.TrimRight(maskedPath, "/"), strings.TrimRight(u.Path, "/")
		if escIdx, rawIdx := strings.LastIndex(trimmedEscaped, "/"), strings.LastIndex(trimmedRaw, "/"); escIdx >= 0 && rawIdx >= 0 && rawIdx+1 < len(trimmedRaw) {
			maskedPath = trimmedEscaped[:escIdx+1] + maskSecretValue(trimmedRaw[rawIdx+1:])
		}
	}
	b.WriteString(maskedPath)
	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			for _, v := range q[k] {
				parts = append(parts, url.QueryEscape(k)+"="+maskSecretValue(v))
			}
		}
		b.WriteString("?" + strings.Join(parts, "&"))
	}
	if u.Fragment != "" {
		b.WriteString("#" + u.EscapedFragment())
	}
	return b.String()
}
func (n NotifyConfig) Redacted() NotifyConfig {
	out := n.Clone()
	c := &out.Channels
	c.Telegram.BotToken, c.Bark.DeviceKey = maskSecretValue(c.Telegram.BotToken), maskSecretValue(c.Bark.DeviceKey)
	c.Feishu.WebhookURL, c.Feishu.Secret = maskWebhookURL(c.Feishu.WebhookURL, true), maskSecretValue(c.Feishu.Secret)
	c.WeCom.WebhookURL = maskWebhookURL(c.WeCom.WebhookURL, true)
	c.Webhook.URL, c.Webhook.HeaderValue = maskWebhookURL(c.Webhook.URL, false), maskSecretValue(c.Webhook.HeaderValue)
	return out
}
func preserveSecret(incoming, existing string) string {
	if t := strings.TrimSpace(incoming); t != "" && !IsMaskedSecret(t) {
		return t
	}
	return strings.TrimSpace(existing)
}
func (n NotifyConfig) MergePreservingSecrets(existing NotifyConfig) NotifyConfig {
	out := n.Clone()
	c, ex := &out.Channels, &existing.Channels
	for _, pair := range []struct {
		dst *string
		cur string
	}{
		{&c.Telegram.BotToken, ex.Telegram.BotToken}, {&c.Bark.DeviceKey, ex.Bark.DeviceKey},
		{&c.Feishu.WebhookURL, ex.Feishu.WebhookURL}, {&c.Feishu.Secret, ex.Feishu.Secret},
		{&c.WeCom.WebhookURL, ex.WeCom.WebhookURL}, {&c.Webhook.URL, ex.Webhook.URL}, {&c.Webhook.HeaderValue, ex.Webhook.HeaderValue},
	} {
		*pair.dst = preserveSecret(*pair.dst, pair.cur)
	}
	trimStrings(&out.QuietHours, &c.Telegram.ChatID, &c.Telegram.APIBaseURL, &c.Bark.ServerURL, &c.Bark.Group, &c.Webhook.HeaderName)
	return out
}
func (n NotifyConfig) Clone() NotifyConfig { return n }
func (n *NotifyConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain NotifyConfig
	if err := decodeYAMLWithLenientInts(node, (*plain)(n), "cooldown_minutes", "daily_limit"); err != nil {
		return err
	}
	c := &n.Channels
	trimStrings(&n.QuietHours, &c.Telegram.BotToken, &c.Telegram.ChatID, &c.Telegram.APIBaseURL, &c.Bark.ServerURL, &c.Bark.DeviceKey, &c.Bark.Group,
		&c.Feishu.WebhookURL, &c.Feishu.Secret, &c.WeCom.WebhookURL, &c.Webhook.URL, &c.Webhook.HeaderName, &c.Webhook.HeaderValue)
	return nil
}
func (s SafeCommitConfig) EffectiveTTLSec() int {
	return clampPositiveInt(s.DefaultTTLSec, constant.SafeCommitMinTTLSec, constant.SafeCommitMaxTTLSec, constant.SafeCommitDefaultTTLSec)
}
func (s SafeCommitConfig) IsProtectTailscaleOOM() bool { return boolPtrOrTrue(s.ProtectTailscaleOOM) }
func (s *SafeCommitConfig) SetProtectTailscaleOOM(enabled bool) {
	setDefaultTrueBoolPtr(&s.ProtectTailscaleOOM, enabled)
}
func (s SafeCommitConfig) IsEmpty() bool { return s.DefaultTTLSec == 0 && s.ProtectTailscaleOOM == nil }
func (s SafeCommitConfig) IsZero() bool  { return s.IsEmpty() }
func (s SafeCommitConfig) Clone() SafeCommitConfig {
	return SafeCommitConfig{DefaultTTLSec: s.DefaultTTLSec, ProtectTailscaleOOM: cloneBoolPtr(s.ProtectTailscaleOOM)}
}
func (s *SafeCommitConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain SafeCommitConfig
	return decodeYAMLWithLenientInts(node, (*plain)(s), "default_ttl_sec")
}
