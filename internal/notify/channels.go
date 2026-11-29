// 文件职责：实现通知推送渠道（Telegram/Bark/飞书/企微/通用Webhook）、HTTP防注入校验与消息排版辅助。
package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxTextRunes          = 4096
	maxWeComMarkdownBytes = 4096
	defaultBarkGroup      = "SingCtl"
	maxResponseBodyBytes  = 64 << 10
	maxErrorSnippetRunes  = 200
	notifyUserAgent       = "singctl-notify/1.0"
)

type funcChannel struct {
	name      string
	enabledFn func() bool
	sendFn    func(ctx context.Context, client *http.Client, ev Event) error
}

func (c *funcChannel) Name() string  { return c.name }
func (c *funcChannel) Enabled() bool { return c.enabledFn() }
func (c *funcChannel) Send(ctx context.Context, cli *http.Client, e Event) error {
	return c.sendFn(ctx, cli, e)
}
func makePostChannel(name string, enabled bool, validFn func() error, buildFn func(Event) (string, any, map[string]string, error), checkFn func([]byte) (int, string, bool)) Channel {
	return &funcChannel{
		name:      name,
		enabledFn: func() bool { return enabled && validFn() == nil },
		sendFn: func(ctx context.Context, client *http.Client, ev Event) error {
			endpoint, payload, headers, err := buildFn(ev)
			if err != nil {
				return err
			}
			body, err := postJSON(ctx, client, endpoint, payload, headers)
			if err != nil || checkFn == nil || len(body) == 0 {
				return err
			}
			if code, msg, bad := checkFn(body); bad {
				return fmt.Errorf("api error %d: %s", code, cmp.Or(msg, "unknown error"))
			}
			return nil
		},
	}
}
func decodeAPIError[T any](raw []byte, eval func(T) (int, string, bool)) (int, string, bool) {
	var r T
	if json.Unmarshal(raw, &r) == nil {
		return eval(r)
	}
	return 0, "", false
}
func NewTelegramChannel(cfg TelegramConfig) Channel {
	return makePostChannel(ChannelTelegram, cfg.Enabled,
		func() error { _, _, err := validateTelegramConfig(cfg); return err },
		func(ev Event) (string, any, map[string]string, error) {
			endpoint, chatID, err := validateTelegramConfig(cfg)
			if err != nil {
				return "", nil, nil, err
			}
			return endpoint, struct {
				ChatID                string `json:"chat_id"`
				Text                  string `json:"text"`
				DisableWebPagePreview bool   `json:"disable_web_page_preview"`
			}{chatID, truncateRunes(formatPlainMessage(ev), maxTextRunes), true}, nil, nil
		},
		func(b []byte) (int, string, bool) {
			return decodeAPIError(b, func(r struct {
				OK          *bool  `json:"ok"`
				ErrorCode   int    `json:"error_code"`
				Description string `json:"description"`
			}) (int, string, bool) {
				if r.OK != nil && !*r.OK {
					return r.ErrorCode, r.Description, true
				}
				return 0, "", false
			})
		},
	)
}
func validateTelegramConfig(cfg TelegramConfig) (string, string, error) {
	token, chatID := strings.TrimSpace(cfg.BotToken), strings.TrimSpace(cfg.ChatID)
	if token == "" {
		return "", "", errors.New("telegram bot token is empty")
	}
	if hasControlChars(token) || strings.ContainsAny(token, " \t/?#@\\") {
		return "", "", errors.New("telegram bot token contains invalid characters")
	}
	if chatID == "" {
		return "", "", errors.New("telegram chat id is empty")
	}
	if hasControlChars(chatID) {
		return "", "", errors.New("telegram chat id contains control characters")
	}
	base := cmp.Or(strings.TrimSpace(cfg.APIBaseURL), DefaultTelegramAPIBase)
	if _, err := ValidateHTTPURL(base); err != nil {
		return "", "", fmt.Errorf("invalid telegram api base url: %w", err)
	}
	return strings.TrimRight(base, "/") + "/bot" + token + "/sendMessage", chatID, nil
}
func NewBarkChannel(cfg BarkConfig) Channel {
	return makePostChannel(ChannelBark, cfg.Enabled,
		func() error { _, _, _, err := validateBarkConfig(cfg); return err },
		func(ev Event) (string, any, map[string]string, error) {
			endpoint, deviceKey, group, err := validateBarkConfig(cfg)
			if err != nil {
				return "", nil, nil, err
			}
			level := "active"
			if ev.Severity == SeverityCritical {
				level = "timeSensitive"
			}
			var b strings.Builder
			if host := strings.TrimSpace(ev.Hostname); host != "" {
				fmt.Fprintf(&b, "[%s] ", host)
			}
			b.WriteString(cmp.Or(strings.TrimSpace(ev.Body), strings.TrimSpace(ev.Title), string(ev.Type)))
			b.WriteString("\n" + eventTimestamp(ev).Format(time.RFC3339))
			return endpoint, struct {
				DeviceKey string `json:"device_key"`
				Title     string `json:"title"`
				Body      string `json:"body"`
				Group     string `json:"group"`
				Level     string `json:"level"`
			}{deviceKey, truncateRunes(formatPlainTitle(ev), 256), truncateRunes(b.String(), 2048), group, level}, nil, nil
		},
		func(b []byte) (int, string, bool) {
			return decodeAPIError(b, func(r struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}) (int, string, bool) {
				if r.Code != 0 && r.Code != http.StatusOK {
					return r.Code, r.Message, true
				}
				return 0, "", false
			})
		},
	)
}
func validateBarkConfig(cfg BarkConfig) (string, string, string, error) {
	key := strings.TrimSpace(cfg.DeviceKey)
	if key == "" {
		return "", "", "", errors.New("bark device key is empty")
	}
	if hasControlChars(key) {
		return "", "", "", errors.New("bark device key contains control characters")
	}
	base := cmp.Or(strings.TrimSpace(cfg.ServerURL), DefaultBarkServerURL)
	if _, err := ValidateHTTPURL(base); err != nil {
		return "", "", "", fmt.Errorf("invalid bark server url: %w", err)
	}
	return strings.TrimRight(base, "/") + "/push", key, cmp.Or(strings.TrimSpace(cfg.Group), defaultBarkGroup), nil
}
func NewFeishuChannel(cfg FeishuConfig) Channel {
	return makePostChannel(ChannelFeishu, cfg.Enabled,
		func() error { _, err := validateWebhookURL(cfg.WebhookURL, "feishu"); return err },
		func(ev Event) (string, any, map[string]string, error) {
			endpoint, err := validateWebhookURL(cfg.WebhookURL, "feishu")
			if err != nil {
				return "", nil, nil, err
			}
			payload := struct {
				Timestamp string `json:"timestamp,omitempty"`
				Sign      string `json:"sign,omitempty"`
				MsgType   string `json:"msg_type"`
				Content   struct {
					Text string `json:"text"`
				} `json:"content"`
			}{MsgType: "text"}
			payload.Content.Text = truncateRunes(formatPlainMessage(ev), maxTextRunes)
			if secret := strings.TrimSpace(cfg.Secret); secret != "" {
				ts := strconv.FormatInt(eventTimestamp(ev).Unix(), 10)
				mac := hmac.New(sha256.New, []byte(ts+"\n"+secret))
				payload.Timestamp, payload.Sign = ts, base64.StdEncoding.EncodeToString(mac.Sum(nil))
			}
			return endpoint, payload, nil, nil
		},
		func(b []byte) (int, string, bool) {
			return decodeAPIError(b, func(r struct {
				Code          int    `json:"code"`
				Msg           string `json:"msg"`
				StatusCode    int    `json:"StatusCode"`
				StatusMessage string `json:"StatusMessage"`
			}) (int, string, bool) {
				if r.Code != 0 {
					return r.Code, r.Msg, true
				}
				if r.StatusCode != 0 {
					return r.StatusCode, r.StatusMessage, true
				}
				return 0, "", false
			})
		},
	)
}
func NewWeComChannel(cfg WeComConfig) Channel {
	return makePostChannel(ChannelWeCom, cfg.Enabled,
		func() error { _, err := validateWebhookURL(cfg.WebhookURL, "wecom"); return err },
		func(ev Event) (string, any, map[string]string, error) {
			endpoint, err := validateWebhookURL(cfg.WebhookURL, "wecom")
			if err != nil {
				return "", nil, nil, err
			}
			payload := struct {
				MsgType  string `json:"msgtype"`
				Markdown struct {
					Content string `json:"content"`
				} `json:"markdown"`
			}{MsgType: "markdown"}
			payload.Markdown.Content = formatWeComMarkdown(ev)
			return endpoint, payload, nil, nil
		},
		func(b []byte) (int, string, bool) {
			return decodeAPIError(b, func(r struct {
				ErrCode int    `json:"errcode"`
				ErrMsg  string `json:"errmsg"`
			}) (int, string, bool) {
				if r.ErrCode != 0 {
					return r.ErrCode, r.ErrMsg, true
				}
				return 0, "", false
			})
		},
	)
}
func NewWebhookChannel(cfg WebhookConfig) Channel {
	return makePostChannel(ChannelWebhook, cfg.Enabled,
		func() error { _, _, _, err := validateWebhookConfig(cfg); return err },
		func(ev Event) (string, any, map[string]string, error) {
			endpoint, headerName, headerValue, err := validateWebhookConfig(cfg)
			if err != nil {
				return "", nil, nil, err
			}
			var headers map[string]string
			if headerName != "" {
				headers = map[string]string{headerName: headerValue}
			}
			return endpoint, struct {
				EventType EventType `json:"eventType"`
				Severity  Severity  `json:"severity"`
				DedupKey  string    `json:"dedupKey"`
				Hostname  string    `json:"hostname"`
				Title     string    `json:"title"`
				Body      string    `json:"body"`
				Resolved  bool      `json:"resolved"`
				Timestamp string    `json:"timestamp"`
			}{ev.Type, cmp.Or(ev.Severity, SeverityInfo), ev.DedupKey, ev.Hostname, ev.Title, ev.Body, ev.Resolved, eventTimestamp(ev).Format(time.RFC3339)}, headers, nil
		},
		nil,
	)
}
func validateWebhookURL(raw, label string) (string, error) {
	if _, err := ValidateHTTPURL(raw); err != nil {
		return "", fmt.Errorf("invalid %s webhook url: %w", label, err)
	}
	return strings.TrimSpace(raw), nil
}
func validateWebhookConfig(cfg WebhookConfig) (string, string, string, error) {
	if _, err := ValidateHTTPURL(cfg.URL); err != nil {
		return "", "", "", fmt.Errorf("invalid webhook url: %w", err)
	}
	if err := cmp.Or(errIfNonEmpty(cfg.HeaderName, "header name", ValidateHeaderName), errIfNonEmpty(cfg.HeaderValue, "header value", ValidateHeaderValue)); err != nil {
		return "", "", "", err
	}
	return strings.TrimSpace(cfg.URL), cfg.HeaderName, cfg.HeaderValue, nil
}
func errIfNonEmpty(v, label string, fn func(string) error) error {
	if v == "" {
		return nil
	}
	if err := fn(v); err != nil {
		return fmt.Errorf("invalid webhook %s: %w", label, err)
	}
	return nil
}
func formatWeComMarkdown(ev Event) string {
	emoji, label := severityBadge(ev)
	color := "comment"
	if ev.Resolved {
		color = "info"
	} else if ev.Severity == SeverityCritical || ev.Severity == SeverityWarn {
		color = "warning"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### %s <font color=\"%s\">[%s]</font> %s", emoji, color, label, cmp.Or(strings.TrimSpace(ev.Title), string(ev.Type), "SingCtl 通知"))
	if host := strings.TrimSpace(ev.Hostname); host != "" {
		fmt.Fprintf(&b, "\n> 主机：`%s`", host)
	}
	if ev.Type != "" {
		fmt.Fprintf(&b, "\n> 事件：`%s`", ev.Type)
	}
	if body := strings.TrimSpace(ev.Body); body != "" {
		fmt.Fprintf(&b, "\n> 详情：%s", body)
	}
	fmt.Fprintf(&b, "\n> 时间：%s", eventTimestamp(ev).Format(time.RFC3339))
	return truncateBytesUTF8(b.String(), maxWeComMarkdownBytes)
}

type channelFactory struct {
	name       string
	configured func(Options) bool
	validate   func(Options) error
	build      func(Options) Channel
}

var channelFactories = []channelFactory{
	{ChannelTelegram, func(o Options) bool { return o.Telegram.Enabled }, func(o Options) error { _, _, err := validateTelegramConfig(o.Telegram); return err }, func(o Options) Channel { return NewTelegramChannel(o.Telegram) }},
	{ChannelBark, func(o Options) bool { return o.Bark.Enabled }, func(o Options) error { _, _, _, err := validateBarkConfig(o.Bark); return err }, func(o Options) Channel { return NewBarkChannel(o.Bark) }},
	{ChannelFeishu, func(o Options) bool { return o.Feishu.Enabled }, func(o Options) error { _, err := validateWebhookURL(o.Feishu.WebhookURL, "feishu"); return err }, func(o Options) Channel { return NewFeishuChannel(o.Feishu) }},
	{ChannelWeCom, func(o Options) bool { return o.WeCom.Enabled }, func(o Options) error { _, err := validateWebhookURL(o.WeCom.WebhookURL, "wecom"); return err }, func(o Options) Channel { return NewWeComChannel(o.WeCom) }},
	{ChannelWebhook, func(o Options) bool { return o.Webhook.Enabled }, func(o Options) error { _, _, _, err := validateWebhookConfig(o.Webhook); return err }, func(o Options) Channel { return NewWebhookChannel(o.Webhook) }},
}

func BuildChannels(opts Options) []Channel {
	channels := make([]Channel, 0, len(channelFactories))
	for _, f := range channelFactories {
		if ch := f.build(opts); ch != nil && ch.Enabled() {
			channels = append(channels, ch)
		}
	}
	return channels
}
func KnownChannelNames() []string {
	names := make([]string, len(channelFactories))
	for i, f := range channelFactories {
		names[i] = f.name
	}
	return names
}
func hasControlChars(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
func ValidateHTTPURL(raw string) (*url.URL, error) {
	if hasControlChars(raw) {
		return nil, errors.New("url contains control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported url scheme %q (only http/https allowed)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("url missing host")
	}
	return u, nil
}
func ValidateHeaderName(name string) error {
	if name == "" {
		return errors.New("header name is empty")
	}
	for i := range len(name) {
		if b := name[i]; !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0) {
			return fmt.Errorf("header name contains invalid character %q", b)
		}
	}
	return nil
}

func ValidateHeaderValue(val string) error {
	for i := range len(val) {
		if b := val[i]; (b < 0x20 && b != '\t') || b == 0x7f {
			return errors.New("header value contains control characters")
		}
	}
	return nil
}

func redactURLError(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		safeURL := "***"
		if u, parseErr := url.Parse(ue.URL); parseErr == nil && u.Scheme != "" && u.Host != "" {
			safeURL = u.Scheme + "://" + u.Host + "/***"
		}
		return fmt.Errorf("%s %s: %w", ue.Op, safeURL, ue.Err)
	}
	return err
}

func resolveHTTPClient(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{
		Timeout: DefaultSendTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			_, err := ValidateHTTPURL(req.URL.String())
			return err
		},
	}
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, payload any, extraHeaders map[string]string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := ValidateHTTPURL(endpoint); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, redactURLError(err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", notifyUserAgent)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := resolveHTTPClient(client).Do(req)
	if err != nil {
		return nil, redactURLError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, redactURLError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := truncateRunes(strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(string(body))), maxErrorSnippetRunes)
		if snippet == "" {
			return nil, fmt.Errorf("http status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("http status %d: %s", resp.StatusCode, snippet)
	}
	return body, nil
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func truncateBytesUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		return s[:maxBytes]
	}
	limit, cut := maxBytes-3, 0
	for idx := range s {
		if idx > limit {
			break
		}
		cut = idx
	}
	return s[:cut] + "..."
}

func severityBadge(ev Event) (string, string) {
	if ev.Resolved {
		return "✅", "已恢复"
	}
	switch ev.Severity {
	case SeverityCritical:
		return "🔴", "严重"
	case SeverityWarn:
		return "🟡", "警告"
	default:
		return "ℹ️", "通知"
	}
}

func eventTimestamp(ev Event) time.Time {
	if !ev.Timestamp.IsZero() {
		return ev.Timestamp
	}
	return time.Now()
}

func formatPlainTitle(ev Event) string {
	emoji, label := severityBadge(ev)
	return fmt.Sprintf("%s [%s] %s", emoji, label, cmp.Or(strings.TrimSpace(ev.Title), string(ev.Type), "SingCtl 通知"))
}

func formatPlainMessage(ev Event) string {
	var b strings.Builder
	b.WriteString(formatPlainTitle(ev))
	if host := strings.TrimSpace(ev.Hostname); host != "" {
		b.WriteString("\n主机: " + host)
	}
	if ev.Type != "" {
		b.WriteString("\n事件: " + string(ev.Type))
	}
	if body := strings.TrimSpace(ev.Body); body != "" {
		b.WriteString("\n详情: " + body)
	}
	b.WriteString("\n时间: " + eventTimestamp(ev).Format(time.RFC3339))
	return b.String()
}
