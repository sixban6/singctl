// 文件职责：负责 SubHub 订阅原始载荷（URI 列表 / Base64 / Sing-box JSON / Clash YAML）的策略链解码、链路归一化与类型安全转换。
package subhub

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/sixban6/singgen/pkg/model"
	"github.com/sixban6/singgen/pkg/singgen"
	"gopkg.in/yaml.v3"
	"math"
	"net/url"
	"strconv"
	"strings"
)

type SubscriptionPayloadDecoder struct {
	Name   string
	Match  func(text string) bool
	Decode func(ctx context.Context, text string) ([]model.Node, []string)
}
type subscriptionPayloadDecoder = SubscriptionPayloadDecoder

func ParseRawSubscriptionPayload(ctx context.Context, raw []byte) ([]model.Node, []string) {
	return DecodeRawSubscriptionWithChain(ctx, raw)
}
func DecodeRawSubscriptionWithChain(ctx context.Context, raw []byte, extraDecoders ...SubscriptionPayloadDecoder) ([]model.Node, []string) {
	if len(raw) == 0 || len(raw) > maxRemoteSubBytes {
		return nil, nil
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, nil
	}
	if decoded, ok := decodeBase64Flexible(text); ok {
		text = strings.TrimSpace(decoded)
	}
	chain := append(append(make([]subscriptionPayloadDecoder, 0, len(extraDecoders)+3), extraDecoders...), defaultPayloadDecoders()...)
	for _, dec := range chain {
		_ = dec.Name
		if dec.Match != nil && !dec.Match(text) {
			continue
		}
		if nodes, uris := dec.Decode(ctx, text); len(nodes) > 0 || len(uris) > 0 {
			return nodes, uris
		}
	}
	return nil, nil
}
func defaultPayloadDecoders() []subscriptionPayloadDecoder {
	nodesAndURIs := func(nodes []model.Node) ([]model.Node, []string) {
		if len(nodes) == 0 {
			return nil, nil
		}
		uris := make([]string, 0, len(nodes))
		for _, n := range nodes {
			if u := NodeToURI(n); u != "" {
				uris = append(uris, u)
			}
		}
		return nodes, uris
	}
	return []subscriptionPayloadDecoder{
		{Name: "uri_lines", Match: func(t string) bool { return strings.Contains(t, "://") }, Decode: decodeURILinesPayload},
		{Name: "singbox_json", Match: func(t string) bool { return strings.HasPrefix(t, "{") && strings.Contains(t, `"outbounds"`) }, Decode: func(_ context.Context, t string) ([]model.Node, []string) {
			return nodesAndURIs(parseSingBoxJSONOutbounds(t))
		}},
		{Name: "clash_yaml", Match: func(t string) bool { return strings.Contains(t, "proxies:") }, Decode: func(_ context.Context, t string) ([]model.Node, []string) {
			return nodesAndURIs(parseClashYAMLProxies(t))
		}},
	}
}
func decodeURILinesPayload(ctx context.Context, text string) ([]model.Node, []string) {
	var uris []string
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "//") && hasSupportedScheme(l) {
			uris = append(uris, normalizeShareURI(l))
		}
	}
	if len(uris) == 0 {
		return nil, nil
	}
	parser := singgen.NewContextParser(singgen.GenerateOptions{})
	if nodes, err := parser.Parse(ctx, []byte(strings.Join(uris, "\n"))); err == nil && len(nodes) > 0 {
		return nodes, uris
	}
	var lineNodes []model.Node
	for _, u := range uris {
		if n, err := parser.Parse(ctx, []byte(u)); err == nil && len(n) > 0 {
			lineNodes = append(lineNodes, n...)
		}
	}
	return lineNodes, uris
}
func hasSupportedScheme(line string) bool { return defaultProtocols.HasSupportedScheme(line) }
func encodeSSCred(plain []byte) string {
	return strings.ReplaceAll(base64.RawStdEncoding.EncodeToString(plain), "/", "%2F")
}
func decodeRawBase64Bytes(s string) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if compact == "" {
		return nil, false
	}
	stripped := strings.TrimRight(compact, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.URLEncoding} {
		target := compact
		if enc == base64.RawStdEncoding || enc == base64.RawURLEncoding {
			target = stripped
		}
		if b, err := enc.DecodeString(target); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}
func DecodeBase64Flexible(s string) (string, bool) { return decodeBase64Flexible(s) }
func decodeBase64Flexible(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.Contains(trimmed, "://") || strings.Contains(trimmed, "proxies:") || strings.HasPrefix(trimmed, "{") {
		return "", false
	}
	if b, ok := decodeRawBase64Bytes(trimmed); ok {
		if decoded := string(b); strings.Contains(decoded, "://") || strings.Contains(decoded, "proxies:") || strings.Contains(decoded, `"outbounds"`) {
			return decoded, true
		}
	}
	return "", false
}
func NormalizeShareURI(rawLine string) string { return normalizeShareURI(rawLine) }
func normalizeShareURI(rawLine string) string {
	line := strings.TrimSpace(rawLine)
	if line == "" || strings.HasPrefix(strings.ToLower(line), "vmess://") {
		return line
	}
	unesc := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	mainPart, frag, hasFrag := line, "", false
	if before, after, ok := strings.Cut(line, "#"); ok {
		mainPart, frag, hasFrag = before, after, true
		if strings.ContainsFunc(frag, func(r rune) bool { return r <= ' ' || r >= 128 }) {
			frag = url.PathEscape(unesc(frag))
		}
	}
	if strings.HasPrefix(strings.ToLower(line), "ss://") {
		beforeQuery, querySuffix := mainPart, ""
		if bq, qs, ok := strings.Cut(mainPart, "?"); ok {
			beforeQuery, querySuffix = bq, "?"+qs
		}
		ssBody := beforeQuery[5:]
		if lastAt := strings.LastIndexByte(ssBody, '@'); lastAt < 0 {
			if decoded, ok := decodeRawBase64Bytes(unesc(ssBody)); ok {
				if decStr := string(decoded); strings.LastIndexByte(decStr, '@') > 0 {
					if at := strings.LastIndexByte(decStr, '@'); strings.Contains(decStr[:at], ":") {
						mainPart = "ss://" + encodeSSCred([]byte(decStr[:at])) + "@" + decStr[at+1:] + querySuffix
					}
				}
			}
		} else if userPart, hostPort := ssBody[:lastAt], ssBody[lastAt+1:]; !strings.Contains(userPart, ":") && strings.ContainsAny(userPart, "-_") {
			if decoded, ok := decodeRawBase64Bytes(unesc(userPart)); ok && strings.Contains(string(decoded), ":") {
				mainPart = "ss://" + encodeSSCred(decoded) + "@" + hostPort + querySuffix
			}
		}
	}
	if hasFrag {
		return mainPart + "#" + frag
	}
	return mainPart
}
func appendALPN(dst []string, v any) []string {
	switch alpn := v.(type) {
	case []any:
		for _, item := range alpn {
			if s := asString(item); s != "" {
				dst = append(dst, s)
			}
		}
	case string:
		if s := strings.TrimSpace(alpn); s != "" {
			dst = append(dst, s)
		}
	}
	return dst
}
func parseSingBoxJSONOutbounds(jsonText string) []model.Node {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if json.Unmarshal([]byte(jsonText), &doc) != nil || len(doc.Outbounds) == 0 {
		return nil
	}
	var nodes []model.Node
	for _, ob := range doc.Outbounds {
		typ := strings.ToLower(asString(ob["type"]))
		switch typ {
		case "", "direct", "block", "dns", "selector", "urltest":
			continue
		}
		server, port := asString(ob["server"]), asUint16(ob["server_port"])
		if server == "" || port == 0 {
			continue
		}
		n := model.Node{Tag: asString(ob["tag"]), Addr: server, Port: port, Extra: make(map[string]any)}
		if tlsObj, ok := ob["tls"].(map[string]any); ok {
			n.Security.TLS, n.Security.SkipVerify, n.Security.ServerName = asBool(tlsObj["enabled"]), asBool(tlsObj["insecure"]), asString(tlsObj["server_name"])
			n.Security.ALPN = appendALPN(nil, tlsObj["alpn"])
			if utlsObj, ok := tlsObj["utls"].(map[string]any); ok {
				if fp := asString(utlsObj["fingerprint"]); fp != "" {
					n.Extra["fingerprint"] = fp
				}
			}
			if realityObj, ok := tlsObj["reality"].(map[string]any); ok {
				if pk := asString(realityObj["public_key"]); asBool(realityObj["enabled"]) || pk != "" {
					n.Security.TLS, n.Extra["security"], n.Extra["public_key"], n.Extra["short_id"] = true, "reality", pk, asString(realityObj["short_id"])
				}
			}
		}
		if trObj, ok := ob["transport"].(map[string]any); ok {
			n.Transport.Net, n.Transport.Path = asString(trObj["type"]), cmp.Or(asString(trObj["path"]), asString(trObj["service_name"]))
			switch h := trObj["host"].(type) {
			case string:
				n.Transport.Host = strings.TrimSpace(h)
			case []any:
				if len(h) > 0 {
					n.Transport.Host = asString(h[0])
				}
			}
			if n.Transport.Host == "" {
				if hdrs, ok := trObj["headers"].(map[string]any); ok {
					n.Transport.Host = cmp.Or(asString(hdrs["Host"]), asString(hdrs["host"]))
				}
			}
		}
		if defaultProtocols.DecodeSingBox(typ, ob, &n) {
			nodes = append(nodes, n)
		}
	}
	return nodes
}
func parseClashYAMLProxies(yamlText string) []model.Node {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if yaml.Unmarshal([]byte(yamlText), &doc) != nil || len(doc.Proxies) == 0 {
		return nil
	}
	var nodes []model.Node
	for _, p := range doc.Proxies {
		typ, server, port := strings.ToLower(asString(p["type"])), asString(p["server"]), asUint16(p["port"])
		if server == "" || port == 0 {
			continue
		}
		n := model.Node{Tag: asString(p["name"]), Addr: server, Port: port, Extra: make(map[string]any)}
		n.Security.SkipVerify, n.Security.ServerName, n.Security.ALPN = asBool(p["skip-cert-verify"]), cmp.Or(asString(p["servername"]), asString(p["sni"])), appendALPN(nil, p["alpn"])
		n.Transport.Net = asString(p["network"])
		if wsOpts, ok := p["ws-opts"].(map[string]any); ok {
			n.Transport.Path = asString(wsOpts["path"])
			if hdrs, ok := wsOpts["headers"].(map[string]any); ok {
				n.Transport.Host = asString(hdrs["Host"])
			}
		}
		if defaultProtocols.DecodeClash(typ, p, &n) {
			nodes = append(nodes, n)
		}
	}
	return nodes
}
func AsString(v any) string { return asString(v) }
func asString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x < -1e15 || x > 1e15 {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	default:
		return ""
	}
}
func asUint16(v any) uint16 {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	case float64:
		n = int64(x)
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			n = int64(p)
		}
	}
	if n > 0 && n <= 65535 {
		return uint16(n)
	}
	return 0
}
func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true") || x == "1"
	default:
		return false
	}
}
