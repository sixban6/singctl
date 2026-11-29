// 文件职责：定义 SubHub 多协议双向编解码契约（ProtocolCodec）、声明式 7 协议注册表与共享传输/TLS 序列化辅助。
package subhub

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/sixban6/singgen/pkg/model"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ProtocolCodec 描述单个代理协议在多格式入站解码与多客户端出站渲染上的正交能力钩子。
type ProtocolCodec struct {
	Type                string
	Aliases, URISchemes []string
	DecodeSingBox       func(ob map[string]any, n *model.Node) bool
	DecodeClash         func(p map[string]any, n *model.Node) bool
	EncodeURI           func(n model.Node, hostPort, escapedFrag string) string
	EncodeClash         func(n model.Node, base map[string]any, opts RenderOptions) (map[string]any, bool)
	EncodeSurgeLine     func(n model.Node, tag string, opts RenderOptions) (string, bool)
	EncodeLoonLine      func(n model.Node, tag string, opts RenderOptions) (string, bool)
}
type protocolCodec = ProtocolCodec

// ProtocolRegistry 维护协议及别名的快速查找表与受支持 URI Scheme 集合。
type ProtocolRegistry struct {
	byType     map[string]*ProtocolCodec
	uriSchemes []string
}

var defaultProtocols = NewProtocolRegistry(
	vlessCodec(), hysteria2Codec(), trojanCodec(), shadowsocksCodec(), vmessCodec(), tuicCodec(), anytlsCodec(),
)

// DefaultProtocols 返回内置 7 协议注册表只读实例。
func DefaultProtocols() *ProtocolRegistry { return defaultProtocols }

// NewProtocolRegistry 从一组 ProtocolCodec 构建新的协议注册表。
func NewProtocolRegistry(codecs ...ProtocolCodec) *ProtocolRegistry {
	reg := &ProtocolRegistry{byType: make(map[string]*ProtocolCodec, len(codecs)*2)}
	for i := range codecs {
		c := codecs[i]
		key := strings.ToLower(strings.TrimSpace(c.Type))
		if key == "" {
			continue
		}
		cp := &c
		reg.byType[key] = cp
		for _, alias := range c.Aliases {
			if ak := strings.ToLower(strings.TrimSpace(alias)); ak != "" {
				reg.byType[ak] = cp
			}
		}
		for _, scheme := range c.URISchemes {
			if sk := strings.ToLower(strings.TrimSpace(scheme)); sk != "" && !slices.Contains(reg.uriSchemes, sk) {
				reg.uriSchemes = append(reg.uriSchemes, sk)
			}
		}
	}
	return reg
}
func (r *ProtocolRegistry) Resolve(typ string) (*ProtocolCodec, bool) {
	if r == nil {
		return nil, false
	}
	c, ok := r.byType[strings.ToLower(strings.TrimSpace(typ))]
	return c, ok
}
func (r *ProtocolRegistry) HasSupportedScheme(line string) bool {
	if r == nil {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(line))
	return slices.ContainsFunc(r.uriSchemes, func(p string) bool { return strings.HasPrefix(lower, p) })
}
func (r *ProtocolRegistry) DecodeSingBox(typ string, ob map[string]any, n *model.Node) bool {
	if c, ok := r.Resolve(typ); ok && c.DecodeSingBox != nil && n != nil && c.DecodeSingBox(ob, n) {
		n.Type = c.Type
		return true
	}
	return false
}
func (r *ProtocolRegistry) DecodeClash(typ string, p map[string]any, n *model.Node) bool {
	if c, ok := r.Resolve(typ); ok && c.DecodeClash != nil && n != nil && c.DecodeClash(p, n) {
		n.Type = c.Type
		return true
	}
	return false
}
func (r *ProtocolRegistry) EncodeURI(n model.Node, hostPort, escapedFrag string) string {
	if c, ok := r.Resolve(n.Type); ok && c.EncodeURI != nil {
		return c.EncodeURI(n, hostPort, escapedFrag)
	}
	return ""
}
func (r *ProtocolRegistry) EncodeClash(n model.Node, base map[string]any, opts RenderOptions) (map[string]any, bool) {
	if c, ok := r.Resolve(n.Type); ok && c.EncodeClash != nil {
		return c.EncodeClash(n, base, opts)
	}
	return nil, false
}
func (r *ProtocolRegistry) EncodeSurgeLine(n model.Node, tag string, opts RenderOptions) (string, bool) {
	if c, ok := r.Resolve(n.Type); ok && c.EncodeSurgeLine != nil {
		return c.EncodeSurgeLine(n, tag, opts)
	}
	return "", false
}
func (r *ProtocolRegistry) EncodeLoonLine(n model.Node, tag string, opts RenderOptions) (string, bool) {
	if c, ok := r.Resolve(n.Type); ok && c.EncodeLoonLine != nil {
		return c.EncodeLoonLine(n, tag, opts)
	}
	return "", false
}
func nodeExtraString(n model.Node, key string) string {
	if n.Extra == nil {
		return ""
	}
	v, _ := n.Extra[key].(string)
	return v
}
func copyExtraStrings(src map[string]any, n *model.Node, keys ...string) {
	for _, k := range keys {
		if v := asString(src[k]); v != "" {
			n.Extra[k] = v
		}
	}
}
func setIfNonEmpty(m map[string]any, k, v string) {
	if v != "" {
		m[k] = v
	}
}
func qSetIf(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}
func decodePasswordTLS(src map[string]any, n *model.Node) bool {
	n.Password, n.Security.TLS = asString(src["password"]), true
	return true
}
func nodeObfs(n model.Node) (string, string, bool) {
	m, ok := n.Extra["obfs"].(map[string]string)
	return m["type"], m["password"], ok && m["type"] != ""
}
func applyClashTransport(p map[string]any, tr model.Transport) {
	netType := strings.ToLower(tr.Net)
	if netType == "" || netType == "tcp" {
		return
	}
	p["network"] = netType
	switch netType {
	case "ws":
		wsOpts := map[string]any{}
		setIfNonEmpty(wsOpts, "path", tr.Path)
		if tr.Host != "" {
			wsOpts["headers"] = map[string]string{"Host": tr.Host}
		}
		if len(wsOpts) > 0 {
			p["ws-opts"] = wsOpts
		}
	case "grpc":
		if tr.Path != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": tr.Path}
		}
	}
}
func applyClashTLSFields(p map[string]any, sec model.Security, sniKey string, defaultALPN []string) {
	p["skip-cert-verify"] = sec.SkipVerify
	setIfNonEmpty(p, sniKey, sec.ServerName)
	if len(sec.ALPN) > 0 {
		p["alpn"] = sec.ALPN
	} else if len(defaultALPN) > 0 {
		p["alpn"] = defaultALPN
	}
}
func appendSurgeSNIAndSkipVerify(parts []string, sec model.Security) []string {
	if sec.ServerName != "" {
		parts = append(parts, "sni="+sec.ServerName)
	}
	if sec.SkipVerify {
		parts = append(parts, "skip-cert-verify=true")
	}
	return parts
}
func formatLoonLine(tag, proto string, n model.Node, cred string) string {
	parts := []string{tag + " = " + proto, n.Addr, strconv.Itoa(int(n.Port)), `"` + cred + `"`}
	if n.Security.ServerName != "" {
		parts = append(parts, "tls-name="+n.Security.ServerName)
	}
	return strings.Join(append(parts, fmt.Sprintf("skip-cert-verify=%t", n.Security.SkipVerify), "udp=true"), ", ")
}
func formatSurgeLine(tag, proto string, n model.Node, extra ...string) string {
	return strings.Join(appendSurgeSNIAndSkipVerify(append([]string{tag + " = " + proto, n.Addr, strconv.Itoa(int(n.Port))}, extra...), n.Security), ", ")
}
func baseTLSQuery(sec model.Security, insecureKey string, emitZero bool) url.Values {
	q := url.Values{}
	qSetIf(q, "sni", sec.ServerName)
	if len(sec.ALPN) > 0 {
		q.Set("alpn", strings.Join(sec.ALPN, ","))
	}
	if sec.SkipVerify {
		q.Set(insecureKey, "1")
	} else if emitZero {
		q.Set(insecureKey, "0")
	}
	return q
}
func vlessCodec() protocolCodec {
	return protocolCodec{
		Type: "vless", URISchemes: []string{"vless://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool {
			n.UUID = asString(ob["uuid"])
			copyExtraStrings(ob, n, "flow")
			return true
		},
		DecodeClash: func(p map[string]any, n *model.Node) bool {
			n.UUID, n.Security.TLS = asString(p["uuid"]), asBool(p["tls"])
			copyExtraStrings(p, n, "flow")
			if fp := asString(p["client-fingerprint"]); fp != "" {
				n.Extra["fingerprint"] = fp
			}
			if ro, ok := p["reality-opts"].(map[string]any); ok {
				n.Security.TLS = true
				n.Extra["security"], n.Extra["public_key"], n.Extra["short_id"] = "reality", asString(ro["public-key"]), asString(ro["short-id"])
			}
			return true
		},
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["uuid"] = "vless", n.UUID
			setIfNonEmpty(p, "flow", nodeExtraString(n, "flow"))
			if n.Security.TLS {
				p["tls"] = true
				applyClashTLSFields(p, n.Security, "servername", nil)
				p["client-fingerprint"] = cmp.Or(nodeExtraString(n, "fingerprint"), "chrome")
				if nodeExtraString(n, "security") == "reality" {
					ro := map[string]any{}
					setIfNonEmpty(ro, "public-key", nodeExtraString(n, "public_key"))
					setIfNonEmpty(ro, "short-id", nodeExtraString(n, "short_id"))
					p["reality-opts"] = ro
				}
			}
			applyClashTransport(p, n.Transport)
			return p, true
		},
		EncodeLoonLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			parts := []string{tag + " = VLESS", n.Addr, strconv.Itoa(int(n.Port)), `"` + n.UUID + `"`, "transport=tcp"}
			if flow := nodeExtraString(n, "flow"); flow != "" {
				parts = append(parts, "flow="+flow)
			}
			if n.Security.TLS {
				parts = append(parts, "over-tls=true")
				if n.Security.ServerName != "" {
					parts = append(parts, "tls-name="+n.Security.ServerName)
				}
				parts = append(parts, fmt.Sprintf("skip-cert-verify=%t", n.Security.SkipVerify))
				if nodeExtraString(n, "security") == "reality" {
					if pk := nodeExtraString(n, "public_key"); pk != "" {
						parts = append(parts, fmt.Sprintf(`public-key="%s"`, pk))
					}
					if sid := nodeExtraString(n, "short_id"); sid != "" {
						parts = append(parts, "short-id="+sid)
					}
				}
			}
			return strings.Join(append(parts, "udp=true"), ", "), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			q := baseTLSQuery(n.Security, "allowInsecure", false)
			q.Set("encryption", "none")
			q.Set("type", cmp.Or(n.Transport.Net, "tcp"))
			qSetIf(q, "flow", nodeExtraString(n, "flow"))
			if nodeExtraString(n, "security") == "reality" {
				q.Del("allowInsecure")
				q.Set("security", "reality")
				qSetIf(q, "pbk", nodeExtraString(n, "public_key"))
				qSetIf(q, "sid", nodeExtraString(n, "short_id"))
				q.Set("fp", cmp.Or(nodeExtraString(n, "fingerprint"), "chrome"))
			} else if n.Security.TLS {
				q.Set("security", "tls")
			}
			qSetIf(q, "host", n.Transport.Host)
			qSetIf(q, "path", n.Transport.Path)
			return fmt.Sprintf("vless://%s@%s?%s#%s", url.PathEscape(n.UUID), hostPort, q.Encode(), frag)
		},
	}
}
func setDecodedObfs(n *model.Node, obfsType, password string) {
	if obfsType != "" {
		n.Extra["obfs"] = map[string]string{"type": obfsType, "password": password}
	}
}
func hysteria2Codec() protocolCodec {
	return protocolCodec{
		Type: "hysteria2", URISchemes: []string{"hysteria2://", "hy2://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool {
			decodePasswordTLS(ob, n)
			if obfsObj, ok := ob["obfs"].(map[string]any); ok {
				setDecodedObfs(n, asString(obfsObj["type"]), asString(obfsObj["password"]))
			}
			return true
		},
		DecodeClash: func(p map[string]any, n *model.Node) bool {
			decodePasswordTLS(p, n)
			setDecodedObfs(n, asString(p["obfs"]), asString(p["obfs-password"]))
			return true
		},
		EncodeClash: func(n model.Node, p map[string]any, opts RenderOptions) (map[string]any, bool) {
			p["type"], p["password"] = "hysteria2", n.Password
			applyClashTLSFields(p, n.Security, "sni", nil)
			if ot, opw, ok := nodeObfs(n); ok {
				p["obfs"] = ot
				setIfNonEmpty(p, "obfs-password", opw)
			}
			if opts.UpMbps > 0 {
				p["up"] = fmt.Sprintf("%d Mbps", opts.UpMbps)
			}
			if opts.DownMbps > 0 {
				p["down"] = fmt.Sprintf("%d Mbps", opts.DownMbps)
			}
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, opts RenderOptions) (string, bool) {
			parts := appendSurgeSNIAndSkipVerify([]string{tag + " = hysteria2", n.Addr, strconv.Itoa(int(n.Port)), "password=" + n.Password}, n.Security)
			if opts.DownMbps > 0 {
				parts = append(parts, fmt.Sprintf("download-bandwidth=%d", opts.DownMbps))
			}
			return strings.Join(parts, ", "), true
		},
		EncodeLoonLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return formatLoonLine(tag, "Hysteria2", n, n.Password), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			q := baseTLSQuery(n.Security, "insecure", true)
			if ot, opw, ok := nodeObfs(n); ok {
				q.Set("obfs", ot)
				qSetIf(q, "obfs-password", opw)
			}
			return fmt.Sprintf("hysteria2://%s@%s/?%s#%s", url.User(n.Password).String(), hostPort, q.Encode(), frag)
		},
	}
}
func trojanCodec() protocolCodec {
	return protocolCodec{
		Type: "trojan", URISchemes: []string{"trojan://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool { return decodePasswordTLS(ob, n) },
		DecodeClash:   func(p map[string]any, n *model.Node) bool { return decodePasswordTLS(p, n) },
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["password"] = "trojan", n.Password
			applyClashTLSFields(p, n.Security, "sni", nil)
			applyClashTransport(p, n.Transport)
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return formatSurgeLine(tag, "trojan", n, "password="+n.Password), true
		},
		EncodeLoonLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return formatLoonLine(tag, "trojan", n, n.Password), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			q := baseTLSQuery(n.Security, "allowInsecure", false)
			if n.Transport.Net != "" && n.Transport.Net != "tcp" {
				q.Set("type", n.Transport.Net)
				qSetIf(q, "host", n.Transport.Host)
				qSetIf(q, "path", n.Transport.Path)
			}
			return fmt.Sprintf("trojan://%s@%s?%s#%s", url.User(n.Password).String(), hostPort, q.Encode(), frag)
		},
	}
}
func shadowsocksCodec() protocolCodec {
	ssMethod := func(n model.Node) string { return cmp.Or(nodeExtraString(n, "method"), "aes-256-gcm") }
	return protocolCodec{
		Type: "shadowsocks", Aliases: []string{"ss"}, URISchemes: []string{"ss://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool {
			n.Password, n.Extra["method"] = asString(ob["password"]), cmp.Or(asString(ob["method"]), "aes-256-gcm")
			return true
		},
		DecodeClash: func(p map[string]any, n *model.Node) bool {
			n.Password, n.Extra["method"] = asString(p["password"]), asString(p["cipher"])
			return true
		},
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["cipher"], p["password"] = "ss", ssMethod(n), n.Password
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return strings.Join([]string{tag + " = ss", n.Addr, strconv.Itoa(int(n.Port)), "encrypt-method=" + ssMethod(n), "password=" + n.Password, "udp-relay=true"}, ", "), true
		},
		EncodeLoonLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return strings.Join([]string{tag + " = Shadowsocks", n.Addr, strconv.Itoa(int(n.Port)), ssMethod(n), `"` + n.Password + `"`, "udp=true"}, ", "), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			return fmt.Sprintf("ss://%s@%s#%s", encodeSSCred([]byte(ssMethod(n)+":"+n.Password)), hostPort, frag)
		},
	}
}
func vmessCodec() protocolCodec {
	return protocolCodec{
		Type: "vmess", URISchemes: []string{"vmess://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool { n.UUID = asString(ob["uuid"]); return true },
		DecodeClash: func(p map[string]any, n *model.Node) bool {
			n.UUID, n.Security.TLS = asString(p["uuid"]), asBool(p["tls"])
			return true
		},
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["uuid"], p["alterId"], p["cipher"] = "vmess", n.UUID, 0, "auto"
			if n.Security.TLS {
				p["tls"], p["skip-cert-verify"] = true, n.Security.SkipVerify
				setIfNonEmpty(p, "servername", n.Security.ServerName)
			}
			applyClashTransport(p, n.Transport)
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			parts := []string{tag + " = vmess", n.Addr, strconv.Itoa(int(n.Port)), "username=" + n.UUID, "vmess-aead=true"}
			if n.Security.TLS {
				parts = append(parts, "tls=true")
				if n.Security.ServerName != "" {
					parts = append(parts, "sni="+n.Security.ServerName)
				}
			}
			return strings.Join(parts, ", "), true
		},
		EncodeURI: func(n model.Node, _, _ string) string {
			dto := map[string]any{"v": "2", "ps": n.Tag, "add": n.Addr, "port": strconv.Itoa(int(n.Port)), "id": n.UUID, "aid": "0", "scy": "auto", "net": cmp.Or(n.Transport.Net, "tcp"), "type": "none", "host": n.Transport.Host, "path": n.Transport.Path, "tls": "", "sni": n.Security.ServerName}
			if n.Security.TLS {
				dto["tls"] = "tls"
			}
			if len(n.Security.ALPN) > 0 {
				dto["alpn"] = strings.Join(n.Security.ALPN, ",")
			}
			raw, err := json.Marshal(dto)
			if err != nil {
				return ""
			}
			return "vmess://" + base64.StdEncoding.EncodeToString(raw)
		},
	}
}
func tuicCodec() protocolCodec {
	return protocolCodec{
		Type: "tuic", URISchemes: []string{"tuic://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool {
			n.UUID = asString(ob["uuid"])
			copyExtraStrings(ob, n, "congestion_control", "udp_relay_mode")
			return decodePasswordTLS(ob, n)
		},
		DecodeClash: func(p map[string]any, n *model.Node) bool {
			n.UUID = asString(p["uuid"])
			return decodePasswordTLS(p, n)
		},
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["uuid"], p["password"] = "tuic", n.UUID, n.Password
			applyClashTLSFields(p, n.Security, "sni", []string{"h3"})
			setIfNonEmpty(p, "congestion-controller", nodeExtraString(n, "congestion_control"))
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			parts := []string{tag + " = tuic-v5", n.Addr, strconv.Itoa(int(n.Port)), "uuid=" + n.UUID, "password=" + n.Password}
			if n.Security.ServerName != "" {
				parts = append(parts, "sni="+n.Security.ServerName)
			}
			return strings.Join(parts, ", "), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			q := baseTLSQuery(n.Security, "insecure", false)
			for _, k := range []string{"congestion_control", "udp_relay_mode"} {
				qSetIf(q, k, nodeExtraString(n, k))
			}
			return fmt.Sprintf("tuic://%s@%s/?%s#%s", url.UserPassword(n.UUID, n.Password).String(), hostPort, q.Encode(), frag)
		},
	}
}
func anytlsCodec() protocolCodec {
	return protocolCodec{
		Type: "anytls", URISchemes: []string{"anytls://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool {
			copyExtraStrings(ob, n, "idle_session_check_interval", "idle_session_timeout")
			if minIdle := asUint16(ob["min_idle_session"]); minIdle > 0 {
				n.Extra["min_idle_session"] = int(minIdle)
			}
			return decodePasswordTLS(ob, n)
		},
		DecodeClash: func(p map[string]any, n *model.Node) bool { return decodePasswordTLS(p, n) },
		EncodeClash: func(n model.Node, p map[string]any, _ RenderOptions) (map[string]any, bool) {
			p["type"], p["password"], p["client-fingerprint"] = "anytls", n.Password, "chrome"
			applyClashTLSFields(p, n.Security, "sni", nil)
			return p, true
		},
		EncodeSurgeLine: func(n model.Node, tag string, _ RenderOptions) (string, bool) {
			return formatSurgeLine(tag, "anytls", n, "password="+n.Password), true
		},
		EncodeURI: func(n model.Node, hostPort, frag string) string {
			q := baseTLSQuery(n.Security, "insecure", true)
			for _, k := range []string{"idle_session_check_interval", "idle_session_timeout", "min_idle_session"} {
				if val := strings.TrimSpace(fmt.Sprint(n.Extra[k])); val != "" && val != "<nil>" && val != "0" {
					q.Set(k, val)
				}
			}
			return fmt.Sprintf("anytls://%s@%s/?%s#%s", url.User(n.Password).String(), hostPort, q.Encode(), frag)
		},
	}
}
