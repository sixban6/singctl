// 文件职责：解析客户端 sing-box Clash API 监听端点与密钥、计算节点指纹并快照/恢复 Selector 选线状态。
package singbox

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"singctl/internal/common/netx"
	"singctl/internal/constant"
	"slices"
	"strings"
	"time"
)

type clashAPIConfig struct {
	Experimental *struct {
		ClashAPI *struct {
			ExternalController string `json:"external_controller"`
			Secret             string `json:"secret"`
		} `json:"clash_api"`
	} `json:"experimental"`
}

func readClashAPIConfig(sbConfigPath string) (clashAPIConfig, bool) {
	data, err := os.ReadFile(cmp.Or(strings.TrimSpace(sbConfigPath), constant.SingBoxConfigFile))
	if err != nil {
		return clashAPIConfig{}, false
	}
	var cfg clashAPIConfig
	if json.Unmarshal(data, &cfg) != nil || cfg.Experimental == nil || cfg.Experimental.ClashAPI == nil {
		return clashAPIConfig{}, false
	}
	return cfg, true
}
func ClashAPIEndpoints() []string { return ClashAPIEndpointsForConfig(constant.SingBoxConfigFile) }
func ClashAPIEndpointsForConfig(sbConfigPath string) []string {
	var out []string
	add := func(addr string) {
		if u := normalizeClashAddr(addr); u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	if cfg, ok := readClashAPIConfig(sbConfigPath); ok {
		add(cfg.Experimental.ClashAPI.ExternalController)
	}
	add("127.0.0.1:9090")
	if ni, err := netx.Get(); err == nil && ni.LANIPv4 != "" {
		add(ni.LANIPv4 + ":9090")
	}
	return out
}
func ClashAPISecret() string { return ClashAPISecretForConfig(constant.SingBoxConfigFile) }
func ClashAPISecretForConfig(sbConfigPath string) string {
	if cfg, ok := readClashAPIConfig(sbConfigPath); ok {
		return cfg.Experimental.ClashAPI.Secret
	}
	return ""
}
func normalizeClashAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "9090"
	}
	if host == "" || host == "0.0.0.0" || host == "[::]" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}
func ProxyOutboundsFingerprint(configJSON string) (hash string, proxyCount int, err error) {
	var root struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return "", 0, fmt.Errorf("parse sing-box config outbounds: %w", err)
	}
	proxies := make([]map[string]any, 0, len(root.Outbounds))
	for _, ob := range root.Outbounds {
		typ, _ := ob["type"].(string)
		switch strings.ToLower(strings.TrimSpace(typ)) {
		case "", "selector", "urltest", "direct", "block", "dns":
		default:
			proxies = append(proxies, ob)
		}
	}
	slices.SortFunc(proxies, func(a, b map[string]any) int {
		tagA, _ := a["tag"].(string)
		tagB, _ := b["tag"].(string)
		return cmp.Compare(tagA, tagB)
	})
	canonical, err := json.Marshal(proxies)
	if err != nil {
		return "", 0, fmt.Errorf("canonicalize proxy outbounds: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), len(proxies), nil
}

type clashProxiesResp struct {
	Proxies map[string]struct {
		Type string   `json:"type"`
		Now  string   `json:"now"`
		All  []string `json:"all"`
	} `json:"proxies"`
}

func fetchClashProxies(client *http.Client, secret string) (string, clashProxiesResp, bool) {
	for _, base := range ClashAPIEndpoints() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/proxies", nil)
		if err != nil {
			continue
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var parsed clashProxiesResp
		decErr := json.NewDecoder(resp.Body).Decode(&parsed)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && decErr == nil {
			return base, parsed, true
		}
	}
	return "", clashProxiesResp{}, false
}
func SnapshotClashSelections() map[string]string {
	_, parsed, ok := fetchClashProxies(&http.Client{Timeout: 2 * time.Second}, ClashAPISecret())
	if !ok {
		return nil
	}
	selections := make(map[string]string)
	for name, p := range parsed.Proxies {
		if strings.EqualFold(p.Type, "Selector") && strings.TrimSpace(p.Now) != "" {
			selections[name] = p.Now
		}
	}
	return selections
}
func RestoreClashSelections(selections map[string]string) {
	if len(selections) == 0 {
		return
	}
	client, secret := &http.Client{Timeout: 2 * time.Second}, ClashAPISecret()
	base, parsed, ok := fetchClashProxies(client, secret)
	if !ok {
		return
	}
	for group, desired := range selections {
		cur, exists := parsed.Proxies[group]
		if !exists || cur.Now == desired || !slices.Contains(cur.All, desired) {
			continue
		}
		body, _ := json.Marshal(map[string]string{"name": desired})
		putReq, err := http.NewRequestWithContext(context.Background(), http.MethodPut, base+"/proxies/"+url.PathEscape(group), bytes.NewReader(body))
		if err != nil {
			continue
		}
		putReq.Header.Set("Content-Type", "application/json")
		if secret != "" {
			putReq.Header.Set("Authorization", "Bearer "+secret)
		}
		if putResp, err := client.Do(putReq); err == nil {
			_ = putResp.Body.Close()
		}
	}
}
