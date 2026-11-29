package fleet

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"

type CloudflareDNSClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

func NewCloudflareDNSClient() *CloudflareDNSClient {
	return &CloudflareDNSClient{BaseURL: defaultCloudflareAPIBase, HTTPClient: &http.Client{Timeout: 12 * time.Second}}
}

type CFZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type CFDNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
}
type cfEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result T `json:"result"`
}

func (c *CloudflareDNSClient) baseURL() string {
	return strings.TrimRight(cmp.Or(strings.TrimSpace(c.BaseURL), defaultCloudflareAPIBase), "/")
}
func (c *CloudflareDNSClient) client() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 12 * time.Second}
}
func (c *CloudflareDNSClient) doJSON(ctx context.Context, token, method, path string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("请求 Cloudflare API 失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取 Cloudflare 响应失败: %w", err)
	}
	if out == nil {
		if resp.StatusCode >= 400 {
			return fmt.Errorf("Cloudflare API 返回 HTTP %d", resp.StatusCode)
		}
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("解析 Cloudflare 响应失败 (HTTP %d): %w", resp.StatusCode, err)
	}
	return nil
}
func cfFirstErr[T any](env cfEnvelope[T], fallback string) error {
	if len(env.Errors) > 0 && strings.TrimSpace(env.Errors[0].Message) != "" {
		return fmt.Errorf("%s: %s", fallback, env.Errors[0].Message)
	}
	return errors.New(fallback)
}
func trimZoneDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}
func doCFEnvelope[T any](c *CloudflareDNSClient, ctx context.Context, token, method, path string, reqBody any, failMsg string) (T, error) {
	var env cfEnvelope[T]
	if err := c.doJSON(ctx, token, method, path, reqBody, &env); err != nil {
		return env.Result, err
	}
	if !env.Success {
		return env.Result, cfFirstErr(env, failMsg)
	}
	return env.Result, nil
}
func (c *CloudflareDNSClient) ListActiveZones(ctx context.Context, token string) ([]CFZone, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("Cloudflare API Token 为空")
	}
	return doCFEnvelope[[]CFZone](c, ctx, token, http.MethodGet, "/zones?status=active&per_page=50", nil, "Cloudflare Zone 查询失败（请确认 Token 具备 Zone.DNS 权限）")
}
func (c *CloudflareDNSClient) FindZone(ctx context.Context, token, domainHint string, strictMatch bool) (*CFZone, error) {
	zones, err := c.ListActiveZones(ctx, token)
	if err != nil {
		return nil, err
	}
	if len(zones) == 0 {
		return nil, errors.New("当前 Cloudflare Token 名下未找到任何活跃域名 Zone")
	}
	hint := trimZoneDomain(domainHint)
	var best *CFZone
	for i := range zones {
		zn := trimZoneDomain(zones[i].Name)
		if zn != "" && (hint == zn || strings.HasSuffix(hint, "."+zn)) && (best == nil || len(zn) > len(best.Name)) {
			cp := zones[i]
			cp.Name = zn
			best = &cp
		}
	}
	if best != nil {
		return best, nil
	}
	if !strictMatch && len(zones) == 1 {
		cp := zones[0]
		cp.Name = trimZoneDomain(cp.Name)
		return &cp, nil
	}
	if strictMatch {
		return nil, fmt.Errorf("域名 %q 不属于当前 Cloudflare Token 可管理的任何 Zone", domainHint)
	}
	return nil, fmt.Errorf("无法从主控域名 %q 自动匹配 Cloudflare 根域名，请显式指定 --domain", domainHint)
}
func resolveTargetRecordIP(host string) (ipStr, recType string, err error) {
	h := strings.TrimSpace(host)
	if parsed := net.ParseIP(h); parsed != nil {
		if parsed.To4() != nil {
			return parsed.String(), "A", nil
		}
		return parsed.String(), "AAAA", nil
	}
	ips, lErr := net.LookupIP(h)
	if lErr != nil || len(ips) == 0 {
		return "", "", fmt.Errorf("无法解析主机地址 %q 的公网 IP: %v", h, lErr)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), "A", nil
		}
	}
	return ips[0].String(), "AAAA", nil
}
func (c *CloudflareDNSClient) listRecordsByName(ctx context.Context, token, zoneID, fqdn string) ([]CFDNSRecord, error) {
	q := url.Values{"name": {strings.ToLower(strings.TrimSpace(fqdn))}, "per_page": {"20"}}
	return doCFEnvelope[[]CFDNSRecord](c, ctx, token, http.MethodGet, "/zones/"+zoneID+"/dns_records?"+q.Encode(), nil, "查询 Cloudflare DNS 记录失败")
}
func (c *CloudflareDNSClient) createOrUpdateRecord(ctx context.Context, token, zoneID, existingID, recType, fqdn, ipStr string) error {
	payload := map[string]any{"type": recType, "name": fqdn, "content": ipStr, "ttl": 60, "proxied": false, "comment": "Managed by SingCtl Fleet"}
	method, path := http.MethodPost, "/zones/"+zoneID+"/dns_records"
	if existingID != "" {
		method, path = http.MethodPut, "/zones/"+zoneID+"/dns_records/"+existingID
	}
	_, err := doCFEnvelope[CFDNSRecord](c, ctx, token, method, path, payload, fmt.Sprintf("写入 DNS 记录 [%s -> %s] 失败", fqdn, ipStr))
	return err
}
func buildCDNCandidates(label, zoneName string) []string {
	basePrefix := cmp.Or(trailingDigitRe.ReplaceAllString(label, ""), "node")
	candidates := []string{fmt.Sprintf("%s.cdn.%s", label, zoneName)}
	for i := 1; i <= 9; i++ {
		if cand := fmt.Sprintf("%s%d.cdn.%s", basePrefix, i, zoneName); !strings.EqualFold(cand, candidates[0]) {
			candidates = append(candidates, cand)
		}
	}
	if flCand := fmt.Sprintf("fl-%s.cdn.%s", label, zoneName); !strings.EqualFold(flCand, candidates[0]) {
		candidates = append(candidates, flCand)
	}
	return candidates
}
func inspectCandidateRecords(records []CFDNSRecord, recType, ipStr string) (conflict bool, matchID string, needsDeproxy bool) {
	for _, r := range records {
		switch rt := strings.ToUpper(strings.TrimSpace(r.Type)); rt {
		case "CNAME":
			return true, "", false
		case "A", "AAAA":
			if rt != recType || strings.TrimSpace(r.Content) != ipStr {
				return true, "", false
			}
			matchID, needsDeproxy = r.ID, needsDeproxy || r.Proxied
		}
	}
	return false, matchID, needsDeproxy
}
func (c *CloudflareDNSClient) findFreeCandidate(ctx context.Context, token, zoneID, zoneName, label, skipDomain, recType, ipStr string) (cand, matchID string, needsDeproxy, ok bool, err error) {
	for _, cName := range buildCDNCandidates(label, zoneName) {
		if skipDomain != "" && strings.EqualFold(cName, strings.TrimSpace(skipDomain)) {
			continue
		}
		records, rErr := c.listRecordsByName(ctx, token, zoneID, cName)
		if rErr != nil {
			return "", "", false, false, rErr
		}
		if conflict, mID, deproxy := inspectCandidateRecords(records, recType, ipStr); !conflict {
			return cName, mID, deproxy, true, nil
		}
	}
	return "", "", false, false, nil
}
func (c *CloudflareDNSClient) ProvisionNodeDNS(ctx context.Context, token, masterDomain, nodeID, explicitDomain, targetHost string) (finalDomain string, autoManaged bool, err error) {
	ipStr, recType, err := resolveTargetRecordIP(targetHost)
	if err != nil {
		return "", false, err
	}
	if explicit := trimZoneDomain(explicitDomain); explicit != "" {
		zone, zErr := c.FindZone(ctx, token, explicit, true)
		if zErr != nil {
			return explicit, false, zErr
		}
		records, rErr := c.listRecordsByName(ctx, token, zone.ID, explicit)
		if rErr != nil {
			return "", false, rErr
		}
		var sameTypeRec *CFDNSRecord
		for i := range records {
			if strings.EqualFold(records[i].Type, "CNAME") {
				return "", false, fmt.Errorf("域名 %s 已存在 CNAME 记录 (%s)，拒绝覆盖，请换用其他子域名", explicit, records[i].Content)
			}
			if strings.EqualFold(records[i].Type, recType) && sameTypeRec == nil {
				sameTypeRec = &records[i]
			}
		}
		existingID := ""
		if sameTypeRec != nil {
			if strings.TrimSpace(sameTypeRec.Content) == ipStr && !sameTypeRec.Proxied {
				return explicit, true, nil
			}
			existingID = sameTypeRec.ID
		}
		if err := c.createOrUpdateRecord(ctx, token, zone.ID, existingID, recType, explicit, ipStr); err != nil {
			return "", false, err
		}
		return explicit, true, nil
	}
	zone, err := c.FindZone(ctx, token, masterDomain, false)
	if err != nil {
		return "", false, err
	}
	cand, matchID, needsDeproxy, ok, err := c.findFreeCandidate(ctx, token, zone.ID, zone.Name, NormalizeCDNNodeLabel(nodeID), masterDomain, recType, ipStr)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, fmt.Errorf("在根域名 %s 下未能找到空闲子域名，请使用 --domain 手动指定", zone.Name)
	}
	if matchID == "" || needsDeproxy {
		if err := c.createOrUpdateRecord(ctx, token, zone.ID, matchID, recType, cand, ipStr); err != nil {
			return "", false, err
		}
	}
	return cand, true, nil
}
func (c *CloudflareDNSClient) VerifyToken(ctx context.Context, token string) (bool, string) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return false, "Cloudflare API Token 为空"
	}
	vCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 6*time.Second)
	defer cancel()
	var env cfEnvelope[struct{ ID, Status string }]
	if err := c.doJSON(vCtx, trimmed, http.MethodGet, "/user/tokens/verify", nil, &env); err != nil {
		return false, "请求 Cloudflare 校验失败: " + err.Error()
	}
	if env.Success && strings.EqualFold(strings.TrimSpace(env.Result.Status), "active") {
		return true, "Token 有效且处于活跃状态 (Status: active)"
	}
	if len(env.Errors) > 0 && strings.TrimSpace(env.Errors[0].Message) != "" {
		return false, fmt.Sprintf("Token 无效或权限不足 (%s；请确保使用 Edit zone DNS 生成的 API Token，勿填 Global API Key)", env.Errors[0].Message)
	}
	return false, "Token 无效或未处于活跃状态（请确保使用 Edit zone DNS 生成的 API Token，勿填 Global API Key）"
}
func (c *CloudflareDNSClient) InspectDomainRecords(ctx context.Context, token, zoneID, fqdn string) ([]CFDNSRecord, error) {
	return c.listRecordsByName(ctx, token, zoneID, fqdn)
}
func (c *CloudflareDNSClient) SuggestFreeSubdomain(ctx context.Context, token, zoneID, zoneName, nodeLabel, targetHost string) (string, bool, error) {
	zone := trimZoneDomain(zoneName)
	if zone == "" || strings.TrimSpace(zoneID) == "" {
		return "", false, errors.New("Cloudflare Zone 信息无效")
	}
	ipStr, recType, err := resolveTargetRecordIP(targetHost)
	if err != nil {
		return "", false, err
	}
	clean := cmp.Or(strings.Trim(cleanIDCharsRe.ReplaceAllString(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nodeLabel)), ".cdn"), "-"), "-"), "node")
	cand, matchID, _, ok, err := c.findFreeCandidate(ctx, token, zoneID, zone, clean, "", recType, ipStr)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, fmt.Errorf("在根域名 %s 下默认候选子域名均已被其他主机占用", zone)
	}
	return cand, matchID != "", nil
}
func (c *CloudflareDNSClient) DeleteNodeDNSIfMatching(ctx context.Context, token, domain, expectedHost string) (bool, error) {
	fqdn := trimZoneDomain(domain)
	if fqdn == "" || strings.TrimSpace(token) == "" || strings.TrimSpace(expectedHost) == "" {
		return false, nil
	}
	ipStr, _, err := resolveTargetRecordIP(expectedHost)
	if err != nil {
		return false, err
	}
	zone, err := c.FindZone(ctx, token, fqdn, true)
	if err != nil {
		return false, err
	}
	records, err := c.listRecordsByName(ctx, token, zone.ID, fqdn)
	if err != nil {
		return false, err
	}
	deletedAny := false
	for _, r := range records {
		if rt := strings.ToUpper(r.Type); (rt == "A" || rt == "AAAA") && strings.TrimSpace(r.Content) == ipStr {
			var env cfEnvelope[map[string]any]
			if dErr := c.doJSON(ctx, token, http.MethodDelete, "/zones/"+zone.ID+"/dns_records/"+r.ID, nil, &env); dErr != nil {
				return deletedAny, dErr
			}
			deletedAny = true
		}
	}
	return deletedAny, nil
}
