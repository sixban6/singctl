// 文件职责：提供零外部重载依赖的纯 Go Cloudflare DNS-01 TXT 挑战驱动（DoH 传播校验 + 批量创建 + 账户私钥持久化）与 Let's Encrypt ACME 证书自动签发器。
package acmedns

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"singctl/internal/common/fsx"
)

const (
	defaultCFAPIBaseURL = "https://api.cloudflare.com/client/v4"
	defaultACMEDirURL   = acme.LetsEncryptURL
	defaultPropTimeout  = 60 * time.Second
	defaultPollInterval = 2 * time.Second
	maxCFResponseBytes  = 1 << 20
)

var defaultDoHEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/resolve",
}

type CFOptions struct {
	CFAPIBaseURL       string
	ACMEDirectoryURL   string
	DoHEndpoints       []string
	AccountKeyPath     string
	HTTPClient         *http.Client
	PropagationTimeout time.Duration
	PollInterval       time.Duration
	LookupTXT          func(name string) ([]string, error)
}

type CloudflareDNS01Client struct {
	token string
	opts  CFOptions
}

func NewCloudflareDNS01Client(token string, opts CFOptions) *CloudflareDNS01Client {
	opts.CFAPIBaseURL = strings.TrimRight(cmp.Or(strings.TrimSpace(opts.CFAPIBaseURL), defaultCFAPIBaseURL), "/")
	opts.ACMEDirectoryURL = cmp.Or(strings.TrimSpace(opts.ACMEDirectoryURL), defaultACMEDirURL)
	if len(opts.DoHEndpoints) == 0 {
		opts.DoHEndpoints = slices.Clone(defaultDoHEndpoints)
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	if opts.PropagationTimeout <= 0 {
		opts.PropagationTimeout = defaultPropTimeout
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPollInterval
	}
	return &CloudflareDNS01Client{token: strings.TrimSpace(token), opts: opts}
}

type CFZoneInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func (c *CloudflareDNS01Client) Validate() error {
	if c == nil || c.token == "" {
		return errors.New("Cloudflare API token is required")
	}
	if strings.ContainsAny(c.token, "\r\n \t") {
		return errors.New("Cloudflare API token contains whitespace or control characters")
	}
	return nil
}

func (c *CloudflareDNS01Client) ListZones(ctx context.Context) ([]CFZoneInfo, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	ctx = cmp.Or(ctx, context.Background())
	var zones []CFZoneInfo
	if err := c.cfRequest(ctx, http.MethodGet, "/zones?status=active&per_page=50", nil, &zones); err != nil {
		return nil, err
	}
	out := make([]CFZoneInfo, 0, len(zones))
	for _, z := range zones {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Name), "."))
		if name == "" {
			continue
		}
		out = append(out, CFZoneInfo{
			ID:     strings.TrimSpace(z.ID),
			Name:   name,
			Status: strings.TrimSpace(z.Status),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("未在当前 Cloudflare Token 权限范围内找到已激活域名（请确认 Token 具备 Zone:Zone:Read 与 Zone:DNS:Edit 权限）")
	}
	return out, nil
}

func LoadOrCreateACMEAccountKey(path string) (*ecdsa.PrivateKey, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed != "" {
		if raw, err := os.ReadFile(trimmed); err == nil && len(raw) > 0 {
			if blk, _ := pem.Decode(raw); blk != nil {
				if key, pErr := x509.ParseECPrivateKey(blk.Bytes); pErr == nil && key != nil {
					_ = os.Chmod(trimmed, 0600)
					return key, nil
				}
				if anyKey, pErr := x509.ParsePKCS8PrivateKey(blk.Bytes); pErr == nil {
					if key, ok := anyKey.(*ecdsa.PrivateKey); ok && key != nil {
						_ = os.Chmod(trimmed, 0600)
						return key, nil
					}
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if trimmed != "" {
		if dir := filepath.Dir(trimmed); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, err
			}
			_ = os.Chmod(dir, 0700)
		}
		keyDER, mErr := x509.MarshalECPrivateKey(key)
		if mErr != nil {
			return nil, mErr
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if wErr := fsx.WriteAtomic0600(trimmed, keyPEM); wErr != nil {
			return nil, wErr
		}
	}
	return key, nil
}

func ParseDoHTXTResponse(raw []byte) ([]string, error) {
	var resp struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Answer))
	for _, ans := range resp.Answer {
		if ans.Type != 16 {
			continue
		}
		if val := parseTXTRData(ans.Data); val != "" {
			out = append(out, val)
		}
	}
	return out, nil
}

func parseTXTRData(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	inQuote := false
	escaped := false
	for i := range len(s) {
		ch := s[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func (c *CloudflareDNS01Client) lookupTXT(ctx context.Context, name string) ([]string, error) {
	if c.opts.LookupTXT != nil {
		return c.opts.LookupTXT(name)
	}
	var lastErr error
	for _, ep := range c.opts.DoHEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		qCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		txts, err := c.queryDoHTXT(qCtx, ep, name)
		cancel()
		if err == nil {
			return txts, nil
		}
		lastErr = err
	}
	txts, err := net.LookupTXT(name)
	if err == nil {
		return txts, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, err
}

func (c *CloudflareDNS01Client) queryDoHTXT(ctx context.Context, endpoint, name string) ([]string, error) {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	u := endpoint + sep + "name=" + url.QueryEscape(name) + "&type=TXT"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := c.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCFResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s HTTP %d", endpoint, resp.StatusCode)
	}
	return ParseDoHTXTResponse(raw)
}

func (c *CloudflareDNS01Client) PresentAndWait(ctx context.Context, domain, txtValue string) (func(context.Context) error, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	ctx = cmp.Or(ctx, context.Background())
	cleanDomain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	if cleanDomain == "" || strings.ContainsAny(cleanDomain, " \t\r\n/\\") {
		return nil, fmt.Errorf("invalid ACME domain %q", domain)
	}
	zoneID, err := c.findZoneID(ctx, cleanDomain)
	if err != nil {
		return nil, err
	}
	recordName := "_acme-challenge." + cleanDomain
	recID, err := c.createTXTRecord(ctx, zoneID, recordName, txtValue)
	if err != nil {
		return nil, err
	}
	cleanup := func(cleanCtx context.Context) error {
		if cleanCtx == nil {
			cleanCtx = context.Background()
		}
		delCtx, cancel := context.WithTimeout(cleanCtx, 15*time.Second)
		defer cancel()
		return c.deleteTXTRecord(delCtx, zoneID, recID)
	}
	if err := c.waitForTXT(ctx, recordName, txtValue); err != nil {
		_ = cleanup(context.Background())
		return nil, err
	}
	return cleanup, nil
}

type pendingDNS01Challenge struct {
	authzURL    string
	chal        *acme.Challenge
	cleanDomain string
	recordName  string
	txtValue    string
}

func (c *CloudflareDNS01Client) ObtainCertificate(ctx context.Context, email string, domains []string) (certPEM, keyPEM []byte, err error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	ctx = cmp.Or(ctx, context.Background())
	var cleanDomains []string
	for _, d := range domains {
		trimmed := strings.ToLower(strings.TrimSpace(d))
		if trimmed != "" && !slices.Contains(cleanDomains, trimmed) {
			cleanDomains = append(cleanDomains, trimmed)
		}
	}
	if len(cleanDomains) == 0 {
		return nil, nil, errors.New("at least one domain is required for ACME")
	}

	acctKey, err := LoadOrCreateACMEAccountKey(c.opts.AccountKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load/create ACME account key: %w", err)
	}
	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: c.opts.ACMEDirectoryURL,
		HTTPClient:   c.opts.HTTPClient,
	}
	acct := &acme.Account{}
	if strings.TrimSpace(email) != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(email)}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("ACME register failed: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(cleanDomains...))
	if err != nil {
		return nil, nil, fmt.Errorf("ACME order failed: %w", err)
	}
	var cleanups []func(context.Context) error
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			_ = cleanups[i](context.Background())
		}
	}()

	// Phase 1: Gather all pending dns-01 challenges first so wildcard + apex orders create ALL TXT records up front.
	var pending []pendingDNS01Challenge
	for _, authzURL := range order.AuthzURLs {
		authz, aErr := client.GetAuthorization(ctx, authzURL)
		if aErr != nil {
			return nil, nil, fmt.Errorf("ACME get authorization: %w", aErr)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				chal = ch
				break
			}
		}
		if chal == nil {
			return nil, nil, fmt.Errorf("no dns-01 challenge offered for %s", authz.Identifier.Value)
		}
		txtVal, rErr := client.DNS01ChallengeRecord(chal.Token)
		if rErr != nil {
			return nil, nil, rErr
		}
		cleanDom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(authz.Identifier.Value)), "*.")
		if cleanDom == "" || strings.ContainsAny(cleanDom, " \t\r\n/\\") {
			return nil, nil, fmt.Errorf("invalid ACME domain %q", authz.Identifier.Value)
		}
		pending = append(pending, pendingDNS01Challenge{
			authzURL:    authzURL,
			chal:        chal,
			cleanDomain: cleanDom,
			recordName:  "_acme-challenge." + cleanDom,
			txtValue:    txtVal,
		})
	}

	// Phase 2: Batch-create all Cloudflare TXT records (reusing cached zoneID per base domain).
	zoneCache := make(map[string]string, len(pending))
	for _, p := range pending {
		zoneID, ok := zoneCache[p.cleanDomain]
		if !ok {
			var zErr error
			zoneID, zErr = c.findZoneID(ctx, p.cleanDomain)
			if zErr != nil {
				return nil, nil, zErr
			}
			zoneCache[p.cleanDomain] = zoneID
		}
		recID, cErr := c.createTXTRecord(ctx, zoneID, p.recordName, p.txtValue)
		if cErr != nil {
			return nil, nil, cErr
		}
		zID, rID := zoneID, recID
		cleanups = append(cleanups, func(cleanCtx context.Context) error {
			if cleanCtx == nil {
				cleanCtx = context.Background()
			}
			delCtx, cancel := context.WithTimeout(cleanCtx, 15*time.Second)
			defer cancel()
			return c.deleteTXTRecord(delCtx, zID, rID)
		})
	}

	// Phase 3: Wait until ALL required TXT values propagate via DoH, then Accept and WaitAuthorization.
	if len(pending) > 0 {
		if err := c.waitForAllTXT(ctx, pending); err != nil {
			return nil, nil, err
		}
		for _, p := range pending {
			if _, aErr := client.Accept(ctx, p.chal); aErr != nil {
				return nil, nil, fmt.Errorf("ACME accept dns-01 for %s: %w", p.cleanDomain, aErr)
			}
		}
		for _, p := range pending {
			if _, wErr := client.WaitAuthorization(ctx, p.authzURL); wErr != nil {
				return nil, nil, fmt.Errorf("ACME authorization failed for %s: %w", p.cleanDomain, wErr)
			}
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME wait order: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cn := cleanDomains[0]
	for _, d := range cleanDomains {
		if !strings.HasPrefix(d, "*.") {
			cn = d
			break
		}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: cleanDomains,
	}, leafKey)
	if err != nil {
		return nil, nil, err
	}
	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME finalize order cert: %w", err)
	}
	var certBuf bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certBuf.Bytes(), keyPEM, nil
}

func (c *CloudflareDNS01Client) cfRequest(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.opts.CFAPIBaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCFResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Cloudflare API 认证或权限不足 (HTTP %d)，请检查 Token 是否有效且具备 Zone:Zone:Read 与 Zone:DNS:Edit 权限", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare API %s %s HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var envelope struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	if !envelope.Success {
		msg := "unknown cloudflare error"
		if len(envelope.Errors) > 0 {
			msg = envelope.Errors[0].Message
		}
		return fmt.Errorf("cloudflare API failed: %s", msg)
	}
	if out != nil && len(envelope.Result) > 0 {
		return json.Unmarshal(envelope.Result, out)
	}
	return nil
}

func (c *CloudflareDNS01Client) findZoneID(ctx context.Context, host string) (string, error) {
	labels := strings.Split(host, ".")
	var lastErr error
	for i := 0; i+1 < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []struct {
			ID string `json:"id"`
		}
		err := c.cfRequest(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(candidate), nil, &zones)
		if err != nil {
			lastErr = err
			continue
		}
		if len(zones) > 0 && zones[0].ID != "" {
			return zones[0].ID, nil
		}
	}
	if lastErr != nil {
		return "", fmt.Errorf("cloudflare zone lookup failed for %q: %w", host, lastErr)
	}
	return "", fmt.Errorf("cloudflare zone not found for %q (check domain & token permissions)", host)
}

func (c *CloudflareDNS01Client) createTXTRecord(ctx context.Context, zoneID, name, content string) (string, error) {
	var created struct {
		ID string `json:"id"`
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": content,
		"ttl":     60,
	}
	if err := c.cfRequest(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", payload, &created); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", errors.New("cloudflare created TXT record without ID")
	}
	return created.ID, nil
}

func (c *CloudflareDNS01Client) deleteTXTRecord(ctx context.Context, zoneID, recID string) error {
	return c.cfRequest(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recID), nil, nil)
}

func (c *CloudflareDNS01Client) waitForTXT(ctx context.Context, name, want string) error {
	return c.waitForAllTXT(ctx, []pendingDNS01Challenge{{recordName: name, txtValue: want}})
}

func (c *CloudflareDNS01Client) waitForAllTXT(ctx context.Context, pending []pendingDNS01Challenge) error {
	needByRecord := make(map[string][]string, len(pending))
	recordOrder := make([]string, 0, len(pending))
	for _, p := range pending {
		if _, exists := needByRecord[p.recordName]; !exists {
			recordOrder = append(recordOrder, p.recordName)
		}
		if !slices.Contains(needByRecord[p.recordName], p.txtValue) {
			needByRecord[p.recordName] = append(needByRecord[p.recordName], p.txtValue)
		}
	}
	deadline := time.Now().Add(c.opts.PropagationTimeout)
	for {
		allReady := true
		missingRec := ""
		for _, recName := range recordOrder {
			txts, err := c.lookupTXT(ctx, recName)
			if err != nil {
				allReady = false
				missingRec = recName
				break
			}
			for _, want := range needByRecord[recName] {
				if !slices.Contains(txts, want) {
					allReady = false
					missingRec = recName
					break
				}
			}
			if !allReady {
				break
			}
		}
		if allReady {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("DNS TXT propagation timed out for %s", cmp.Or(missingRec, recordOrder[0]))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.opts.PollInterval):
		}
	}
}
