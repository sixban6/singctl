// 文件职责：检测服务端 Caddy ACME 磁盘证书与本机回环 TLS 叶子证书健康度与剩余有效期。
package deploy

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"singctl/internal/config"
	"strings"
	"time"
)

type CertHealth struct {
	Domain        string `json:"domain"`
	Role          string `json:"role"`
	Status        string `json:"status"`
	Issuer        string `json:"issuer,omitempty"`
	NotAfter      string `json:"notAfter,omitempty"`
	DaysRemaining int    `json:"daysRemaining"`
	Source        string `json:"source,omitempty"`
	Message       string `json:"message,omitempty"`
	TLSVersion    string `json:"tlsVersion,omitempty"`
	KeyExchange   string `json:"keyExchange,omitempty"`
	PQCReady      bool   `json:"pqcReady,omitempty"`
}
type InspectCertOptions struct {
	CertRoots    []string
	LoopbackAddr string
	DisableTLS   bool
	Now          time.Time
}

var defaultCaddyCertRoots = []string{
	"/var/lib/caddy/.local/share/caddy/certificates",
	"/root/.local/share/caddy/certificates",
	"/etc/caddy/certificates",
}

func InspectServerCerts(cfg *config.Config) []CertHealth {
	return InspectServerCertsWithOptions(cfg, InspectCertOptions{})
}
func InspectServerCertsWithOptions(cfg *config.Config, opts InspectCertOptions) []CertHealth {
	if cfg == nil {
		return []CertHealth{}
	}
	nodeDomain, subDomain := strings.TrimSpace(cfg.Server.GetNodeDomain()), strings.TrimSpace(cfg.Server.GetSubstoreDomain())
	if nodeDomain == "" && subDomain == "" {
		return []CertHealth{}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	roots := opts.CertRoots
	if len(roots) == 0 {
		roots = defaultCaddyCertRoots
	}
	loopbackAddr := cmp.Or(strings.TrimSpace(opts.LoopbackAddr), "127.0.0.1:443")
	type target struct{ domain, role string }
	var targets []target
	if nodeDomain != "" && subDomain != "" && strings.EqualFold(nodeDomain, subDomain) {
		targets = append(targets, target{nodeDomain, "节点与面板域名"})
	} else {
		if subDomain != "" {
			targets = append(targets, target{subDomain, "订阅与面板域名"})
		}
		if nodeDomain != "" {
			targets = append(targets, target{nodeDomain, "代理节点域名"})
		}
	}
	diskCerts := scanCaddyCertFiles(roots)
	out := make([]CertHealth, 0, len(targets))
	for _, tgt := range targets {
		out = append(out, inspectSingleDomainCert(tgt.domain, tgt.role, diskCerts, loopbackAddr, opts.DisableTLS, now))
	}
	return out
}
func inspectSingleDomainCert(domain, role string, diskCerts map[string]*x509.Certificate, loopbackAddr string, disableTLS bool, now time.Time) CertHealth {
	lower := strings.ToLower(strings.TrimSpace(domain))
	var leaf *x509.Certificate
	source := ""
	if cert := diskCerts[lower]; cert != nil {
		leaf, source = cert, "caddy-disk"
	} else if _, rest, ok := strings.Cut(lower, "."); ok && rest != "" {
		if cert := diskCerts["*."+rest]; cert != nil {
			leaf, source = cert, "caddy-disk"
		}
	}
	var (
		probedState tls.ConnectionState
		hasTLSState bool
	)
	if !disableTLS {
		if probed, state, ok := probeLocalLoopbackTLS(lower, loopbackAddr); ok {
			probedState, hasTLSState = state, true
			if leaf == nil && probed != nil {
				leaf, source = probed, "local-tls"
			}
		}
	}
	if leaf == nil {
		return CertHealth{Domain: domain, Role: role, Status: "missing", Message: "暂未读取到本地 ACME 证书（可能仍在签发中或非本机终止 TLS）"}
	}
	res := SummarizeX509Cert(domain, role, source, leaf, now)
	if hasTLSState {
		res.TLSVersion, res.KeyExchange, res.PQCReady = FormatTLSHandshake(probedState)
	}
	return res
}

// FormatTLSHandshake 解析 TLS 连接协商版本、密钥交换算法及是否已启用后量子（ML-KEM）混合密钥交换。
func FormatTLSHandshake(state tls.ConnectionState) (tlsVersion, keyExchange string, pqcReady bool) {
	if state.Version != 0 {
		tlsVersion = tls.VersionName(state.Version)
	}
	if state.CurveID != 0 {
		keyExchange = state.CurveID.String()
	}
	if state.Version >= tls.VersionTLS13 {
		switch state.CurveID {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
			pqcReady = true
		}
	}
	return tlsVersion, keyExchange, pqcReady
}
func SummarizeX509Cert(domain, role, source string, leaf *x509.Certificate, now time.Time) CertHealth {
	rem := leaf.NotAfter.Sub(now)
	days := int(rem.Hours() / 24)
	firstOrg := ""
	if len(leaf.Issuer.Organization) > 0 {
		firstOrg = strings.TrimSpace(leaf.Issuer.Organization[0])
	}
	issuer, notAfterStr := cmp.Or(firstOrg, leaf.Issuer.CommonName, "ACME CA"), leaf.NotAfter.Local().Format("2006-01-02 15:04")
	status, msg := "healthy", fmt.Sprintf("证书正常，剩余 %d 天", max(days, 0))
	switch {
	case now.After(leaf.NotAfter):
		status, msg = "expired", fmt.Sprintf("证书已于 %s 过期，请检查 Cloudflare DNS Token 与 Caddy 日志", notAfterStr)
	case rem < 14*24*time.Hour:
		status, msg = "expiring", fmt.Sprintf("证书剩余不足 %d 天，请关注 Caddy 自动续签状态", max(days, 1))
	}
	return CertHealth{Domain: domain, Role: role, Status: status, Issuer: issuer, NotAfter: notAfterStr, DaysRemaining: days, Source: source, Message: msg}
}
func parseLeafPEMCert(path string) *x509.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}
func scanCaddyCertFiles(roots []string) map[string]*x509.Certificate {
	res := make(map[string]*x509.Certificate)
	put := func(rawKey string, cert *x509.Certificate) {
		if key := strings.ToLower(strings.TrimSpace(rawKey)); key != "" {
			if existing, ok := res[key]; !ok || cert.NotAfter.After(existing.NotAfter) {
				res[key] = cert
			}
		}
	}
	for _, root := range roots {
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".crt") {
				if cert := parseLeafPEMCert(path); cert != nil {
					for _, dnsName := range cert.DNSNames {
						put(dnsName, cert)
					}
					put(cert.Subject.CommonName, cert)
				}
			}
			return nil
		})
	}
	return res
}
func probeLocalLoopbackTLS(domain, loopbackAddr string) (*x509.Certificate, tls.ConnectionState, bool) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 400 * time.Millisecond}, "tcp", loopbackAddr, &tls.Config{ServerName: domain, InsecureSkipVerify: true})
	if err != nil {
		return nil, tls.ConnectionState{}, false
	}
	defer conn.Close()
	state := conn.ConnectionState()
	certs := state.PeerCertificates
	for _, cert := range certs {
		if !cert.IsCA {
			return cert, state, true
		}
	}
	if len(certs) > 0 {
		return certs[0], state, true
	}
	return nil, state, true
}
