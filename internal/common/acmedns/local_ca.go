// 文件职责：提供内网私有根 CA 创建/复用、多 SAN 叶证书签发、PEM 证书解析及 Apple 描述文件 (.mobileconfig) 导出。
package acmedns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"singctl/internal/common/fsx"
)

type LocalCABundle struct {
	CertPath string
	KeyPath  string
	CertPEM  []byte
	KeyPEM   []byte
}

type LocalLeafBundle struct {
	CertPath string
	KeyPath  string
	CertPEM  []byte
	KeyPEM   []byte
}

type CertSummary struct {
	Valid         bool      `json:"valid"`
	Subject       string    `json:"subject,omitempty"`
	Issuer        string    `json:"issuer,omitempty"`
	SANs          []string  `json:"sans,omitempty"`
	NotBefore     time.Time `json:"notBefore"`
	NotAfter      time.Time `json:"notAfter"`
	DaysRemaining int       `json:"daysRemaining"`
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func EnsureLocalCA(dir, commonName string) (LocalCABundle, error) {
	if strings.TrimSpace(dir) == "" {
		return LocalCABundle{}, errors.New("CA directory is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return LocalCABundle{}, err
	}
	_ = os.Chmod(dir, 0700)

	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if certPEM, err := os.ReadFile(certPath); err == nil && len(certPEM) > 0 {
		if keyPEM, kErr := os.ReadFile(keyPath); kErr == nil && len(keyPEM) > 0 {
			if _, _, pErr := parseCAKeyPair(certPEM, keyPEM); pErr == nil {
				_ = os.Chmod(keyPath, 0600)
				_ = os.Chmod(certPath, 0644)
				return LocalCABundle{CertPath: certPath, KeyPath: keyPath, CertPEM: certPEM, KeyPEM: keyPEM}, nil
			}
		}
	}

	if strings.TrimSpace(commonName) == "" {
		commonName = "SingCtl LAN Root CA"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return LocalCABundle{}, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return LocalCABundle{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"SingCtl"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return LocalCABundle{}, fmt.Errorf("create CA cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return LocalCABundle{}, fmt.Errorf("marshal CA key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := fsx.WriteAtomic0600(keyPath, keyPEM); err != nil {
		return LocalCABundle{}, fmt.Errorf("write CA key: %w", err)
	}
	if err := fsx.WriteAtomic(certPath, certPEM, 0644); err != nil {
		return LocalCABundle{}, fmt.Errorf("write CA cert: %w", err)
	}
	return LocalCABundle{CertPath: certPath, KeyPath: keyPath, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

func IssueLocalLeafCert(dir string, sans []string, validDays int) (LocalLeafBundle, error) {
	caBundle, err := EnsureLocalCA(dir, "SingCtl LAN Root CA")
	if err != nil {
		return LocalLeafBundle{}, err
	}
	caCert, caKey, err := parseCAKeyPair(caBundle.CertPEM, caBundle.KeyPEM)
	if err != nil {
		return LocalLeafBundle{}, err
	}
	if validDays <= 0 || validDays > 397 {
		validDays = 365
	}

	var dnsNames []string
	var ipAddrs []net.IP
	for _, raw := range sans {
		s := strings.TrimSpace(strings.Trim(raw, "[]"))
		if s == "" {
			continue
		}
		if addr, pErr := netip.ParseAddr(s); pErr == nil {
			ip := net.IP(addr.Unmap().AsSlice())
			if !slices.ContainsFunc(ipAddrs, func(existing net.IP) bool { return existing.Equal(ip) }) {
				ipAddrs = append(ipAddrs, ip)
			}
			continue
		}
		lower := strings.ToLower(s)
		if !slices.Contains(dnsNames, lower) {
			dnsNames = append(dnsNames, lower)
		}
	}
	if len(dnsNames) == 0 && len(ipAddrs) == 0 {
		dnsNames = []string{"singctl.home"}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return LocalLeafBundle{}, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return LocalLeafBundle{}, err
	}
	now := time.Now().UTC()
	cn := "SingCtl LAN Proxy"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else if len(ipAddrs) > 0 {
		cn = ipAddrs[0].String()
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"SingCtl"}},
		NotBefore:    now.Add(-15 * time.Minute),
		NotAfter:     now.AddDate(0, 0, validDays),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return LocalLeafBundle{}, fmt.Errorf("sign leaf cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return LocalLeafBundle{}, fmt.Errorf("marshal leaf key: %w", err)
	}
	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fullChainPEM := append(slices.Clone(leafCertPEM), caBundle.CertPEM...)
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(dir, "leaf.crt")
	keyPath := filepath.Join(dir, "leaf.key")
	if err := fsx.WriteAtomic0600(keyPath, leafKeyPEM); err != nil {
		return LocalLeafBundle{}, fmt.Errorf("write leaf key: %w", err)
	}
	if err := fsx.WriteAtomic(certPath, fullChainPEM, 0644); err != nil {
		return LocalLeafBundle{}, fmt.Errorf("write leaf cert: %w", err)
	}
	return LocalLeafBundle{CertPath: certPath, KeyPath: keyPath, CertPEM: fullChainPEM, KeyPEM: leafKeyPEM}, nil
}

func parseCAKeyPair(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return nil, nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlk, _ := pem.Decode(keyPEM)
	if kBlk == nil {
		return nil, nil, errors.New("invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func InspectCertFile(path string) (CertSummary, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return CertSummary{}, err
	}
	return InspectCertPEM(raw)
}

func InspectCertPEM(raw []byte) (CertSummary, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return CertSummary{}, errors.New("no certificate PEM block found")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return CertSummary{}, err
	}
	now := time.Now().UTC()
	days := max(int(cert.NotAfter.Sub(now).Hours()/24), 0)
	var sans []string
	for _, d := range cert.DNSNames {
		sans = append(sans, d)
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	valid := !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
	return CertSummary{
		Valid:         valid,
		Subject:       cert.Subject.CommonName,
		Issuer:        cert.Issuer.CommonName,
		SANs:          sans,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		DaysRemaining: days,
	}, nil
}

func BuildAppleMobileConfig(caCertPEM []byte, displayName string) ([]byte, error) {
	blk, _ := pem.Decode(caCertPEM)
	if blk == nil {
		return nil, errors.New("invalid CA PEM for mobileconfig")
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = "SingCtl LAN Root CA"
	}
	b64Cert := base64.StdEncoding.EncodeToString(blk.Bytes)
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>singctl-lan-ca.cer</string>
			<key>PayloadContent</key>
			<data>%s</data>
			<key>PayloadDescription</key>
			<string>Trust SingCtl Local LAN HTTPS Root CA</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>dev.singctl.lanhttps.ca</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>6D5E2931-6A9B-4807-A5D8-111122223333</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>dev.singctl.lanhttps.profile</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>7B3C1240-9F42-47A1-81C3-444455556666</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, b64Cert, xmlEscape(displayName), xmlEscape(displayName))
	return []byte(xml), nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
