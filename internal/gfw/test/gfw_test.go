// 文件职责：针对 GFW 主动探测模拟器的离线纯内存表驱动单元测试（覆盖 QUIC v1 加解密、帧重组、TLS 证书判定、报告格式化与并发安全）。
package gfw_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/gfw"
)

func generateTestCertDER(t *testing.T, cn, issuerCN string, selfSigned bool, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subj := pkix.Name{CommonName: cn}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1001), Subject: subj, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, DNSNames: []string{cn}}
	ca, parentKey := parent, priv
	if !selfSigned {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ca = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: issuerCN, Organization: []string{"Test Public CA"}}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
		parentKey = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, parent, ca, &priv.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)
	return parsed, der
}

func buildTLS13CertMessage(certDERs ...[]byte) []byte {
	var list []byte
	for _, der := range certDERs {
		list = append(list, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
		list = append(list, der...)
		list = append(list, 0, 0)
	}
	body := append([]byte{0, byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	return append([]byte{11, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestGFW_PortsVarintAndQUICPackets(t *testing.T) {
	for _, tc := range []struct {
		ports              []int
		wantHTTP, wantHTTPS int
	}{{nil, 80, 443}, {[]int{8443}, 8443, 8443}, {[]int{8080, 9443}, 8080, 9443}} {
		opt := gfw.ProbeOptions{Ports: tc.ports}
		if opt.GetHTTPPort() != tc.wantHTTP || opt.GetHTTPSPort() != tc.wantHTTPS {
			t.Fatalf("ports %v: %d/%d", tc.ports, opt.GetHTTPPort(), opt.GetHTTPSPort())
		}
	}

	for _, v := range []uint64{0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, (1 << 62) - 1} {
		enc := gfw.AppendQUICVarint(nil, v)
		if got, n := gfw.ReadQUICVarint(enc); n != len(enc) || got != v {
			t.Fatalf("varint(%d): %d,%d", v, got, n)
		}
		if len(enc) > 1 {
			if _, sn := gfw.ReadQUICVarint(enc[:len(enc)-1]); sn != 0 {
				t.Fatalf("truncated varint(%d) n=%d", v, sn)
			}
		}
	}
	if _, n := gfw.ReadQUICVarint(nil); n != 0 {
		t.Fatal("nil varint must return 0")
	}

	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	scid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	if !bytes.Contains(gfw.BuildClientTransportParameters(scid), scid) {
		t.Fatal("SCID missing in transport params")
	}
	cKeys, err := gfw.DeriveQUICInitialKeys(dcid, true)
	if err != nil {
		t.Fatal(err)
	}
	hsSec := bytes.Repeat([]byte{0x42}, 48)
	hs128, hs256 := gfw.DeriveHandshakeKeysForSuite(tls.TLS_AES_128_GCM_SHA256, hsSec[:32]), gfw.DeriveHandshakeKeysForSuite(tls.TLS_AES_256_GCM_SHA384, hsSec)
	if hs128.KeyLen() != 16 || hs256.KeyLen() != 32 {
		t.Fatalf("keylens: %d %d", hs128.KeyLen(), hs256.KeyLen())
	}

	hello := []byte("client-hello-payload-for-offline-quic-test")
	frames := append([]byte{0x01, 0x06}, gfw.AppendQUICVarint(nil, 0)...)
	frames = append(gfw.AppendQUICVarint(frames, uint64(len(hello))), hello...)
	pkt, err := gfw.PackQUICLongHeaderPacket(0x00, dcid, scid, 1, frames, cKeys, 1200)
	if err != nil || len(pkt) < 1200 {
		t.Fatalf("PackQUIC: len=%d err=%v", len(pkt), err)
	}
	pType, gDCID, gSCID, plain, consumed, err := gfw.UnpackQUICLongHeaderPacket(pkt, cKeys, nil)
	if err != nil || pType != 0x00 || consumed != len(pkt) || !bytes.Equal(gDCID, dcid) || !bytes.Equal(gSCID, scid) {
		t.Fatalf("UnpackQUIC: %d %d err=%v", pType, consumed, err)
	}
	chunks, reason, err := gfw.ExtractQUICFrames(plain)
	if err != nil || reason != "" || len(chunks) != 1 || !bytes.Equal(chunks[0].Data, hello) {
		t.Fatalf("ExtractQUICFrames: %+v reason=%q err=%v", chunks, reason, err)
	}

	hsPkt, _ := gfw.PackQUICLongHeaderPacket(0x02, dcid, scid, 5, frames, hs256, 200)
	if _, _, _, _, _, err := gfw.UnpackQUICLongHeaderPacket(hsPkt, cKeys, nil); err == nil {
		t.Fatal("missing hsKeys should fail")
	}
	if _, _, _, p, _, err := gfw.UnpackQUICLongHeaderPacket(hsPkt, cKeys, &hs256); err != nil || len(p) == 0 {
		t.Fatalf("hs unpack: %v", err)
	}
	tampered := bytes.Clone(pkt)
	tampered[len(tampered)-5] ^= 0xff
	for _, bad := range [][]byte{tampered, {0x00, 1, 2}, {0x40, 1, 2, 3, 4, 5, 6, 7, 8}} {
		if _, _, _, _, _, err := gfw.UnpackQUICLongHeaderPacket(bad, cKeys, nil); err == nil {
			t.Fatal("expected QUIC unpack error")
		}
	}
	if _, r, err := gfw.ExtractQUICFrames([]byte{0x1c, 0x0a, 0x06, 0x04, 'b', 'a', 'd', '!'}); err != nil || !strings.Contains(r, "bad!") {
		t.Fatalf("CONNECTION_CLOSE: %q err=%v", r, err)
	}
	if _, _, err := gfw.ExtractQUICFrames([]byte{0x06, 0x00, 0x20, 'x'}); err == nil {
		t.Fatal("truncated CRYPTO frame must fail")
	}
}

func TestGFW_ReassemblerCertsAndReportConcurrency(t *testing.T) {
	_, der := generateTestCertDER(t, "node.example.com", "Let's Encrypt E5", false, time.Now().Add(60*24*time.Hour))
	full := append([]byte{8, 0, 0, 2, 0, 0}, buildTLS13CertMessage(der)...)
	r := gfw.NewCryptoReassembler()
	mid := len(full) / 2
	r.Push(uint64(mid), full[mid:])
	if r.PopContiguous() != nil {
		t.Fatal("expected nil before offset 0")
	}
	r.Push(300000, []byte("ignored"))
	r.Push(0, full[:mid])
	if !bytes.Equal(r.PopContiguous(), full) {
		t.Fatal("reassembly mismatch")
	}
	if certs, complete := gfw.ParseTLS13CertificateMsgFromStream(r.AllSeen()); !complete || len(certs) != 1 || certs[0].Subject.CommonName != "node.example.com" {
		t.Fatalf("cert stream: complete=%v len=%d", complete, len(certs))
	}
	two := buildTLS13CertMessage(der, der)
	if pc, comp := gfw.ParseTLS13CertificateMsgFromStream(two[:len(two)-10]); comp || len(pc) != 1 {
		t.Fatalf("partial cert stream: comp=%v len=%d", comp, len(pc))
	}

	pub, _ := generateTestCertDER(t, "node.example.com", "R11", false, time.Now().Add(30*24*time.Hour))
	self, _ := generateTestCertDER(t, "node.example.com", "node.example.com", true, time.Now().Add(30*24*time.Hour))
	caddy, _ := generateTestCertDER(t, "node.example.com", "Caddy Local Authority - 2026 ECC Root", false, time.Now().Add(30*24*time.Hour))
	if gfw.IsSelfSignedOrInternalCA(pub) || !gfw.IsSelfSignedOrInternalCA(self) || !gfw.IsSelfSignedOrInternalCA(caddy) || !gfw.IsSelfSignedOrInternalCA(nil) || gfw.CertIssuerDisplay(pub) != "R11" {
		t.Fatal("cert heuristics mismatch")
	}
	if !gfw.IsStandardRejectPayload([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}) || !gfw.IsStandardRejectPayload([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) || gfw.IsStandardRejectPayload([]byte{0x88, 0x99, 0xaa, 0xbb}) {
		t.Fatal("IsStandardRejectPayload mismatch")
	}

	if _, err := gfw.NewDetector(gfw.ProbeOptions{}).Run(t.Context()); err == nil {
		t.Fatal("empty IP must fail")
	}
	cCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := gfw.NewDetector(gfw.ProbeOptions{IP: "127.0.0.1", Ports: []int{1}, Timeout: 20 * time.Millisecond}).Run(cCtx); err == nil {
		t.Fatal("cancelled Run must fail")
	}

	rep := &gfw.Report{
		TargetIP: "192.0.2.10", TargetSNI: "www.example.com", TargetDomain: "node.example.com",
		ScanTime: time.Now(), TotalScore: 12, RiskLevel: gfw.RiskLevelClean,
		Categories:      []gfw.Category{{Name: "TLS", Score: 12, MaxScore: 35, Items: []gfw.CheckItem{{Name: "Alert", Score: 12, MaxScore: 12, Details: "missing alert"}}}},
		Findings:        []string{"[+12分] Alert: missing alert"},
		Recommendations: []string{"• [Alert] enable standard alert"},
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			var tb, jb bytes.Buffer
			if err := gfw.PrintReport(&tb, rep, true); err != nil || !strings.Contains(tb.String(), "192.0.2.10") {
				t.Errorf("PrintReport: %v", err)
			}
			if err := gfw.PrintJSONReport(&jb, rep); err != nil || !strings.Contains(jb.String(), `"target_ip": "192.0.2.10"`) {
				t.Errorf("PrintJSONReport: %v", err)
			}
		})
	}
	wg.Wait()
}
