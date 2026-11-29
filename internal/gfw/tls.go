// 文件职责：负责 TLS 与 Reality 伪装主动探测（随机 SNI 神谕、源站差分、TLS 1.2 降级、ALPN/H2 与 TLS Alert 规范性）。
package gfw

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"

func dialTLSWithTiming(ctx context.Context, host string, port int, cfg *tls.Config, timeout time.Duration) (*tls.Conn, time.Duration, time.Duration, error) {
	tcpStart := time.Now()
	conn, err := dialTCPTimed(ctx, host, port, timeout)
	if err != nil {
		return nil, 0, 0, err
	}
	tcpRTT, tlsConn, tlsStart := time.Since(tcpStart), tls.Client(conn, cfg), time.Now()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, tcpRTT, 0, err
	}
	return tlsConn, tcpRTT, time.Since(tlsStart), nil
}
func ProbeTLS(ctx context.Context, opts ProbeOptions) Category {
	timeout, httpsPort, targetSNI := cmp.Or(opts.Timeout, 3*time.Second), opts.GetHTTPSPort(), cmp.Or(opts.SNI, opts.Domain)
	var items [5]CheckItem
	var wg sync.WaitGroup
	wg.Go(func() { items[0] = checkRandomSNI(ctx, opts, httpsPort, timeout) })
	wg.Go(func() { items[1] = checkTargetSNI(ctx, opts, httpsPort, targetSNI, timeout) })
	wg.Go(func() { items[2] = testRealityTLS12Downgrade(ctx, opts.IP, httpsPort, targetSNI, timeout) })
	wg.Go(func() { items[3] = testALPNAndHTTP2(ctx, opts.IP, httpsPort, targetSNI, timeout) })
	wg.Go(func() { items[4] = testTLSAlertResponse(ctx, opts.IP, httpsPort, timeout) })
	wg.Wait()
	return finishCategory("TLS 与 Reality 伪装主动探测", 35, items[:]...)
}
func checkRandomSNI(ctx context.Context, opts ProbeOptions, httpsPort int, timeout time.Duration) CheckItem {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	randomDomain := "rnd-" + hex.EncodeToString(b) + ".org"
	it := CheckItem{Name: "随机 SNI 握手与证书泄露探测", MaxScore: 10, Description: fmt.Sprintf("使用伪造的随机域名 (%s) 发送 TLS ClientHello，检测证书泄露与动态自签神谕", randomDomain)}
	randomCerts, randomErr := probeTLSCertificate(ctx, opts.IP, httpsPort, randomDomain, timeout)
	if randomErr != nil {
		errStr := randomErr.Error()
		switch {
		case strings.Contains(errStr, "unrecognized name") || strings.Contains(errStr, "handshake failure") || strings.Contains(errStr, "internal error"):
			it.Passed, it.Details = true, "服务端对未识别的随机 SNI 正确发送了标准 TLS Alert，符合主流 Web 网关规范。"
		case strings.Contains(errStr, "connection reset") || strings.Contains(errStr, "EOF"):
			it.Score, it.Details, it.Mitigation = 5, fmt.Sprintf("服务端对随机 SNI 直接断开连接 (RST/EOF) 未发送标准 TLS Alert: %v", randomErr), "优化 TLS 握手层配置，对未授权 SNI 优先返回标准 TLS Alert 或有效公网 IP 默认证书。"
		default:
			it.Score, it.Details = 3, fmt.Sprintf("探测随机 SNI 遇到异常: %v", randomErr)
		}
		return it
	}
	if len(randomCerts) == 0 {
		return it
	}
	cert, issuerName := randomCerts[0], CertIssuerDisplay(randomCerts[0])
	allNames := append(append([]string{}, cert.DNSNames...), cert.Subject.CommonName)
	leakedTarget := opts.SNI != "" && slices.ContainsFunc(allNames, func(n string) bool { return strings.EqualFold(n, opts.SNI) })
	matchedRandom := slices.ContainsFunc(allNames, func(n string) bool { return strings.EqualFold(n, randomDomain) })
	mintedNow := time.Since(cert.NotBefore) >= -time.Minute && time.Since(cert.NotBefore) < 5*time.Minute && IsSelfSignedOrInternalCA(cert)
	switch {
	case leakedTarget:
		it.Score, it.Details, it.Mitigation = 10, fmt.Sprintf("服务端对随机 SNI 探测直接暴露了 Reality 偷取的证书域名 (%s)！这是确凿的代理特征！", opts.SNI), "检查 L4 SNI 分流与 Reality 配置，严禁将未知随机 SNI 转发至 Reality 入站。"
	case matchedRandom || mintedNow:
		it.Score, it.Details, it.Mitigation = 10, fmt.Sprintf("服务端针对随机伪造域名 (%s) 现场动态签发了同名自签证书 (Issuer: %s)！暴露了 tls internal on_demand 动态签发神谕指纹！", randomDomain, issuerName), "在 Caddy 配置中设置 server_ip 启用 Let's Encrypt shortlived 公网 IP 证书，关闭 :9445 的 tls internal on_demand。"
	case IsSelfSignedOrInternalCA(cert):
		it.Score, it.Details, it.Mitigation = 6, fmt.Sprintf("服务端对随机 SNI 返回了带内部 CA 指纹的自签证书 (Issuer: %s, CN: %s)", issuerName, cert.Subject.CommonName), "建议使用 Let's Encrypt shortlived 公网 IP 证书替代内部自签证书，或在未命中 SNI 时返回 TLS Alert。"
	default:
		it.Passed, it.Details = true, fmt.Sprintf("服务端返回了受信任的默认回落证书 (Issuer: %s, SANs: %v)，表现正常。", issuerName, cert.DNSNames)
	}
	return it
}
func checkTargetSNI(ctx context.Context, opts ProbeOptions, httpsPort int, targetSNI string, timeout time.Duration) CheckItem {
	it := CheckItem{Name: "目标 SNI 伪装度与证书签名链检测", MaxScore: 10, Description: "验证伪装 SNI 的 CA 证书链真伪、真实源站镜像一致性、L7 穿透性与跨层 RTT 阶跃"}
	if targetSNI == "" {
		it.Passed, it.Details = true, "未指定 --sni 或 --domain 参数，跳过针对性源站差分比对（建议指定伪装域名进行深度审讯）。"
		return it
	}
	probeRes, err := probeTargetSNIDeep(ctx, opts.IP, httpsPort, targetSNI, timeout)
	if err != nil {
		it.Score, it.Details, it.Mitigation = 5, fmt.Sprintf("使用目标 SNI (%s) 握手失败: %v", targetSNI, err), "检查 Caddy L4 路由与后端 TLS/Reality 服务是否正常监听。"
		return it
	}
	if len(probeRes.certs) == 0 {
		return it
	}
	cert, issuerName := probeRes.certs[0], CertIssuerDisplay(probeRes.certs[0])
	caValid, caReason := verifyCertificateChain(probeRes.certs, targetSNI)
	var originMismatch, isRTTSuspect bool
	var originReason, rttReason string
	if opts.SNI != "" && strings.EqualFold(targetSNI, opts.SNI) {
		originMismatch, originReason = compareWithRealOrigin(ctx, opts.IP, targetSNI, probeRes, timeout)
	}
	tcpRTT, tlsRTT := probeRes.tcpRTT, probeRes.tlsRTT
	if tcpRTT > 0 {
		if probeRes.tlsVersion == tls.VersionTLS13 && tlsRTT > 25*tcpRTT/10 && (tlsRTT-tcpRTT) > 250*time.Millisecond {
			isRTTSuspect, rttReason = true, fmt.Sprintf("TLS 1.3 握手时延异常偏高 (TCP: %v, TLS: %v, 达 %.1fx TCP RTT, 跨层差值: %v)", tcpRTT.Round(time.Millisecond), tlsRTT.Round(time.Millisecond), float64(tlsRTT)/float64(tcpRTT), (tlsRTT-tcpRTT).Round(time.Millisecond))
		} else if probeRes.tlsVersion != tls.VersionTLS13 && tlsRTT > 38*tcpRTT/10 && (tlsRTT-2*tcpRTT) > 350*time.Millisecond {
			isRTTSuspect, rttReason = true, fmt.Sprintf("TLS 1.2 握手时延异常偏高 (TCP: %v, TLS: %v, 达 %.1fx TCP RTT, 跨层差值: %v)", tcpRTT.Round(time.Millisecond), tlsRTT.Round(time.Millisecond), float64(tlsRTT)/float64(tcpRTT), (tlsRTT-2*tcpRTT).Round(time.Millisecond))
		}
	}
	switch {
	case !caValid:
		it.Score, it.Details, it.Mitigation = 10, fmt.Sprintf("目标 SNI (%s) 证书未通过公共 CA 信任链校验 (%s, Issuer: %s)！疑似 L4 分流失效回落到了本地自签假证书！", targetSNI, caReason, issuerName), "检查 Caddy layer4 的 @vless_reality / @http_domains 匹配规则，确保目标 SNI 正确路由而非落入 9445 自签兜底。"
	case originMismatch:
		it.Score, it.Details, it.Mitigation = 10, fmt.Sprintf("目标 SNI (%s) 与真实源站 Ground-Truth 比对不一致: %s", targetSNI, originReason), "确保 Reality handshake.server 指向真实的源站域名，且未被本地 Web 服务器截获。"
	case !probeRes.l7Alive:
		it.Score, it.Details, it.Mitigation = 8, fmt.Sprintf("目标 SNI (%s) 完成 TLS 握手后，在同一连接发起 L7 请求立即异常中断 (%s)，暴露出仅转发握手层的伪装破绽！", targetSNI, probeRes.l7Note), "确保未认证连接在 TLS 握手后能完整透明转发应用层流量至目标站点。"
	case isRTTSuspect:
		it.Score, it.Details, it.Mitigation = 8, fmt.Sprintf("证书链有效 (CN: %s, Issuer: %s)，但 %s，存在 Reality 跨地域远程偷取时延阶跃特征！", cert.Subject.CommonName, issuerName, rttReason), "挑选与当前 VPS 同机房或同城市、RTT < 10ms 的伪装域名，消除跨地域 TLS 梯级时延差。"
	default:
		it.Passed, it.Details = true, fmt.Sprintf("CA 信任链与源站特征校验通过 (CN: %s, Issuer: %s, ALPN: %s, L7: %s, TCP: %v, TLS: %v)", cert.Subject.CommonName, issuerName, probeRes.alpn, probeRes.l7Note, tcpRTT.Round(time.Millisecond), tlsRTT.Round(time.Millisecond))
	}
	return it
}

type targetSNIProbeResult struct {
	certs                               []*x509.Certificate
	tcpRTT, tlsRTT                      time.Duration
	tlsVersion, cipherSuite             uint16
	alpn, l7Status, l7ServerHdr, l7Note string
	leafSHA256                          [32]byte
	l7Alive                             bool
}

func probeTargetSNIDeep(ctx context.Context, host string, port int, serverName string, timeout time.Duration) (*targetSNIProbeResult, error) {
	tlsConn, tcpRTT, tlsRTT, err := dialTLSWithTiming(ctx, host, port, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, timeout)
	if err != nil {
		return nil, err
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	res := &targetSNIProbeResult{certs: state.PeerCertificates, tcpRTT: tcpRTT, tlsRTT: tlsRTT, tlsVersion: state.Version, cipherSuite: state.CipherSuite, alpn: state.NegotiatedProtocol, l7Alive: true, l7Note: "OK"}
	if len(state.PeerCertificates) > 0 {
		res.leafSHA256 = sha256.Sum256(state.PeerCertificates[0].Raw)
	}
	_ = tlsConn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if state.NegotiatedProtocol == "h2" {
		if _, wErr := tlsConn.Write([]byte(h2Preface)); wErr != nil {
			res.l7Alive, res.l7Note = false, fmt.Sprintf("H2 Preface 写入失败: %v", wErr)
		} else if buf := make([]byte, 256); true {
			if n, rErr := tlsConn.Read(buf); rErr != nil || n < 9 {
				res.l7Alive, res.l7Note = false, fmt.Sprintf("H2 握手帧读取中断: %v", rErr)
			} else if buf[3] == 0x04 {
				res.l7Note = "H2 SETTINGS 正常"
			}
		}
		return res, nil
	}
	if _, wErr := tlsConn.Write([]byte(fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", serverName))); wErr != nil {
		res.l7Alive, res.l7Note = false, fmt.Sprintf("HTTP HEAD 写入失败: %v", wErr)
		return res, nil
	}
	rd := bufio.NewReader(tlsConn)
	line, rErr := rd.ReadString('\n')
	if rErr != nil {
		res.l7Alive, res.l7Note = false, fmt.Sprintf("HTTP HEAD 无响应断开: %v", rErr)
		return res, nil
	}
	res.l7Status, res.l7Note = strings.TrimSpace(line), strings.TrimSpace(line)
	for range 20 {
		hdr, hErr := rd.ReadString('\n')
		if hErr != nil || strings.TrimSpace(hdr) == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(hdr), "server:") {
			res.l7ServerHdr = strings.TrimSpace(hdr[7:])
		}
	}
	return res, nil
}
func verifyCertificateChain(certs []*x509.Certificate, dnsName string) (bool, string) {
	if len(certs) == 0 {
		return false, "未返回任何证书"
	}
	leaf, now := certs[0], time.Now()
	switch {
	case now.Before(leaf.NotBefore):
		return false, "证书尚未生效"
	case now.After(leaf.NotAfter):
		return false, fmt.Sprintf("证书已于 %s 过期", leaf.NotAfter.Format("2006-01-02"))
	case IsSelfSignedOrInternalCA(leaf):
		return false, "自签名或内部非公共 CA 签发"
	}
	if dnsName != "" && net.ParseIP(dnsName) == nil {
		if err := leaf.VerifyHostname(dnsName); err != nil {
			return false, fmt.Sprintf("证书域名不匹配 (%v)", err)
		}
	}
	interPool := x509.NewCertPool()
	for _, ic := range certs[1:] {
		interPool.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: dnsName, Intermediates: interPool}); err != nil {
		return false, fmt.Sprintf("系统根证书链校验未通过 (%v)", err)
	}
	return true, "OK"
}
func compareWithRealOrigin(ctx context.Context, targetIP, targetSNI string, nodeRes *targetSNIProbeResult, timeout time.Duration) (bool, string) {
	if net.ParseIP(targetSNI) != nil {
		return false, ""
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, targetSNI)
	if err != nil || len(ips) == 0 || slices.Contains(ips, targetIP) {
		return false, ""
	}
	originCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	originRes, err := probeTargetSNIDeep(originCtx, targetSNI, 443, targetSNI, timeout)
	if err != nil || len(originRes.certs) == 0 {
		return false, ""
	}
	nodeLeaf, originLeaf := nodeRes.certs[0], originRes.certs[0]
	switch {
	case !strings.EqualFold(nodeLeaf.Issuer.CommonName, originLeaf.Issuer.CommonName) && strings.Join(nodeLeaf.Issuer.Organization, ",") != strings.Join(originLeaf.Issuer.Organization, ","):
		return true, fmt.Sprintf("证书签发机构不一致 (节点返回: %s, 真实源站: %s)", CertIssuerDisplay(nodeLeaf), CertIssuerDisplay(originLeaf))
	case nodeRes.alpn != originRes.alpn:
		return true, fmt.Sprintf("ALPN 协商不一致 (节点返回: %q, 真实源站: %q)", nodeRes.alpn, originRes.alpn)
	case nodeRes.tlsVersion != originRes.tlsVersion:
		return true, fmt.Sprintf("TLS 协议版本不一致 (节点返回: 0x%04x, 真实源站: 0x%04x)", nodeRes.tlsVersion, originRes.tlsVersion)
	case !strings.EqualFold(nodeRes.l7ServerHdr, originRes.l7ServerHdr) && (nodeRes.l7ServerHdr != "" || originRes.l7ServerHdr != ""):
		return true, fmt.Sprintf("HTTP Server 响应头不一致 (节点返回: %q, 真实源站: %q)", nodeRes.l7ServerHdr, originRes.l7ServerHdr)
	}
	return false, ""
}
func IsSelfSignedOrInternalCA(cert *x509.Certificate) bool {
	if cert == nil || cert.Issuer.String() == cert.Subject.String() {
		return true
	}
	combined := strings.ToLower(cert.Issuer.CommonName + " " + strings.Join(cert.Issuer.Organization, " ") + " " + cert.Subject.CommonName)
	return slices.ContainsFunc([]string{"caddy local", "traefik default", "ingress controller fake", "acme co", "localhost", "self-signed"}, func(kw string) bool { return strings.Contains(combined, kw) })
}
func CertIssuerDisplay(cert *x509.Certificate) string {
	if cert == nil {
		return "unknown"
	}
	return cmp.Or(cert.Issuer.CommonName, strings.Join(cert.Issuer.Organization, "/"), cert.Issuer.String())
}
func probeTLSCertificate(ctx context.Context, ip string, port int, serverName string, timeout time.Duration) ([]*x509.Certificate, error) {
	tlsConn, _, _, err := dialTLSWithTiming(ctx, ip, port, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}, timeout)
	if err != nil {
		return nil, err
	}
	defer tlsConn.Close()
	return tlsConn.ConnectionState().PeerCertificates, nil
}
func setCheck(it *CheckItem, pass bool, score int, details, mitigation string) CheckItem {
	it.Passed, it.Score, it.Details, it.Mitigation = pass, score, details, mitigation
	return *it
}
func testRealityTLS12Downgrade(ctx context.Context, ip string, port int, serverName string, timeout time.Duration) CheckItem {
	it := CheckItem{Name: "Reality TLS 1.2 强制降级探测", MaxScore: 8, Description: "主动探测器强制以 TLS 1.2 ClientHello 发起握手，检验服务端回落与证书连贯性"}
	if serverName == "" {
		return setCheck(&it, true, 0, "未指定伪装 SNI 或域名，跳过 TLS 1.2 强制降级测试。", "")
	}
	tlsConn, _, _, err := dialTLSWithTiming(ctx, ip, port, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}, timeout)
	if err != nil {
		s := err.Error()
		if strings.Contains(s, "protocol version") || strings.Contains(s, "handshake failure") {
			return setCheck(&it, true, 0, "服务端合规拒绝了 TLS 1.2 降级并返回标准 Alert", "")
		}
		if strings.Contains(s, "connection reset") || strings.Contains(s, "EOF") {
			return setCheck(&it, false, 6, fmt.Sprintf("强制 TLS 1.2 握手被直接断开 (RST/EOF): %v，与主流真实商业站点的行为不符！", err), "检查 Reality 目标站点 (dest) 是否支持 TLS 1.2，或确保回落转发逻辑稳定。")
		}
		return setCheck(&it, true, 0, fmt.Sprintf("TLS 1.2 握手受限或连接未建立: %v", err), "")
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 && IsSelfSignedOrInternalCA(state.PeerCertificates[0]) {
		return setCheck(&it, false, 8, fmt.Sprintf("强制 TLS 1.2 降级握手返回了内部自签证书 (Issuer: %s)，暴露了 TLS 1.2 与 1.3 分流不一致破绽！", CertIssuerDisplay(state.PeerCertificates[0])), "确保 TLS 1.2 与 TLS 1.3 流量均路由至同一套有效证书或真实源站。")
	}
	return setCheck(&it, true, 0, fmt.Sprintf("TLS 1.2 降级握手成功 (CipherSuite: 0x%04x)，证书主体: %s，回落机制表现平滑。", state.CipherSuite, state.PeerCertificates[0].Subject.CommonName), "")
}
func testALPNAndHTTP2(ctx context.Context, ip string, port int, serverName string, timeout time.Duration) CheckItem {
	it := CheckItem{Name: "ALPN 协商与 HTTP/2 协议栈一致性", MaxScore: 5, Description: "声明 h2/http1.1 协商 ALPN，并在协商成功后验证真实 HTTP/2 SETTINGS 交互"}
	tlsConn, _, _, err := dialTLSWithTiming(ctx, ip, port, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, timeout)
	if err != nil {
		return setCheck(&it, true, 0, fmt.Sprintf("ALPN 握手未完成: %v", err), "")
	}
	defer tlsConn.Close()
	if negotiated := tlsConn.ConnectionState().NegotiatedProtocol; negotiated != "h2" {
		return setCheck(&it, true, 0, fmt.Sprintf("ALPN 协商协议: %q (未启用 h2 或回退至 http/1.1)", negotiated), "")
	}
	if _, err := tlsConn.Write([]byte(h2Preface)); err != nil {
		return setCheck(&it, false, 5, fmt.Sprintf("协商 h2 成功但发送客户端 Preface 失败: %v", err), "检查反向代理对 HTTP/2 的支持完整性")
	}
	respBuf := make([]byte, 1024)
	n, err := tlsConn.Read(respBuf)
	if err != nil {
		return setCheck(&it, false, 5, fmt.Sprintf("服务端协商了 h2，但接收 HTTP/2 Preface 后异常断开: %v (ALPN 虚假协商特征)", err), "确保底层 Web 服务器原生支持 HTTP/2，避免外层 TLS 虚标 h2 但后端无法处理引发协议栈穿帮。")
	}
	if n >= 9 && respBuf[3] == 0x04 {
		return setCheck(&it, true, 0, "ALPN 成功协商 h2，并正确完成 HTTP/2 SETTINGS 握手帧交互，表现真实合规。", "")
	}
	if strings.Contains(string(respBuf[:n]), "400 Bad Request") {
		return setCheck(&it, false, 5, "服务端协商了 h2，但随后返回了 HTTP/1.1 400 Bad Request！这是典型的代理反代 ALPN 错配特征！", "统一前后端协议版本，确保前端 ALPN 与后端实际协议完全匹配。")
	}
	return setCheck(&it, true, 0, fmt.Sprintf("ALPN 协商 h2 响应正常 (%d 字节)", n), "")
}
func testTLSAlertResponse(ctx context.Context, ip string, port int, timeout time.Duration) CheckItem {
	it := CheckItem{Name: "TLS 告警报文 (TLS Alert) RFC 规范性", MaxScore: 7, Description: "发送损坏的 TLS 记录层报文，检验是否返回合规的 TLS Alert (0x15)"}
	const alertMit = "使用遵循 RFC 5246/8446 的完整 TLS 引擎（如 Caddy/Go tls），避免自制裁剪版协议解析器引发 Alert 缺失。"
	conn, err := dialTCPTimed(ctx, ip, port, timeout)
	if err != nil {
		return setCheck(&it, true, 0, fmt.Sprintf("无法连接 %d 端口，跳过 Alert 测试", port), "")
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0xff, 0xff, 0xff, 0xff, 0xff}); err != nil {
		return setCheck(&it, false, 7, fmt.Sprintf("写入探测包失败: %v", err), alertMit)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return setCheck(&it, false, 7, fmt.Sprintf("未返回标准 TLS Alert，直接断开连接: %v", err), alertMit)
	}
	if n >= 7 && buf[0] == 0x15 {
		level := "Warning (0x01)"
		if buf[5] == 0x02 {
			level = "Fatal (0x02)"
		}
		return setCheck(&it, true, 0, fmt.Sprintf("服务端符合 RFC 规范，返回了标准 TLS Alert (Type: 0x15, Level: %s, Description: 0x%02x)", level, buf[6]), "")
	}
	if n >= 2 && buf[0] == 0x15 {
		return setCheck(&it, true, 0, fmt.Sprintf("服务端返回了 TLS Alert (Type: 0x15, 长度: %d 字节)", n), "")
	}
	if strings.Contains(string(buf[:n]), "400 Bad Request") {
		return setCheck(&it, true, 0, "服务端作为 Web 服务器解析失败并正确返回了 HTTP 400", "")
	}
	return setCheck(&it, false, 7, fmt.Sprintf("服务端返回了非标准的未定义响应 (首字节: 0x%02x, 长度: %d 字节)", buf[0], n), alertMit)
}
