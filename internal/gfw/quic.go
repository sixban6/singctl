// 文件职责：UDP / QUIC (Hysteria2 / HTTP3) 协议暴露面评估、RFC 9000/9001 QUIC v1 握手及加密包编解码。
package gfw

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"hash"
	"net"
	"time"
)

var quicV1InitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

type QuicKeys struct{ key, iv, hp []byte }

func (k QuicKeys) KeyLen() int {
	return len(k.key)
}
func dialUDPTimed(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", raddr.String())
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}
func probeQUIC(ctx context.Context, opts ProbeOptions) Category {
	timeout, httpsPort := cmp.Or(opts.Timeout, 3*time.Second), opts.GetHTTPSPort()
	itemBase := CheckItem{Name: fmt.Sprintf("UDP %d QUIC 版本协商与防反射基准探测", httpsPort), MaxScore: 5, Description: fmt.Sprintf("向 UDP %d 发送保留版本 (0x1a2a3a4a) 与 64B 高熵包，检验 RFC 9000 规范性", httpsPort)}
	quicResp, isAbnormal, vnDetails := testQUICInitialPacket(ctx, opts.IP, httpsPort, timeout)
	udpEcho, udpMsg := false, fmt.Sprintf("UDP %d 静默丢弃随机高熵包（符合防反射放大规范）", httpsPort)
	if uConn, uErr := dialUDPTimed(ctx, opts.IP, httpsPort, 1200*time.Millisecond); uErr == nil {
		buf, recv := make([]byte, 64), make([]byte, 512)
		_, _ = rand.Read(buf)
		buf[0] &= 0x3f
		_, _ = uConn.Write(buf)
		if n, rErr := uConn.Read(recv); rErr == nil {
			udpEcho, udpMsg = true, fmt.Sprintf("UDP %d 对 64B 随机未识别包返回了异常响应 (%d 字节，首字节: 0x%02x)", httpsPort, n, recv[0])
		}
		_ = uConn.Close()
	}
	switch {
	case !quicResp:
		itemBase.Passed, itemBase.Details = true, vnDetails
	case isAbnormal:
		itemBase.Score, itemBase.Details, itemBase.Mitigation = 5, vnDetails, "检查 UDP/QUIC 端口暴露情况，确保采用符合 RFC 9000 的标准 QUIC 协议栈。"
	case udpEcho:
		itemBase.Score, itemBase.Details, itemBase.Mitigation = 4, udpMsg, "确保 UDP 端口静默丢弃短于 1200 字节的未格式化随机 UDP 报文，防止反射放大与特征暴露。"
	default:
		itemBase.Passed, itemBase.Details = true, fmt.Sprintf("%s；且对 64B 随机高熵包静默丢弃。", vnDetails)
	}
	itemHS := CheckItem{Name: fmt.Sprintf("UDP %d 真实 QUIC v1 (h3) 握手与双栈证书一致性", httpsPort), MaxScore: 10, Description: "发起 RFC 9001 QUIC v1 Initial (ALPN: h3) 真实 TLS 1.3 握手，校验 UDP 证书真伪并与 TCP 443 比对是否脑裂"}
	if !quicResp {
		itemHS.Passed, itemHS.Details = true, fmt.Sprintf("UDP %d 未开启 QUIC 服务，无需执行 H3 证书脑裂比对。", httpsPort)
	} else {
		itemHS.Passed, itemHS.Score, itemHS.Details, itemHS.Mitigation = testQUICv1HandshakeAndSplitBrain(ctx, opts.IP, httpsPort, cmp.Or(opts.Domain, opts.SNI), timeout)
	}
	return finishCategory("UDP / QUIC (Hysteria2) 协议探测", 15, itemBase, itemHS)
}
func testQUICv1HandshakeAndSplitBrain(ctx context.Context, ip string, port int, serverName string, timeout time.Duration) (bool, int, string, string) {
	sni := cmp.Or(serverName, "localhost")
	quicCerts, quicALPN, quicErr := ProbeQUICv1Certificates(ctx, ip, port, sni, timeout)
	if quicErr != nil {
		return false, 10, fmt.Sprintf("UDP %d 响应了 QUIC 版本协商，但真实 QUIC v1 (h3, SNI=%s) 加密握手失败: %v！极可能是 Hysteria2 证书缺失或失效！", port, sni, quicErr), "检查 /etc/sing-box/config.json 中 HYSTERIA2 的 certificate_path 是否指向有效的 Let's Encrypt/ZeroSSL 证书并重启 sing-box。"
	}
	if len(quicCerts) == 0 {
		return false, 10, fmt.Sprintf("UDP %d 完成 QUIC Initial 响应但未返回任何服务端证书 (SNI=%s)", port, sni), "检查 Hysteria2 TLS 证书与私钥配置完整性。"
	}
	udpLeaf, udpIssuer := quicCerts[0], CertIssuerDisplay(quicCerts[0])
	if IsSelfSignedOrInternalCA(udpLeaf) {
		return false, 10, fmt.Sprintf("UDP %d (QUIC/H3) 暴露了内部自签证书 (CN: %s, Issuer: %s)！客户端在 insecure=0 下将无法连接且极易被主动探测识别！", port, udpLeaf.Subject.CommonName, udpIssuer), "严禁在 Hysteria2 中使用 Caddy local 自签证书，请将其修正为 ACME 公共 CA 证书路径。"
	}
	if time.Now().After(udpLeaf.NotAfter) {
		return false, 10, fmt.Sprintf("UDP %d (QUIC/H3) 证书已于 %s 过期 (CN: %s)！说明证书续期后未重载 sing-box！", port, udpLeaf.NotAfter.Format("2006-01-02"), udpLeaf.Subject.CommonName), "重启或重载 sing-box 服务以加载 Caddy 续签后的最新证书。"
	}
	chainForVerify := quicCerts
	if tcpCerts, tcpErr := probeTLSCertificate(ctx, ip, port, cmp.Or(serverName, udpLeaf.Subject.CommonName), timeout); tcpErr == nil && len(tcpCerts) > 0 {
		if sha256.Sum256(udpLeaf.Raw) != sha256.Sum256(tcpCerts[0].Raw) {
			return false, 10, fmt.Sprintf("检测到 TCP %d 与 UDP %d 双栈证书脑裂不一致！(TCP CN=%s [Issuer: %s] vs UDP CN=%s [Issuer: %s])，直接暴露独立 UDP 代理后端！", port, port, tcpCerts[0].Subject.CommonName, CertIssuerDisplay(tcpCerts[0]), udpLeaf.Subject.CommonName, udpIssuer), "确保 Hysteria2 与 Caddy HTTPS 共用同一张最新 ACME 证书文件，并在 Caddy 续期后自动同步重载 sing-box。"
		}
		if len(chainForVerify) == 1 && len(tcpCerts) > 1 {
			chainForVerify = append(chainForVerify, tcpCerts[1:]...)
		}
	}
	if serverName != "" && net.ParseIP(serverName) == nil {
		if caOK, caReason := verifyCertificateChain(chainForVerify, serverName); !caOK {
			return false, 10, fmt.Sprintf("UDP %d (QUIC/H3) 证书未通过 CA 信任链校验 (%s, CN: %s, Issuer: %s)", port, caReason, udpLeaf.Subject.CommonName, udpIssuer), "确保 Hysteria2 证书域名与节点业务域名 (--domain) 完全一致且由公共 CA 签发。"
		}
	}
	return true, 0, fmt.Sprintf("UDP %d 真实 QUIC v1 (ALPN: %s) 握手通过，证书链有效且与 TCP %d 双栈完全一致 (CN: %s, Issuer: %s)。", port, cmp.Or(quicALPN, "h3"), port, udpLeaf.Subject.CommonName, udpIssuer), ""
}
func ProbeQUICv1Certificates(ctx context.Context, ip string, port int, serverName string, timeout time.Duration) ([]*x509.Certificate, string, error) {
	connRaw, err := dialUDPTimed(ctx, ip, port, timeout)
	if err != nil {
		return nil, "", err
	}
	defer connRaw.Close()
	dcid, scid := make([]byte, 8), make([]byte, 8)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)
	qconn := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			// 保持单包 1200B QUIC Initial 报文不超 MTU（ML-KEM 混合密钥交换 ClientHello 约 1500B 需多包分片，此处仅为只读证书探测）。
			ServerName: serverName, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, InsecureSkipVerify: true}})
	defer qconn.Close()
	qconn.SetTransportParameters(BuildClientTransportParameters(scid))
	if err := qconn.Start(ctx); err != nil {
		return nil, "", err
	}
	var clientHello []byte
	for ev := qconn.NextEvent(); ev.Kind != tls.QUICNoEvent; ev = qconn.NextEvent() {
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			clientHello = append(clientHello, ev.Data...)
		}
	}
	if len(clientHello) == 0 {
		return nil, "", fmt.Errorf("empty QUIC ClientHello")
	}
	cKeys, _ := DeriveQUICInitialKeys(dcid, true)
	sInitKeys, _ := DeriveQUICInitialKeys(dcid, false)
	initialPkt, err := PackQUICLongHeaderPacket(0x00, dcid, scid, 1, append(AppendQUICVarint([]byte{0x06, 0x00}, uint64(len(clientHello))), clientHello...), cKeys, 1200)
	if err != nil {
		return nil, "", err
	}
	if _, err := connRaw.Write(initialPkt); err != nil {
		return nil, "", err
	}
	var hsKeys *QuicKeys
	var serverSCID, receivedCerts, negotiated, sentAck = []byte(nil), []*x509.Certificate(nil), "", false
	initStream, hsStream, recvBuf := &CryptoReassembler{}, &CryptoReassembler{}, make([]byte, 65535)
	drainEvents := func() ([]*x509.Certificate, string, bool) {
		for ev := qconn.NextEvent(); ev.Kind != tls.QUICNoEvent; ev = qconn.NextEvent() {
			if ev.Kind == tls.QUICSetReadSecret && ev.Level == tls.QUICEncryptionLevelHandshake {
				hk := DeriveHandshakeKeysForSuite(ev.Suite, ev.Data)
				hsKeys = &hk
			} else if ev.Kind == tls.QUICHandshakeDone {
				st := qconn.ConnectionState()
				return st.PeerCertificates, st.NegotiatedProtocol, true
			}
		}
		return nil, "", false
	}
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		n, rErr := connRaw.Read(recvBuf)
		if rErr != nil {
			if len(receivedCerts) > 0 {
				return receivedCerts, negotiated, nil
			}
			return nil, "", rErr
		}
		for datagram := recvBuf[:n]; len(datagram) > 0; {
			pktType, _, pktSCID, plainPayload, consumed, uErr := UnpackQUICLongHeaderPacket(datagram, sInitKeys, hsKeys)
			if consumed <= 0 {
				break
			}
			datagram = datagram[consumed:]
			if uErr != nil {
				continue
			}
			if len(pktSCID) > 0 && len(serverSCID) == 0 {
				serverSCID = append([]byte(nil), pktSCID...)
			}
			chunks, closeReason, fErr := ExtractQUICFrames(plainPayload)
			if closeReason != "" {
				return nil, "", fmt.Errorf("server closed QUIC connection: %s", closeReason)
			}
			if fErr != nil {
				continue
			}
			for _, ch := range chunks {
				if pktType == 0x00 {
					initStream.Push(ch.offset, ch.Data)
				} else if pktType == 0x02 {
					hsStream.Push(ch.offset, ch.Data)
				}
			}
			if avail := initStream.PopContiguous(); len(avail) > 0 {
				if err := qconn.HandleData(tls.QUICEncryptionLevelInitial, avail); err != nil {
					return nil, "", fmt.Errorf("initial TLS error: %w", err)
				}
			}
			if certs, proto, done := drainEvents(); done {
				return certs, proto, nil
			}
			if hsKeys != nil {
				if avail := hsStream.PopContiguous(); len(avail) > 0 {
					_ = qconn.HandleData(tls.QUICEncryptionLevelHandshake, avail)
					if certs, proto, done := drainEvents(); done {
						return certs, proto, nil
					}
					st := qconn.ConnectionState()
					if len(st.PeerCertificates) > 0 {
						return st.PeerCertificates, st.NegotiatedProtocol, nil
					}
					if certs, complete := ParseTLS13CertificateMsgFromStream(hsStream.AllSeen()); len(certs) > 0 {
						receivedCerts, negotiated = certs, cmp.Or(st.NegotiatedProtocol, "h3")
						if complete {
							return receivedCerts, negotiated, nil
						}
						_ = connRaw.SetDeadline(time.Now().Add(400 * time.Millisecond))
					}
				}
			}
		}
		if !sentAck && len(serverSCID) > 0 {
			sentAck = true
			if ackPkt, err := PackQUICLongHeaderPacket(0x00, serverSCID, scid, 2, []byte{0x02, 0x00, 0x00, 0x00, 0x00}, cKeys, 1200); err == nil {
				_, _ = connRaw.Write(ackPkt)
			}
		}
	}
	if certs, _ := ParseTLS13CertificateMsgFromStream(hsStream.AllSeen()); len(certs) > 0 {
		return certs, cmp.Or(negotiated, "h3"), nil
	}
	return nil, "", fmt.Errorf("QUIC handshake timed out waiting for server Certificate")
}
func testQUICInitialPacket(ctx context.Context, ip string, port int, timeout time.Duration) (bool, bool, string) {
	conn, err := dialUDPTimed(ctx, ip, port, timeout)
	if err != nil {
		return false, false, fmt.Sprintf("UDP 连接失败: %v", err)
	}
	defer conn.Close()
	quicProbe := []byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}
	padding := make([]byte, 1200-len(quicProbe))
	_, _ = rand.Read(padding)
	if _, err := conn.Write(append(quicProbe, padding...)); err != nil {
		return false, false, fmt.Sprintf("发送 QUIC 探测包失败: %v", err)
	}
	recvBuf := make([]byte, 1500)
	n, err := conn.Read(recvBuf)
	if err != nil || n == 0 {
		return false, false, fmt.Sprintf("UDP %d 未响应 QUIC 报文 (目标未开启 HTTP/3 或防火墙过滤了 UDP，未暴露特征)", port)
	}
	if n >= 5 && bytes.Equal(recvBuf[1:5], []byte{0, 0, 0, 0}) {
		return true, false, fmt.Sprintf("UDP %d 返回了标准 RFC 9000 QUIC 版本协商报文 (%d 字节)", port, n)
	}
	return true, true, fmt.Sprintf("UDP %d 响应了非标准数据包 (%d 字节，首字节: 0x%02x)，可能存在非标 QUIC 代理特征！", port, n, recvBuf[0])
}
func DeriveQUICInitialKeys(dcid []byte, isClient bool) (QuicKeys, error) {
	mac := hmac.New(sha256.New, quicV1InitialSalt)
	mac.Write(dcid)
	label := "server in"
	if isClient {
		label = "client in"
	}
	return deriveQUICKeysFromSecret(sha256.New, hkdfExpandLabel(sha256.New, mac.Sum(nil), label, nil, 32), 16), nil
}
func DeriveHandshakeKeysForSuite(suite uint16, secret []byte) QuicKeys {
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		return deriveQUICKeysFromSecret(sha512.New384, secret, 32)
	}
	return deriveQUICKeysFromSecret(sha256.New, secret, 16)
}
func deriveQUICKeysFromSecret(hashFn func() hash.Hash, secret []byte, keyLen int) QuicKeys {
	return QuicKeys{hkdfExpandLabel(hashFn, secret, "quic key", nil, keyLen), hkdfExpandLabel(hashFn, secret, "quic iv", nil, 12), hkdfExpandLabel(hashFn, secret, "quic hp", nil, 16)}
}
func hkdfExpandLabel(hashFn func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	hkdfLabel := append(append(append([]byte{byte(length >> 8), byte(length), byte(len(fullLabel))}, fullLabel...), byte(len(context))), context...)
	var out, prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(hashFn, secret)
		mac.Write(prev)
		mac.Write(hkdfLabel)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}
func BuildClientTransportParameters(scid []byte) []byte {
	var b []byte
	for _, tp := range [][2]uint64{{0x01, 10000}, {0x04, 1048576}, {0x05, 524288}, {0x06, 524288}, {0x07, 524288}, {0x08, 100}, {0x09, 100}} {
		valBuf := AppendQUICVarint(nil, tp[1])
		b = append(AppendQUICVarint(AppendQUICVarint(b, tp[0]), uint64(len(valBuf))), valBuf...)
	}
	return append(AppendQUICVarint(AppendQUICVarint(b, 0x0f), uint64(len(scid))), scid...)
}
func AppendQUICVarint(b []byte, v uint64) []byte {
	switch {
	case v <= 63:
		return append(b, byte(v))
	case v <= 16383:
		return append(b, byte(0x40|(v>>8)), byte(v))
	case v <= 1073741823:
		return append(b, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(0xc0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}
func ReadQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0
	}
	val := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length
}
func quicAEADAndNonce(keys QuicKeys, pktNum uint64) (cipher.AEAD, []byte, error) {
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := append([]byte(nil), keys.iv...)
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], binary.BigEndian.Uint64(nonce[len(nonce)-8:])^pktNum)
	return aead, nonce, nil
}
func quicHPMask(hpKey, sample []byte) ([16]byte, error) {
	var mask [16]byte
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return mask, err
	}
	hpBlock.Encrypt(mask[:], sample[:16])
	return mask, nil
}
func PackQUICLongHeaderPacket(pktType byte, dcid, scid []byte, pktNum uint32, payload []byte, keys QuicKeys, minTotalSize int) ([]byte, error) {
	hdr := append(append(append([]byte{byte(0xc0 | ((pktType & 0x03) << 4) | 0x01), 0, 0, 0, 1, byte(len(dcid))}, dcid...), byte(len(scid))), scid...)
	if pktType == 0x00 {
		hdr = append(hdr, 0x00)
	}
	pnBytes := []byte{byte(pktNum >> 8), byte(pktNum)}
	if pad := minTotalSize - (len(payload) + len(hdr) + 2 + len(pnBytes) + 16); pad > 0 {
		payload = append(payload, make([]byte, pad)...)
	}
	remLen := len(pnBytes) + len(payload) + 16
	hdr = append(hdr, byte(0x40|(remLen>>8)), byte(remLen))
	pnOffset := len(hdr)
	hdr = append(hdr, pnBytes...)
	aead, nonce, err := quicAEADAndNonce(keys, uint64(pktNum))
	if err != nil {
		return nil, err
	}
	pkt := append(hdr, aead.Seal(nil, nonce, payload, hdr)...)
	if pnOffset+20 > len(pkt) {
		return nil, fmt.Errorf("packet too short for header protection sample")
	}
	mask, err := quicHPMask(keys.hp, pkt[pnOffset+4:pnOffset+20])
	if err != nil {
		return nil, err
	}
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	pkt[pnOffset+1] ^= mask[2]
	return pkt, nil
}
func readLenPrefixed(b []byte, idx int) ([]byte, int, bool) {
	if idx >= len(b) {
		return nil, idx, false
	}
	n := int(b[idx])
	idx++
	if idx+n >= len(b) {
		return nil, idx, false
	}
	return b[idx : idx+n], idx + n, true
}
func UnpackQUICLongHeaderPacket(datagram []byte, initKeys QuicKeys, hsKeys *QuicKeys) (byte, []byte, []byte, []byte, int, error) {
	if len(datagram) < 7 || (datagram[0]&0x80) == 0 {
		return 0, nil, nil, nil, len(datagram), fmt.Errorf("invalid or short datagram")
	}
	pktType, idx := (datagram[0]&0x30)>>4, 5
	dcid, idx, ok := readLenPrefixed(datagram, idx)
	if !ok {
		return 0, nil, nil, nil, len(datagram), fmt.Errorf("invalid dcid")
	}
	scid, idx, ok := readLenPrefixed(datagram, idx)
	if !ok {
		return 0, nil, nil, nil, len(datagram), fmt.Errorf("invalid scid")
	}
	if pktType == 0x00 {
		tokLen, n := ReadQUICVarint(datagram[idx:])
		if n == 0 || idx+n+int(tokLen) >= len(datagram) {
			return 0, nil, nil, nil, len(datagram), fmt.Errorf("invalid token")
		}
		idx += n + int(tokLen)
	}
	remLen, n := ReadQUICVarint(datagram[idx:])
	pnOffset := idx + n
	totalPktLen := pnOffset + int(remLen)
	if n == 0 || totalPktLen > len(datagram) {
		return 0, nil, nil, nil, len(datagram), fmt.Errorf("invalid length or truncated packet")
	}
	var keys QuicKeys
	switch pktType {
	case 0x00:
		keys = initKeys
	case 0x02:
		if hsKeys == nil {
			return pktType, dcid, scid, nil, totalPktLen, fmt.Errorf("missing handshake keys")
		}
		keys = *hsKeys
	default:
		return pktType, dcid, scid, nil, totalPktLen, fmt.Errorf("unsupported long packet type %d", pktType)
	}
	pktCopy := append([]byte(nil), datagram[:totalPktLen]...)
	if pnOffset+20 > len(pktCopy) {
		return pktType, dcid, scid, nil, totalPktLen, fmt.Errorf("short sample")
	}
	mask, err := quicHPMask(keys.hp, pktCopy[pnOffset+4:pnOffset+20])
	if err != nil {
		return pktType, dcid, scid, nil, totalPktLen, err
	}
	pktCopy[0] ^= mask[0] & 0x0f
	pnLen, pktNum := int(pktCopy[0]&0x03)+1, uint64(0)
	for i := range pnLen {
		pktCopy[pnOffset+i] ^= mask[1+i]
		pktNum = (pktNum << 8) | uint64(pktCopy[pnOffset+i])
	}
	aead, nonce, err := quicAEADAndNonce(keys, pktNum)
	if err != nil {
		return pktType, dcid, scid, nil, totalPktLen, err
	}
	plain, err := aead.Open(nil, nonce, pktCopy[pnOffset+pnLen:], pktCopy[:pnOffset+pnLen])
	if err != nil {
		return pktType, dcid, scid, nil, totalPktLen, err
	}
	return pktType, dcid, scid, plain, totalPktLen, nil
}

type CryptoChunk struct {
	offset uint64
	Data   []byte
}

func skipVarints(b []byte, idx, count int) int {
	for range count {
		_, n := ReadQUICVarint(b[idx:])
		idx += n
	}
	return idx
}
func ExtractQUICFrames(plain []byte) ([]CryptoChunk, string, error) {
	var chunks []CryptoChunk
	for idx := 0; idx < len(plain); {
		frameType, n := ReadQUICVarint(plain[idx:])
		if n == 0 {
			break
		}
		idx += n
		switch frameType {
		case 0x00, 0x01:
		case 0x02, 0x03:
			idx = skipVarints(plain, idx, 2)
			rngCount, n3 := ReadQUICVarint(plain[idx:])
			idx = skipVarints(plain, idx+n3, 1+int(rngCount)*2)
			if frameType == 0x03 {
				idx = skipVarints(plain, idx, 3)
			}
		case 0x06:
			offset, n1 := ReadQUICVarint(plain[idx:])
			length, n2 := ReadQUICVarint(plain[idx+n1:])
			idx += n1 + n2
			if n1 == 0 || n2 == 0 || idx+int(length) > len(plain) {
				return chunks, "", fmt.Errorf("invalid CRYPTO frame")
			}
			chunks = append(chunks, CryptoChunk{offset, plain[idx : idx+int(length)]})
			idx += int(length)
		case 0x1c, 0x1d:
			errCode, n1 := ReadQUICVarint(plain[idx:])
			idx += n1
			if frameType == 0x1c {
				idx = skipVarints(plain, idx, 1)
			}
			rLen, n2 := ReadQUICVarint(plain[idx:])
			idx += n2
			reason := ""
			if idx+int(rLen) <= len(plain) {
				reason = string(plain[idx : idx+int(rLen)])
			}
			return chunks, fmt.Sprintf("error_code=0x%x (%s)", errCode, reason), nil
		default:
			return chunks, "", nil
		}
	}
	return chunks, "", nil
}

type CryptoReassembler struct {
	buf      []byte
	received []bool
	readOff  int
}

func NewCryptoReassembler() *CryptoReassembler { return &CryptoReassembler{} }
func (r *CryptoReassembler) Push(offset uint64, data []byte) {
	end := int(offset) + len(data)
	if end > 262144 {
		return
	}
	if end > len(r.buf) {
		r.buf = append(r.buf, make([]byte, end-len(r.buf))...)
		r.received = append(r.received, make([]bool, end-len(r.received))...)
	}
	copy(r.buf[int(offset):end], data)
	for i := int(offset); i < end; i++ {
		r.received[i] = true
	}
}
func (r *CryptoReassembler) PopContiguous() []byte {
	start := r.readOff
	for r.readOff < len(r.received) && r.received[r.readOff] {
		r.readOff++
	}
	if r.readOff == start {
		return nil
	}
	return r.buf[start:r.readOff]
}
func (r *CryptoReassembler) AllSeen() []byte {
	return r.buf[:r.readOff]
}
func readUint24(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}
func ParseTLS13CertificateMsgFromStream(stream []byte) ([]*x509.Certificate, bool) {
	for idx := 0; idx+4 <= len(stream); {
		msgType, msgLen := stream[idx], readUint24(stream[idx+1:])
		idx += 4
		if msgType != 11 {
			if idx+msgLen > len(stream) {
				break
			}
			idx += msgLen
			continue
		}
		complete, body := idx+msgLen <= len(stream), stream[idx:min(idx+msgLen, len(stream))]
		if len(body) < 4 {
			break
		}
		p := 1 + int(body[0])
		if p+3 > len(body) {
			break
		}
		listLen := readUint24(body[p:])
		p += 3
		end := p + listLen
		if end > len(body) {
			end, complete = len(body), false
		}
		var certs []*x509.Certificate
		for p+3 <= end {
			cLen := readUint24(body[p:])
			p += 3
			if p+cLen > end {
				complete = false
				break
			}
			if cert, err := x509.ParseCertificate(body[p : p+cLen]); err == nil {
				certs = append(certs, cert)
			}
			p += cLen
			if p+2 > end {
				break
			}
			p += 2 + (int(body[p])<<8 | int(body[p+1]))
		}
		if len(certs) > 0 {
			return certs, complete
		}
		break
	}
	return nil, false
}
