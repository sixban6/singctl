// 文件职责：提供 Clash API 活跃连接读取、连接精准踢断、零分配流式连接摘要解码与 NDJSON 实时流量采样。
package clashapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	json "github.com/goccy/go-json"
)

// ConnectionsAt 获取指定 Clash 端点当前的完整活跃连接快照（GET /connections）。
func (c *Client) ConnectionsAt(ctx context.Context, baseURL, secret string) (ConnectionsSnapshot, error) {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return ConnectionsSnapshot{}, ErrUnreachable
	}
	code, raw, err := doJSONRequest(ctx, c.reqClient(), http.MethodGet, base+"/connections", secret, nil)
	if err != nil {
		return ConnectionsSnapshot{}, err
	}
	if code != http.StatusOK {
		return ConnectionsSnapshot{}, &StatusError{StatusCode: code, Body: strings.TrimSpace(string(raw))}
	}
	var snap ConnectionsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return ConnectionsSnapshot{}, &DecodeError{Cause: err}
	}
	return snap, nil
}

// CloseConnectionAt 关闭单条指定 ID 的活跃连接（DELETE /connections/{id}）。
func (c *Client) CloseConnectionAt(ctx context.Context, baseURL, secret, connID string) error {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return ErrUnreachable
	}
	if strings.TrimSpace(connID) == "" {
		return errors.New("connection id is empty")
	}
	delURL := fmt.Sprintf("%s/connections/%s", base, url.PathEscape(connID))
	code, raw, err := doJSONRequest(ctx, c.reqClient(), http.MethodDelete, delURL, secret, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return &StatusError{StatusCode: code, Body: strings.TrimSpace(string(raw))}
	}
	return nil
}

// CloseAllConnectionsAt 关闭指定 Clash 端点上的全部活跃连接（DELETE /connections）。
func (c *Client) CloseAllConnectionsAt(ctx context.Context, baseURL, secret string) error {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return ErrUnreachable
	}
	code, raw, err := doJSONRequest(ctx, c.reqClient(), http.MethodDelete, base+"/connections", secret, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return &StatusError{StatusCode: code, Body: strings.TrimSpace(string(raw))}
	}
	return nil
}

// ConnectionsSummaryAt 流式获取活跃连接累计上下行字节数与连接总数。
func (c *Client) ConnectionsSummaryAt(ctx context.Context, baseURL, secret string) (upTotal, downTotal int64, count int, ok bool) {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return 0, 0, 0, false
	}
	reqCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/connections", nil)
	if err != nil {
		return 0, 0, 0, false
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.streamingClient().Do(req)
	if err != nil {
		return 0, 0, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, 0, 0, false
	}
	return DecodeConnectionsSummary(io.LimitReader(resp.Body, 16<<20))
}

var summaryBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type summaryScanner struct {
	r   io.Reader
	buf []byte
	pos int
	end int
	eof bool
}

func (s *summaryScanner) refill() bool {
	if s.eof {
		return false
	}
	s.pos = 0
	s.end = 0
	for {
		n, err := s.r.Read(s.buf)
		if n > 0 {
			s.end = n
			if err == io.EOF {
				s.eof = true
			}
			return true
		}
		if err != nil {
			s.eof = true
			return false
		}
	}
}

func (s *summaryScanner) readByte() (byte, bool) {
	if s.pos >= s.end && !s.refill() {
		return 0, false
	}
	b := s.buf[s.pos]
	s.pos++
	return b, true
}

func (s *summaryScanner) readNonWS() (byte, bool) {
	for {
		for s.pos < s.end {
			b := s.buf[s.pos]
			s.pos++
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				return b, true
			}
		}
		if !s.refill() {
			return 0, false
		}
	}
}

func (s *summaryScanner) skipString() bool {
	for {
		for s.pos < s.end {
			b := s.buf[s.pos]
			s.pos++
			if b == '"' {
				return true
			}
			if b == '\\' {
				if s.pos < s.end {
					s.pos++
				} else if _, ok := s.readByte(); !ok {
					return false
				}
			} else if b < 0x20 {
				return false
			}
		}
		if !s.refill() {
			return false
		}
	}
}

func (s *summaryScanner) readKeyBytes(out []byte) ([]byte, bool) {
	out = out[:0]
	for {
		b, ok := s.readByte()
		if !ok {
			return nil, false
		}
		if b == '"' {
			return out, true
		}
		if b == '\\' {
			esc, ok := s.readByte()
			if !ok {
				return nil, false
			}
			out = append(out, esc)
			continue
		}
		if b < 0x20 {
			return nil, false
		}
		out = append(out, b)
	}
}

func (s *summaryScanner) readInt64() (int64, bool) {
	b, ok := s.readNonWS()
	if !ok {
		return 0, false
	}
	neg := false
	if b == '-' {
		neg = true
		b, ok = s.readByte()
		if !ok {
			return 0, false
		}
	}
	if b < '0' || b > '9' {
		return 0, false
	}
	val := int64(b - '0')
	for {
		for s.pos < s.end {
			nb := s.buf[s.pos]
			if nb < '0' || nb > '9' {
				if neg {
					return -val, true
				}
				return val, true
			}
			val = val*10 + int64(nb-'0')
			s.pos++
		}
		if !s.refill() {
			break
		}
	}
	if neg {
		val = -val
	}
	return val, true
}

func (s *summaryScanner) matchLiteral(expected string) bool {
	for i := 0; i < len(expected); i++ {
		b, ok := s.readByte()
		if !ok || b != expected[i] {
			return false
		}
	}
	return true
}

func (s *summaryScanner) skipValue() bool {
	b, ok := s.readNonWS()
	if !ok {
		return false
	}
	switch b {
	case '"':
		return s.skipString()
	case '{', '[':
		depth := 1
		for depth > 0 {
			for s.pos < s.end {
				c := s.buf[s.pos]
				s.pos++
				switch c {
				case '"':
					if !s.skipString() {
						return false
					}
				case '{', '[':
					depth++
				case '}', ']':
					depth--
					if depth == 0 {
						return true
					}
				}
			}
			if !s.refill() {
				return false
			}
		}
		return true
	case 't':
		return s.matchLiteral("rue")
	case 'f':
		return s.matchLiteral("alse")
	case 'n':
		return s.matchLiteral("ull")
	default:
		if b != '-' && (b < '0' || b > '9') {
			return false
		}
		for {
			for s.pos < s.end {
				c := s.buf[s.pos]
				if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					return true
				}
				s.pos++
			}
			if !s.refill() {
				return true
			}
		}
	}
}

// DecodeConnectionsSummary 零反射流式扫描 /connections 响应中的累计流量与活跃连接条数，消除大数组解码堆分配。
func DecodeConnectionsSummary(r io.Reader) (upTotal, downTotal int64, count int, ok bool) {
	if r == nil {
		return 0, 0, 0, false
	}
	bufPtr := summaryBufPool.Get().(*[]byte)
	defer summaryBufPool.Put(bufPtr)

	s := summaryScanner{r: r, buf: *bufPtr}
	first, okRead := s.readNonWS()
	if !okRead || first != '{' {
		return 0, 0, 0, false
	}
	next, okRead := s.readNonWS()
	if !okRead {
		return 0, 0, 0, false
	}
	if next == '}' {
		if _, more := s.readNonWS(); more {
			return 0, 0, 0, false
		}
		return 0, 0, 0, true
	}
	s.pos--

	var keyBuf [64]byte
	for {
		q, okRead := s.readNonWS()
		if !okRead || q != '"' {
			return 0, 0, 0, false
		}
		key, keyOK := s.readKeyBytes(keyBuf[:0])
		if !keyOK {
			return 0, 0, 0, false
		}
		colon, okRead := s.readNonWS()
		if !okRead || colon != ':' {
			return 0, 0, 0, false
		}

		switch {
		case bytes.Equal(key, keyUploadTotal):
			v, vOK := s.readInt64()
			if !vOK {
				return 0, 0, 0, false
			}
			upTotal = v
		case bytes.Equal(key, keyDownloadTotal):
			v, vOK := s.readInt64()
			if !vOK {
				return 0, 0, 0, false
			}
			downTotal = v
		case bytes.Equal(key, keyConnections):
			b, okRead := s.readNonWS()
			if !okRead {
				return 0, 0, 0, false
			}
			if b == 'n' {
				if !s.matchLiteral("ull") {
					return 0, 0, 0, false
				}
			} else if b == '[' {
				elemFirst, okRead := s.readNonWS()
				if !okRead {
					return 0, 0, 0, false
				}
				if elemFirst != ']' {
					s.pos--
					for {
						if !s.skipValue() {
							return 0, 0, 0, false
						}
						count++
						sep, okRead := s.readNonWS()
						if !okRead {
							return 0, 0, 0, false
						}
						if sep == ']' {
							break
						}
						if sep != ',' {
							return 0, 0, 0, false
						}
					}
				}
			} else {
				return 0, 0, 0, false
			}
		default:
			if !s.skipValue() {
				return 0, 0, 0, false
			}
		}

		sep, okRead := s.readNonWS()
		if !okRead {
			return 0, 0, 0, false
		}
		if sep == '}' {
			break
		}
		if sep != ',' {
			return 0, 0, 0, false
		}
	}

	if _, more := s.readNonWS(); more {
		return 0, 0, 0, false
	}
	return upTotal, downTotal, count, true
}

var (
	keyUploadTotal   = []byte("uploadTotal")
	keyDownloadTotal = []byte("downloadTotal")
	keyConnections   = []byte("connections")
)

// ReadFirstStreamObjectAt 读取流式端点（如 /traffic 或 /memory）的首条 JSON 对象后立即关闭连接。
func (c *Client) ReadFirstStreamObjectAt(ctx context.Context, baseURL, secret, path string, dst any) bool {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return false
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return false
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.streamingClient().Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(dst) == nil
}

// StreamTrafficAt 持续流式读取 /traffic NDJSON 并在每条采样到达时回调 onTick，直至 ctx 取消或连接断开。
func (c *Client) StreamTrafficAt(ctx context.Context, baseURL, secret string, onTick func(up, down int64)) error {
	base := NormalizeBaseURL(baseURL)
	if base == "" {
		return ErrUnreachable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/traffic", nil)
	if err != nil {
		return err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.streamingClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &StatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(raw))}
	}

	dec := json.NewDecoder(resp.Body)
	for ctx.Err() == nil {
		var tick struct {
			Up   int64 `json:"up"`
			Down int64 `json:"down"`
		}
		if err := dec.Decode(&tick); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if onTick != nil {
			onTick(tick.Up, tick.Down)
		}
	}
	return ctx.Err()
}
