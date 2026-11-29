// 文件职责：负责 SmartDNS tmpfs 审计日志单行解析与并发安全增量轮转追踪读取。
package smartdns

import (
	"cmp"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxAuditReadBytes      = 2 * 1024 * 1024
	maxAuditPartialBytes   = 8 * 1024
	localInstantBlockMaxMs = 2.0
)

var dnsTypeNames = map[int]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Domain    string    `json:"domain"`
	QueryType string    `json:"queryType"`
	LatencyMs float64   `json:"latencyMs"`
	Blocked   bool      `json:"blocked"`
}
type AuditLogTailer struct {
	mu               sync.Mutex
	path, partial    string
	offset, lastSize int64
	lastInfo         os.FileInfo
}

func NewAuditLogTailer(path string) *AuditLogTailer {
	return &AuditLogTailer{path: cmp.Or(strings.TrimSpace(path), DefaultAuditLogPath)}
}
func (t *AuditLogTailer) resetLocked()  { t.offset, t.lastSize, t.lastInfo, t.partial = 0, 0, nil, "" }
func (t *AuditLogTailer) Reset()        { t.mu.Lock(); t.resetLocked(); t.mu.Unlock() }
func (t *AuditLogTailer) Offset() int64 { t.mu.Lock(); defer t.mu.Unlock(); return t.offset }
func (t *AuditLogTailer) ReadNew() ([]AuditEntry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, err := os.Open(t.path)
	if err != nil {
		if os.IsNotExist(err) {
			t.resetLocked()
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if (t.lastInfo != nil && !os.SameFile(t.lastInfo, info)) || info.Size() < t.offset {
		t.offset, t.partial = 0, ""
	}
	if info.Size() == t.offset {
		t.lastSize, t.lastInfo = info.Size(), info
		return nil, nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}
	chunk, err := io.ReadAll(io.LimitReader(f, maxAuditReadBytes))
	if err != nil {
		return nil, err
	}
	t.offset += int64(len(chunk))
	t.lastSize, t.lastInfo = info.Size(), info
	if len(chunk) == 0 {
		return nil, nil
	}
	combined := t.partial + string(chunk)
	t.partial = ""
	lastNL := strings.LastIndexByte(combined, '\n')
	if lastNL < 0 {
		if len(combined) <= maxAuditPartialBytes {
			t.partial = combined
		}
		return nil, nil
	}
	if rest := combined[lastNL+1:]; len(rest) > 0 && len(rest) <= maxAuditPartialBytes {
		t.partial = rest
	}
	var entries []AuditEntry
	for line := range strings.SplitSeq(combined[:lastNL], "\n") {
		if entry, ok := ParseAuditLine(line); ok {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}
func ParseAuditLine(line string) (AuditEntry, bool) {
	s := strings.TrimSpace(line)
	endBracket := strings.IndexByte(s, ']')
	if !strings.HasPrefix(s, "[") || endBracket <= 1 {
		return AuditEntry{}, false
	}
	normTS := strings.ReplaceAll(strings.TrimSpace(s[1:endBracket]), ",", ".")
	var ts time.Time
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05.000000", "2006-01-02 15:04:05"} {
		if parsed, err := time.ParseInLocation(layout, normTS, time.Local); err == nil {
			ts = parsed
			break
		}
	}
	if ts.IsZero() {
		return AuditEntry{}, false
	}
	rest := strings.TrimSpace(s[endBracket+1:])
	for strings.HasPrefix(rest, "[") {
		idx := strings.IndexByte(rest, ']')
		if idx < 0 {
			break
		}
		rest = strings.TrimSpace(rest[idx+1:])
	}
	if afterQuery, ok := strings.CutPrefix(rest, "query "); ok {
		return parseAuditBody(ts, afterQuery, true)
	}
	if _, afterQuery, ok := strings.Cut(rest, " query "); ok {
		return parseAuditBody(ts, afterQuery, true)
	}
	if afterResult, ok := strings.CutPrefix(rest, "result:"); ok {
		return parseAuditBody(ts, afterResult, false)
	}
	return AuditEntry{}, false
}
func parseAuditBody(ts time.Time, body string, splitResultSuffix bool) (AuditEntry, bool) {
	domainPart, remainder, hasComma := strings.Cut(body, ",")
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domainPart)), ".")
	if domain == "" || strings.ContainsAny(domain, " \t\r\n") {
		return AuditEntry{}, false
	}
	entry := AuditEntry{Timestamp: ts, Domain: domain, QueryType: "A"}
	if splitResultSuffix && !hasComma {
		return entry, true
	}
	var (
		hasTime, hasSpeed, hasResultField bool
		speedFallback                     float64
		resultValue                       string
	)
	kvText := remainder
	if splitResultSuffix {
		lower, idx := strings.ToLower(remainder), -1
		for _, token := range []string{", result:", ", result ", ", result"} {
			if i := strings.Index(lower, token); i >= 0 {
				idx = i + 2
				break
			}
		}
		if idx < 0 {
			if t := strings.TrimSpace(lower); strings.HasPrefix(t, "result:") || strings.HasPrefix(t, "result ") || t == "result" {
				idx = strings.Index(lower, "result")
			}
		}
		if idx >= 0 {
			kvText, hasResultField = remainder[:idx], true
			resultValue = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(remainder[idx:]), "result:"), "result"))
		}
	}
	for seg := range strings.SplitSeq(kvText, ",") {
		if seg = strings.TrimSpace(seg); seg == "" {
			continue
		}
		k, v := strings.ToLower(seg), ""
		for _, sep := range []string{":", " "} {
			if ks, vs, ok := strings.Cut(seg, sep); ok {
				k, v = strings.ToLower(strings.TrimSpace(ks)), strings.TrimSpace(vs)
				break
			}
		}
		switch k {
		case "type", "qtype":
			if v == "" {
				entry.QueryType = "A"
			} else if n, err := strconv.Atoi(v); err == nil {
				entry.QueryType = cmp.Or(dnsTypeNames[n], "TYPE"+strconv.Itoa(n))
			} else {
				entry.QueryType = strings.ToUpper(v)
			}
		case "time":
			if ms, ok := parseDurationMs(v); ok {
				entry.LatencyMs, hasTime = ms, true
			}
		case "speed":
			if ms, ok := parseDurationMs(v); ok {
				speedFallback, hasSpeed = ms, true
			}
		case "answer", "result":
			if !splitResultSuffix {
				resultValue, hasResultField = v, true
			}
		}
	}
	if !hasTime && hasSpeed {
		entry.LatencyMs = speedFallback
	}
	if hasResultField {
		entry.Blocked = classifyAuditBlocked(resultValue, entry.QueryType, entry.LatencyMs, hasTime)
	}
	return entry, true
}
func parseDurationMs(raw string) (float64, bool) {
	v := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "ms"))
	f, err := strconv.ParseFloat(v, 64)
	return f, v != "" && err == nil && f >= 0
}
func classifyAuditBlocked(raw, queryType string, latencyMs float64, hasTime bool) bool {
	trimmed, isLocalInstant := strings.TrimSpace(raw), !hasTime || latencyMs <= localInstantBlockMaxMs
	if trimmed == "" {
		return queryType != "AAAA" && isLocalInstant
	}
	var hasValidAnswer, hasExplicitBlock, hasSOALike bool
	for token := range strings.SplitSeq(trimmed, ",") {
		tok := strings.TrimSpace(token)
		if tok == "" {
			continue
		}
		switch upper := strings.ToUpper(tok); {
		case upper == "SERVFAIL":
			return false
		case upper == "NXDOMAIN", upper == "REFUSED":
			hasExplicitBlock = true
		case upper == "SOA", strings.HasPrefix(upper, "SOA "), upper == "NONE", upper == "-":
			hasSOALike = true
		default:
			if ip := net.ParseIP(tok); ip != nil && ip.IsUnspecified() {
				hasExplicitBlock = true
			} else {
				hasValidAnswer = true
			}
		}
	}
	return !hasValidAnswer && (hasExplicitBlock || (hasSOALike && queryType != "AAAA" && isLocalInstant))
}
