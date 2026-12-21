// 文件职责：提供零外部依赖的 SemVer 2.0.0 规范化、横幅版本提取与无溢出优先级比较原语。
package semver

import (
	"cmp"
	"strings"
)

const (
	extractLeadTrim  = "([{\"'<"
	extractTrailTrim = ".,;:)]}\"'>"
)

type parsedVersion struct {
	major, minor, patch string
	pre                 []string
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIdentChar(b byte) bool {
	return isDigit(b) || isASCIIAlpha(b) || b == '-'
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func isAllASCIIAlpha(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isASCIIAlpha(s[i]) {
			return false
		}
	}
	return true
}

func trimLeadingZeros(s string) string {
	for len(s) > 1 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

func compareNumericIdent(a, b string) int {
	a, b = trimLeadingZeros(a), trimLeadingZeros(b)
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

func validCoreSegment(seg string) bool {
	if !isAllDigits(seg) {
		return false
	}
	return len(seg) == 1 || seg[0] != '0'
}

func validDotIdents(s string) ([]string, bool) {
	if s == "" {
		return nil, false
	}
	var parts []string
	for part := range strings.SplitSeq(s, ".") {
		if part == "" {
			return nil, false
		}
		for i := range len(part) {
			if !isIdentChar(part[i]) {
				return nil, false
			}
		}
		parts = append(parts, part)
	}
	return parts, true
}

func parse(raw string, requirePatch bool) (parsedVersion, bool) {
	s := Normalize(raw)
	if s == "" {
		return parsedVersion{}, false
	}
	mainPart, build, hasBuild := strings.Cut(s, "+")
	if hasBuild {
		if _, ok := validDotIdents(build); !ok {
			return parsedVersion{}, false
		}
	}
	core, preStr, hasPre := strings.Cut(mainPart, "-")
	var pre []string
	if hasPre {
		var ok bool
		if pre, ok = validDotIdents(preStr); !ok {
			return parsedVersion{}, false
		}
	}
	var segs [4]string
	n := 0
	for seg := range strings.SplitSeq(core, ".") {
		if n >= 4 || !validCoreSegment(seg) {
			return parsedVersion{}, false
		}
		segs[n] = seg
		n++
	}
	if requirePatch {
		if n != 3 {
			return parsedVersion{}, false
		}
	} else if n != 2 && n != 3 {
		return parsedVersion{}, false
	}
	patch := segs[2]
	if n == 2 {
		patch = "0"
	}
	return parsedVersion{major: segs[0], minor: segs[1], patch: patch, pre: pre}, true
}

// Normalize 规范化版本字符串：去除首尾空白，仅当首字符为 v/V 且紧跟 ASCII 数字时剥离单个前缀。
func Normalize(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && isDigit(s[1]) {
		return s[1:]
	}
	return s
}

// Extract 从多行横幅或日志文本中提取首个严格的 3 段式 SemVer（MAJOR.MINOR.PATCH），返回规范化后的无 v 前缀版本串。
func Extract(raw string) string {
	for tok := range strings.FieldsSeq(raw) {
		cand := strings.TrimRight(strings.TrimLeft(tok, extractLeadTrim), extractTrailTrim)
		if cand == "" {
			continue
		}
		if _, ok := parse(cand, true); ok {
			return Normalize(cand)
		}
		for _, sep := range []string{"=", ":"} {
			if lhs, rhs, ok := strings.Cut(cand, sep); ok && isAllASCIIAlpha(lhs) {
				rhs = strings.TrimRight(strings.TrimLeft(rhs, extractLeadTrim), extractTrailTrim)
				if _, ok := parse(rhs, true); ok {
					return Normalize(rhs)
				}
			}
		}
	}
	return ""
}

// Compare 按 SemVer 2.0.0 §11 优先级比较两个版本（支持 2 或 3 段核心号，忽略 +build），任一无效返回 (0, false)。
func Compare(a, b string) (int, bool) {
	pa, okA := parse(a, false)
	pb, okB := parse(b, false)
	if !okA || !okB {
		return 0, false
	}
	if c := compareNumericIdent(pa.major, pb.major); c != 0 {
		return c, true
	}
	if c := compareNumericIdent(pa.minor, pb.minor); c != 0 {
		return c, true
	}
	if c := compareNumericIdent(pa.patch, pb.patch); c != 0 {
		return c, true
	}
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0, true
	case len(pa.pre) == 0:
		return 1, true
	case len(pb.pre) == 0:
		return -1, true
	}
	for i := range min(len(pa.pre), len(pb.pre)) {
		ai, bi := pa.pre[i], pb.pre[i]
		if ai == bi {
			continue
		}
		aNum, bNum := isAllDigits(ai), isAllDigits(bi)
		switch {
		case aNum && bNum:
			if c := compareNumericIdent(ai, bi); c != 0 {
				return c, true
			}
		case aNum:
			return -1, true
		case bNum:
			return 1, true
		default:
			return cmp.Compare(ai, bi), true
		}
	}
	return cmp.Compare(len(pa.pre), len(pb.pre)), true
}

// IsUpToDate 报告 current 是否已达到或领先于 latest；任一为空返回 false，非 SemVer 回退规范化精确相等。
func IsUpToDate(current, latest string) bool {
	cur, lat := Normalize(current), Normalize(latest)
	if cur == "" || lat == "" {
		return false
	}
	if c, ok := Compare(cur, lat); ok {
		return c >= 0
	}
	return cur == lat
}

// IsNewer 报告 latest 是否严格新于 current；任一为空或非 SemVer 返回 false。
func IsNewer(current, latest string) bool {
	cur, lat := Normalize(current), Normalize(latest)
	if cur == "" || lat == "" {
		return false
	}
	if c, ok := Compare(cur, lat); ok {
		return c < 0
	}
	return false
}
