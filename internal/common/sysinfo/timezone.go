// 文件职责：提供精简 Linux / OpenWrt（无 /usr/share/zoneinfo）环境下的本地时区初始化与 POSIX TZ 字符串解析。
package sysinfo

import (
	"os"
	"strconv"
	"strings"
	"time"
)

func InitLocalTimezone() {
	if time.Local != nil && time.Local.String() != "UTC" {
		return
	}
	if loc := ResolveLocalLocationFromFiles("/etc/TZ", "/etc/config/system"); loc != nil && loc.String() != "UTC" {
		time.Local = loc
	}
}

func ResolveLocalLocationFromFiles(tzFile, uciSystemFile string) *time.Location {
	if envTZ := strings.TrimSpace(os.Getenv("TZ")); envTZ != "" {
		if loc := ParsePOSIXTZLocation(envTZ); loc != nil {
			return loc
		}
	}
	if tzFile != "" {
		if raw, err := os.ReadFile(tzFile); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					if loc := ParsePOSIXTZLocation(line); loc != nil {
						return loc
					}
				}
			}
		}
	}
	if uciSystemFile != "" {
		if raw, err := os.ReadFile(uciSystemFile); err == nil {
			var zoneName, posixTZ string
			for line := range strings.SplitSeq(string(raw), "\n") {
				if fields := strings.Fields(strings.TrimSpace(line)); len(fields) >= 3 && fields[0] == "option" {
					val := strings.Trim(fields[2], "'\"")
					if fields[1] == "zonename" {
						zoneName = val
					} else if fields[1] == "timezone" {
						posixTZ = val
					}
				}
			}
			for _, cand := range []string{zoneName, posixTZ} {
				if loc := ParsePOSIXTZLocation(cand); loc != nil {
					return loc
				}
			}
		}
	}
	return time.Local
}

func ParsePOSIXTZLocation(spec string) *time.Location {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if loc, err := time.LoadLocation(s); err == nil && loc != nil {
		return loc
	}
	switch strings.ToLower(strings.ReplaceAll(s, " ", "_")) {
	case "asia/shanghai", "asia/chongqing", "asia/harbin", "asia/urumqi", "asia/hong_kong", "asia/macau", "asia/taipei", "asia/singapore", "prc":
		return time.FixedZone("CST", 8*3600)
	case "asia/tokyo", "asia/seoul":
		return time.FixedZone("JST", 9*3600)
	}

	var tzName, rest string
	if strings.HasPrefix(s, "<") {
		end := strings.IndexByte(s, '>')
		if end <= 1 {
			return nil
		}
		tzName, rest = s[1:end], s[end+1:]
	} else {
		i := 0
		for i < len(s) && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
			i++
		}
		if i == 0 {
			return nil
		}
		tzName, rest = s[:i], s[i:]
	}
	if rest == "" {
		if strings.EqualFold(tzName, "UTC") || strings.EqualFold(tzName, "GMT") {
			return time.UTC
		}
		return nil
	}
	westSign := 1
	if rest[0] == '-' {
		westSign, rest = -1, rest[1:]
	} else if rest[0] == '+' {
		rest = rest[1:]
	}
	numEnd := 0
	for numEnd < len(rest) && ((rest[numEnd] >= '0' && rest[numEnd] <= '9') || rest[numEnd] == ':') {
		numEnd++
	}
	if numEnd == 0 {
		return nil
	}
	parts := strings.Split(rest[:numEnd], ":")
	if len(parts) > 3 {
		return nil
	}
	hh, err := strconv.Atoi(parts[0])
	if err != nil || hh > 14 {
		return nil
	}
	var mm, ss int
	if len(parts) >= 2 {
		if mm, err = strconv.Atoi(parts[1]); err != nil || mm < 0 || mm >= 60 {
			return nil
		}
	}
	if len(parts) == 3 {
		if ss, err = strconv.Atoi(parts[2]); err != nil || ss < 0 || ss >= 60 {
			return nil
		}
	}
	eastSeconds := -westSign * (hh*3600 + mm*60 + ss)
	if eastSeconds == 0 && (strings.EqualFold(tzName, "UTC") || strings.EqualFold(tzName, "GMT")) {
		return time.UTC
	}
	return time.FixedZone(tzName, eastSeconds)
}
