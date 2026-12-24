// 文件职责：定义 fail2ban 加固策略模型、dbpurgeage 配置渲染、recidive 日志源自适应探测、转储解析与策略强度评估。
package firewall

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"singctl/internal/config"
)

const (
	DefaultFail2banDBDropinPath     = "/etc/fail2ban/fail2ban.d/99-singctl-db.local"
	DefaultFail2banLogPath          = "/var/log/fail2ban.log"
	DefaultFail2banMode             = config.DefaultFail2banMode
	DefaultFail2banFindTime         = config.DefaultFail2banFindTime
	DefaultFail2banMaxRetry         = config.DefaultFail2banMaxRetry
	DefaultFail2banBanTime          = config.DefaultFail2banBanTime
	DefaultFail2banMaxTime          = "30d"
	DefaultFail2banDBPurgeAge       = "35d"
	DefaultFail2banRecidiveFindTime = "7d"
	DefaultFail2banRecidiveMaxRetry = 3
	DefaultFail2banRecidiveBanTime  = "30d"
)

var (
	f2bDurationRe      = regexp.MustCompile(`^[1-9][0-9]*[smhdw]$`)
	f2bAllowedModes    = []string{"normal", "aggressive", "ddos", "extra"}
	f2bDumpScalarRe    = regexp.MustCompile(`['"]set['"]\s*,\s*['"]sshd['"]\s*,\s*['"]([^'"]+)['"]\s*,\s*(?:['"]([^'"]+)['"]|(True|False|\d+))`)
	f2bDumpGlobalKeyRe = regexp.MustCompile(`['"]set['"]\s*,\s*['"]dbpurgeage['"]\s*,\s*(?:['"]([^'"]+)['"]|(\d+))`)
)

type Fail2banPolicy struct {
	Mode             string `json:"mode"`
	FindTime         string `json:"findTime"`
	MaxRetry         int    `json:"maxRetry"`
	BanTime          string `json:"banTime"`
	Increment        bool   `json:"increment"`
	MaxTime          string `json:"maxTime"`
	Recidive         bool   `json:"recidive"`
	RecidiveAllPorts bool   `json:"recidiveAllPorts"`
	RecidiveFindTime string `json:"recidiveFindTime"`
	RecidiveMaxRetry int    `json:"recidiveMaxRetry"`
	RecidiveBanTime  string `json:"recidiveBanTime"`
	DBPurgeAge       string `json:"dbPurgeAge"`
}

type RecidiveLogSource struct {
	Available    bool
	UseSystemd   bool
	LogPath      string
	JournalMatch string
	Warning      string
}

func DefaultFail2banPolicy() Fail2banPolicy {
	return Fail2banPolicy{
		Mode:             DefaultFail2banMode,
		FindTime:         DefaultFail2banFindTime,
		MaxRetry:         DefaultFail2banMaxRetry,
		BanTime:          DefaultFail2banBanTime,
		Increment:        true,
		MaxTime:          DefaultFail2banMaxTime,
		Recidive:         true,
		RecidiveAllPorts: false,
		RecidiveFindTime: DefaultFail2banRecidiveFindTime,
		RecidiveMaxRetry: DefaultFail2banRecidiveMaxRetry,
		RecidiveBanTime:  DefaultFail2banRecidiveBanTime,
		DBPurgeAge:       DefaultFail2banDBPurgeAge,
	}
}

func Fail2banPolicyFromConfig(cfg *config.Config) Fail2banPolicy {
	p := DefaultFail2banPolicy()
	if cfg == nil {
		return p
	}
	p.Mode = cfg.Firewall.EffectiveFail2banMode()
	p.FindTime = cfg.Firewall.EffectiveFail2banFindTime()
	p.MaxRetry = cfg.Firewall.EffectiveFail2banMaxRetry()
	p.BanTime = cfg.Firewall.EffectiveFail2banBanTime()
	p.Increment = cfg.Firewall.IsFail2banIncrementEnabled()
	p.Recidive = cfg.Firewall.IsFail2banRecidiveEnabled()
	p.RecidiveAllPorts = cfg.Firewall.Fail2banRecidiveAllPorts
	return NormalizeFail2banPolicy(p)
}

func normalizeF2BDuration(raw, def string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if f2bDurationRe.MatchString(s) {
		return s
	}
	return def
}

func NormalizeFail2banPolicy(p Fail2banPolicy) Fail2banPolicy {
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	if !slices.Contains(f2bAllowedModes, m) {
		m = DefaultFail2banMode
	}
	p.Mode = m
	p.FindTime = normalizeF2BDuration(p.FindTime, DefaultFail2banFindTime)
	if p.MaxRetry <= 0 {
		p.MaxRetry = DefaultFail2banMaxRetry
	} else {
		p.MaxRetry = min(config.MaxFail2banMaxRetry, max(config.MinFail2banMaxRetry, p.MaxRetry))
	}
	p.BanTime = normalizeF2BDuration(p.BanTime, DefaultFail2banBanTime)
	p.MaxTime = normalizeF2BDuration(p.MaxTime, DefaultFail2banMaxTime)
	p.RecidiveFindTime = normalizeF2BDuration(p.RecidiveFindTime, DefaultFail2banRecidiveFindTime)
	if p.RecidiveMaxRetry <= 0 {
		p.RecidiveMaxRetry = DefaultFail2banRecidiveMaxRetry
	} else {
		p.RecidiveMaxRetry = min(20, max(2, p.RecidiveMaxRetry))
	}
	p.RecidiveBanTime = normalizeF2BDuration(p.RecidiveBanTime, DefaultFail2banRecidiveBanTime)
	p.DBPurgeAge = normalizeF2BDuration(p.DBPurgeAge, DefaultFail2banDBPurgeAge)
	return p
}

// RenderFail2banDBLocal 生成 /etc/fail2ban/fail2ban.d/99-singctl-db.local，防止上游默认 1d 清库令 recidive/increment 失效。
func RenderFail2banDBLocal(purgeAge string) string {
	safeAge := normalizeF2BDuration(purgeAge, DefaultFail2banDBPurgeAge)
	return fmt.Sprintf("# Managed by SingCtl — keep fail2ban history longer than recidive/increment window\n[Definition]\ndbpurgeage = %s\n", safeAge)
}

func extractLogTargetValue(raw string) string {
	val := ""
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(k), "logtarget") {
			val = strings.TrimSpace(v)
			continue
		}
		if strings.HasPrefix(trimmed, "[") || strings.HasSuffix(trimmed, ":") {
			continue
		}
		for _, pfx := range []string{"`-", "|-", "- "} {
			if after, ok := strings.CutPrefix(trimmed, pfx); ok {
				trimmed = strings.TrimSpace(after)
				break
			}
		}
		if val == "" && trimmed != "" {
			val = trimmed
		}
	}
	return val
}

func isSafeFail2banLogPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, " \t\r\n;|&$`\"'<>")
}

// DetectRecidiveLogSource 根据 fail2ban logtarget 与文件/journalctl 可用性探测 [recidive] 安全日志源。
func DetectRecidiveLogSource(logTargetRaw string, statFn func(string) (os.FileInfo, error), lookPath func(string) (string, error)) RecidiveLogSource {
	if statFn == nil {
		statFn = os.Stat
	}
	if lookPath == nil {
		lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	}
	target := extractLogTargetValue(logTargetRaw)
	upper := strings.ToUpper(target)
	if upper == "SYSLOG" || upper == "SYSTEMD-JOURNAL" {
		if _, err := lookPath("journalctl"); err == nil {
			return RecidiveLogSource{
				Available:    true,
				UseSystemd:   true,
				JournalMatch: "_SYSTEMD_UNIT=fail2ban.service",
			}
		}
		return RecidiveLogSource{
			Available: false,
			Warning:   fmt.Sprintf("已跳过 [recidive]：logtarget=%s 但未检测到 journalctl", target),
		}
	}
	if target != "" && isSafeFail2banLogPath(target) {
		if _, err := statFn(filepath.Clean(target)); err == nil {
			return RecidiveLogSource{Available: true, LogPath: filepath.Clean(target)}
		}
		return RecidiveLogSource{
			Available: false,
			Warning:   fmt.Sprintf("已跳过 [recidive]：未找到 fail2ban 日志文件 %s", target),
		}
	}
	if _, err := statFn(DefaultFail2banLogPath); err == nil {
		return RecidiveLogSource{Available: true, LogPath: DefaultFail2banLogPath}
	}
	return RecidiveLogSource{
		Available: false,
		Warning:   "已跳过 [recidive]：未检测到可用的 fail2ban.log 或 systemd journal 日志源",
	}
}

func RecidiveBanAction(backendName string, allPorts bool) string {
	if strings.EqualFold(strings.TrimSpace(backendName), "nftables") {
		if allPorts {
			return "nftables[type=allports, blocktype=drop, actionstart_on_demand=false]"
		}
		return "nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]"
	}
	if allPorts {
		return "iptables-allports"
	}
	return "iptables-multiport"
}

func isIncrementConfigError(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "bantime.increment") ||
		strings.Contains(low, "bantime.factor") ||
		strings.Contains(low, "bantime.maxtime")
}

func isRecidiveOrSystemdConfigError(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "recidive") ||
		strings.Contains(low, "python3-systemd") ||
		(strings.Contains(low, "systemd") && (strings.Contains(low, "backend") || strings.Contains(low, "module") || strings.Contains(low, "journal") || strings.Contains(low, "unavailable")))
}

func ParseFail2banDurationSeconds(raw string) (int64, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n, true
	}
	if !f2bDurationRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	mult := map[byte]int64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[s[len(s)-1]]
	return n * mult, mult > 0
}

func formatCompactSeconds(sec int64) string {
	switch {
	case sec >= 2*86400 && sec%86400 == 0:
		return fmt.Sprintf("%dd", sec/86400)
	case sec > 0 && sec%3600 == 0:
		return fmt.Sprintf("%dh", sec/3600)
	case sec > 0 && sec%60 == 0:
		return fmt.Sprintf("%dm", sec/60)
	case sec > 0:
		return fmt.Sprintf("%ds", sec)
	default:
		return ""
	}
}

func populateFail2banPolicyFromDump(st *Fail2banStatus, dumpRaw string) {
	for line := range strings.SplitSeq(dumpRaw, "\n") {
		if strings.Contains(line, "'recidive'") && (strings.Contains(line, "'add'") || strings.Contains(line, "'start'")) {
			st.RecidiveActive = true
		}
		if m := f2bDumpGlobalKeyRe.FindStringSubmatch(line); len(m) == 3 {
			val := cmp.Or(strings.TrimSpace(m[1]), strings.TrimSpace(m[2]))
			if sec, ok := ParseFail2banDurationSeconds(val); ok {
				st.DBPurgeAge = cmp.Or(formatCompactSeconds(sec), val)
			}
		}
		if m := f2bDumpScalarRe.FindStringSubmatch(line); len(m) == 4 {
			key := strings.ToLower(strings.TrimSpace(m[1]))
			val := cmp.Or(strings.TrimSpace(m[2]), strings.TrimSpace(m[3]))
			switch key {
			case "mode":
				st.Mode = strings.ToLower(val)
			case "findtime":
				if sec, ok := ParseFail2banDurationSeconds(val); ok {
					st.FindTime = cmp.Or(formatCompactSeconds(sec), val)
				}
			case "bantime":
				if sec, ok := ParseFail2banDurationSeconds(val); ok {
					st.BanTime = cmp.Or(formatCompactSeconds(sec), val)
				}
			case "maxretry":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					st.MaxRetry = n
				}
			case "bantime.increment":
				st.IncrementEnabled = strings.EqualFold(val, "true") || val == "1"
			}
		}
	}
}

func parseDBPurgeAgeFromFile(data []byte) string {
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(k), "dbpurgeage") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseSSHDModeFromDropin(data []byte) string {
	section := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			continue
		}
		if section == "sshd" {
			if k, v, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(k), "mode") {
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return ""
}

// EvaluateFail2banPolicyStrength 检测 fail2ban 策略是否存在易被慢速字典扫描绕过的弱配置。
func EvaluateFail2banPolicyStrength(st Fail2banStatus) (bool, []string) {
	if !st.Installed {
		return false, nil
	}
	var issues []string
	mode := strings.ToLower(strings.TrimSpace(st.Mode))
	if mode == "" || mode == "normal" {
		issues = append(issues, "mode="+cmp.Or(mode, "normal")+"（建议 aggressive 以覆盖 preauth 探测）")
	}
	if ft := strings.TrimSpace(st.FindTime); ft == "" {
		issues = append(issues, "findtime 未显式加固（上游默认 10m 易漏报慢扫）")
	} else if sec, ok := ParseFail2banDurationSeconds(ft); ok && sec < 3600 {
		issues = append(issues, fmt.Sprintf("findtime=%s 过短（建议 >=6h）", ft))
	}
	if st.MaxRetry > 10 {
		issues = append(issues, fmt.Sprintf("maxretry=%d 偏宽松（建议 <=10）", st.MaxRetry))
	}
	if bt := strings.TrimSpace(st.BanTime); bt == "" {
		issues = append(issues, "bantime 未显式加固（上游默认 10m）")
	} else if sec, ok := ParseFail2banDurationSeconds(bt); ok && sec < 3600 {
		issues = append(issues, fmt.Sprintf("bantime=%s 过短（建议 >=24h）", bt))
	}
	if !st.RecidiveActive {
		issues = append(issues, "recidive 监狱未启用")
	}
	if age := strings.TrimSpace(st.DBPurgeAge); age == "" {
		issues = append(issues, "dbpurgeage 未显式设为 >=35d（上游默认 1d 会提前清库）")
	} else if sec, ok := ParseFail2banDurationSeconds(age); ok && sec < 30*86400 {
		issues = append(issues, fmt.Sprintf("dbpurgeage=%s 不足 30d", age))
	}
	return len(issues) > 0, issues
}
