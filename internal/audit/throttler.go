// 文件职责：管理客户端审计“限速不拉黑”策略的防自锁校验、双栈 DNS 缓存及 nftables/iptables 双后端下发。
package audit

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"runtime"
	"singctl/internal/common/execx"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/singbox"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ThrottleNFTTable           = "singctl_audit_throttle"
	ThrottleIPTablesChain      = "SINGCTL_AUDIT_THROTTLE"
	DefaultThrottleDNSCacheTTL = 30 * time.Minute
	MinThrottleRateKBps        = 1
	MaxThrottleRateKBps        = 102400
	throttleIPv4LookupTimeout  = 3 * time.Second
	throttleIPv6LookupTimeout  = 1500 * time.Millisecond
	throttleAvgPacketBytes     = 1400
	xtLimitMaxPPS              = 10000
	xtLimitMinBurst            = 5
)

type ThrottleApplyResult struct {
	Applied     bool   `json:"applied"`
	ActiveRules int    `json:"activeRules"`
	ActiveIPs   int    `json:"activeIps"`
	Message     string `json:"message,omitempty"`
}
type throttleDest struct {
	expr string
	isV6 bool
}
type resolvedThrottleLine struct {
	expr       string
	isV6       bool
	port, rate int
}
type throttleBackend interface {
	Name() string
	Apply(ctx context.Context, lines []resolvedThrottleLine) error
	Clear(ctx context.Context) error
}
type throttleDNSCacheEntry struct {
	addrs     []netip.Addr
	updatedAt time.Time
}
type ThrottleDNSCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[string]throttleDNSCacheEntry
}

func NewThrottleDNSCache(ttl time.Duration) *ThrottleDNSCache {
	if ttl <= 0 {
		ttl = DefaultThrottleDNSCacheTTL
	}
	return &ThrottleDNSCache{ttl: ttl, entries: make(map[string]throttleDNSCacheEntry)}
}
func (c *ThrottleDNSCache) set(host string, addrs []netip.Addr, now time.Time) {
	if c != nil && host != "" && len(addrs) > 0 {
		c.mu.Lock()
		c.entries[strings.ToLower(host)] = throttleDNSCacheEntry{addrs: slices.Clone(addrs), updatedAt: now}
		c.mu.Unlock()
	}
}
func (c *ThrottleDNSCache) get(host string, now time.Time) ([]netip.Addr, bool) {
	if c == nil || host == "" {
		return nil, false
	}
	c.mu.RLock()
	ent, ok := c.entries[strings.ToLower(host)]
	c.mu.RUnlock()
	if !ok || len(ent.addrs) == 0 || now.Sub(ent.updatedAt) >= c.ttl {
		return nil, false
	}
	return slices.Clone(ent.addrs), true
}

var defaultThrottleDNSCache = NewThrottleDNSCache(DefaultThrottleDNSCacheTTL)

func NormalizeThrottleTarget(cfg *config.Config, rawTarget string, port int) (normalized string, isIP bool, err error) {
	if port < 0 || port > 65535 {
		return "", false, fmt.Errorf("无效的目标端口: %d (范围 0~65535)", port)
	}
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return "", false, fmt.Errorf("限速目标不能为空")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ruleset:") {
		return "", false, fmt.Errorf("限速策略暂不支持整套 ruleset 规则集，请针对具体域名或公网 IP 限速")
	}
	if strings.Contains(trimmed, "*") {
		return "", false, fmt.Errorf("限速目标不支持通配符 (%s)，请填写具体域名或公网 IP", rawTarget)
	}
	safeNorm, isIP, err := ValidateTargetSafety(cfg, trimmed)
	if err != nil {
		return "", false, err
	}
	return stripSingleHostCIDR(safeNorm), isIP, nil
}
func UpsertThrottleRule(cfg *config.Config, rule config.AuditThrottleRule) (config.AuditThrottleRule, error) {
	if cfg == nil {
		return config.AuditThrottleRule{}, fmt.Errorf("配置不能为空")
	}
	if rule.RateKBps < MinThrottleRateKBps || rule.RateKBps > MaxThrottleRateKBps {
		return config.AuditThrottleRule{}, fmt.Errorf("限速速率须在 %d~%d KB/s 之间", MinThrottleRateKBps, MaxThrottleRateKBps)
	}
	norm, _, err := NormalizeThrottleTarget(cfg, rule.Target, rule.Port)
	if err != nil {
		return config.AuditThrottleRule{}, err
	}
	rule.Target, rule.CreatedAt = norm, cmp.Or(strings.TrimSpace(rule.CreatedAt), time.Now().Format("2006-01-02 15:04:05"))
	for i, existing := range cfg.Audit.Throttles {
		if strings.EqualFold(normalizeStoredThrottleTarget(existing.Target), norm) && existing.Port == rule.Port {
			rule.Comment = cmp.Or(rule.Comment, existing.Comment)
			cfg.Audit.Throttles[i] = rule
			return rule, nil
		}
	}
	cfg.Audit.Throttles = append(cfg.Audit.Throttles, rule)
	return rule, nil
}
func RemoveThrottleRule(cfg *config.Config, target string, port int) bool {
	if cfg == nil || len(cfg.Audit.Throttles) == 0 {
		return false
	}
	norm := normalizeStoredThrottleTarget(target)
	if norm == "" {
		return false
	}
	before := len(cfg.Audit.Throttles)
	cfg.Audit.Throttles = slices.DeleteFunc(cfg.Audit.Throttles, func(r config.AuditThrottleRule) bool {
		return strings.EqualFold(normalizeStoredThrottleTarget(r.Target), norm) && (port < 0 || r.Port == port)
	})
	return len(cfg.Audit.Throttles) != before
}
func normalizeStoredThrottleTarget(raw string) string {
	if norm, _ := singbox.NormalizeBlockTarget(raw); norm != "" {
		return stripSingleHostCIDR(norm)
	}
	return strings.ToLower(strings.TrimSpace(raw))
}
func matchThrottleRateKBps(cfg *config.Config, target string, port int) int {
	if cfg == nil || len(cfg.Audit.Throttles) == 0 {
		return 0
	}
	normTarget := normalizeStoredThrottleTarget(target)
	if normTarget == "" {
		return 0
	}
	targetAddr, addrErr := netip.ParseAddr(normTarget)
	bestWildcardRate := 0
	for _, rule := range cfg.Audit.Throttles {
		ruleTarget := normalizeStoredThrottleTarget(rule.Target)
		if rule.RateKBps <= 0 || ruleTarget == "" {
			continue
		}
		matched := false
		if addrErr == nil {
			if p, ok := parseAuditIPPrefix(ruleTarget); ok {
				matched = p.Contains(targetAddr.Unmap())
			}
		} else {
			matched = normTarget == ruleTarget || strings.HasSuffix(normTarget, "."+ruleTarget)
		}
		if !matched {
			continue
		}
		if rule.Port > 0 && rule.Port == port {
			return rule.RateKBps
		}
		if rule.Port == 0 && bestWildcardRate == 0 {
			bestWildcardRate = rule.RateKBps
		}
	}
	return bestWildcardRate
}

type ThrottlerDeps struct {
	LookupIPs   func(ctx context.Context, host string) ([]netip.Addr, error)
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	RunNFT      func(ctx context.Context, script string) error
	DeleteNFT   func(ctx context.Context) error
	LookPath    func(file string) (string, error)
	RunCmd      func(ctx context.Context, name string, args ...string) ([]byte, error)
	GOOS        string
	Now         func() time.Time
	CacheTTL    time.Duration
	Cache       *ThrottleDNSCache
}
type Throttler struct {
	lookupIPs     func(ctx context.Context, host string) ([]netip.Addr, error)
	lookupNetIP   func(ctx context.Context, network, host string) ([]netip.Addr, error)
	runNFT        func(ctx context.Context, script string) error
	deleteNFT     func(ctx context.Context) error
	lookPath      func(file string) (string, error)
	runCmd        func(ctx context.Context, name string, args ...string) ([]byte, error)
	goos          string
	now           func() time.Time
	cache         *ThrottleDNSCache
	customNFTOnly bool
}

func NewThrottlerWithDeps(deps ThrottlerDeps) *Throttler {
	t := NewThrottler()
	if deps.LookupNetIP != nil {
		t.lookupNetIP = deps.LookupNetIP
	}
	if deps.LookupIPs != nil {
		t.lookupIPs = deps.LookupIPs
	}
	if deps.RunNFT != nil {
		t.runNFT = deps.RunNFT
	}
	if deps.DeleteNFT != nil {
		t.deleteNFT = deps.DeleteNFT
	}
	if deps.LookPath != nil {
		t.lookPath = deps.LookPath
	}
	if deps.RunCmd != nil {
		t.runCmd = deps.RunCmd
	}
	t.goos = cmp.Or(strings.TrimSpace(deps.GOOS), t.goos)
	if deps.Now != nil {
		t.now = deps.Now
	}
	if deps.Cache != nil {
		t.cache = deps.Cache
	} else if deps.CacheTTL > 0 {
		t.cache = NewThrottleDNSCache(deps.CacheTTL)
	}
	t.customNFTOnly = (deps.RunNFT != nil || deps.DeleteNFT != nil) && deps.LookPath == nil && deps.RunCmd == nil
	return t
}
func NewThrottler() *Throttler {
	t := &Throttler{
		lookupNetIP: net.DefaultResolver.LookupNetIP, runNFT: defaultRunNFT, deleteNFT: defaultDeleteNFT, lookPath: exec.LookPath,
		runCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, execx.WithXtablesWait(name, args)...).CombinedOutput()
		},
		goos: runtime.GOOS, now: time.Now, cache: NewThrottleDNSCache(DefaultThrottleDNSCacheTTL),
	}
	t.lookupIPs = t.lookupSplitDualStack
	return t
}
func (t *Throttler) lookupSplitDualStack(ctx context.Context, host string) ([]netip.Addr, error) {
	resolver := t.lookupNetIP
	if resolver == nil {
		resolver = net.DefaultResolver.LookupNetIP
	}
	var v4Addrs, v6Addrs []netip.Addr
	var v4Err, v6Err error
	var wg sync.WaitGroup
	for _, probe := range []struct {
		net     string
		tries   int
		timeout time.Duration
		addrs   *[]netip.Addr
		err     *error
	}{
		{"ip4", 2, throttleIPv4LookupTimeout, &v4Addrs, &v4Err},
		{"ip6", 1, throttleIPv6LookupTimeout, &v6Addrs, &v6Err},
	} {
		wg.Go(func() {
			for range probe.tries {
				if ctx.Err() != nil {
					*probe.err = ctx.Err()
					return
				}
				qCtx, cancel := context.WithTimeout(ctx, probe.timeout)
				addrs, err := resolver(qCtx, probe.net, host)
				cancel()
				if *probe.err = err; err == nil && len(addrs) > 0 {
					*probe.addrs, *probe.err = addrs, nil
					return
				}
			}
		})
	}
	wg.Wait()
	merged, seen := make([]netip.Addr, 0, len(v4Addrs)+len(v6Addrs)), make(map[netip.Addr]struct{}, len(v4Addrs)+len(v6Addrs))
	for _, list := range [][]netip.Addr{v4Addrs, v6Addrs} {
		for _, a := range list {
			u := a.Unmap()
			if _, dup := seen[u]; !dup {
				seen[u] = struct{}{}
				merged = append(merged, u)
			}
		}
	}
	if len(merged) == 0 {
		return nil, cmp.Or(v4Err, v6Err, fmt.Errorf("未解析到 %s 的 IP 记录", host))
	}
	return merged, nil
}
func (t *Throttler) hasBinary(name string) bool {
	lp := t.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	_, err := lp(name)
	return err == nil
}
func (t *Throttler) resolveThrottleLines(ctx context.Context, cfg *config.Config) ([]resolvedThrottleLine, int, int) {
	if cfg == nil || len(cfg.Audit.Throttles) == 0 {
		return nil, 0, 0
	}
	nowFn := time.Now
	if t != nil && t.now != nil {
		nowFn = t.now
	}
	now, protectedIPs := nowFn(), collectProtectedPublicIPs(cfg)
	var lines []resolvedThrottleLine
	seenTargets, activeRules, activeIPs := make(map[string]struct{}), 0, 0
	for _, rule := range cfg.Audit.Throttles {
		if rule.RateKBps < MinThrottleRateKBps || rule.RateKBps > MaxThrottleRateKBps {
			continue
		}
		norm, isIP, err := NormalizeThrottleTarget(cfg, rule.Target, rule.Port)
		if err != nil {
			continue
		}
		var dests []throttleDest
		if isIP {
			if prefix, ok := parseAuditIPPrefix(norm); ok {
				if prefix.IsSingleIP() {
					if addr := prefix.Addr(); !slices.Contains(protectedIPs, addr) {
						dests = append(dests, throttleDest{addr.String(), addr.Is6()})
					}
				} else if !slices.ContainsFunc(protectedIPs, prefix.Contains) {
					dests = append(dests, throttleDest{prefix.String(), prefix.Addr().Is6()})
				}
			}
		} else if t != nil && t.lookupIPs != nil {
			addrs, lookupErr := t.lookupIPs(ctx, norm)
			validAddrs := filterPublicThrottleAddrs(addrs, protectedIPs)
			if lookupErr == nil && len(validAddrs) > 0 {
				t.cache.set(norm, validAddrs, now)
			} else if cached, ok := t.cache.get(norm, now); ok {
				validAddrs = filterPublicThrottleAddrs(cached, protectedIPs)
			}
			for _, addr := range validAddrs {
				dests = append(dests, throttleDest{addr.String(), addr.Is6()})
			}
		}
		if len(dests) == 0 {
			continue
		}
		activeRules++
		for _, de := range dests {
			dedupKey := fmt.Sprintf("%s|%d|%d", de.expr, rule.Port, rule.RateKBps)
			if _, dup := seenTargets[dedupKey]; !dup {
				seenTargets[dedupKey] = struct{}{}
				activeIPs++
				lines = append(lines, resolvedThrottleLine{de.expr, de.isV6, rule.Port, rule.RateKBps})
			}
		}
	}
	if activeRules == 0 || len(lines) == 0 {
		return nil, 0, 0
	}
	return lines, activeRules, activeIPs
}
func filterPublicThrottleAddrs(addrs, protectedIPs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, raw := range addrs {
		addr := raw.Unmap()
		if _, ok := directIPPublicAddr(addr.String()); ok && !slices.Contains(protectedIPs, addr) && !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		return strings.Compare(a.String(), b.String())
	})
	return out
}
func (t *Throttler) Apply(ctx context.Context, cfg *config.Config) ThrottleApplyResult {
	if t == nil {
		t = NewThrottler()
	}
	lines, rules, ips := t.resolveThrottleLines(ctx, cfg)
	if rules == 0 || len(lines) == 0 {
		if cfg != nil && len(cfg.Audit.Throttles) > 0 {
			return ThrottleApplyResult{Message: "限速策略已保存，暂未解析到可下发的公网 IP（后台将定期重试解析）"}
		}
		if err := t.clearActiveBackend(ctx); err != nil {
			return ThrottleApplyResult{Message: err.Error()}
		}
		return ThrottleApplyResult{Applied: true, Message: "已清理全部上行限速规则"}
	}
	var backend throttleBackend
	switch {
	case t.customNFTOnly, t.goos == "linux" && t.hasBinary("nft"):
		backend = &nftThrottleBackend{runNFT: t.runNFT, deleteNFT: t.deleteNFT}
	case t.goos != "linux":
		return ThrottleApplyResult{ActiveRules: rules, ActiveIPs: ips, Message: "内核限速仅支持 Linux/OpenWrt 环境"}
	case t.hasBinary("iptables"):
		backend = &iptablesThrottleBackend{runCmd: t.runCmd, hasBinary: t.hasBinary}
	default:
		return ThrottleApplyResult{ActiveRules: rules, ActiveIPs: ips, Message: "未检测到 nft 或 iptables 命令，跳过内核限速规则下发"}
	}
	if err := backend.Apply(ctx, lines); err != nil {
		return ThrottleApplyResult{ActiveRules: rules, ActiveIPs: ips, Message: err.Error()}
	}
	return ThrottleApplyResult{Applied: true, ActiveRules: rules, ActiveIPs: ips, Message: fmt.Sprintf("已下发 %d 条内核限速策略 (覆盖 %d 个公网目标 IP, %s)", rules, ips, backend.Name())}
}
func (t *Throttler) clearActiveBackend(ctx context.Context) error {
	if t.customNFTOnly {
		if t.deleteNFT != nil {
			return t.deleteNFT(ctx)
		}
		return nil
	}
	if t.goos != "linux" {
		return nil
	}
	if t.hasBinary("nft") && t.deleteNFT != nil {
		if err := t.deleteNFT(ctx); err != nil {
			return err
		}
	}
	if t.hasBinary("iptables") {
		return (&iptablesThrottleBackend{runCmd: t.runCmd, hasBinary: t.hasBinary}).Clear(ctx)
	}
	return nil
}
func ApplyThrottleRules(ctx context.Context, cfg *config.Config) ThrottleApplyResult {
	return NewThrottlerWithDeps(ThrottlerDeps{Cache: defaultThrottleDNSCache}).Apply(ctx, cfg)
}
func collectProtectedPublicIPs(cfg *config.Config) []netip.Addr {
	var out []netip.Addr
	appendIP := func(raw string) {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			if u := addr.Unmap(); !slices.Contains(out, u) {
				out = append(out, u)
			}
		}
	}
	for _, bIP := range ProtectedBootstrapIPs {
		appendIP(bIP)
	}
	if lanIP := netx.GetPrimaryLANIPv4(); lanIP != "" {
		appendIP(lanIP)
	}
	if cfg != nil {
		appendIP(cfg.Server.ServerIP)
		for _, sub := range cfg.Subs {
			if u, err := url.Parse(strings.TrimSpace(sub.URL)); err == nil && u.Hostname() != "" {
				appendIP(u.Hostname())
			}
		}
	}
	return out
}
func CalcThrottlePPS(rateKBps int) (pps int, burst int) {
	rateKBps = max(MinThrottleRateKBps, rateKBps)
	pps = min(max(1, (rateKBps*1024)/throttleAvgPacketBytes), xtLimitMaxPPS)
	return pps, min(max(xtLimitMinBurst, pps), xtLimitMaxPPS)
}

type iptablesThrottleBackend struct {
	runCmd    func(ctx context.Context, name string, args ...string) ([]byte, error)
	hasBinary func(name string) bool
}

func (b *iptablesThrottleBackend) Name() string {
	return "iptables"
}
func (b *iptablesThrottleBackend) Apply(ctx context.Context, lines []resolvedThrottleLine) error {
	var v4, v6 []resolvedThrottleLine
	for _, ln := range lines {
		if ln.isV6 {
			v6 = append(v6, ln)
		} else {
			v4 = append(v4, ln)
		}
	}
	if len(v4) > 0 {
		if err := b.applyFamily(ctx, "iptables", v4); err != nil {
			return err
		}
	} else {
		b.clearFamily(ctx, "iptables")
	}
	if b.hasBinary("ip6tables") {
		if len(v6) > 0 {
			_ = b.applyFamily(ctx, "ip6tables", v6)
		} else {
			b.clearFamily(ctx, "ip6tables")
		}
	}
	return nil
}
func (b *iptablesThrottleBackend) Clear(ctx context.Context) error {
	for _, bin := range []string{"iptables", "ip6tables"} {
		if b.hasBinary(bin) {
			b.clearFamily(ctx, bin)
		}
	}
	return nil
}
func (b *iptablesThrottleBackend) applyFamily(ctx context.Context, bin string, lines []resolvedThrottleLine) error {
	if out, err := b.runCmd(ctx, bin, "-N", ThrottleIPTablesChain); err != nil && !strings.Contains(strings.ToLower(string(out)), "already exists") {
		if _, fErr := b.runCmd(ctx, bin, "-F", ThrottleIPTablesChain); fErr != nil {
			return fmt.Errorf("%s 创建限速隔离链失败: %v (%s)", bin, err, strings.TrimSpace(string(out)))
		}
	}
	runStep := func(errMsg string, args ...string) error {
		if out, err := b.runCmd(ctx, bin, args...); err != nil {
			return fmt.Errorf("%s %s: %v (%s)", bin, errMsg, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	for _, s := range []struct {
		msg  string
		args []string
	}{{"清空限速隔离链失败", []string{"-F", ThrottleIPTablesChain}}, {"写入回环豁免规则失败", []string{"-A", ThrottleIPTablesChain, "-o", "lo", "-j", "RETURN"}}} {
		if err := runStep(s.msg, s.args...); err != nil {
			return err
		}
	}
	for _, ln := range lines {
		pps, burst := CalcThrottlePPS(ln.rate)
		limitExpr, burstExpr := fmt.Sprintf("%d/sec", pps), strconv.Itoa(burst)
		for _, proto := range []string{"tcp", "udp"} {
			base := []string{"-A", ThrottleIPTablesChain, "-d", ln.expr, "-p", proto}
			if ln.port > 0 {
				base = append(base, "--dport", strconv.Itoa(ln.port))
			}
			if err := runStep("写入限速放行规则失败", append(slices.Clone(base), "-m", "limit", "--limit", limitExpr, "--limit-burst", burstExpr, "-j", "ACCEPT")...); err != nil {
				return err
			}
			if err := runStep("写入限速超限丢弃规则失败", append(slices.Clone(base), "-j", "DROP")...); err != nil {
				return err
			}
		}
	}
	for _, hook := range []string{"FORWARD", "OUTPUT"} {
		if _, err := b.runCmd(ctx, bin, "-C", hook, "-j", ThrottleIPTablesChain); err != nil {
			if err := runStep(fmt.Sprintf("挂载 %s 限速钩子失败", hook), "-I", hook, "1", "-j", ThrottleIPTablesChain); err != nil {
				return err
			}
		}
	}
	return nil
}
func (b *iptablesThrottleBackend) clearFamily(ctx context.Context, bin string) {
	for _, hook := range []string{"FORWARD", "OUTPUT"} {
		for range 8 {
			if _, err := b.runCmd(ctx, bin, "-C", hook, "-j", ThrottleIPTablesChain); err != nil {
				break
			}
			_, _ = b.runCmd(ctx, bin, "-D", hook, "-j", ThrottleIPTablesChain)
		}
	}
	_, _ = b.runCmd(ctx, bin, "-F", ThrottleIPTablesChain)
	_, _ = b.runCmd(ctx, bin, "-X", ThrottleIPTablesChain)
}

type nftThrottleBackend struct {
	runNFT    func(ctx context.Context, script string) error
	deleteNFT func(ctx context.Context) error
}

func (b *nftThrottleBackend) Name() string {
	return "nftables"
}
func (b *nftThrottleBackend) Apply(ctx context.Context, lines []resolvedThrottleLine) error {
	if b.runNFT == nil {
		return fmt.Errorf("未配置 nftables 执行器")
	}
	return b.runNFT(ctx, renderThrottleNFTScript(lines))
}
func (b *nftThrottleBackend) Clear(ctx context.Context) error {
	if b.deleteNFT == nil {
		return nil
	}
	return b.deleteNFT(ctx)
}
func defaultRunNFT(ctx context.Context, script string) error {
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("未检测到 nft 命令，跳过内核限速规则下发")
	}
	cmd := exec.CommandContext(ctx, nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft 执行失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
func defaultDeleteNFT(ctx context.Context) error {
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return nil
	}
	if out, err := exec.CommandContext(ctx, nftBin, "delete", "table", "inet", ThrottleNFTTable).CombinedOutput(); err != nil {
		if msg := strings.TrimSpace(string(out)); !strings.Contains(msg, "No such file or directory") && !strings.Contains(msg, "does not exist") {
			return fmt.Errorf("清理 nftables 限速表失败: %v (%s)", err, msg)
		}
	}
	return nil
}
func renderThrottleNFTScript(lines []resolvedThrottleLine) string {
	if len(lines) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "add table inet %s\nflush table inet %s\ntable inet %s {\n  chain prerouting {\n    type filter hook prerouting priority -160; policy accept;\n    iifname \"lo\" return\n", ThrottleNFTTable, ThrottleNFTTable, ThrottleNFTTable)
	for _, ln := range lines {
		family, burst, portClause := "ip", min(max(16, ln.rate*3), 256), ""
		if ln.isV6 {
			family = "ip6"
		}
		if ln.port > 0 {
			portClause = fmt.Sprintf(" th dport %d", ln.port)
		}
		fmt.Fprintf(&sb, "    %s daddr %s meta l4proto { tcp, udp }%s limit rate over %d kbytes/second burst %d kbytes drop\n", family, ln.expr, portClause, ln.rate, burst)
	}
	sb.WriteString("  }\n}\n")
	return sb.String()
}
