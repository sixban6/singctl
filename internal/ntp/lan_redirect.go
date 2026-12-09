// 文件职责：负责宿主机包管理器单包安装、原生时钟服务无损切换/恢复、OpenWrt DHCP Option 42 下发与局域网 UDP 123 透明重定向隔离规则编排。
package ntp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strings"
)

const (
	ntpNFTTableName   = "singctl_ntp_lan"
	ntpIPTablesChain  = "SINGCTL_NTP_LAN"
	stateFileName     = "state.json"
	origConfBackup    = "chrony.conf.orig"
	option42Prefix    = "42,"
)

var conflictingClockServices = []string{"sysntpd", "systemd-timesyncd", "ntpd", "ntpsec"}

type persistedNTPState struct {
	Managed         bool     `json:"managed"`
	PrevService     string   `json:"prevService,omitempty"`
	PrevWasActive   bool     `json:"prevWasActive,omitempty"`
	PrevWasEnabled  bool     `json:"prevWasEnabled,omitempty"`
	StoppedServices []string `json:"stoppedServices,omitempty"`
	DHCPOption42Val string   `json:"dhcpOption42Val,omitempty"`
	RedirectBackend string   `json:"redirectBackend,omitempty"`
	ChronyService   string   `json:"chronyService,omitempty"`
	ChronyConfPath  string   `json:"chronyConfPath,omitempty"`
}

func (s *Service) detectPackageManager() string {
	for _, pm := range []string{"apk", "opkg", "apt-get", "dnf", "yum"} {
		if s.hasCommand(pm) {
			return pm
		}
	}
	return ""
}

func (s *Service) installChronyPackage(ctx context.Context, wantNTS bool) error {
	pm := s.detectPackageManager()
	if pm == "" {
		return errors.New("未检测到可用的系统包管理器（apk/opkg/apt-get/dnf/yum），请手动安装 chrony 后重试")
	}
	pkg := "chrony"
	if wantNTS && (pm == "apk" || pm == "opkg") {
		pkg = "chrony-nts"
	}
	runSteps := func(steps ...[]string) error {
		for _, args := range steps {
			if out, err := s.runCmd(ctx, args[0], args[1:]...); err != nil {
				detail := strings.TrimSpace(string(out))
				if detail != "" {
					return fmt.Errorf("%s %s 失败: %w (%s)", args[0], strings.Join(args[1:], " "), err, detail)
				}
				return fmt.Errorf("%s %s 失败: %w", args[0], strings.Join(args[1:], " "), err)
			}
		}
		return nil
	}
	switch pm {
	case "apk":
		if err := runSteps([]string{"apk", "update"}, []string{"apk", "add", "--no-cache", pkg}); err != nil {
			if pkg == "chrony-nts" {
				logger.Warn("[NTP] chrony-nts 安装失败 (%v)，回退安装轻量版 chrony", err)
				return runSteps([]string{"apk", "add", "--no-cache", "chrony"})
			}
			return err
		}
		return nil
	case "opkg":
		if err := runSteps([]string{"opkg", "update"}, []string{"opkg", "install", pkg}); err != nil {
			if pkg == "chrony-nts" {
				logger.Warn("[NTP] chrony-nts 安装失败 (%v)，回退安装轻量版 chrony", err)
				return runSteps([]string{"opkg", "install", "chrony"})
			}
			return err
		}
		return nil
	case "apt-get":
		return runSteps(
			[]string{"apt-get", "update", "-qq"},
			[]string{"apt-get", "install", "-y", "--no-install-recommends", "chrony"},
		)
	case "dnf":
		return runSteps([]string{"dnf", "install", "-y", "chrony"})
	case "yum":
		return runSteps([]string{"yum", "install", "-y", "chrony"})
	default:
		return fmt.Errorf("unsupported package manager %q", pm)
	}
}

func (s *Service) stateFilePath() string  { return filepath.Join(s.stateDir(), stateFileName) }
func (s *Service) origBackupPath() string { return filepath.Join(s.stateDir(), origConfBackup) }

func (s *Service) loadState() persistedNTPState {
	raw, err := s.readFile(s.stateFilePath())
	if err != nil {
		return persistedNTPState{}
	}
	var st persistedNTPState
	if json.Unmarshal(raw, &st) != nil {
		return persistedNTPState{}
	}
	return st
}

func (s *Service) saveState(st persistedNTPState) error {
	dir := s.stateDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create ntp state dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(s.stateFilePath(), append(b, '\n'))
}

func (s *Service) backupOriginalChronyConf(confPath string) {
	bakPath := s.origBackupPath()
	if _, err := os.Stat(bakPath); err == nil {
		return
	}
	raw, err := s.readFile(confPath)
	if err != nil {
		return
	}
	_ = os.MkdirAll(s.stateDir(), 0700)
	_ = os.Chmod(s.stateDir(), 0700)
	_ = fsx.WriteAtomic0600(bakPath, raw)
}

func (s *Service) restoreOriginalChronyConf(confPath string) {
	raw, err := s.readFile(s.origBackupPath())
	if err != nil {
		return
	}
	_ = s.writeFile(confPath, raw, 0644)
}

func (s *Service) quiesceConflictingClockServices(ctx context.Context, st *persistedNTPState) {
	mgr := s.activeServiceMgr()
	for _, svcName := range conflictingClockServices {
		active := mgr.IsActive(ctx, svcName)
		enabled := mgr.IsEnabled(ctx, svcName)
		if !active && !enabled {
			continue
		}
		if st.PrevService == "" {
			st.PrevService, st.PrevWasActive, st.PrevWasEnabled = svcName, active, enabled
		}
		if !slices.Contains(st.StoppedServices, svcName) {
			st.StoppedServices = append(st.StoppedServices, svcName)
		}
		if active {
			_ = mgr.Stop(ctx, svcName)
		}
		if enabled {
			_ = mgr.Disable(ctx, svcName)
		}
	}
}

func (s *Service) restorePreviousClockService(ctx context.Context, st persistedNTPState) string {
	if st.PrevService == "" {
		return ""
	}
	mgr := s.activeServiceMgr()
	if st.PrevWasEnabled {
		_ = mgr.Enable(ctx, st.PrevService)
	}
	if st.PrevWasActive {
		_ = mgr.Start(ctx, st.PrevService)
	}
	return st.PrevService
}

func (s *Service) detectActiveConflictClock(ctx context.Context) string {
	mgr := s.activeServiceMgr()
	for _, svcName := range conflictingClockServices {
		if mgr.IsActive(ctx, svcName) {
			return svcName
		}
	}
	return ""
}

func (s *Service) syncDHCPOption42(ctx context.Context, enable bool, lanIP string, st *persistedNTPState) []string {
	if !s.isOpenWrt() || !s.hasCommand("uci") {
		return nil
	}
	out, _ := s.runCmd(ctx, "uci", "-q", "get", "dhcp.lan.dhcp_option")
	var existing42 []string
	for tok := range strings.FieldsSeq(string(out)) {
		clean := strings.Trim(strings.TrimSpace(tok), "'\"")
		if strings.HasPrefix(clean, option42Prefix) {
			existing42 = append(existing42, clean)
		}
	}
	desired := ""
	if enable {
		if strings.TrimSpace(lanIP) == "" {
			return []string{"未探测到本机局域网 IPv4 地址，已跳过 DHCP Option 42 下发"}
		}
		desired = option42Prefix + strings.TrimSpace(lanIP)
	}
	if enable && len(existing42) == 1 && existing42[0] == desired {
		st.DHCPOption42Val = desired
		return nil
	}
	if !enable && len(existing42) == 0 {
		st.DHCPOption42Val = ""
		return nil
	}
	changed := false
	for _, item := range existing42 {
		if _, err := s.runCmd(ctx, "uci", "del_list", "dhcp.lan.dhcp_option="+item); err == nil {
			changed = true
		}
	}
	if enable && desired != "" {
		if _, err := s.runCmd(ctx, "uci", "add_list", "dhcp.lan.dhcp_option="+desired); err != nil {
			return []string{"设置 OpenWrt DHCP Option 42 失败: " + err.Error()}
		}
		st.DHCPOption42Val = desired
		changed = true
	} else {
		st.DHCPOption42Val = ""
	}
	if changed {
		if _, err := s.runCmd(ctx, "uci", "commit", "dhcp"); err != nil {
			return []string{"提交 UCI dhcp 配置失败: " + err.Error()}
		}
		_ = s.activeServiceMgr().Reload(ctx, "dnsmasq")
	}
	return nil
}

func (s *Service) syncLANIntercept(ctx context.Context, enable bool, lanIP string, st *persistedNTPState) []string {
	if !enable {
		s.cleanupLANIntercept(ctx)
		st.RedirectBackend = ""
		return nil
	}
	if s.hasCommand("nft") {
		s.cleanupIPTablesLANIntercept(ctx)
		nftScript := fmt.Sprintf(`add table inet %s
flush table inet %s
table inet %s {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname != "lo" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } fib daddr type != local udp dport 123 redirect to :123 comment "singctl-ntp-lan-redirect-v4"
        iifname != "lo" ip6 saddr { fc00::/7, fe80::/10 } fib daddr type != local udp dport 123 redirect to :123 comment "singctl-ntp-lan-redirect-v6"
    }
}
`, ntpNFTTableName, ntpNFTTableName, ntpNFTTableName)
		tmpFile, err := os.CreateTemp("", "singctl-ntp-nft-*.nft")
		if err != nil {
			return []string{"创建 NTP 透明重定向临时规则文件失败: " + err.Error()}
		}
		tmpPath := tmpFile.Name()
		_, _ = tmpFile.WriteString(nftScript)
		_ = tmpFile.Close()
		defer os.Remove(tmpPath)
		if out, rErr := s.runCmd(ctx, "nft", "-f", tmpPath); rErr != nil {
			return []string{fmt.Sprintf("应用 nftables 局域网 NTP 重定向失败: %v (%s)", rErr, strings.TrimSpace(string(out)))}
		}
		st.RedirectBackend = "nft"
		return nil
	}
	if s.hasCommand("iptables") {
		s.cleanupIPTablesLANIntercept(ctx)
		if _, err := s.runCmd(ctx, "iptables", "-t", "nat", "-N", ntpIPTablesChain); err != nil {
			return []string{"创建 iptables SINGCTL_NTP_LAN 链失败: " + err.Error()}
		}
		if _, err := s.runCmd(ctx, "iptables", "-t", "nat", "-A", ntpIPTablesChain, "-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"); err != nil {
			if strings.TrimSpace(lanIP) != "" {
				_, _ = s.runCmd(ctx, "iptables", "-t", "nat", "-A", ntpIPTablesChain, "-d", strings.TrimSpace(lanIP), "-j", "RETURN")
			}
			_, _ = s.runCmd(ctx, "iptables", "-t", "nat", "-A", ntpIPTablesChain, "-d", "127.0.0.0/8", "-j", "RETURN")
		}
		for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
			if _, err := s.runCmd(ctx, "iptables", "-t", "nat", "-A", ntpIPTablesChain, "!", "-i", "lo", "-s", cidr, "-p", "udp", "--dport", "123", "-j", "REDIRECT", "--to-ports", "123"); err != nil {
				s.cleanupIPTablesLANIntercept(ctx)
				return []string{fmt.Sprintf("添加 iptables 局域网 NTP 重定向规则 (%s) 失败: %v", cidr, err)}
			}
		}
		if out, err := s.runCmd(ctx, "iptables", "-t", "nat", "-A", "PREROUTING", "-j", ntpIPTablesChain); err != nil {
			s.cleanupIPTablesLANIntercept(ctx)
			return []string{fmt.Sprintf("挂载 iptables 局域网 NTP 重定向链失败: %v (%s)", err, strings.TrimSpace(string(out)))}
		}
		st.RedirectBackend = "iptables"
		return nil
	}
	return []string{"未找到 nft 或 iptables，已跳过局域网 UDP 123 透明重定向"}
}

func (s *Service) cleanupLANIntercept(ctx context.Context) {
	if s.hasCommand("nft") {
		_, _ = s.runCmd(ctx, "nft", "delete", "table", "inet", ntpNFTTableName)
	}
	if s.hasCommand("iptables") {
		s.cleanupIPTablesLANIntercept(ctx)
	}
}

func (s *Service) cleanupIPTablesLANIntercept(ctx context.Context) {
	for range 8 {
		if _, err := s.runCmd(ctx, "iptables", "-t", "nat", "-D", "PREROUTING", "-j", ntpIPTablesChain); err != nil {
			break
		}
	}
	_, _ = s.runCmd(ctx, "iptables", "-t", "nat", "-F", ntpIPTablesChain)
	_, _ = s.runCmd(ctx, "iptables", "-t", "nat", "-X", ntpIPTablesChain)
}

func (s *Service) isLANInterceptActive(ctx context.Context) bool {
	if s.hasCommand("nft") {
		_, err := s.runCmd(ctx, "nft", "list", "table", "inet", ntpNFTTableName)
		return err == nil
	}
	if s.hasCommand("iptables") {
		_, err := s.runCmd(ctx, "iptables", "-t", "nat", "-C", "PREROUTING", "-j", ntpIPTablesChain)
		return err == nil
	}
	return false
}

// EnsureLANIntercept 幂等巡检并恢复已启用的局域网 UDP 123 透明重定向隔离规则（重启或防火墙重载自愈）。
func (s *Service) EnsureLANIntercept(ctx context.Context, cfg config.NTPConfig) (bool, []string) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() || !cfg.Enabled || !cfg.EffectiveServeLAN() || !cfg.InterceptLAN {
		return false, nil
	}
	if !s.isChronydQuickRunning() || s.isLANInterceptActive(ctx) {
		return false, nil
	}
	st := s.loadState()
	warnings := s.syncLANIntercept(ctx, true, s.lanIP(), &st)
	if len(warnings) > 0 {
		return false, warnings
	}
	_ = s.saveState(st)
	return true, nil
}
