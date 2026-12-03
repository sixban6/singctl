// 文件职责：提供 OpenWrt Dropbear 配置解析与仅绑定 tailscale0 接口的应急 SSH 托管服务（dropbear-tailscale）渲染、幂等对账与安全清理。
package tailscale

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"singctl/internal/common/fsx"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
)

const ManagedDropbearTailscaleMarker = "# Managed by singctl: dropbear-tailscale"

var (
	dropbearSyncMu      sync.Mutex
	dropbearIfaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	dropbearBinPathRe   = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

type DropbearSection struct {
	Enabled          bool
	Interface        string
	Port             int
	PasswordAuth     bool
	RootPasswordAuth bool
	RootLogin        bool
	GatewayPorts     bool
	SSHKeepAlive     int
	IdleTimeout      int
	MaxAuthTries     int
}

type DropbearConfigSummary struct {
	Sections        []DropbearSection
	ListensAll      bool
	ListensTS       bool
	PrimaryTemplate *DropbearSection
}

type DropbearSSHOptions struct {
	Enabled            bool
	IsOpenWrt          bool
	DropbearConfigPath string
	DropbearBinPath    string
	InitScriptPath     string
	SysupgradeConfPath string
	ServiceMgr         servicemgr.Manager
}

type DropbearSSHResult struct {
	Changed bool
	Action  string
	Port    int
}

func defaultDropbearSection() DropbearSection {
	return DropbearSection{
		Enabled:          true,
		Port:             22,
		PasswordAuth:     true,
		RootPasswordAuth: true,
		RootLogin:        true,
		SSHKeepAlive:     300,
		MaxAuthTries:     3,
	}
}

func parseUCIBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "on", "true", "yes":
		return true, true
	case "0", "off", "false", "no":
		return false, true
	default:
		return false, false
	}
}

func unquoteUCIValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	if before, _, found := strings.Cut(s, "#"); found {
		s = strings.TrimSpace(before)
	}
	return strings.Trim(s, "'\"")
}

func ParseDropbearConfig(raw string) DropbearConfigSummary {
	var summary DropbearConfigSummary
	var cur *DropbearSection
	flush := func() {
		if cur != nil && cur.Enabled {
			summary.Sections = append(summary.Sections, *cur)
		}
		cur = nil
	}
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "config":
			flush()
			if unquoteUCIValue(fields[1]) == "dropbear" {
				sec := defaultDropbearSection()
				cur = &sec
			}
		case "option":
			if cur == nil || len(fields) < 3 {
				continue
			}
			key := unquoteUCIValue(fields[1])
			_, afterOpt, _ := strings.Cut(trimmed, fields[1])
			val := unquoteUCIValue(afterOpt)
			switch key {
			case "enable":
				if b, ok := parseUCIBool(val); ok {
					cur.Enabled = b
				}
			case "Interface":
				if val == "" {
					cur.Interface = ""
				} else if dropbearIfaceNameRe.MatchString(val) {
					cur.Interface = val
				} else {
					cur.Interface = "invalid"
				}
			case "Port":
				if p, err := strconv.Atoi(val); err == nil && p >= 1 && p <= 65535 {
					cur.Port = p
				}
			case "PasswordAuth":
				if b, ok := parseUCIBool(val); ok {
					cur.PasswordAuth = b
				}
			case "RootPasswordAuth":
				if b, ok := parseUCIBool(val); ok {
					cur.RootPasswordAuth = b
				}
			case "RootLogin":
				if b, ok := parseUCIBool(val); ok {
					cur.RootLogin = b
				}
			case "GatewayPorts":
				if b, ok := parseUCIBool(val); ok {
					cur.GatewayPorts = b
				}
			case "SSHKeepAlive":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 86400 {
					cur.SSHKeepAlive = n
				}
			case "IdleTimeout":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 86400 {
					cur.IdleTimeout = n
				}
			case "MaxAuthTries":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 100 {
					cur.MaxAuthTries = n
				}
			}
		}
	}
	flush()
	for i := range summary.Sections {
		sec := summary.Sections[i]
		if sec.Interface == "" {
			summary.ListensAll = true
		} else if strings.EqualFold(sec.Interface, "tailscale") || strings.EqualFold(sec.Interface, "tailscale0") {
			summary.ListensTS = true
		}
		if summary.PrimaryTemplate == nil || (strings.EqualFold(sec.Interface, "lan") && !strings.EqualFold(summary.PrimaryTemplate.Interface, "lan")) {
			c := sec
			summary.PrimaryTemplate = &c
		}
	}
	return summary
}

func RenderDropbearTailscaleInitScript(sec DropbearSection, dropbearBin string) (string, error) {
	if sec.Port < 1 || sec.Port > 65535 {
		return "", fmt.Errorf("invalid dropbear port %d", sec.Port)
	}
	bin := cmp.Or(strings.TrimSpace(dropbearBin), constant.DropbearBinPath, "/usr/sbin/dropbear")
	if !dropbearBinPathRe.MatchString(bin) || strings.Contains(bin, "..") {
		return "", fmt.Errorf("invalid dropbear binary path %q", bin)
	}
	args := []string{`"$PROG"`, `-F`, `-P`, `"$PIDFILE"`}
	if !sec.PasswordAuth {
		args = append(args, "-s")
	}
	if sec.GatewayPorts {
		args = append(args, "-a")
	}
	if !sec.RootPasswordAuth {
		args = append(args, "-g")
	}
	if !sec.RootLogin {
		args = append(args, "-w")
	}
	args = append(args, "-p", fmt.Sprintf(`"${ts_ip}:%d"`, sec.Port))
	if sec.IdleTimeout > 0 && sec.IdleTimeout <= 86400 {
		args = append(args, "-I", strconv.Itoa(sec.IdleTimeout))
	}
	if sec.SSHKeepAlive > 0 && sec.SSHKeepAlive <= 86400 {
		args = append(args, "-K", strconv.Itoa(sec.SSHKeepAlive))
	}
	if sec.MaxAuthTries > 0 && sec.MaxAuthTries <= 100 {
		args = append(args, "-T", strconv.Itoa(sec.MaxAuthTries))
	}
	return fmt.Sprintf(`#!/bin/sh /etc/rc.common
%s
USE_PROCD=1
START=99
STOP=50

PROG=%s
PIDFILE=/var/run/dropbear-tailscale.pid

start_service() {
	local ts_ip=""
	local i=0
	while [ "$i" -lt 10 ]; do
		ts_ip=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
		[ -n "$ts_ip" ] && break
		pidof tailscaled >/dev/null 2>&1 || return 0
		sleep 1
		i=$((i + 1))
	done
	[ -n "$ts_ip" ] || return 0

	procd_open_instance
	procd_set_param command %s
	procd_set_param respawn
	procd_close_instance
}

service_triggers() {
	procd_add_interface_trigger "interface.*" tailscale /etc/init.d/dropbear-tailscale reload
}
`, ManagedDropbearTailscaleMarker, bin, strings.Join(args, " ")), nil
}

func updateSysupgradeEntry(confPath, entry string, present bool) error {
	confPath, entry = strings.TrimSpace(confPath), strings.TrimSpace(entry)
	if confPath == "" || entry == "" {
		return nil
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			if !present {
				return nil
			}
			if _, dirErr := os.Stat(filepath.Dir(confPath)); dirErr != nil {
				return nil
			}
			return fsx.WriteAtomic(confPath, []byte(entry+"\n"), 0644)
		}
		return err
	}
	var out []string
	found := false
	if trimmedRaw := strings.TrimRight(string(raw), "\n"); trimmedRaw != "" {
		for line := range strings.SplitSeq(trimmedRaw, "\n") {
			if strings.TrimSpace(line) == entry {
				if present && !found {
					out = append(out, entry)
					found = true
				}
				continue
			}
			out = append(out, line)
		}
	}
	if present && !found {
		out = append(out, entry)
	}
	next := ""
	if len(out) > 0 {
		next = strings.Join(out, "\n") + "\n"
	}
	if next == string(raw) {
		return nil
	}
	return fsx.WriteAtomic(confPath, []byte(next), 0644)
}

func SyncTailscaleDropbearSSH(ctx context.Context, opts DropbearSSHOptions) (DropbearSSHResult, error) {
	if !opts.IsOpenWrt {
		return DropbearSSHResult{Action: "skipped"}, nil
	}
	cfgPath := cmp.Or(strings.TrimSpace(opts.DropbearConfigPath), constant.DropbearConfigFile)
	binPath := cmp.Or(strings.TrimSpace(opts.DropbearBinPath), constant.DropbearBinPath)
	initPath := cmp.Or(strings.TrimSpace(opts.InitScriptPath), constant.DropbearTailscaleInitdScript)
	sysupPath := cmp.Or(strings.TrimSpace(opts.SysupgradeConfPath), constant.SysupgradeConfFile)
	if initPath == "" {
		return DropbearSSHResult{Action: "skipped"}, nil
	}
	svcName := cmp.Or(filepath.Base(initPath), constant.DropbearTailscaleServiceName)
	mgr := opts.ServiceMgr
	if mgr == nil {
		mgr = servicemgr.NewProcd(nil, filepath.Dir(initPath))
	}

	dropbearSyncMu.Lock()
	defer dropbearSyncMu.Unlock()

	existingBytes, readErr := os.ReadFile(initPath)
	exists := readErr == nil
	isManaged := exists && strings.Contains(string(existingBytes), ManagedDropbearTailscaleMarker)
	if exists && !isManaged {
		return DropbearSSHResult{Changed: false, Action: "preserved_custom"}, nil
	}

	removeManaged := func() (DropbearSSHResult, error) {
		if !isManaged {
			return DropbearSSHResult{Action: "skipped"}, nil
		}
		if err := mgr.RemoveUnit(ctx, servicemgr.UnitSpec{Name: svcName, ProcdPath: initPath}); err != nil {
			return DropbearSSHResult{}, fmt.Errorf("remove %s: %w", svcName, err)
		}
		_ = os.Remove(initPath)
		_ = updateSysupgradeEntry(sysupPath, initPath, false)
		return DropbearSSHResult{Changed: true, Action: "removed"}, nil
	}

	if !opts.Enabled {
		return removeManaged()
	}
	if binPath == "" {
		return removeManaged()
	}
	if info, err := os.Stat(binPath); err != nil || info.IsDir() {
		return removeManaged()
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return removeManaged()
		}
		return DropbearSSHResult{}, fmt.Errorf("read dropbear config %s: %w", cfgPath, err)
	}
	sum := ParseDropbearConfig(string(rawCfg))
	if sum.ListensAll || sum.ListensTS || sum.PrimaryTemplate == nil {
		return removeManaged()
	}
	script, err := RenderDropbearTailscaleInitScript(*sum.PrimaryTemplate, binPath)
	if err != nil {
		return DropbearSSHResult{}, err
	}
	if isManaged && string(existingBytes) == script && mgr.IsEnabled(ctx, svcName) && mgr.IsActive(ctx, svcName) {
		_ = updateSysupgradeEntry(sysupPath, initPath, true)
		return DropbearSSHResult{Changed: false, Action: "unchanged", Port: sum.PrimaryTemplate.Port}, nil
	}
	if err := mgr.InstallUnit(ctx, servicemgr.UnitSpec{Name: svcName, ProcdPath: initPath, ProcdBody: script}); err != nil {
		return DropbearSSHResult{}, fmt.Errorf("install %s: %w", svcName, err)
	}
	if cur, rErr := os.ReadFile(initPath); rErr != nil || !slices.Equal(cur, []byte(script)) {
		if wErr := fsx.WriteAtomic(initPath, []byte(script), 0755); wErr != nil {
			return DropbearSSHResult{}, fmt.Errorf("write %s: %w", initPath, wErr)
		}
	}
	_ = updateSysupgradeEntry(sysupPath, initPath, true)
	return DropbearSSHResult{Changed: true, Action: "installed", Port: sum.PrimaryTemplate.Port}, nil
}
