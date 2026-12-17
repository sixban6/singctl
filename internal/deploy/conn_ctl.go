// 文件职责：提供单机连接全景聚合、Ban-FIRST->ss-K 强杀、TTL 封禁、全链路解封与白名单持久化的 conn-ctl 引擎（本地面板与远端 RPC 共用）。
package deploy

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/netdiag"
	"singctl/internal/telemetry"
)

type ConnectionCapabilities struct {
	ClashAPI  bool `json:"clashApi"`
	SSKill    bool `json:"ssKill"`
	NFTables  bool `json:"nftables"`
	Fail2ban  bool `json:"fail2ban"`
	RemoteRPC bool `json:"remoteRpc"`
	UDPKill   bool `json:"udpKill"`
}

type ConnectionKPI struct {
	ProxyActive    int   `json:"proxyActive"`
	ProxyHy2       int   `json:"proxyHy2"`
	ProxyReality   int   `json:"proxyReality"`
	HostExternal   int   `json:"hostExternal"`
	HostSSH        int   `json:"hostSsh"`
	HostSynRecv    int   `json:"hostSynRecv"`
	SuspectPeers   int   `json:"suspectPeers"`
	ActiveBans     int   `json:"activeBans"`
	WhitelistCount int   `json:"whitelistCount"`
	UpBps          int64 `json:"upBps"`
	DownBps        int64 `json:"downBps"`
}

type HostSocketsView struct {
	Items           []netdiag.HostSocket `json:"items"`
	SSHPorts        []int                `json:"sshPorts"`
	Truncated       bool                 `json:"truncated,omitempty"`
	TotalRawSockets int                  `json:"totalRawSockets"`
}

type UnifiedBanRecord struct {
	Target     string   `json:"target"`
	Scope      string   `json:"scope"` // dynamic_v4 | dynamic_v6 | forever | fail2ban | webui_429
	Sources    []string `json:"sources"`
	ExpiresSec int64    `json:"expiresSec,omitempty"`
	Builtin    bool     `json:"builtin,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	IsIPv6     bool     `json:"isIp6,omitempty"`
}

type WhitelistSnapshot struct {
	Builtin   []string `json:"builtin"`
	Custom    []string `json:"custom"`
	LiveExtra []string `json:"liveExtra,omitempty"`
}

type NodeConnectionsSnapshot struct {
	Capabilities ConnectionCapabilities             `json:"capabilities"`
	KPI          ConnectionKPI                      `json:"kpi"`
	Proxy        telemetry.ProxyConnectionsSnapshot `json:"proxy"`
	Host         HostSocketsView                    `json:"host"`
	Bans         []UnifiedBanRecord                 `json:"bans"`
	Whitelist    WhitelistSnapshot                  `json:"whitelist"`
	FetchedAt    string                             `json:"fetchedAt"`
}

type ConnAlsoBanSpec struct {
	Enabled bool   `json:"enabled"`
	TTL     string `json:"ttl"`
	Scope   string `json:"scope,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type ConnKillHostReq struct {
	Node      string           `json:"node,omitempty"`
	Mode      string           `json:"mode"` // socket | peer
	Proto     string           `json:"proto,omitempty"`
	LocalIP   string           `json:"localIp,omitempty"`
	LocalPort int              `json:"localPort,omitempty"`
	PeerIP    string           `json:"peerIp"`
	PeerPort  int              `json:"peerPort,omitempty"`
	AlsoBan   *ConnAlsoBanSpec `json:"alsoBan,omitempty"`
}

type ConnBanReq struct {
	Target     string `json:"target"`
	TTL        string `json:"ttl"`
	Scope      string `json:"scope,omitempty"`
	KillActive bool   `json:"killActive"`
	Reason     string `json:"reason,omitempty"`
}

type ConnUnbanReq struct {
	Target               string `json:"target"`
	Scope                string `json:"scope,omitempty"`
	IncludeCustomForever bool   `json:"includeCustomForever,omitempty"`
}

type ConnWhitelistReq struct {
	Action string `json:"action,omitempty"` // add | remove
	Target string `json:"target"`
	Scope  string `json:"scope,omitempty"`
	Note   string `json:"note,omitempty"`
}

type LocalConnCLIOptions struct {
	ConfigPath         string
	SingBoxConfigPath  string
	Collector          *telemetry.Collector
	SocketProvider     netdiag.HostSocketProvider
	Terminator         netdiag.SocketTerminator
	ProxyFetcher       func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error)
	BanApplyFn         func(ctx context.Context, target, ttl string, permanent bool) error
	UnbanApplyFn       func(ctx context.Context, target string) error
	WhitelistApplyFn   func(ctx context.Context, target string, add bool) error
	Fail2banSocketPath string
	AntiLockCtx        firewall.AntiLockoutContext
}

func BuildLocalNodeConnectionsSnapshot(ctx context.Context, view string, opts LocalConnCLIOptions) NodeConnectionsSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	cfgPath := cmp.Or(strings.TrimSpace(opts.ConfigPath), firewall.DefaultConfigPath)
	cfg := opts.AntiLockCtx.Config
	if cfg == nil {
		if loaded, err := config.Load(cfgPath); err == nil {
			cfg = loaded
		} else {
			cfg = &config.Config{}
		}
	}
	sbPath := cmp.Or(strings.TrimSpace(opts.SingBoxConfigPath), constant.SingBoxConfigFile)
	col := opts.Collector
	if col == nil {
		col = telemetry.NewCollector(sbPath)
	}
	prov := opts.SocketProvider
	if prov == nil {
		prov = netdiag.DefaultHostSocketProvider()
	}
	sshPorts := firewall.DetectEffectiveSSHPorts(ctx, cfg)
	f2bSock := firewall.IsFail2banSocketPresent(opts.Fail2banSocketPath)
	_, hasConntrack := exec.LookPath("conntrack")
	_, hasSS := exec.LookPath("ss")

	var (
		proxySnap telemetry.ProxyConnectionsSnapshot
		hostView  HostSocketsView
		bans      []UnifiedBanRecord
		wl        WhitelistSnapshot
		wg        sync.WaitGroup
	)
	wantAll := view == "" || view == "all"
	if wantAll || view == "proxy" {
		wg.Go(func() {
			if opts.ProxyFetcher != nil {
				proxySnap, _ = opts.ProxyFetcher(ctx, telemetry.ProxyQuery{})
			} else {
				proxySnap, _ = col.ListConnections(ctx, telemetry.ProxyQuery{})
			}
			if proxySnap.Items == nil {
				proxySnap.Items = []telemetry.ProxyConnectionItem{}
			}
		})
	}
	if wantAll || view == "host" {
		wg.Go(func() {
			raw, _ := prov.ListSockets(ctx)
			derpPort := 0
			if cfg.Server.Derp.Enabled {
				derpPort = cfg.Server.Derp.EffectiveDerpPort()
			}
			portCtx := netdiag.HostPortContext{
				SSHPorts:  sshPorts,
				VlessPort: cfg.Server.GetVlessPort(),
				Hy2Port:   cfg.Server.GetHy2Port(),
				DerpPort:  derpPort,
			}
			filtered := netdiag.FilterAndClassifyHostSockets(raw, portCtx, netdiag.HostSocketFilter{})
			capped, trunc := netdiag.CapHostSockets(filtered, netdiag.MaxRawHostSockets)
			hostView = HostSocketsView{
				Items:           capped,
				SSHPorts:        sshPorts,
				Truncated:       trunc,
				TotalRawSockets: len(filtered),
			}
		})
	}
	if wantAll || view == "bans" {
		wg.Go(func() {
			bans, wl = CollectUnifiedBansAndWhitelist(ctx, cfg, opts.Fail2banSocketPath)
		})
	}
	wg.Wait()

	hy2Cnt, realCnt := 0, 0
	for _, it := range proxySnap.Items {
		switch strings.ToUpper(it.Protocol) {
		case "HYSTERIA2":
			hy2Cnt++
		case "VLESS", "REALITY":
			realCnt++
		}
	}
	sshCnt, synCnt := 0, 0
	for _, s := range hostView.Items {
		if s.Service == "SSH" {
			sshCnt++
		}
		if s.State == "SYN-RECV" {
			synCnt++
		}
	}
	return NodeConnectionsSnapshot{
		Capabilities: ConnectionCapabilities{
			ClashAPI:  proxySnap.Reachable || proxySnap.Enabled,
			SSKill:    runtime.GOOS == "linux" && hasSS == nil,
			NFTables:  runtime.GOOS == "linux" && firewall.DetectBackend() != firewall.BackendNone,
			Fail2ban:  f2bSock,
			RemoteRPC: true,
			UDPKill:   hasConntrack == nil,
		},
		KPI: ConnectionKPI{
			ProxyActive:    len(proxySnap.Items),
			ProxyHy2:       hy2Cnt,
			ProxyReality:   realCnt,
			HostExternal:   len(hostView.Items),
			HostSSH:        sshCnt,
			HostSynRecv:    synCnt,
			ActiveBans:     len(bans),
			WhitelistCount: len(wl.Builtin) + len(wl.Custom) + len(wl.LiveExtra),
			UpBps:          proxySnap.UpBps,
			DownBps:        proxySnap.DownBps,
		},
		Proxy:     proxySnap,
		Host:      hostView,
		Bans:      bans,
		Whitelist: wl,
		FetchedAt: time.Now().Format(time.RFC3339),
	}
}

func CollectUnifiedBansAndWhitelist(ctx context.Context, cfg *config.Config, f2bSocketPath string) ([]UnifiedBanRecord, WhitelistSnapshot) {
	ov := firewall.BuildOverview(ctx, cfg, "", firewall.OverviewQuery{Page: 1, PageSize: 200})
	wl := WhitelistSnapshot{
		Builtin:   slices.Clone(ov.Whitelist.Builtin),
		Custom:    slices.Clone(ov.Whitelist.Custom),
		LiveExtra: slices.Clone(ov.Whitelist.LiveExtra),
	}
	byTarget := make(map[string]*UnifiedBanRecord, len(ov.Bans.Items))
	addEntry := func(target, scope, source, reason string, exp int64, builtin bool) {
		norm := strings.TrimSpace(target)
		if norm == "" {
			return
		}
		isV6 := strings.Contains(norm, ":")
		if rec, ok := byTarget[norm]; ok {
			if !slices.Contains(rec.Sources, source) {
				rec.Sources = append(rec.Sources, source)
			}
			if exp > rec.ExpiresSec {
				rec.ExpiresSec = exp
			}
			rec.Builtin = rec.Builtin || builtin
			return
		}
		byTarget[norm] = &UnifiedBanRecord{
			Target: norm, Scope: scope, Sources: []string{source},
			ExpiresSec: exp, Builtin: builtin, Reason: reason, IsIPv6: isV6,
		}
	}
	for _, b := range ov.Bans.Items {
		src := "nft:" + b.Scope
		addEntry(b.Target, b.Scope, src, "", b.ExpiresSec, b.Builtin)
	}
	if firewall.IsFail2banSocketPresent(f2bSocketPath) {
		for _, jail := range []string{"sshd", "recidive"} {
			cCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 1500*time.Millisecond)
			out, err := exec.CommandContext(cCtx, "fail2ban-client", "status", jail).Output()
			cancel()
			if err != nil {
				continue
			}
			for _, ip := range parseFail2banBannedIPs(string(out)) {
				addEntry(ip, "fail2ban", "fail2ban:"+jail, "fail2ban "+jail, 0, false)
			}
		}
	}
	bans := make([]UnifiedBanRecord, 0, len(byTarget))
	for _, r := range byTarget {
		bans = append(bans, *r)
	}
	slices.SortFunc(bans, func(a, b UnifiedBanRecord) int {
		return cmp.Or(cmp.Compare(boolToInt(a.Builtin), boolToInt(b.Builtin)), cmp.Compare(b.ExpiresSec, a.ExpiresSec), strings.Compare(a.Target, b.Target))
	})
	return bans, wl
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func parseFail2banBannedIPs(raw string) []string {
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.Contains(line, "Banned IP list:") {
			_, after, _ := strings.Cut(line, ":")
			return strings.Fields(strings.TrimSpace(after))
		}
	}
	return nil
}

func ExecuteLocalConnCLI(ctx context.Context, subcommand string, payload []byte, opts LocalConnCLIOptions) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfgPath := cmp.Or(strings.TrimSpace(opts.ConfigPath), firewall.DefaultConfigPath)
	loadCfg := func() *config.Config {
		if opts.AntiLockCtx.Config != nil {
			return opts.AntiLockCtx.Config
		}
		c, err := config.Load(cfgPath)
		if err != nil || c == nil {
			return &config.Config{}
		}
		return c
	}
	guardCtx := func(cfg *config.Config) firewall.AntiLockoutContext {
		g := opts.AntiLockCtx
		g.Config = cfg
		if fields := strings.Fields(strings.TrimSpace(os.Getenv("SSH_CONNECTION"))); len(fields) >= 1 {
			if !slices.Contains(g.MasterIPs, fields[0]) {
				g.MasterIPs = append(slices.Clone(g.MasterIPs), fields[0])
			}
		}
		return g
	}
	term := opts.Terminator
	if term == nil {
		term = netdiag.DefaultSocketTerminator()
	}

	switch subcommand {
	case "snapshot":
		var req struct {
			View string `json:"view"`
		}
		if len(payload) > 0 {
			_ = json.Unmarshal(payload, &req)
		}
		snap := BuildLocalNodeConnectionsSnapshot(ctx, req.View, opts)
		return json.Marshal(snap)

	case "close-proxy":
		var filter telemetry.CloseFilter
		if err := json.Unmarshal(payload, &filter); err != nil {
			return nil, fmt.Errorf("invalid close-proxy payload: %w", err)
		}
		col := opts.Collector
		if col == nil {
			col = telemetry.NewCollector(cmp.Or(opts.SingBoxConfigPath, constant.SingBoxConfigFile))
		}
		closed, failed, err := col.CloseConnections(ctx, filter)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"ok": true, "closed": closed, "failed": failed})

	case "kill-host":
		var req ConnKillHostReq
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("invalid kill-host payload: %w", err)
		}
		cfg := loadCfg()
		if err := firewall.AntiLockoutCheck(req.PeerIP, false, guardCtx(cfg)); err != nil {
			return nil, err
		}
		banned := false
		if req.AlsoBan != nil && req.AlsoBan.Enabled {
			ttl := cmp.Or(strings.TrimSpace(req.AlsoBan.TTL), "7d")
			if err := applyConnBan(ctx, cfgPath, cfg, req.PeerIP, ttl, guardCtx(cfg), opts); err != nil {
				return nil, err
			}
			banned = true
		}
		killed := 0
		if strings.EqualFold(strings.TrimSpace(req.Mode), "peer") {
			cnt, err := term.KillPeer(ctx, req.PeerIP)
			if err != nil {
				return nil, err
			}
			killed = cnt
		} else {
			if err := term.KillSocket(ctx, netdiag.KillSocketSpec{
				Proto: req.Proto, LocalIP: req.LocalIP, LocalPort: req.LocalPort, PeerIP: req.PeerIP, PeerPort: req.PeerPort,
			}); err != nil {
				return nil, err
			}
			killed = 1
		}
		return json.Marshal(map[string]any{"ok": true, "killedSockets": killed, "banned": banned})

	case "ban":
		var req ConnBanReq
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("invalid ban payload: %w", err)
		}
		cfg := loadCfg()
		ttl := cmp.Or(strings.TrimSpace(req.TTL), "7d")
		if err := applyConnBan(ctx, cfgPath, cfg, req.Target, ttl, guardCtx(cfg), opts); err != nil {
			return nil, err
		}
		killed := 0
		if req.KillActive {
			if addr, err := netip.ParseAddr(strings.TrimSpace(req.Target)); err == nil {
				killed, _ = term.KillPeer(ctx, addr.Unmap().String())
			}
		}
		return json.Marshal(map[string]any{"ok": true, "target": req.Target, "ttl": ttl, "killedSockets": killed})

	case "unban":
		var req ConnUnbanReq
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("invalid unban payload: %w", err)
		}
		cfg := loadCfg()
		if err := applyConnUnban(ctx, cfgPath, cfg, req, opts); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"ok": true, "target": req.Target})

	case "whitelist":
		var req ConnWhitelistReq
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("invalid whitelist payload: %w", err)
		}
		cfg := loadCfg()
		add := !strings.EqualFold(strings.TrimSpace(req.Action), "remove") && !strings.EqualFold(strings.TrimSpace(req.Action), "delete")
		norm, err := applyConnWhitelist(ctx, cfgPath, cfg, req.Target, add, opts)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"ok": true, "target": norm, "added": add})

	default:
		return nil, fmt.Errorf("unsupported conn-ctl subcommand: %q", subcommand)
	}
}

func applyConnBan(ctx context.Context, cfgPath string, cfg *config.Config, target, ttl string, guard firewall.AntiLockoutContext, opts LocalConnCLIOptions) error {
	_, perm, err := firewall.ParseBanTTL(ttl)
	if err != nil {
		return err
	}
	if err := firewall.AntiLockoutCheck(target, perm, guard); err != nil {
		return err
	}
	if opts.BanApplyFn != nil {
		return opts.BanApplyFn(ctx, target, ttl, perm)
	}
	res, err := firewall.AddBanWithTTL(ctx, target, ttl, guard.AdminIP, cfg)
	if err != nil {
		return err
	}
	if res.Permanent && !res.FallbackApplied && cfg != nil && !slices.Contains(cfg.Firewall.ExtraForeverBan, res.Target) {
		cloned := cfg.Clone()
		cloned.Firewall.ExtraForeverBan = append(cloned.Firewall.ExtraForeverBan, res.Target)
		if _, stErr := os.Stat(cfgPath); stErr == nil {
			if sErr := config.Save(cfgPath, cloned); sErr != nil {
				return sErr
			}
		}
		_ = firewall.SyncDiskRuleset(ctx, cloned, guard.AdminIP)
	}
	return nil
}

func applyConnUnban(ctx context.Context, cfgPath string, cfg *config.Config, req ConnUnbanReq, opts LocalConnCLIOptions) error {
	target := strings.TrimSpace(req.Target)
	if opts.UnbanApplyFn != nil {
		return opts.UnbanApplyFn(ctx, target)
	}
	if target == "all" || target == "*" {
		if err := firewall.ClearDynamicBansLive("all"); err != nil {
			return err
		}
		if firewall.IsFail2banSocketPresent(opts.Fail2banSocketPath) {
			_ = exec.CommandContext(ctx, "fail2ban-client", "unban", "--all").Run()
		}
		if req.IncludeCustomForever && cfg != nil && len(cfg.Firewall.ExtraForeverBan) > 0 {
			for _, old := range cfg.Firewall.ExtraForeverBan {
				_ = firewall.RemoveBanLive(old, "forever")
			}
			cloned := cfg.Clone()
			cloned.Firewall.ExtraForeverBan = nil
			if _, stErr := os.Stat(cfgPath); stErr == nil {
				_ = config.Save(cfgPath, cloned)
			}
			_ = firewall.SyncDiskRuleset(ctx, cloned, "")
		}
		return nil
	}
	if err := firewall.RemoveBanLive(target, req.Scope); err != nil {
		return err
	}
	if firewall.IsFail2banSocketPresent(opts.Fail2banSocketPath) {
		_ = exec.CommandContext(ctx, "fail2ban-client", "unban", target).Run()
	}
	if cfg != nil && slices.Contains(cfg.Firewall.ExtraForeverBan, target) {
		cloned := cfg.Clone()
		cloned.Firewall.ExtraForeverBan = slices.DeleteFunc(cloned.Firewall.ExtraForeverBan, func(s string) bool { return s == target })
		if _, stErr := os.Stat(cfgPath); stErr == nil {
			_ = config.Save(cfgPath, cloned)
		}
		_ = firewall.SyncDiskRuleset(ctx, cloned, "")
	}
	return nil
}

func applyConnWhitelist(ctx context.Context, cfgPath string, cfg *config.Config, rawTarget string, add bool, opts LocalConnCLIOptions) (string, error) {
	norm, isV6, err := firewall.ValidateWhitelistTarget(rawTarget)
	if err != nil {
		return "", err
	}
	if !add && firewall.IsBuiltinWhitelist(norm) {
		return "", fmt.Errorf("安全拦截: 系统内置防锁死白名单不可删除 (%s)", norm)
	}
	if opts.WhitelistApplyFn != nil {
		if err := opts.WhitelistApplyFn(ctx, norm, add); err != nil {
			return "", err
		}
	} else {
		if _, err := firewall.SyncWhitelistElementLive(norm, isV6, add); err != nil {
			return "", err
		}
		if add {
			_ = firewall.RemoveBanLive(norm, "")
			if firewall.IsFail2banSocketPresent(opts.Fail2banSocketPath) {
				_ = exec.CommandContext(ctx, "fail2ban-client", "unban", norm).Run()
			}
		}
	}
	if cfg != nil {
		cloned := cfg.Clone()
		if add && !firewall.IsBuiltinWhitelist(norm) && !slices.Contains(cloned.Firewall.Whitelist, norm) {
			cloned.Firewall.Whitelist = append(cloned.Firewall.Whitelist, norm)
		} else if !add {
			cloned.Firewall.Whitelist = slices.DeleteFunc(cloned.Firewall.Whitelist, func(s string) bool { return s == norm })
		}
		if _, stErr := os.Stat(cfgPath); stErr == nil {
			if sErr := config.Save(cfgPath, cloned); sErr != nil {
				return "", sErr
			}
		}
		if opts.WhitelistApplyFn == nil {
			_ = firewall.SyncDiskRuleset(ctx, cloned, "")
			_, _ = firewall.SyncFail2banIfNeeded(ctx, cloned)
		}
	}
	return norm, nil
}
