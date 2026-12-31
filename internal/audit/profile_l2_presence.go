// 文件职责：实现零开销二层在场感知引擎（纯 Go RTNETLINK NUD_REACHABLE 邻接表与可选 OpenWrt iwinfo Wi-Fi 关联表），在后台采样周期限频刷新 OnlineBits 与 OnlineQtrMask。
package audit

import (
	"cmp"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/platform/rtnl"
)

const (
	defaultL2PresenceRefreshInterval = 60 * time.Second
	wifiAssocCmdTimeout              = 1500 * time.Millisecond
	defaultSysNetDir                 = "/sys/class/net"
	nudStateReachable         uint16 = 0x02 // 仅信任内核 NUD_REACHABLE；严禁信任 NUD_STALE (0x04) 等滞留态
)

// WiFiCmdRunner 定义可注入的 Wi-Fi 命令执行函数，供测试替身隔离宿主机命令调用。
type WiFiCmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

type l2PresenceState struct {
	interval       time.Duration
	lastProbeAt    time.Time
	wifiCmdRunner  WiFiCmdRunner
	wifiIfaces     []string
	sysNetDir      string
	iwinfoLookedUp bool
	iwinfoPath     string
}

type l2PresenceHit struct {
	IP  string
	MAC string
}

// l2PresenceProbe 定义可扩展的二层在场探测源（OCP：新增探测介质仅需追加实现）。
type l2PresenceProbe interface {
	Probe(ctx context.Context) []l2PresenceHit
}

func normalizeL2MAC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return ""
	}
	// 拒绝全零、广播与多播 MAC（IEEE 802.3 首字节最低位 I/G=1 为多播/广播）
	if hw[0]&0x01 != 0 {
		return ""
	}
	if hw[0] == 0 && hw[1] == 0 && hw[2] == 0 && hw[3] == 0 && hw[4] == 0 && hw[5] == 0 {
		return ""
	}
	return strings.ToLower(hw.String())
}

// ParseWiFiAssocList 解析 OpenWrt `iwinfo <iface> assoclist` 输出中的已关联终端小写 MAC 列表。
func ParseWiFiAssocList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{}, 8)
	for line := range strings.SplitSeq(raw, "\n") {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		mac := normalizeL2MAC(fields[0])
		if mac == "" {
			continue
		}
		if _, dup := seen[mac]; !dup {
			seen[mac] = struct{}{}
			out = append(out, mac)
		}
	}
	return out
}

func isValidWirelessIfaceName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(name); i++ {
		ch := name[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return false
		}
	}
	return true
}

func discoverWirelessInterfaces(sysNetDir string) []string {
	dir := strings.TrimSpace(sysNetDir)
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var ifaces []string
	for _, ent := range entries {
		name := ent.Name()
		if !isValidWirelessIfaceName(name) {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, name, "wireless")); err == nil {
			ifaces = append(ifaces, name)
		}
	}
	return ifaces
}

type rtnlReachableProbe struct {
	client rtnl.Client
}

func (p rtnlReachableProbe) Probe(_ context.Context) []l2PresenceHit {
	if p.client == nil {
		return nil
	}
	var hits []l2PresenceHit
	for _, family := range []int{4, 6} {
		entries, err := p.client.ListNeighbors(family)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.State != nudStateReachable {
				continue
			}
			ip := e.IP.Unmap()
			if !ip.IsValid() || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			mac := normalizeL2MAC(e.MAC)
			if mac == "" {
				continue
			}
			hits = append(hits, l2PresenceHit{IP: ip.String(), MAC: mac})
		}
	}
	return hits
}

type iwinfoAssocProbe struct {
	binPath string
	ifaces  []string
	runner  WiFiCmdRunner
}

func (p iwinfoAssocProbe) Probe(ctx context.Context) []l2PresenceHit {
	if p.runner == nil || len(p.ifaces) == 0 {
		return nil
	}
	var hits []l2PresenceHit
	for _, iface := range p.ifaces {
		if ctx.Err() != nil {
			break
		}
		if !isValidWirelessIfaceName(iface) {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, wifiAssocCmdTimeout)
		out, err := p.runner(pctx, p.binPath, iface, "assoclist")
		cancel()
		if err != nil || len(out) == 0 {
			continue
		}
		for _, mac := range ParseWiFiAssocList(string(out)) {
			hits = append(hits, l2PresenceHit{MAC: mac})
		}
	}
	return hits
}

// SetWiFiSysNetDirForTest 仅用于单元测试注入虚拟 /sys/class/net 目录，避免污染或读取宿主机网卡信息。
func (c *Collector) SetWiFiSysNetDirForTest(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.l2Presence.sysNetDir = dir
	c.l2Presence.lastProbeAt = time.Time{}
}

func (c *Collector) buildL2ProbesLocked() []l2PresenceProbe {
	var probes []l2PresenceProbe
	if c.rtnlClient != nil {
		probes = append(probes, rtnlReachableProbe{client: c.rtnlClient})
	} else if !c.customEndpoints && runtime.GOOS == "linux" {
		probes = append(probes, rtnlReachableProbe{client: rtnl.Default()})
	}

	var binPath string
	var runner WiFiCmdRunner
	if c.l2Presence.wifiCmdRunner != nil {
		binPath = "iwinfo"
		runner = c.l2Presence.wifiCmdRunner
	} else if !c.customEndpoints && runtime.GOOS == "linux" {
		if !c.l2Presence.iwinfoLookedUp {
			c.l2Presence.iwinfoLookedUp = true
			if p, err := exec.LookPath("iwinfo"); err == nil {
				c.l2Presence.iwinfoPath = p
			}
		}
		if c.l2Presence.iwinfoPath != "" {
			binPath = c.l2Presence.iwinfoPath
			runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, name, args...).Output()
			}
		}
	}
	if runner != nil {
		var ifaces []string
		if len(c.l2Presence.wifiIfaces) > 0 {
			for _, iface := range c.l2Presence.wifiIfaces {
				if isValidWirelessIfaceName(iface) {
					ifaces = append(ifaces, iface)
				}
			}
		} else {
			ifaces = discoverWirelessInterfaces(cmp.Or(c.l2Presence.sysNetDir, defaultSysNetDir))
		}
		if len(ifaces) > 0 {
			probes = append(probes, iwinfoAssocProbe{binPath: binPath, ifaces: ifaces, runner: runner})
		}
	}
	return probes
}

func (c *Collector) probeL2PresenceLocked(
	ctx context.Context,
	state *persistedAuditState,
	devDir map[string]lanDeviceInfo,
	selfIPs map[string]bool,
	now time.Time,
) bool {
	if state == nil {
		return false
	}
	interval := cmp.Or(c.l2Presence.interval, defaultL2PresenceRefreshInterval)
	if !c.l2Presence.lastProbeAt.IsZero() {
		if elapsed := now.Sub(c.l2Presence.lastProbeAt); elapsed >= 0 && elapsed < interval {
			return false
		}
	}
	probes := c.buildL2ProbesLocked()
	if len(probes) == 0 {
		return false
	}
	c.l2Presence.lastProbeAt = now
	ctx = cmp.Or(ctx, context.Background())

	var hits []l2PresenceHit
	for _, probe := range probes {
		hits = append(hits, probe.Probe(ctx)...)
	}
	if len(hits) == 0 {
		return false
	}
	return c.applyL2PresenceHitsLocked(state, devDir, selfIPs, hits, now)
}

func matchKnownDeviceForL2Hit(
	state *persistedAuditState,
	todayDevs, yestDevs map[string]*dailyDeviceRollup,
	candIPs []string,
	mac string,
) (*persistedDeviceProfile, *dailyDeviceRollup, *dailyDeviceRollup) {
	var devProf *persistedDeviceProfile
	var todayDev, yestDev *dailyDeviceRollup

	if mac != "" {
		devProf = findPersistedDeviceProfile(state.Profiles, "", mac)
		todayDev = findDailyDeviceRollup(todayDevs, "", mac)
		if devProf == nil && todayDev == nil {
			yestDev = findDailyDeviceRollup(yestDevs, "", mac)
		}
	}
	for _, ip := range candIPs {
		if devProf == nil {
			devProf = findPersistedDeviceProfile(state.Profiles, ip, mac)
		}
		if todayDev == nil {
			todayDev = findDailyDeviceRollup(todayDevs, ip, mac)
		}
		if devProf == nil && todayDev == nil && yestDev == nil {
			yestDev = findDailyDeviceRollup(yestDevs, ip, mac)
		}
		if devProf != nil && todayDev != nil {
			break
		}
	}
	return devProf, todayDev, yestDev
}

func (c *Collector) applyL2PresenceHitsLocked(
	state *persistedAuditState,
	devDir map[string]lanDeviceInfo,
	selfIPs map[string]bool,
	hits []l2PresenceHit,
	now time.Time,
) bool {
	hist := c.loadProfileHistoryLocked(now)
	todayStr := now.Format("2006-01-02")
	yestStr := now.AddDate(0, 0, -1).Format("2006-01-02")
	var todayDevs, yestDevs map[string]*dailyDeviceRollup
	if snap := hist.Days[todayStr]; snap != nil {
		todayDevs = snap.Devices
	}
	if snap := hist.Days[yestStr]; snap != nil {
		yestDevs = snap.Devices
	}
	if len(state.Profiles) == 0 && len(todayDevs) == 0 && len(yestDevs) == 0 {
		return false
	}

	dirIPsByMAC := make(map[string][]string, len(devDir))
	for ip, info := range devDir {
		if m := normalizeL2MAC(info.MAC); m != "" {
			dirIPsByMAC[m] = append(dirIPsByMAC[m], ip)
		}
	}

	curMin := now.Unix() / 60
	minOfDay := now.Hour()*60 + now.Minute()
	nowUnix := now.Unix()
	touched := make(map[string]struct{}, len(hits))
	stateChanged, histChanged := false, false

	for _, hit := range hits {
		hitIP := strings.TrimSpace(hit.IP)
		if hitIP != "" && (selfIPs[hitIP] || hitIP == "127.0.0.1" || hitIP == "::1") {
			continue
		}
		mac := normalizeL2MAC(hit.MAC)
		if mac == "" && hitIP != "" {
			mac = normalizeL2MAC(devDir[hitIP].MAC)
		}
		var candIPs []string
		if hitIP != "" {
			candIPs = append(candIPs, hitIP)
		}
		if mac != "" {
			for _, dip := range dirIPsByMAC[mac] {
				if dip != "" && !selfIPs[dip] && !slices.Contains(candIPs, dip) {
					candIPs = append(candIPs, dip)
				}
			}
		}

		devProf, todayDev, yestDev := matchKnownDeviceForL2Hit(state, todayDevs, yestDevs, candIPs, mac)
		if devProf == nil && todayDev == nil && yestDev == nil {
			continue
		}

		var devIP, devName, devMAC, devRole string
		switch {
		case devProf != nil:
			devIP, devName, devMAC, devRole = devProf.DeviceIP, devProf.DeviceName, cmp.Or(devProf.DeviceMAC, mac), devProf.DeviceRole
		case todayDev != nil:
			devIP, devName, devMAC, devRole = todayDev.DeviceIP, todayDev.DeviceName, cmp.Or(todayDev.DeviceMAC, mac), todayDev.DeviceRole
		default:
			devIP, devName, devMAC, devRole = yestDev.DeviceIP, yestDev.DeviceName, cmp.Or(yestDev.DeviceMAC, mac), yestDev.DeviceRole
		}
		canonKey := profileDeviceKey(devIP, devMAC)
		if canonKey == "" {
			continue
		}
		if _, dup := touched[canonKey]; dup {
			continue
		}
		touched[canonKey] = struct{}{}

		if devProf == nil {
			_, devProf = getOrCreateDeviceProfileLocked(state, devIP, devName, devMAC, devDir, nowUnix)
			stateChanged = true
		}
		hadOnlineBit := devProf.OnlineEpochMin >= curMin && hasBit(devProf.OnlineBits, curMin)
		recordDeviceOnlineBit(devProf, curMin)
		if !hadOnlineBit {
			stateChanged = true
		}

		todaySnap := hist.Days[todayStr]
		if todaySnap == nil {
			todaySnap = &dailyProfileSnapshot{Date: todayStr, Devices: make(map[string]*dailyDeviceRollup)}
			hist.Days[todayStr] = todaySnap
			todayDevs = todaySnap.Devices
		}
		if todayDev == nil {
			_, todayDev = getOrCreateDailyDeviceLocked(todaySnap, devProf.DeviceIP, devProf.DeviceName, devProf.DeviceMAC, cmp.Or(devRole, devProf.DeviceRole))
		}
		if recordOnlineQtrOnRollup(todayDev, minOfDay, todayDev.UploadBytes+todayDev.DownloadBytes, todayDev.FgMins) {
			histChanged = true
		}
	}

	if histChanged {
		if c.lastHistoryDate != "" && c.lastHistoryDate != todayStr {
			c.historyDirty = true
		}
		c.lastHistoryDate = todayStr
		c.historyDirty = true
		hist.UpdatedUnix = nowUnix
	}
	return stateChanged || histChanged
}
