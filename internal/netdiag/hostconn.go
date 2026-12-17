// 文件职责：提供主机与入站活跃 Socket 采集（ss -tunapH 主用 / /proc/net 兜底）、服务端口分类、上限截断及 ss -K 强杀契约（零防火墙包依赖）。
package netdiag

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/execx"
)

const (
	MaxRawHostSockets = 500
	MaxHostPeers      = 200
)

type HostSocket struct {
	Proto     string `json:"proto"` // tcp | udp
	State     string `json:"state"` // ESTABLISHED, SYN-RECV, TIME-WAIT, LISTEN...
	RecvQ     int    `json:"recvQ"`
	SendQ     int    `json:"sendQ"`
	LocalIP   string `json:"localIp"`
	LocalPort int    `json:"localPort"`
	PeerIP    string `json:"peerIp"`
	PeerPort  int    `json:"peerPort"`
	Process   string `json:"process,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Service   string `json:"service,omitempty"`
}

type HostPortContext struct {
	SSHPorts      []int
	VlessPort     int
	Hy2Port       int
	DerpPort      int
	HoneypotPorts []int
}

type HostSocketFilter struct {
	IncludeListen bool
	IncludeLocal  bool
}

type KillSocketSpec struct {
	Proto     string `json:"proto"`
	LocalIP   string `json:"localIp,omitempty"`
	LocalPort int    `json:"localPort,omitempty"`
	PeerIP    string `json:"peerIp"`
	PeerPort  int    `json:"peerPort,omitempty"`
}

type HostSocketProvider interface {
	ListSockets(ctx context.Context) ([]HostSocket, error)
}

type SocketTerminator interface {
	KillSocket(ctx context.Context, spec KillSocketSpec) error
	KillPeer(ctx context.Context, peerIP string) (int, error)
}

var (
	ssUsersProcessRe = regexp.MustCompile(`\(\("([^"]+)",pid=(\d+)`)
	procStateMap     = map[string]string{
		"01": "ESTABLISHED", "02": "SYN-SENT", "03": "SYN-RECV", "04": "FIN-WAIT1",
		"05": "FIN-WAIT2", "06": "TIME-WAIT", "07": "CLOSE", "08": "CLOSE-WAIT",
		"09": "LAST-ACK", "0A": "LISTEN", "0B": "CLOSING",
	}
)

type SSProvider struct {
	RunCmd func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (p *SSProvider) ListSockets(ctx context.Context) ([]HostSocket, error) {
	run := p.RunCmd
	if run == nil {
		run = defaultNetdiagCmdRunner
	}
	cCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 3*time.Second)
	defer cancel()
	out, err := run(cCtx, "ss", "-tunapH")
	if err == nil && len(out) > 0 {
		return ParseSSOutput(string(out)), nil
	}
	return (&ProcNetProvider{}).ListSockets(cCtx)
}

type ProcNetProvider struct{}

func (p *ProcNetProvider) ListSockets(_ context.Context) ([]HostSocket, error) {
	var all []HostSocket
	for _, spec := range []struct {
		path, proto string
		v6          bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", true},
	} {
		raw, err := os.ReadFile(spec.path)
		if err != nil {
			continue
		}
		all = append(all, ParseProcNetTable(string(raw), spec.proto, spec.v6)...)
	}
	return all, nil
}

type SSTerminator struct {
	RunCmd   func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath func(string) (string, error)
}

func defaultNetdiagCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	r := execx.DefaultRunner{}
	return r.CombinedOutput(ctx, 3*time.Second, name, args...)
}

func (t *SSTerminator) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if t != nil && t.RunCmd != nil {
		return t.RunCmd(ctx, name, args...)
	}
	return defaultNetdiagCmdRunner(ctx, name, args...)
}

func (t *SSTerminator) hasConntrack() bool {
	lp := exec.LookPath
	if t != nil && t.LookPath != nil {
		lp = t.LookPath
	}
	_, err := lp("conntrack")
	return err == nil
}

func (t *SSTerminator) KillSocket(ctx context.Context, spec KillSocketSpec) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(spec.PeerIP))
	if err != nil {
		return fmt.Errorf("非法的对端 IP 地址 %q: %w", spec.PeerIP, err)
	}
	peerStr := addr.Unmap().String()
	proto := strings.ToLower(cmp.Or(strings.TrimSpace(spec.Proto), "tcp"))
	if proto == "udp" {
		if !t.hasConntrack() {
			return fmt.Errorf("UDP Socket 无法使用 ss -K 踢断（建议配合封禁并安装 conntrack，或在「代理连接明细」断开 Hysteria2 会话）")
		}
		args := []string{"-D", "-p", "udp", "-s", peerStr}
		if spec.PeerPort > 0 && spec.PeerPort <= 65535 {
			args = append(args, "--sport", strconv.Itoa(spec.PeerPort))
		}
		out, cErr := t.run(cmp.Or(ctx, context.Background()), "conntrack", args...)
		if cErr != nil {
			return fmt.Errorf("conntrack -D 清理失败: %w (%s)", cErr, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if proto != "tcp" {
		return fmt.Errorf("不支持的协议类型: %q", spec.Proto)
	}

	args := []string{"-K", "dst", peerStr}
	if spec.PeerPort > 0 {
		if spec.PeerPort > 65535 {
			return fmt.Errorf("非法端口 %d", spec.PeerPort)
		}
		args = append(args, "dport", "=", strconv.Itoa(spec.PeerPort))
	}
	if strings.TrimSpace(spec.LocalIP) != "" {
		lAddr, lErr := netip.ParseAddr(strings.TrimSpace(spec.LocalIP))
		if lErr != nil {
			return fmt.Errorf("非法的本地 IP 地址 %q: %w", spec.LocalIP, lErr)
		}
		args = append(args, "src", lAddr.Unmap().String())
		if spec.LocalPort > 0 && spec.LocalPort <= 65535 {
			args = append(args, "sport", "=", strconv.Itoa(spec.LocalPort))
		}
	}
	out, kErr := t.run(cmp.Or(ctx, context.Background()), "ss", args...)
	if kErr != nil {
		return fmt.Errorf("ss -K 踢断连接失败: %w (%s)", kErr, strings.TrimSpace(string(out)))
	}
	return nil
}

func (t *SSTerminator) KillPeer(ctx context.Context, peerIP string) (int, error) {
	if err := t.KillSocket(ctx, KillSocketSpec{Proto: "tcp", PeerIP: peerIP}); err != nil {
		return 0, err
	}
	if t.hasConntrack() {
		_ = t.KillSocket(ctx, KillSocketSpec{Proto: "udp", PeerIP: peerIP})
	}
	return 1, nil
}

func ParseSSOutput(raw string) []HostSocket {
	var out []HostSocket
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		state := normalizeSSState(fields[1])
		recvQ, errR := strconv.Atoi(fields[2])
		sendQ, errS := strconv.Atoi(fields[3])
		if errR != nil || errS != nil {
			continue
		}
		lIP, lPort, okL := splitSSAddrPort(fields[4])
		pIP, pPort, okP := splitSSAddrPort(fields[5])
		if !okL || !okP {
			continue
		}
		sock := HostSocket{
			Proto: proto, State: state, RecvQ: recvQ, SendQ: sendQ,
			LocalIP: lIP, LocalPort: lPort, PeerIP: pIP, PeerPort: pPort,
		}
		if len(fields) > 6 {
			rest := strings.Join(fields[6:], " ")
			if m := ssUsersProcessRe.FindStringSubmatch(rest); len(m) == 3 {
				sock.Process = m[1]
				sock.PID, _ = strconv.Atoi(m[2])
			}
		}
		out = append(out, sock)
	}
	return out
}

func normalizeSSState(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ESTAB":
		return "ESTABLISHED"
	default:
		return strings.ToUpper(strings.TrimSpace(s))
	}
}

func splitSSAddrPort(raw string) (ip string, port int, ok bool) {
	s := strings.TrimSpace(raw)
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 {
		return "", 0, false
	}
	hostPart, portPart := s[:idx], s[idx+1:]
	if portPart == "*" {
		port = 0
	} else {
		p, err := strconv.Atoi(portPart)
		if err != nil || p < 0 || p > 65535 {
			return "", 0, false
		}
		port = p
	}
	hostPart = strings.TrimSuffix(strings.TrimPrefix(hostPart, "["), "]")
	if zoneIdx := strings.IndexByte(hostPart, '%'); zoneIdx >= 0 {
		hostPart = hostPart[:zoneIdx]
	}
	if hostPart == "*" || hostPart == "0.0.0.0" || hostPart == "::" {
		return hostPart, port, true
	}
	addr, err := netip.ParseAddr(hostPart)
	if err != nil {
		return "", 0, false
	}
	return addr.Unmap().String(), port, true
}

func ParseProcNetTable(raw, proto string, isV6 bool) []HostSocket {
	var out []HostSocket
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 || fields[0] == "sl" {
			continue
		}
		lIP, lPort, okL := parseProcHexAddr(fields[1], isV6)
		pIP, pPort, okP := parseProcHexAddr(fields[2], isV6)
		if !okL || !okP {
			continue
		}
		state := cmp.Or(procStateMap[strings.ToUpper(fields[3])], fields[3])
		if proto == "udp" && state == "CLOSE" {
			state = "UNCONN"
		}
		out = append(out, HostSocket{
			Proto: proto, State: state,
			LocalIP: lIP, LocalPort: lPort, PeerIP: pIP, PeerPort: pPort,
		})
	}
	return out
}

func parseProcHexAddr(hexPair string, isV6 bool) (string, int, bool) {
	addrHex, portHex, ok := strings.Cut(hexPair, ":")
	if !ok {
		return "", 0, false
	}
	portVal, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil || portVal < 0 || portVal > 65535 {
		return "", 0, false
	}
	if !isV6 && len(addrHex) == 8 {
		u32, err := strconv.ParseUint(addrHex, 16, 32)
		if err != nil {
			return "", 0, false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(u32))
		return netip.AddrFrom4(b).String(), int(portVal), true
	}
	if isV6 && len(addrHex) == 32 {
		var b [16]byte
		for word := range 4 {
			u32, err := strconv.ParseUint(addrHex[word*8:(word+1)*8], 16, 32)
			if err != nil {
				return "", 0, false
			}
			binary.LittleEndian.PutUint32(b[word*4:], uint32(u32))
		}
		return netip.AddrFrom16(b).Unmap().String(), int(portVal), true
	}
	return "", 0, false
}

func FilterAndClassifyHostSockets(sockets []HostSocket, portCtx HostPortContext, filter HostSocketFilter) []HostSocket {
	out := make([]HostSocket, 0, len(sockets))
	for _, s := range sockets {
		if !filter.IncludeListen && (s.State == "LISTEN" || s.State == "UNCONN" || s.PeerPort == 0 || s.PeerIP == "*" || s.PeerIP == "0.0.0.0" || s.PeerIP == "::") {
			continue
		}
		if !filter.IncludeLocal {
			lAddr, lErr := netip.ParseAddr(s.LocalIP)
			pAddr, pErr := netip.ParseAddr(s.PeerIP)
			if lErr == nil && pErr == nil && lAddr.Unmap().IsLoopback() && pAddr.Unmap().IsLoopback() {
				continue
			}
		}
		s.Service = classifyHostServicePort(s.LocalPort, s.Proto, portCtx)
		out = append(out, s)
	}
	return out
}

func classifyHostServicePort(port int, proto string, ctx HostPortContext) string {
	if slices.Contains(ctx.SSHPorts, port) || port == 22 || port == 2222 {
		return "SSH"
	}
	if ctx.Hy2Port > 0 && port == ctx.Hy2Port && proto == "udp" {
		return "Hysteria2/QUIC"
	}
	if (ctx.VlessPort > 0 && port == ctx.VlessPort && proto == "tcp") || (port == 443 && proto == "tcp") {
		return "HTTPS/Reality"
	}
	if port == 443 && proto == "udp" {
		return "Hysteria2/QUIC"
	}
	if port == 80 {
		return "HTTP"
	}
	if ctx.DerpPort > 0 && port == ctx.DerpPort {
		return "DERP"
	}
	if slices.Contains(ctx.HoneypotPorts, port) {
		return "Honeypot"
	}
	return "Other"
}

func CapHostSockets(sockets []HostSocket, limit int) (items []HostSocket, truncated bool) {
	if limit <= 0 {
		limit = MaxRawHostSockets
	}
	sorted := slices.Clone(sockets)
	slices.SortFunc(sorted, func(a, b HostSocket) int {
		return cmp.Or(
			cmp.Compare(socketPriority(a), socketPriority(b)),
			cmp.Compare(a.LocalPort, b.LocalPort),
			strings.Compare(a.PeerIP, b.PeerIP),
			cmp.Compare(a.PeerPort, b.PeerPort),
		)
	})
	if len(sorted) > limit {
		return sorted[:limit], true
	}
	return sorted, false
}

func socketPriority(s HostSocket) int {
	switch s.State {
	case "ESTABLISHED":
		if s.Service == "SSH" {
			return 0
		}
		return 1
	case "SYN-RECV":
		return 2
	case "TIME-WAIT":
		return 9
	default:
		return 5
	}
}
