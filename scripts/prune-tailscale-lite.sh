#!/usr/bin/env bash
set -euo pipefail

# Prunes a cloned tailscale/tailscale source tree into a minimal Linux gateway
# combined binary (tailscaled + tailscale symlink) with zero UPX compression,
# zero gVisor userspace netstack, full kernel TUN + TCP/UDP GRO support, and
# zero built-in nftables/iptables/pprof overhead (SingCtl manages netfilter).

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "usage: $0 <tailscale-src-dir>" >&2
  exit 2
fi

SRC_DIR="$1"
if [ ! -d "${SRC_DIR}" ]; then
  echo "error: source directory does not exist: ${SRC_DIR}" >&2
  exit 1
fi

for req in "go.mod" "cmd/tailscaled/tailscaled.go" "cmd/tailscale/cli/cli.go" "net/tstun/wrap_linux.go"; do
  if [ ! -f "${SRC_DIR}/${req}" ]; then
    echo "error: not a valid tailscale source tree (missing ${req} in ${SRC_DIR})" >&2
    exit 1
  fi
done

if ! grep -Eq '^module[[:space:]]+tailscale\.com([[:space:]]|$)' "${SRC_DIR}/go.mod"; then
  echo "error: ${SRC_DIR}/go.mod does not declare module tailscale.com" >&2
  exit 1
fi

cd "${SRC_DIR}"

echo "==> [1/4] Decoupling kernel TUN GRO from gVisor netstack..."
rm -f wgengine/netstack/gro/gro_default.go \
  wgengine/netstack/gro/gro.go \
  wgengine/netstack/gro/gro_disabled.go \
  wgengine/netstack/gro/netstack_disabled.go

cat > wgengine/netstack/gro/gro_stub.go <<'EOF'
package gro

import "tailscale.com/net/packet"

type GRO struct{}

func NewGRO() *GRO                    { return &GRO{} }
func (g *GRO) SetDispatcher(any)      {}
func (g *GRO) Enqueue(*packet.Parsed) {}
func (g *GRO) Flush()                 {}
EOF

cat > net/tstun/wrap_linux.go <<'EOF'
//go:build linux

package tstun

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/net/tsaddr"
)

func (t *Wrapper) SetLinkFeaturesPostUp(knobs *controlknobs.Knobs) {
	if t.isTAP || runtime.GOOS == "android" {
		return
	}
	if groDev, ok := t.tdev.(tun.GRODevice); ok {
		if envknob.Bool("TS_TUN_DISABLE_UDP_GRO") ||
			(knobs != nil && knobs.DisableTUNUDPGRO.Load()) {
			groDev.DisableUDPGRO()
		}
		if envknob.Bool("TS_TUN_DISABLE_TCP_GRO") ||
			(knobs != nil && knobs.DisableTUNTCPGRO.Load()) {
			groDev.DisableTCPGRO()
		}
		err := probeTCPGRO(groDev)
		if errors.Is(err, unix.EINVAL) {
			groDev.DisableTCPGRO()
			groDev.DisableUDPGRO()
			t.logf("disabled TUN TCP & UDP GRO due to GRO probe error: %v", err)
		}
	}
}

func (t *Wrapper) ApplyGROKnobs(knobs *controlknobs.Knobs) {
	if t.isTAP || runtime.GOOS == "android" || knobs == nil {
		return
	}
	groDev, ok := t.tdev.(tun.GRODevice)
	if !ok {
		return
	}
	if knobs.DisableTUNUDPGRO.Load() {
		groDev.DisableUDPGRO()
	}
	if knobs.DisableTUNTCPGRO.Load() {
		groDev.DisableTCPGRO()
	}
}

func probeTCPGRO(dev tun.GRODevice) error {
	ipPort := netip.MustParseAddrPort(tsaddr.TailscaleServiceIPString + ":0")
	fingerprint := []byte("tailscale-probe-tun-gro")
	segmentSize := len(fingerprint)
	const iphLen, tcphLen = 20, 20
	totalLen := iphLen + tcphLen + segmentSize
	ipAs4 := ipPort.Addr().As4()
	bufs := make([][]byte, 2)
	for i := range bufs {
		buf := make([]byte, WritePacketStartOffset+totalLen, WritePacketStartOffset+(totalLen*2))
		ip := buf[WritePacketStartOffset : WritePacketStartOffset+iphLen]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(totalLen))
		ip[8] = 0
		ip[9] = unix.IPPROTO_TCP
		copy(ip[12:16], ipAs4[:])
		copy(ip[16:20], ipAs4[:])
		binary.BigEndian.PutUint16(ip[10:12], ^tun.Checksum(ip, 0))

		tcp := buf[WritePacketStartOffset+iphLen : WritePacketStartOffset+iphLen+tcphLen]
		binary.BigEndian.PutUint16(tcp[0:2], ipPort.Port())
		binary.BigEndian.PutUint16(tcp[2:4], ipPort.Port())
		binary.BigEndian.PutUint32(tcp[4:8], 1+uint32(i*segmentSize))
		binary.BigEndian.PutUint32(tcp[8:12], 1)
		tcp[12] = (tcphLen / 4) << 4
		tcp[13] = 0x10
		binary.BigEndian.PutUint16(tcp[14:16], 3000)
		copy(buf[WritePacketStartOffset+iphLen+tcphLen:], fingerprint)
		psum := tun.PseudoHeaderChecksum(unix.IPPROTO_TCP, ipAs4[:], ipAs4[:], uint16(tcphLen+segmentSize))
		binary.BigEndian.PutUint16(tcp[16:18], ^tun.Checksum(buf[WritePacketStartOffset+iphLen:], psum))
		bufs[i] = buf
	}
	_, err := dev.Write(bufs, WritePacketStartOffset)
	return err
}
EOF

cat > net/tstun/wrap_noop.go <<'EOF'
//go:build !linux

package tstun

import "tailscale.com/control/controlknobs"

func (t *Wrapper) SetLinkFeaturesPostUp(_ *controlknobs.Knobs) {}
func (t *Wrapper) ApplyGROKnobs(_ *controlknobs.Knobs)         {}
EOF

echo "==> [2/4] Stubbing built-in nftables/iptables runners in util/linuxfw..."
rm -f util/linuxfw/nftables.go util/linuxfw/nftables_types.go \
  util/linuxfw/nftables_runner.go util/linuxfw/nftables_for_svcs.go \
  util/linuxfw/iptables.go util/linuxfw/iptables_disabled.go \
  util/linuxfw/iptables_runner.go util/linuxfw/iptables_for_svcs.go \
  util/linuxfw/fake.go

cat > util/linuxfw/netfilter_stub.go <<'EOF'
//go:build linux

package linuxfw

import "tailscale.com/types/logger"

type PortMap struct {
	MatchPort  uint16
	TargetPort uint16
	Protocol   string
}

type NetfilterRunner = *FakeNetfilterRunner

func detectIptables() (int, error) { return 0, nil }

func New(_ logger.Logf, _ string) (NetfilterRunner, error) {
	return NewFakeNetfilterRunner(), nil
}

func NfTablesCleanUp(_ logger.Logf) {}

func DebugNetfilter(_ logger.Logf) error { return nil }
EOF

echo "==> [3/4] Stripping pprof and debugderp from tailscaled & LocalAPI..."
rm -f cmd/tailscaled/debug.go ipn/localapi/pprof.go ipn/ipnlocal/c2n_pprof.go

cat > ipn/localapi/debugderp.go <<'EOF'
//go:build !ts_omit_debug

package localapi

import "net/http"

func (h *Handler) serveDebugDERPRegion(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "omitted in minimal build", http.StatusNotImplemented)
}
EOF

echo "==> [4/4] Trimming combined tailscale CLI to gateway subcommands, tailnet lock & minimal debug (prefs/netmap)..."
python3 - <<'PY'
p = "cmd/tailscale/cli/cli.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()

start_marker = "\t\tSubcommands: nonNilCmds("
end_marker = "\t\tFlagSet: rootfs,"
assert start_marker in s and end_marker in s, f"missing expected Subcommands markers in {p}"
si = s.index(start_marker)
ei = s.index(end_marker, si)

new_sub = (
    "\t\tSubcommands: nonNilCmds(\n"
    "\t\t\tupCmd,\n"
    "\t\t\tdownCmd,\n"
    "\t\t\tsetCmd,\n"
    "\t\t\tgetCmd,\n"
    "\t\t\tloginCmd,\n"
    "\t\t\tlogoutCmd,\n"
    "\t\t\tswitchCmd,\n"
    "\t\t\tnetcheckCmd,\n"
    "\t\t\tipCmd,\n"
    "\t\t\tstatusCmd,\n"
    "\t\t\tpingCmd,\n"
    "\t\t\tversionCmd,\n"
    "\t\t\tnilOrCall(maybeTailnetLockCmd),\n"
    "\t\t\texitNodeCmd(),\n"
    "\t\t\tdebugCmd(),\n"
    "\t\t),\n"
)
s = s[:si] + new_sub + s[ei:]
with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

find cmd/tailscale/cli -maxdepth 1 -name 'debug*.go' -delete

cat > cmd/tailscale/cli/debug_lite.go <<'EOF'
package cli

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/peterbourgon/ff/v3/ffcli"
)

func debugCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "debug",
		ShortUsage: "tailscale debug <prefs|netmap>",
		ShortHelp:  "Minimal gateway debug commands (prefs, netmap)",
		Subcommands: []*ffcli.Command{
			{
				Name:       "prefs",
				ShortUsage: "tailscale debug prefs",
				Exec: func(ctx context.Context, _ []string) error {
					prefs, err := localClient.GetPrefs(ctx)
					if err != nil {
						return err
					}
					b, err := json.MarshalIndent(prefs, "", "  ")
					if err != nil {
						return err
					}
					outln(string(b))
					return nil
				},
			},
			{
				Name:       "netmap",
				ShortUsage: "tailscale debug netmap",
				Exec: func(ctx context.Context, _ []string) error {
					raw, err := localClient.DebugResultJSON(ctx, "current-netmap")
					if err != nil {
						return err
					}
					b, err := json.MarshalIndent(raw, "", "  ")
					if err != nil {
						return err
					}
					outln(string(b))
					return nil
				},
			},
		},
		Exec: func(_ context.Context, _ []string) error {
			return fmt.Errorf("usage: tailscale debug <prefs|netmap>")
		},
	}
}
EOF

echo "✅ Pruned tailscale source tree at ${SRC_DIR}"
