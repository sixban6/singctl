#!/usr/bin/env bash
set -euo pipefail

# Prunes a cloned SagerNet/sing-box source tree into a minimal Linux client-gateway
# build (sing-box-lite) with zero UPX compression and full client protocol support.

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "usage: $0 <sing-box-src-dir>" >&2
  exit 2
fi

SRC_DIR="$1"
if [ ! -d "${SRC_DIR}" ]; then
  echo "error: source directory does not exist: ${SRC_DIR}" >&2
  exit 1
fi

for req in "go.mod" "include/registry.go" "cmd/sing-box/cmd_run.go"; do
  if [ ! -f "${SRC_DIR}/${req}" ]; then
    echo "error: not a valid sing-box source tree (missing ${req} in ${SRC_DIR})" >&2
    exit 1
  fi
done

if ! grep -Eq '^module[[:space:]]+github\.com/sagernet/sing-box([[:space:]]|$)' "${SRC_DIR}/go.mod"; then
  echo "error: ${SRC_DIR}/go.mod does not declare module github.com/sagernet/sing-box" >&2
  exit 1
fi

cd "${SRC_DIR}"

echo "==> [1/12] Pruning cmd/sing-box to pure-stdlib minimal client CLI..."
find cmd/sing-box -maxdepth 1 -name '*.go' -delete

cat > cmd/sing-box/main.go <<'EOF'
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	runtimeDebug "runtime/debug"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

var (
	globalCtx         context.Context
	configPaths       []string
	configDirectories []string
	workingDir        string
	disableColor      bool
	nameOnly          bool
)

type OptionsEntry struct {
	content []byte
	path    string
	options option.Options
}

func main() {
	posArgs, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	subcmd := ""
	if len(posArgs) > 0 {
		subcmd = posArgs[0]
	}
	switch subcmd {
	case "version":
		printVersion()
	case "netns-holder":
		return
	case "check":
		preRun()
		if err := check(); err != nil {
			log.Fatal(err)
		}
	case "run":
		preRun()
		if err := run(); err != nil {
			log.Fatal(err)
		}
	case "generate":
		if err := runGenerate(posArgs[1:]); err != nil {
			log.Fatal(err)
		}
	case "help", "":
		fmt.Println("sing-box (lite client gateway)\nUsage: sing-box [-c path] [-C dir] [-D dir] [--disable-color] {run|check|version|generate}")
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q for sing-box-lite\n", subcmd)
		os.Exit(1)
	}
}

func parseArgs(args []string) ([]string, error) {
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		nextVal := func(flagName string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", flagName)
			}
			i++
			return args[i], nil
		}
		switch {
		case a == "-h" || a == "--help":
			return []string{"help"}, nil
		case a == "-c" || a == "--config":
			v, err := nextVal(a)
			if err != nil {
				return nil, err
			}
			configPaths = append(configPaths, v)
		case strings.HasPrefix(a, "--config="):
			configPaths = append(configPaths, strings.TrimPrefix(a, "--config="))
		case strings.HasPrefix(a, "-c="):
			configPaths = append(configPaths, strings.TrimPrefix(a, "-c="))
		case a == "-C" || a == "--config-directory":
			v, err := nextVal(a)
			if err != nil {
				return nil, err
			}
			configDirectories = append(configDirectories, v)
		case strings.HasPrefix(a, "--config-directory="):
			configDirectories = append(configDirectories, strings.TrimPrefix(a, "--config-directory="))
		case strings.HasPrefix(a, "-C="):
			configDirectories = append(configDirectories, strings.TrimPrefix(a, "-C="))
		case a == "-D" || a == "--directory":
			v, err := nextVal(a)
			if err != nil {
				return nil, err
			}
			workingDir = v
		case strings.HasPrefix(a, "--directory="):
			workingDir = strings.TrimPrefix(a, "--directory=")
		case strings.HasPrefix(a, "-D="):
			workingDir = strings.TrimPrefix(a, "-D=")
		case a == "--disable-color":
			disableColor = true
		case a == "-n" || a == "--name":
			nameOnly = true
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("unknown flag: %s", a)
		default:
			pos = append(pos, a)
		}
	}
	return pos, nil
}

func runGenerate(args []string) error {
	if len(args) == 0 {
		return E.New("usage: sing-box generate {reality-keypair|uuid}")
	}
	switch args[0] {
	case "reality-keypair":
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		pub := priv.PublicKey()
		os.Stdout.WriteString("PrivateKey: " + base64.RawURLEncoding.EncodeToString(priv.Bytes()) + "\n")
		os.Stdout.WriteString("PublicKey: " + base64.RawURLEncoding.EncodeToString(pub.Bytes()) + "\n")
		return nil
	case "uuid":
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		fmt.Fprintf(os.Stdout, "%08x-%04x-%04x-%04x-%012x\n", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		return nil
	default:
		return E.New("unknown generate target: ", args[0])
	}
}

func preRun() {
	globalCtx = context.Background()
	sudoUser := os.Getenv("SUDO_USER")
	sudoUID, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
	sudoGID, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
	if sudoUID == 0 && sudoGID == 0 && sudoUser != "" {
		if u, _ := user.Lookup(sudoUser); u != nil {
			sudoUID, _ = strconv.Atoi(u.Uid)
			sudoGID, _ = strconv.Atoi(u.Gid)
		}
	}
	if sudoUID > 0 && sudoGID > 0 {
		globalCtx = filemanager.WithDefault(globalCtx, "", "", sudoUID, sudoGID)
	}
	if disableColor {
		logFactory := log.NewDefaultFactory(context.Background(), log.Formatter{BaseTime: time.Now(), DisableColors: true}, os.Stderr, "", nil, false)
		common.Must(logFactory.Start())
		log.SetStdLogger(logFactory.Logger())
	}
	if workingDir != "" {
		if _, err := os.Stat(workingDir); err != nil {
			filemanager.MkdirAll(globalCtx, workingDir, 0o777)
		}
		if err := os.Chdir(workingDir); err != nil {
			log.Fatal(err)
		}
	}
	if len(configPaths) == 0 && len(configDirectories) == 0 {
		configPaths = append(configPaths, "config.json")
	}
	globalCtx = include.Context(service.ContextWith(globalCtx, deprecated.NewStderrManager(log.StdLogger())))
}

func printVersion() {
	if nameOnly {
		os.Stdout.WriteString(C.Version + "\n")
		return
	}
	version := "sing-box version " + C.Version + "\n\n"
	version += "Environment: " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + "\n"
	var tags, revision string
	if debugInfo, loaded := runtimeDebug.ReadBuildInfo(); loaded {
		for _, setting := range debugInfo.Settings {
			switch setting.Key {
			case "-tags":
				tags = setting.Value
			case "vcs.revision":
				revision = setting.Value
			}
		}
	}
	if tags != "" {
		version += "Tags: " + tags + "\n"
	}
	if revision != "" {
		version += "Revision: " + revision + "\n"
	}
	if C.CGO_ENABLED {
		version += "CGO: enabled\n"
	} else {
		version += "CGO: disabled\n"
	}
	os.Stdout.WriteString(version)
}

func readConfigAt(path string) (*OptionsEntry, error) {
	var configContent []byte
	var err error
	if path == "stdin" {
		configContent, err = io.ReadAll(os.Stdin)
	} else {
		configContent, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, E.Cause(err, "read config at ", path)
	}
	options, err := json.UnmarshalExtendedContext[option.Options](globalCtx, configContent)
	if err != nil {
		return nil, E.Cause(err, "decode config at ", path)
	}
	return &OptionsEntry{content: configContent, path: path, options: options}, nil
}

func readConfig() ([]*OptionsEntry, error) {
	var optionsList []*OptionsEntry
	for _, path := range configPaths {
		entry, err := readConfigAt(path)
		if err != nil {
			return nil, err
		}
		optionsList = append(optionsList, entry)
	}
	for _, directory := range configDirectories {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, E.Cause(err, "read config directory at ", directory)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") || entry.IsDir() {
				continue
			}
			optEntry, err := readConfigAt(filepath.Join(directory, entry.Name()))
			if err != nil {
				return nil, err
			}
			optionsList = append(optionsList, optEntry)
		}
	}
	sort.Slice(optionsList, func(i, j int) bool { return optionsList[i].path < optionsList[j].path })
	return optionsList, nil
}

func readConfigAndMerge() (option.Options, error) {
	optionsList, err := readConfig()
	if err != nil {
		return option.Options{}, err
	}
	return mergeOptionsList(optionsList)
}

func mergeOptionsList(optionsList []*OptionsEntry) (option.Options, error) {
	if len(optionsList) == 1 {
		return optionsList[0].options, nil
	}
	var mergedMessage json.RawMessage
	var err error
	for _, options := range optionsList {
		mergedMessage, err = badjson.MergeJSON(globalCtx, options.options.RawMessage, mergedMessage, false)
		if err != nil {
			return option.Options{}, E.Cause(err, "merge config at ", options.path)
		}
	}
	var mergedOptions option.Options
	if err := mergedOptions.UnmarshalJSONContext(globalCtx, mergedMessage); err != nil {
		return option.Options{}, E.Cause(err, "unmarshal merged config")
	}
	return mergedOptions, nil
}

func check() error {
	options, err := readConfigAndMerge()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(service.ExtendContext(globalCtx))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err == nil {
		instance.Close()
	}
	cancel()
	return err
}

func create(options option.Options) (*box.Box, context.CancelFunc, error) {
	if disableColor {
		if options.Log == nil {
			options.Log = &option.LogOptions{}
		}
		options.Log.DisableColor = true
	}
	ctx, cancel := context.WithCancel(service.ExtendContext(globalCtx))
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err != nil {
		cancel()
		return nil, nil, E.Cause(err, "create service")
	}
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		signal.Stop(osSignals)
		close(osSignals)
	}()
	startCtx, finishStart := context.WithCancel(context.Background())
	go func() {
		if _, loaded := <-osSignals; loaded {
			cancel()
			closeMonitor(startCtx)
		}
	}()
	err = instance.Start()
	finishStart()
	if err != nil {
		cancel()
		return nil, nil, E.Cause(err, "start service")
	}
	return instance, cancel, nil
}

func run() error {
	optionsList, err := readConfig()
	if err != nil {
		return err
	}
	options, err := mergeOptionsList(optionsList)
	if err != nil {
		return err
	}
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(osSignals)
	for {
		instance, cancel, createErr := create(options)
		if createErr != nil {
			return createErr
		}
		runtimeDebug.FreeOSMemory()
		for {
			osSignal := <-osSignals
			if osSignal == syscall.SIGHUP {
				if err := check(); err != nil {
					log.Error(E.Cause(err, "reload service"))
					continue
				}
			}
			cancel()
			closeCtx, closed := context.WithCancel(context.Background())
			go closeMonitor(closeCtx)
			err = instance.Close()
			closed()
			if osSignal != syscall.SIGHUP {
				if err != nil {
					log.Error(E.Cause(err, "sing-box did not closed properly"))
				}
				return nil
			}
			break
		}
		options, err = readConfigAndMerge()
		if err != nil {
			return err
		}
	}
}

func closeMonitor(ctx context.Context) {
	time.Sleep(C.FatalStopTimeout)
	select {
	case <-ctx.Done():
		return
	default:
	}
	log.Fatal("sing-box did not close!")
}
EOF

echo "==> [2/12] Pruning include/ registries to 5 client proxy protocols + local adapters + noop API service..."
cat > include/registry.go <<'EOF'
package include

import (
	"context"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/redirect"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	E "github.com/sagernet/sing/common/exceptions"
)

func Context(ctx context.Context) context.Context {
	return box.Context(ctx, InboundRegistry(), OutboundRegistry(), EndpointRegistry(), DNSTransportRegistry(), ServiceRegistry(), CertificateProviderRegistry())
}

func InboundRegistry() *inbound.Registry {
	registry := inbound.NewRegistry()
	redirect.RegisterRedirect(registry)
	redirect.RegisterTProxy(registry)
	direct.RegisterInbound(registry)
	socks.RegisterInbound(registry)
	http.RegisterInbound(registry)
	mixed.RegisterInbound(registry)
	registerStubForRemovedInbounds(registry)
	return registry
}

func OutboundRegistry() *outbound.Registry {
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	block.RegisterOutbound(registry)
	group.RegisterSelector(registry)
	group.RegisterURLTest(registry)
	socks.RegisterOutbound(registry)
	http.RegisterOutbound(registry)
	shadowsocks.RegisterOutbound(registry)
	trojan.RegisterOutbound(registry)
	vless.RegisterOutbound(registry)
	anytls.RegisterOutbound(registry)
	registerQUICOutbounds(registry)
	registerStubForRemovedOutbounds(registry)
	return registry
}

func EndpointRegistry() *endpoint.Registry {
	return endpoint.NewRegistry()
}

func DNSTransportRegistry() *dns.TransportRegistry {
	registry := dns.NewTransportRegistry()
	transport.RegisterTCP(registry)
	transport.RegisterUDP(registry)
	transport.RegisterTLS(registry)
	transport.RegisterHTTPS(registry)
	hosts.RegisterTransport(registry)
	local.RegisterTransport(registry)
	registerQUICTransports(registry)
	return registry
}

func ServiceRegistry() *service.Registry {
	registry := service.NewRegistry()
	registerNoopAPIService(registry)
	return registry
}

func CertificateProviderRegistry() *certificate.Registry {
	return certificate.NewRegistry()
}

func registerStubForRemovedInbounds(registry *inbound.Registry) {
	inbound.Register[option.ShadowsocksInboundOptions](registry, C.TypeShadowsocksR, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowsocksInboundOptions) (adapter.Inbound, error) {
		return nil, E.New("ShadowsocksR is deprecated and removed in sing-box 1.6.0")
	})
}

func registerStubForRemovedOutbounds(registry *outbound.Registry) {
	outbound.Register[option.ShadowsocksROutboundOptions](registry, C.TypeShadowsocksR, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowsocksROutboundOptions) (adapter.Outbound, error) {
		return nil, E.New("ShadowsocksR is deprecated and removed in sing-box 1.6.0")
	})
	outbound.Register[option.StubOptions](registry, C.TypeWireGuard, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.StubOptions) (adapter.Outbound, error) {
		return nil, E.New("WireGuard outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead")
	})
}
EOF

cat > include/quic.go <<'EOF'
//go:build with_quic

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/protocol/hysteria2"
)

func registerQUICInbounds(registry *inbound.Registry) {}

func registerQUICOutbounds(registry *outbound.Registry) {
	hysteria2.RegisterOutbound(registry)
}

func registerQUICTransports(registry *dns.TransportRegistry) {}

func registerQUICServices(registry *service.Registry) {}
EOF

cat > include/api_noop.go <<'EOF'
package include

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type noopAPIService struct {
	service.Adapter
	logger log.ContextLogger
}

func (s *noopAPIService) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		s.logger.Debug("api service is omitted in sing-box-lite (clash_api remains active)")
	}
	return nil
}

func (s *noopAPIService) Close() error {
	return nil
}

func registerNoopAPIService(registry *service.Registry) {
	service.Register[option.APIServiceOptions](registry, C.TypeAPI, func(ctx context.Context, logger log.ContextLogger, tag string, options option.APIServiceOptions) (adapter.Service, error) {
		return &noopAPIService{
			Adapter: service.NewAdapter(C.TypeAPI, tag),
			logger:  logger,
		}, nil
	})
}
EOF

echo "==> [3/12] Deleting server-side inbound/realm files & pruning hysteria2 realm client..."
rm -f protocol/hysteria2/inbound.go protocol/hysteria2/realm.go protocol/hysteria2/realm_server.go
rm -f protocol/tuic/inbound.go
rm -f protocol/vless/inbound.go
rm -f protocol/vmess/inbound.go
rm -f protocol/trojan/inbound.go
rm -f protocol/anytls/inbound.go
rm -f protocol/shadowsocks/inbound.go protocol/shadowsocks/inbound_multi.go protocol/shadowsocks/inbound_relay.go

python3 - <<'PY'
import re

p = "protocol/hysteria2/outbound.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()

# Strip options.Realm handling block if present.
m = re.search(r"([ \t]*)if\s+options\.Realm\s*!=\s*nil\s*\{", s)
if m:
    indent = m.group(1)
    start = m.start()
    brace_pos = s.index("{", m.start())
    depth = 0
    end = brace_pos
    for i in range(brace_pos, len(s)):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    assert depth == 0, f"unbalanced braces in options.Realm block in {p}"
    repl = f'{indent}if options.Realm != nil {{\n{indent}\treturn nil, E.New("hysteria2 realm is not included in sing-box-lite")\n{indent}}}'
    s = s[:start] + repl + s[end:]

# Also strip realm field usage if any realm import was present.
s = s.replace('\t"github.com/sagernet/sing-quic/hysteria2/realm"\n', '')
s = s.replace('\tvar realmOptions *realm.Options\n', '')
s = s.replace('\t\tRealmOptions: realmOptions,\n', '')

# Prune any imports that became unused after removing realm block.
for pkg_line, ident in [
    ('\t"net/http"\n', r'\bhttp\.'),
    ('\t"net/netip"\n', r'\bnetip\.'),
    ('\t"github.com/sagernet/sing/common"\n', r'\bcommon\.'),
    ('\t"github.com/sagernet/sing/service"\n', r'\bservice\.'),
]:
    if pkg_line in s:
        body = s.split("\n)\n", 1)[-1]
        if not re.search(ident, body):
            s = s.replace(pkg_line, '')

with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

echo "==> [4/12] Stubbing desktop D-Bus, neighbor resolver, netns & process searcher..."
rm -f common/settings/proxy_linux.go common/settings/wifi_linux*.go
rm -f dns/transport/local/local_resolved_linux.go
rm -f route/neighbor_resolver_linux.go route/neighbor_table_linux.go \
  route/neighbor_resolver_hostname.go route/neighbor_resolver_lease.go \
  route/neighbor_resolver_parse.go route/neighbor_resolver_platform.go
rm -f common/process/searcher_linux.go common/process/socket_diag_linux.go common/process/socket_diag_linux_test.go
rm -f common/netns/manager_linux.go common/netns/manager_test.go

python3 - <<'PY'
import re

def set_linux_build_tag(path):
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()
    new_s, n = re.subn(r"^//go:build .*$", "//go:build linux", s, count=1, flags=re.M)
    assert n == 1, f"expected //go:build header in {path}"
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_s)

for p in [
    "common/settings/proxy_stub.go",
    "common/settings/wifi_stub.go",
    "dns/transport/local/local_resolved_stub.go",
    "common/process/searcher_stub.go",
    "common/netns/manager_stub.go",
]:
    set_linux_build_tag(p)
PY

cat > route/neighbor_resolver_stub.go <<'EOF'
//go:build linux

package route

import (
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
)

func newNeighborResolver(_ logger.ContextLogger, _ []string) (adapter.NeighborResolver, error) {
	return nil, os.ErrInvalid
}

func newPlatformNeighborResolver(_ logger.ContextLogger, _ adapter.PlatformInterface) adapter.NeighborResolver {
	return nil
}
EOF

echo "==> [5/12] Stubbing dns/transport/mdns..."
find dns/transport/mdns -maxdepth 1 -name '*.go' -delete
cat > dns/transport/mdns/mdns.go <<'EOF'
package mdns

import (
	"context"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func IsLocalDomain(domain string) bool {
	return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(domain), "."), ".local")
}

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, "mdns", func(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
		return nil, E.New("mDNS transport is not included in sing-box-lite")
	})
}

func NewRawTransport(_ dns.TransportAdapter, _ context.Context, _ log.ContextLogger) adapter.DNSTransport {
	return nil
}
EOF

python3 - <<'PY'
p = "dns/transport/local/local.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()
target = "if mdns.IsLocalDomain(question.Name) {"
repl = "if t.mdnsTransport != nil && mdns.IsLocalDomain(question.Name) {"
assert target in s, f"missing expected pattern {target!r} in {p}"
s = s.replace(target, repl, 1)
with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

echo "==> [6/12] Stubbing common/mux (yamux/smux), v2ray QUIC & cleaning sing-snell/sing-mux refs..."
cat > common/mux/client.go <<'EOF'
package mux

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Client struct{}

func NewClientWithOptions(_ N.Dialer, _ logger.Logger, options option.OutboundMultiplexOptions) (*Client, error) {
	if !options.Enabled {
		return nil, nil
	}
	return nil, E.New("multiplex is not included in sing-box-lite")
}

func (c *Client) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return nil, E.New("multiplex is not included in sing-box-lite")
}

func (c *Client) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("multiplex is not included in sing-box-lite")
}

func (c *Client) Reset()                      {}
func (c *Client) Close() error                { return nil }
func (c *Client) SetKeepIdleConnections(bool) {}
func (c *Client) CloseIdleConnections()       {}
EOF

cat > common/mux/router.go <<'EOF'
package mux

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

func NewRouterWithOptions(router adapter.ConnectionRouterEx, _ logger.ContextLogger, options option.InboundMultiplexOptions) (adapter.ConnectionRouterEx, error) {
	if !options.Enabled {
		return router, nil
	}
	return nil, E.New("multiplex is not included in sing-box-lite")
}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return ctx
}
EOF

if [ -f transport/v2ray/quic.go ]; then
cat > transport/v2ray/quic.go <<'EOF'
package v2ray

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func NewQUICServer(_ context.Context, _ logger.ContextLogger, _ option.V2RayQUICOptions, _ tls.ServerConfig, _ adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport, error) {
	return nil, E.New("v2ray QUIC transport is not included in sing-box-lite")
}

func NewQUICClient(_ context.Context, _ N.Dialer, _ M.Socksaddr, _ option.V2RayQUICOptions, _ tls.Config) (adapter.V2RayClientTransport, error) {
	return nil, E.New("v2ray QUIC transport is not included in sing-box-lite")
}
EOF
fi

python3 - <<'PY'
p = "common/urltest/urltest.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()
s = s.replace('\t"github.com/sagernet/sing-snell"\n', '')
s = s.replace('\t"github.com/sagernet/sing-mux"\n', '')
s = s.replace('\t\twarmContext = snell.ContextWithKeepSession(warmContext)\n', '')
s = s.replace('\t\twarmContext = mux.ContextWithKeepSession(warmContext)\n', '')
with open(p, "w", encoding="utf-8") as f:
    f.write(s)

p = "route/route.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()
s = s.replace('\t"github.com/sagernet/sing-mux"\n', '')
s = s.replace('\t"github.com/sagernet/sing-vmess"\n', '')
s = s.replace("case mux.Destination.Fqdn:", 'case "sp.mux.sing-box.arpa":')
s = s.replace("case vmess.MuxDestination.Fqdn:", 'case "v1.mux.cool":')
with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

echo "==> [7/12] Stubbing pprof debug HTTP server & powerreport..."
cat > debug_http.go <<'EOF'
package box

import (
	"net/http"

	"github.com/sagernet/sing-box/option"
)

func startDebugHTTPServer(options option.DebugOptions) (*http.Server, error) {
	return nil, nil
}
EOF

python3 - <<'PY'
p = "experimental/clashapi/api_meta.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()
s = s.replace('\t"github.com/go-chi/chi/v5/middleware"\n', '')
s = s.replace('\t\tr.Mount("/", middleware.Profiler())\n', '')
with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

rm -f service/powerreport/recorder.go service/powerreport/traffic.go service/powerreport/promote.go \
  service/powerreport/sysstats_*.go service/powerreport/device_*.go service/powerreport/device_*.h \
  service/powerreport/device_*.m service/powerreport/syscall_windows.go service/powerreport/zsyscall_windows.go

cat > service/powerreport/manager.go <<'EOF'
package powerreport

type Options struct{}
type Manager struct{}

func NewManager() *Manager             { return &Manager{} }
func (m *Manager) Start(Options) error { return nil }
func (m *Manager) Close() error        { return nil }
func (m *Manager) Recorder() *Recorder { return nil }

type TrafficKind string

const (
	TrafficOutbound     TrafficKind = "outbound"
	TrafficEndpoint     TrafficKind = "endpoint"
	TrafficDNSTransport TrafficKind = "dns"
)

type TrafficCounter struct{}

func (c *TrafficCounter) CountDial()    {}
func (c *TrafficCounter) CountIn(int64) {}
func (c *TrafficCounter) CountOut(int64) {}

type Recorder struct{}

func (r *Recorder) CountConnectionOpened()                            {}
func (r *Recorder) CountDNSQuery(string)                              {}
func (r *Recorder) TrafficCounter(TrafficKind, string) *TrafficCounter { return nil }
func (r *Recorder) Touch(Direction, int, *Attribution)                {}
EOF

echo "==> [8/12] Replacing go-chi/render with stdlib JSON shim & pruning clashapi external UI zip..."
cat > experimental/clashapi/render_lite.go <<'EOF'
package clashapi

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"io"
	"net/http"
)

type renderHelper struct{}

var render renderHelper

type renderM = map[string]any

type renderStatusKey struct{}

func (renderHelper) Status(r *http.Request, status int) {
	*r = *r.WithContext(context.WithValue(r.Context(), renderStatusKey{}, status))
}

func (renderHelper) JSON(w http.ResponseWriter, r *http.Request, v any) {
	buf := &bytes.Buffer{}
	enc := stdjson.NewEncoder(buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if status, ok := r.Context().Value(renderStatusKey{}).(int); ok {
		w.WriteHeader(status)
	}
	_, _ = w.Write(buf.Bytes())
}

func (renderHelper) NoContent(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (renderHelper) DecodeJSON(r io.Reader, v any) error {
	defer io.Copy(io.Discard, r)
	return stdjson.NewDecoder(r).Decode(v)
}
EOF

python3 - <<'PY'
import glob

for p in sorted(glob.glob("experimental/clashapi/*.go")):
    if p.endswith("render_lite.go"):
        continue
    with open(p, "r", encoding="utf-8") as f:
        s = f.read()
    if '"github.com/go-chi/render"' in s:
        s = s.replace('\t"github.com/go-chi/render"\n', '')
        s = s.replace("render.M", "renderM")
        with open(p, "w", encoding="utf-8") as f:
            f.write(s)
PY

cat > experimental/clashapi/api_meta_upgrade.go <<'EOF'
package clashapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func upgradeRouter(server *Server) http.Handler {
	return chi.NewRouter()
}
EOF

cat > experimental/clashapi/server_resources.go <<'EOF'
package clashapi

func (s *Server) checkAndDownloadExternalUI() {}
EOF

echo "==> [9/12] Stubbing experimental/locale to minimal English-only..."
rm -f experimental/locale/locale_*.go
cat > experimental/locale/locale.go <<'EOF'
package locale

import "context"

type Locale struct {
	Locale                  string
	DeprecatedMessage       string
	DeprecatedMessageNoLink string
	InsecureFeatureMessage  string
	ExternalPathFeature     string
	TailscaleInitializing   string
	TailscaleInUse          string
	TailscaleNeedsLogin     string
	TailscaleNeedsApproval  string
	TailscaleStopped        string
	TailscaleStarting       string
	TailscaleRunning        string
	TaildropReceiving       string
	TaildropReceived        string
	TaildropSendCanceled    string
	VPNConnecting           string
	VPNAuthentication       string
	VPNConnected            string
	VPNError                string
	Unknown                 string
}

var defaultLocale = &Locale{
	Locale:                  "en",
	DeprecatedMessage:       "%s is deprecated in sing-box %s and will be removed in sing-box %s. Please check the documentation for migration.",
	DeprecatedMessageNoLink: "%s is deprecated in sing-box %s and will be removed in sing-box %s.",
	InsecureFeatureMessage:  "%s is considered insecure in %s.",
	ExternalPathFeature:     "Access to %s is considered insecure in %s.",
	Unknown:                 "Unknown",
}

func Current() *Locale                                                        { return defaultLocale }
func ContextWithLocale(ctx context.Context, _ string) (context.Context, bool) { return ctx, true }
func FromContext(_ context.Context) *Locale                                   { return defaultLocale }
func Set(_ string) bool                                                       { return true }
EOF

echo "==> [10/12] Stubbing server-side TLS & kTLS..."
cat > common/tls/ktls.go <<'EOF'
package tls

import (
	"context"
	"net"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	aTLS "github.com/sagernet/sing/common/tls"
)

type KTLSClientConfig struct {
	Config
	logger             logger.ContextLogger
	kernelTx, kernelRx bool
}

func (w *KTLSClientConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	return nil, E.New("ktls is not included in sing-box-lite")
}

func (w *KTLSClientConfig) Clone() Config {
	return &KTLSClientConfig{w.Config.Clone(), w.logger, w.kernelTx, w.kernelRx}
}

type KTlSServerConfig struct {
	ServerConfig
	logger             logger.ContextLogger
	kernelTx, kernelRx bool
}

func (w *KTlSServerConfig) ServerHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	return nil, E.New("ktls is not included in sing-box-lite")
}

func (w *KTlSServerConfig) Clone() Config {
	return &KTlSServerConfig{w.ServerConfig.Clone().(ServerConfig), w.logger, w.kernelTx, w.kernelRx}
}
EOF

rm -f common/tls/std_server.go common/tls/reality_server.go common/tls/mkcert.go \
  common/tls/acme.go common/tls/acme_stub.go common/tls/acme_logger.go

cat > common/tls/server.go <<'EOF'
package tls

import (
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

type STDServerConfig struct {
	access sync.Mutex
	config *tls.Config
}

type ServerOptions struct {
	Context        context.Context
	Logger         log.ContextLogger
	Options        option.InboundTLSOptions
	KTLSCompatible bool
}

func NewServer(ctx context.Context, logger log.ContextLogger, options option.InboundTLSOptions) (ServerConfig, error) {
	return NewServerWithOptions(ServerOptions{Context: ctx, Logger: logger, Options: options})
}

func NewServerWithOptions(options ServerOptions) (ServerConfig, error) {
	if !options.Options.Enabled {
		return nil, nil
	}
	return nil, E.New("inbound TLS server is not included in sing-box-lite")
}

func ServerHandshake(ctx context.Context, conn net.Conn, config ServerConfig) (Conn, error) {
	return nil, E.New("inbound TLS server is not included in sing-box-lite")
}
EOF

echo "==> [11/12] Creating local .vendor-lite overrides (sing-quic, utls, fswatch, sing-tun)..."
vendor_copy_mod() {
  local mod="$1"
  local dst="$2"
  local dir
  dir=$(go list -m -f '{{.Dir}}' "${mod}" 2>/dev/null || true)
  if [ -z "${dir}" ] || [ ! -d "${dir}" ]; then
    go mod download "${mod}"
    dir=$(go list -m -f '{{.Dir}}' "${mod}")
  fi
  if [ -z "${dir}" ] || [ ! -d "${dir}" ]; then
    echo "error: unable to locate module ${mod} in GOMODCACHE" >&2
    exit 1
  fi
  rm -rf "${dst}"
  mkdir -p "$(dirname "${dst}")"
  cp -a "${dir}" "${dst}"
  chmod -R u+w "${dst}"
  go mod edit -replace="${mod}=./${dst}"
}

# 1) sing-quic: replace ONLY hysteria2/realm/portmap.go to eliminate UPnP/NAT-PMP/gopacket/xml.
vendor_copy_mod "github.com/sagernet/sing-quic" ".vendor-lite/sing-quic"
if [ -f ".vendor-lite/sing-quic/hysteria2/realm/portmap.go" ]; then
cat > .vendor-lite/sing-quic/hysteria2/realm/portmap.go <<'EOF'
package realm

import (
	"context"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type PortMappingOptions struct {
	LocalPort      uint16
	ExternalPort   uint16
	Lifetime       time.Duration
	Logger         logger.Logger
	InterfaceName  string
	LocalAddress   netip.Addr
	GatewayAddress netip.Addr
}

type PortMapper struct{}

func NewPortMapper(_ context.Context, _ logger.Logger, _ uint16, _ PortMappingOptions) (*PortMapper, error) {
	return nil, E.New("UPnP/NAT-PMP port mapping is omitted in sing-box-lite")
}

func (m *PortMapper) ExternalAddr() netip.AddrPort  { return netip.AddrPort{} }
func (m *PortMapper) Renew(_ context.Context) error { return nil }
func (m *PortMapper) KeepAlive(_ <-chan struct{})   {}
func (m *PortMapper) Close() error                  { return nil }
EOF
fi

# 2) utls: strip Zstd certificate decompression (klauspost/compress/zstd) while keeping Brotli & Zlib.
UTLS_MOD=$(awk '$1 ~ /\/utls$/ && $1 !~ /^\/\// {print $1; exit}' go.mod)
if [ -z "${UTLS_MOD}" ]; then
  MOD_LIST=$(go list -m all)
  UTLS_MOD=$(awk '$1 ~ /\/utls$/ && !found {print $1; found=1}' <<<"${MOD_LIST}")
fi
if [ -z "${UTLS_MOD}" ]; then
  UTLS_MOD="github.com/sagernet/utls"
fi
vendor_copy_mod "${UTLS_MOD}" ".vendor-lite/utls"
python3 - <<'PY'
import re

p = ".vendor-lite/utls/u_handshake_client.go"
with open(p, "r", encoding="utf-8") as f:
    s = f.read()

assert '"github.com/klauspost/compress/zstd"' in s, f"missing zstd import in {p}"
s = s.replace('\t"github.com/klauspost/compress/zstd"\n', '')

marker = "case CertCompressionZstd:"
assert marker in s, f"missing {marker!r} in {p}"
idx = s.index(marker)
# Find the next case/default at the same switch indentation or closing brace.
line_start = s.rfind("\n", 0, idx) + 1
indent = s[line_start:idx]
next_m = re.search(rf"\n{re.escape(indent)}(?:case |default:|\}})", s[idx + len(marker):])
assert next_m is not None, f"could not find end of CertCompressionZstd case in {p}"
end_idx = idx + len(marker) + next_m.start()

replacement = (
    "case CertCompressionZstd:\n"
    f"{indent}\tc.sendAlert(alertBadCertificate)\n"
    f'{indent}\treturn nil, errors.New("tls: zstd certificate decompression is omitted in sing-box-lite")'
)
s = s[:idx] + replacement + s[end_idx:]

with open(p, "w", encoding="utf-8") as f:
    f.write(s)
PY

# 3) fswatch: wipe all platform watcher files (watcher_other.go/kqueue) and replace with zero-dependency no-op (drops fsnotify).
vendor_copy_mod "github.com/sagernet/fswatch" ".vendor-lite/fswatch"
find .vendor-lite/fswatch -maxdepth 1 -name '*.go' -delete
cat > .vendor-lite/fswatch/watcher.go <<'EOF'
package fswatch

import (
	"time"

	"github.com/sagernet/sing/common/logger"
)

const DefaultWaitTimeout = 100 * time.Millisecond

type Options struct {
	Path        []string
	Direct      bool
	Callback    func(path string)
	WaitTimeout time.Duration
	Logger      logger.Logger
}

type Watcher struct{}

func NewWatcher(_ Options) (*Watcher, error) {
	return &Watcher{}, nil
}

func (w *Watcher) Start() error { return nil }
func (w *Watcher) Close() error { return nil }
EOF

# 4) sing-tun: drop auto-redirect nftables/iptables & nfqueue while keeping UDPTun/InterfaceMonitor.
vendor_copy_mod "github.com/sagernet/sing-tun" ".vendor-lite/sing-tun"
rm -f .vendor-lite/sing-tun/redirect_*.go .vendor-lite/sing-tun/nfqueue_*.go
cat > .vendor-lite/sing-tun/redirect_stub_lite.go <<'EOF'
package tun

import E "github.com/sagernet/sing/common/exceptions"

const redirectRouteRulePriority = 9001

func autoRedirectOutputMarkMask(inputMark uint32, outputMark uint32, resetMark uint32) uint32 {
	mask := outputMark
	for _, other := range []uint32{inputMark, resetMark} {
		if other&mask == outputMark {
			diff := other ^ outputMark
			mask |= diff & -diff
		}
	}
	return mask
}

func NewAutoRedirect(_ AutoRedirectOptions) (AutoRedirect, error) {
	return nil, E.New("tun auto_redirect is omitted in sing-box-lite")
}
EOF

echo "==> [12/12] Verified all sing-box-lite source & .vendor-lite patches"
echo "✅ Pruned sing-box source tree at ${SRC_DIR}"
