// 文件职责：覆盖服务端 QUIC/UDP Socket 缓冲状态探测、防断连异步重载 Caddy、预设校验与只读容器报错单测。
package serverweb_test

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/common/socktune"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

type fakeServerSockKernel struct {
	mu           sync.Mutex
	files        map[string][]byte
	baseDir      string
	readOnlyProc bool
}

func newFakeServerSockKernel(t *testing.T, memKB string) *fakeServerSockKernel {
	t.Helper()
	return &fakeServerSockKernel{
		baseDir: t.TempDir(),
		files: map[string][]byte{
			"/proc/meminfo": []byte("MemTotal:       " + memKB + " kB\n"), "/proc/sys/net/core/rmem_max": []byte("212992\n"),
			"/proc/sys/net/core/wmem_max": []byte("212992\n"), "/proc/sys/net/core/rmem_default": []byte("212992\n"),
			"/proc/sys/net/core/wmem_default": []byte("212992\n"), "/proc/sys/net/core/default_qdisc": []byte("fq_codel\n"),
			"/proc/sys/net/ipv4/tcp_congestion_control": []byte("cubic\n"), "/proc/sys/net/ipv4/tcp_available_congestion_control": []byte("reno cubic bbr\n"),
			"/proc/net/snmp": []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 90000 0 0 80000 3200 12\n"),
		},
	}
}

func (k *fakeServerSockKernel) env() *socktune.Env {
	return &socktune.Env{
		GOOS: "linux", QuicSysctlFile: filepath.Join(k.baseDir, "99-quic-buffer.conf"),
		ConflictSysctlFiles: []string{filepath.Join(k.baseDir, "99-singctl-bbr.conf")},
		ReadFile: func(path string) ([]byte, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			if b, ok := k.files[path]; ok {
				return slices.Clone(b), nil
			}
			return os.ReadFile(path)
		},
		WriteFile: func(path string, data []byte, _ os.FileMode) error { return os.WriteFile(path, data, 0644) },
		WriteProc: func(path string, data []byte) error {
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.readOnlyProc {
				return &fs.PathError{Op: "open", Path: path, Err: errors.New("read-only file system")}
			}
			k.files[path] = slices.Clone(data)
			return nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.readOnlyProc {
				return []byte("sysctl: Read-only file system"), errors.New("exit status 255")
			}
			if name == "sysctl" && len(args) >= 2 && args[0] == "-p" {
				raw, err := os.ReadFile(args[1])
				if err != nil {
					return nil, err
				}
				for line := range strings.SplitSeq(string(raw), "\n") {
					if key, val, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
						kfiles := "/proc/sys/" + strings.ReplaceAll(strings.TrimSpace(key), ".", "/")
						k.files[kfiles] = []byte(strings.TrimSpace(val) + "\n")
					}
				}
			}
			return nil, nil
		},
	}
}

func TestServerWebSocketTune_GetApplyAsyncCaddyAndErrors(t *testing.T) {
	kernel := newFakeServerSockKernel(t, "1048576")
	caddyRestarted := make(chan struct{}, 4)
	runner := &fakeServiceCmdRunner{runErrFn: func(_ int, name string, args []string) error {
		if name == "systemctl" && len(args) >= 2 && args[0] == "restart" && args[1] == "caddy" {
			select {
			case caddyRestarted <- struct{}{}:
			default:
			}
		}
		return nil
	}}

	srv, _ := newTestServerWithRunner(t, runner, nil, "")
	srv.SeedStatusCaches(map[string]string{"caddy": "v2.9.0", "singbox": "v1.12.0", "subhub": "v1.14.0", "wireproxy": ""}, []serverweb.CertHealth{})
	delay := 15 * time.Millisecond
	srv.SetDeps(serverweb.Deps{
		StatusProber: func() map[string]serverweb.ServiceProbeSnapshot {
			return map[string]serverweb.ServiceProbeSnapshot{"caddy": {Running: true, PID: "100"}, "sing-box": {Running: true, PID: "200"}, "singctl-sub": {Running: true, PID: "300"}}
		},
		SockTuneEnv: kernel.env(), CaddyAsyncRestartDelayForTest: &delay,
	})

	testkit.AssertStatus(t, testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/api/server/socket-tune", nil, "RemoteAddr", "127.0.0.1:41000"), http.StatusUnauthorized)
	if st := testkit.DecodeJSON[socktune.Status](t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/socket-tune", nil, "opsadmin", "TestPassword123"), http.StatusOK)); !st.Supported || !st.DefaultBottleneck || st.RecommendedRmemDefault != 8388608 || st.UDPRcvbufErrors != 3200 {
		t.Fatalf("socket-tune=%+v", st)
	}
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/status", nil, "opsadmin", "TestPassword123"), http.StatusOK, `"socketTune":`, `"defaultBottleneck":true`)
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/socket-tune", `{"defaultPreset":"8m","restartCaddy":true}`, "opsadmin", "TestPassword123"), http.StatusOK, `"ok":true`, `"asyncCaddyRestart":true`, `"defaultBufferChanged":true`, `"rmemDefault":8388608`, `"optimal":true`)
	select {
	case <-caddyRestarted:
	case <-time.After(time.Second):
		t.Fatal("async caddy restart timeout")
	}

	beforeCalls := len(runner.snapshotCalls())
	nr := testkit.DecodeJSONMap(t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/socket-tune", `{"defaultPreset":"4m","restartCaddy":false}`, "opsadmin", "TestPassword123"), http.StatusOK, `"rmemDefault":4194304`))
	if nr["asyncCaddyRestart"] == true {
		t.Fatalf("unexpected asyncCaddyRestart: %v", nr)
	}
	time.Sleep(40 * time.Millisecond)
	if len(runner.snapshotCalls()) != beforeCalls {
		t.Fatal("expected 0 caddy restarts")
	}
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/socket-tune", `{"defaultPreset":"999m"}`, "opsadmin", "TestPassword123"), http.StatusBadRequest)
	kernel.mu.Lock()
	kernel.readOnlyProc = true
	kernel.mu.Unlock()
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/socket-tune", `{"defaultPreset":"8m"}`, "opsadmin", "TestPassword123"), http.StatusBadRequest)
}
