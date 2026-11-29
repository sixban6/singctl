package socktune_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/common/socktune"
)

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}

type memKernelFS struct {
	mu                  sync.Mutex
	files               map[string][]byte
	modprobeErr         error
	readOnlyProc, clamp bool
	baseDir             string
}

func newMemKernelFS(t *testing.T, memKB string) *memKernelFS {
	t.Helper()
	return &memKernelFS{baseDir: t.TempDir(), files: map[string][]byte{
		"/proc/meminfo": []byte("MemTotal:       " + memKB + " kB\nMemAvailable:   " + memKB + " kB\n"), "/proc/sys/net/core/rmem_max": []byte("212992\n"),
		"/proc/sys/net/core/wmem_max": []byte("212992\n"), "/proc/sys/net/core/rmem_default": []byte("212992\n"), "/proc/sys/net/core/wmem_default": []byte("212992\n"),
		"/proc/sys/net/core/default_qdisc": []byte("fq_codel\n"), "/proc/sys/net/ipv4/tcp_congestion_control": []byte("cubic\n"),
		"/proc/sys/net/ipv4/tcp_available_congestion_control": []byte("reno cubic bbr\n"),
		"/proc/net/snmp": []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 500000 12 3 400000 1980 42\n"),
	}}
}

func (m *memKernelFS) env() socktune.Env {
	p := func(rel string) string { return filepath.Join(m.baseDir, rel) }
	return socktune.Env{
		GOOS: "linux", QuicSysctlFile: p("99-quic-buffer.conf"), ModulesDir: p("modules.d"),
		ConflictSysctlFiles: []string{p("sysctl.conf"), p("99-custom.conf"), p("99-singctl-bbr.conf")}, Stat: os.Stat,
		ReadFile: func(path string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if b, ok := m.files[path]; ok {
				return slices.Clone(b), nil
			}
			return os.ReadFile(path)
		},
		WriteFile: func(path string, data []byte, perm os.FileMode) error {
			_ = os.MkdirAll(filepath.Dir(path), 0755)
			return os.WriteFile(path, data, perm)
		},
		WriteProc: func(path string, data []byte) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.readOnlyProc {
				return &fs.PathError{Op: "open", Path: path, Err: errors.New("read-only file system")}
			}
			if !m.clamp {
				m.files[path] = slices.Clone(data)
			}
			return nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			switch name {
			case "modprobe":
				if m.modprobeErr != nil {
					return []byte("modprobe: module not found"), m.modprobeErr
				}
				return nil, nil
			case "sysctl":
				if m.readOnlyProc {
					return []byte("sysctl: Read-only file system"), errors.New("exit 255")
				}
				if len(args) >= 2 && args[0] == "-p" && !m.clamp {
					if raw, err := os.ReadFile(args[1]); err == nil {
						for line := range strings.SplitSeq(string(raw), "\n") {
							if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
								m.files["/proc/sys/"+strings.ReplaceAll(strings.TrimSpace(k), ".", "/")] = []byte(strings.TrimSpace(v) + "\n")
							}
						}
					}
				}
				return nil, nil
			}
			return nil, errors.New("unexpected: " + name)
		},
	}
}

func TestSockTune_InspectApplyPresetsErrorsAndRace(t *testing.T) {
	darwinEnv := newMemKernelFS(t, "1048576").env()
	darwinEnv.GOOS = "darwin"
	_, dErr := socktune.Apply(t.Context(), socktune.ProfileClient, socktune.ApplyRequest{}, darwinEnv)
	chk(t, !socktune.Inspect(socktune.ProfileClient, darwinEnv).Supported && errors.Is(dErr, socktune.ErrUnsupported), dErr)
	for _, tc := range []struct {
		memKB    string
		max, def int
	}{{"235520", 2097152, 212992}, {"490496", 4194304, 212992}, {"1843200", 16777216, 262144}} {
		st := socktune.Inspect(socktune.ProfileClient, newMemKernelFS(t, tc.memKB).env())
		chk(t, st.Supported && st.RecommendedRmemMax == tc.max && st.RecommendedRmemDefault == tc.def && st.UDPRcvbufErrors == 1980 && !st.Optimal, tc.memKB, st)
	}
	mConv := newMemKernelFS(t, "1843200")
	mConv.files["/proc/sys/net/core/rmem_max"], mConv.files["/proc/sys/net/core/rmem_default"], mConv.files["/proc/sys/net/core/wmem_default"] = []byte("104857600\n"), []byte("67108864\n"), []byte("67108864\n")
	envConv := mConv.env()
	customPath, origCustom := envConv.ConflictSysctlFiles[1], "# user sysctl\nnet.core.rmem_max=104857600\nnet.core.rmem_default=67108864\nkernel.panic=10\n"
	_ = os.WriteFile(customPath, []byte(origCustom), 0644)
	exDef := socktune.Inspect(socktune.ProfileClient, envConv).ExcessiveDefault
	resConv, err := socktune.Apply(t.Context(), socktune.ProfileClient, socktune.ApplyRequest{}, envConv)
	bak, _ := os.ReadFile(customPath + ".bak")
	cleaned, _ := os.ReadFile(customPath)
	chk(t, exDef && err == nil && resConv.OK && resConv.DefaultBufferChanged && resConv.Status.Optimal && resConv.Status.RmemDefault == 262144 &&
		string(bak) == origCustom && !strings.Contains(string(cleaned), "rmem_default") && strings.Contains(string(cleaned), "kernel.panic=10"), resConv, err)
	mNoBBR := newMemKernelFS(t, "490496")
	mNoBBR.files["/proc/sys/net/ipv4/tcp_available_congestion_control"] = []byte("reno cubic\n")
	mNoBBR.modprobeErr = errors.New("not found")
	resNoBBR, errNoBBR := socktune.Apply(t.Context(), socktune.ProfileClient, socktune.ApplyRequest{}, mNoBBR.env())
	rawNoBBR, _ := os.ReadFile(mNoBBR.env().QuicSysctlFile)
	envOwrt := newMemKernelFS(t, "1843200").env()
	_ = os.MkdirAll(envOwrt.ModulesDir, 0755)
	resOwrt, errOwrt := socktune.Apply(t.Context(), socktune.ProfileClient, socktune.ApplyRequest{}, envOwrt)
	mod, _ := os.ReadFile(filepath.Join(envOwrt.ModulesDir, "99-singctl-bbr-fq"))
	env1024 := newMemKernelFS(t, "1048576").env()
	chk(t, errNoBBR == nil && len(resNoBBR.Warnings) > 0 && !resNoBBR.Status.BBREnabled && resNoBBR.Status.Optimal && !strings.Contains(string(rawNoBBR), "tcp_congestion_control=bbr") &&
		errOwrt == nil && resOwrt.Status.BBREnabled && resOwrt.Status.DefaultQdisc == "fq" && strings.Contains(string(mod), "tcp_bbr") && strings.Contains(string(mod), "sch_fq") &&
		socktune.Inspect(socktune.ProfileServer, newMemKernelFS(t, "524288").env()).DefaultBottleneck && socktune.Inspect(socktune.ProfileServer, env1024).RecommendedRmemDefault == 8388608, errNoBBR, errOwrt)
	for preset, wantDef := range map[string]int{"4m": 4194304, "8m": 8388608} {
		r, err := socktune.Apply(t.Context(), socktune.ProfileServer, socktune.ApplyRequest{DefaultPreset: preset}, env1024)
		chk(t, err == nil && r.Status.RmemDefault == wantDef && r.Status.Optimal, preset, r, err)
	}
	mRO, mClamp := newMemKernelFS(t, "1048576"), newMemKernelFS(t, "1048576")
	mRO.readOnlyProc, mClamp.clamp = true, true
	_, roErr := socktune.Apply(t.Context(), socktune.ProfileServer, socktune.ApplyRequest{}, mRO.env())
	_, clampErr := socktune.Apply(t.Context(), socktune.ProfileServer, socktune.ApplyRequest{}, mClamp.env())
	raw1024, _ := os.ReadFile(env1024.QuicSysctlFile)
	chk(t, errors.Is(roErr, socktune.ErrReadOnlyKernel) && clampErr != nil && strings.Contains(clampErr.Error(), "回读") && strings.Count(string(raw1024), "net.core.rmem_max=") == 1, roErr, clampErr)
	for _, tc := range []struct {
		p socktune.Profile
		r socktune.ApplyRequest
	}{
		{socktune.ProfileServer, socktune.ApplyRequest{DefaultPreset: "8m; rm -rf /"}}, {socktune.ProfileServer, socktune.ApplyRequest{DefaultPreset: "64m"}},
		{socktune.ProfileServer, socktune.ApplyRequest{RmemMax: -1}}, {socktune.ProfileServer, socktune.ApplyRequest{RmemMax: 100 * 1024 * 1024 * 1024}},
		{socktune.ProfileClient, socktune.ApplyRequest{RmemDefault: 8388608}}, {socktune.ProfileClient, socktune.ApplyRequest{RmemDefault: 1024}},
	} {
		_, err := socktune.Apply(t.Context(), tc.p, tc.r, env1024)
		chk(t, errors.Is(err, socktune.ErrInvalidRequest), tc.r, err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if i%2 == 0 {
				if !socktune.Inspect(socktune.ProfileServer, env1024).Supported {
					t.Error("Inspect")
				}
			} else if _, err := socktune.Apply(t.Context(), socktune.ProfileServer, socktune.ApplyRequest{DefaultPreset: "8m"}, env1024); err != nil {
				t.Errorf("Apply: %v", err)
			}
		})
	}
	wg.Wait()
}
