// 文件职责：验证 execx 有界命令执行器的超时终止、孙进程占管道防挂起（WaitDelay）、洁净 LC_ALL=C 环境与 Runner 契约。
package execx_test

import (
	"context"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/common/execx"
)

func TestRunner_And_Helpers_TableDriven(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper requires unix")
	}
	r := execx.Active(nil)
	for _, tc := range []struct {
		to       time.Duration
		bin, sub string
		args     []string
		wantErr  bool
	}{
		{2 * time.Second, "/bin/sh", "C-err", []string{"-c", `printf "%s" "$LC_ALL"; echo "-err" >&2`}, false}, {time.Second, "   ", "", nil, true},
		{time.Second, "/bin/sh", "", []string{"-c", "echo fail >&2; exit 7"}, true}, {150 * time.Millisecond, "/bin/sh", "", []string{"-c", "(sleep 10 &) ; sleep 10"}, true},
	} {
		t.Setenv("LC_ALL", "zh_CN.UTF-8")
		start := time.Now()
		out, err := r.CombinedOutput(t.Context(), tc.to, tc.bin, tc.args...)
		if (err != nil) != tc.wantErr || (tc.sub != "" && !strings.Contains(string(out), tc.sub)) || (tc.to == 150*time.Millisecond && time.Since(start) > 2*time.Second) {
			t.Fatalf("%s: err=%v out=%q dur=%v", tc.bin, err, out, time.Since(start))
		}
	}
	t.Setenv("TEST_STRIP_ME", "secret")
	t.Setenv("TEST_OVERRIDE", "old")
	env := execx.CleanEnv([]string{"TEST_STRIP_ME"}, "TEST_OVERRIDE=new", "TEST_EMPTY_DROP=")
	outFile, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()
	eRun, out, eOut := execx.Run(t.Context(), time.Second, "/bin/sh", "-c", "exit 0"), []byte(nil), error(nil)
	out, eOut = execx.Output(nil, 0, "/bin/sh", "-c", `printf "ok:%s" "$LC_ALL"`)
	eIO := execx.RunIO(t.Context(), time.Second, execx.CleanEnv(nil, "CUSTOM_VAR=hello"), nil, outFile, nil, "/bin/sh", "-c", `printf "%s" "$CUSTOM_VAR"`)
	raw, _ := os.ReadFile(outFile.Name())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if eRun != nil || eOut != nil || string(out) != "ok:C" || eIO != nil || slices.Contains(env, "TEST_STRIP_ME=secret") || !slices.Contains(env, "TEST_OVERRIDE=new") || string(raw) != "hello" || (execx.DefaultRunner{}).Run(ctx, 5*time.Second, "/bin/sh", "-c", "sleep 5") == nil {
		t.Fatal("Run/Output/CleanEnv/RunIO/cancel failed")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = execx.CombinedOutput(t.Context(), time.Second, "/bin/sh", "-c", "printf ping") })
	}
	wg.Wait()
}

func TestWithXtablesWait_TableDriven(t *testing.T) {
	for _, tc := range []struct {
		bin        string
		args, want []string
	}{
		{"iptables", []string{"-A", "SINGCTL_TS_JIT", "-j", "ACCEPT"}, []string{"-w", "5", "-A", "SINGCTL_TS_JIT", "-j", "ACCEPT"}},
		{"/usr/sbin/ip6tables", []string{"-L", "SINGCTL_SECURITY", "-n"}, []string{"-w", "5", "-L", "SINGCTL_SECURITY", "-n"}},
		{"iptables", []string{"-w", "10", "-F", "SINGCTL_TS_JIT"}, []string{"-w", "10", "-F", "SINGCTL_TS_JIT"}}, {"ip6tables", []string{"--wait=3", "-F", "SINGCTL_TS_JIT"}, []string{"--wait=3", "-F", "SINGCTL_TS_JIT"}},
		{"nft", []string{"list", "tables"}, []string{"list", "tables"}}, {"", nil, nil}, {"iptables", nil, []string{"-w", "5"}},
	} {
		orig := slices.Clone(tc.args)
		if got := execx.WithXtablesWait(tc.bin, tc.args); !slices.Equal(got, tc.want) || !slices.Equal(tc.args, orig) {
			t.Fatalf("%s: got=%v want=%v", tc.bin, got, tc.want)
		}
	}
}
