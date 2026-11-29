// 文件职责：提供统一有界超时、防孙进程占管道挂起（WaitDelay）与洁净 LC_ALL=C 环境的子进程执行器。
package execx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const DefaultProbeTimeout = 3 * time.Second

type Runner interface {
	Run(ctx context.Context, timeout time.Duration, name string, args ...string) error
	CombinedOutput(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error)
}

type DefaultRunner struct{}

func Active(r Runner) Runner {
	if r != nil {
		return r
	}
	return DefaultRunner{}
}

func NewBoundedCmd(ctx context.Context, timeout time.Duration, name string, args ...string) (*exec.Cmd, context.CancelFunc, error) {
	if strings.TrimSpace(name) == "" {
		return nil, func() {}, errors.New("empty command name")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.WaitDelay = min(timeout/2+100*time.Millisecond, time.Second)
	cmd.Env = CleanEnv(nil, "LC_ALL=C")
	return cmd, cancel, nil
}

func (DefaultRunner) Run(ctx context.Context, timeout time.Duration, name string, args ...string) error {
	return Run(ctx, timeout, name, args...)
}
func (DefaultRunner) CombinedOutput(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	return CombinedOutput(ctx, timeout, name, args...)
}

func Run(ctx context.Context, timeout time.Duration, name string, args ...string) error {
	cmd, cancel, err := NewBoundedCmd(ctx, timeout, name, args...)
	if err != nil {
		return err
	}
	defer cancel()
	return cmd.Run()
}

func Output(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	cmd, cancel, err := NewBoundedCmd(ctx, timeout, name, args...)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return cmd.Output()
}

func CombinedOutput(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	cmd, cancel, err := NewBoundedCmd(ctx, timeout, name, args...)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return cmd.CombinedOutput()
}

func RunIO(ctx context.Context, timeout time.Duration, env []string, stdin, stdout, stderr *os.File, name string, args ...string) error {
	cmd, cancel, err := NewBoundedCmd(ctx, timeout, name, args...)
	if err != nil {
		return err
	}
	defer cancel()
	if len(env) > 0 {
		cmd.Env = env
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

func CleanEnv(stripKeys []string, extra ...string) []string {
	drop := make(map[string]struct{}, len(stripKeys)+len(extra))
	for _, k := range stripKeys {
		if k != "" {
			drop[k] = struct{}{}
		}
	}
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
			drop[k] = struct{}{}
		}
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, shouldDrop := drop[k]; !shouldDrop {
				out = append(out, kv)
			}
		}
	}
	for _, kv := range extra {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" && v != "" {
			out = append(out, kv)
		}
	}
	return out
}

func WithXtablesWait(name string, args []string) []string {
	base := filepath.Base(strings.TrimSpace(name))
	if (base != "iptables" && base != "ip6tables") ||
		slices.ContainsFunc(args, func(a string) bool { return a == "-w" || a == "--wait" || strings.HasPrefix(a, "--wait=") }) {
		return args
	}
	return append([]string{"-w", "5"}, args...)
}
