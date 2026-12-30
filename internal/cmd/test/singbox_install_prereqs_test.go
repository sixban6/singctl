// 文件职责：验证 `singctl sb install` 前置依赖安装顺序、部分失败容错续装与核心安装错误透传。
package cmd_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/singbox"
)

func TestRunInstallSingboxWithDeps(t *testing.T) {
	t.Parallel()

	t.Run("order_prereqs_then_core_then_automeasure", func(t *testing.T) {
		t.Parallel()
		var order []string
		err := cmd.RunInstallSingboxWithDeps(t.Context(), &config.Config{}, "/tmp/test.yaml", cmd.InstallSingboxDeps{
			EnsurePrereqs: func(context.Context) (singbox.ClientPrereqReport, error) {
				order = append(order, "prereqs")
				return singbox.ClientPrereqReport{Installed: []string{"kmod-nft-tproxy"}}, nil
			},
			InstallCore: func(*config.Config) error {
				order = append(order, "core")
				return nil
			},
			AutoMeasure: func(cfgPath string) {
				order = append(order, "measure:"+cfgPath)
			},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		want := []string{"prereqs", "core", "measure:/tmp/test.yaml"}
		if !slices.Equal(order, want) {
			t.Fatalf("order=%v, want %v", order, want)
		}
	})

	t.Run("prereq_error_does_not_block_core_install", func(t *testing.T) {
		t.Parallel()
		var order []string
		err := cmd.RunInstallSingboxWithDeps(t.Context(), &config.Config{}, "/tmp/test.yaml", cmd.InstallSingboxDeps{
			EnsurePrereqs: func(context.Context) (singbox.ClientPrereqReport, error) {
				order = append(order, "prereqs")
				return singbox.ClientPrereqReport{}, errors.New("kmod-nft-socket vermagic mismatch")
			},
			InstallCore: func(*config.Config) error {
				order = append(order, "core")
				return nil
			},
			AutoMeasure: func(string) {
				order = append(order, "measure")
			},
		})
		if err != nil {
			t.Fatalf("expected resilient continuation when prereq warns, got %v", err)
		}
		if !slices.Equal(order, []string{"prereqs", "core", "measure"}) {
			t.Fatalf("order=%v", order)
		}
	})

	t.Run("core_error_propagates_and_skips_automeasure", func(t *testing.T) {
		t.Parallel()
		var order []string
		wantErr := errors.New("download failed")
		err := cmd.RunInstallSingboxWithDeps(t.Context(), &config.Config{}, "/tmp/test.yaml", cmd.InstallSingboxDeps{
			EnsurePrereqs: func(context.Context) (singbox.ClientPrereqReport, error) {
				order = append(order, "prereqs")
				return singbox.ClientPrereqReport{}, nil
			},
			InstallCore: func(*config.Config) error {
				order = append(order, "core")
				return wantErr
			},
			AutoMeasure: func(string) {
				order = append(order, "measure")
			},
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("got err=%v, want %v", err, wantErr)
		}
		if !slices.Equal(order, []string{"prereqs", "core"}) {
			t.Fatalf("order=%v, expected measure skipped", order)
		}
	})

	t.Run("nil_ctx_handled", func(t *testing.T) {
		t.Parallel()
		sawCtx := false
		err := cmd.RunInstallSingboxWithDeps(nil, &config.Config{}, "", cmd.InstallSingboxDeps{ //nolint:staticcheck
			EnsurePrereqs: func(ctx context.Context) (singbox.ClientPrereqReport, error) {
				sawCtx = ctx != nil
				return singbox.ClientPrereqReport{Skipped: true}, nil
			},
			InstallCore: func(*config.Config) error { return nil },
			AutoMeasure: func(string) {},
		})
		if err != nil || !sawCtx {
			t.Fatalf("err=%v sawCtx=%v", err, sawCtx)
		}
	})
}
