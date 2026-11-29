package cmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"

	"singctl/internal/config"

	"github.com/spf13/cobra"
)

func newCmd(use string, aliases []string, short string, args cobra.PositionalArgs, runE func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{Use: use, Aliases: aliases, Short: short, Args: args, RunE: runE}
}

func parentCmd(use string, aliases []string, short, long string, subs ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Aliases: aliases, Short: short, Long: long}
	c.AddCommand(subs...)
	return c
}

func resolveConfigFlag(cmd *cobra.Command, fallback string) string {
	if cmd != nil {
		if f := cmd.Flag("config"); f != nil && f.Value.String() != "" {
			return f.Value.String()
		}
		if f := cmd.InheritedFlags().Lookup("config"); f != nil && f.Value.String() != "" {
			return f.Value.String()
		}
	}
	return fallback
}

func loadCfgChecked(cmd *cobra.Command, fallback string) (*config.Config, string, error) {
	p := resolveConfigFlag(cmd, fallback)
	cfg, err := config.Load(p)
	if err != nil {
		return nil, p, fmt.Errorf("failed to load config: %w", err)
	}
	return cfg, p, nil
}

func loadCfgOrEmpty(cmd *cobra.Command, fallback string) *config.Config {
	if cfg, _, err := loadCfgChecked(cmd, fallback); err == nil && cfg != nil {
		return cfg
	}
	return &config.Config{}
}

func cfgLeaf(use string, aliases []string, short, fallback string, args cobra.PositionalArgs, fn func(*cobra.Command, *config.Config, string, []string) error) *cobra.Command {
	return newCmd(use, aliases, short, args, func(cmd *cobra.Command, a []string) error {
		cfg, resolved, err := loadCfgChecked(cmd, fallback)
		if err != nil {
			return err
		}
		return fn(cmd, cfg, resolved, a)
	})
}

func pickStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func writeJSONStdout(w io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(raw))
	return err
}

func truncateRuneText(s string, maxRunes int, ellipsis string) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	cut := max(maxRunes-len([]rune(ellipsis)), 0)
	if len(ellipsis) == 0 {
		cut = maxRunes
	}
	return cmp.Or(string(runes[:cut])+ellipsis, s)
}
