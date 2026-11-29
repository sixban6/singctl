// 文件职责：提供双后端单事务防火墙原子执行器（AtomicNFT 同批 add+flush+建表无空窗提交、iptables-restore --noflush 批量提交与表幂等删除）。
package fwtx

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

type Runner interface {
	RunStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) RunStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	return cmd.CombinedOutput()
}

var (
	validNFTFamilies = []string{"inet", "ip", "ip6", "arp", "bridge", "netdev"}
	validTableNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func effectiveRunner(r Runner) Runner {
	if r != nil {
		return r
	}
	return ExecRunner{}
}

func validateFamilyAndTable(family, tableName string) error {
	if !slices.Contains(validNFTFamilies, strings.TrimSpace(family)) {
		return fmt.Errorf("fwtx: unsupported nftables family %q", family)
	}
	if !validTableNameRe.MatchString(tableName) {
		return fmt.Errorf("fwtx: invalid nftables table name %q", tableName)
	}
	return nil
}

func WrapAtomicNFTTable(family, tableName, tableDecl string) (string, error) {
	if err := validateFamilyAndTable(family, tableName); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(tableDecl)
	if trimmed == "" {
		return "", fmt.Errorf("fwtx: nftables table declaration is empty")
	}
	tableToken := "table " + family + " " + tableName
	if !strings.Contains(trimmed, tableToken) {
		return "", fmt.Errorf("fwtx: declaration missing %q", tableToken)
	}
	addLine, flushLine := "add "+tableToken, "flush "+tableToken
	var shebang string
	var bodyLines []string
	for line := range strings.SplitSeq(strings.ReplaceAll(tableDecl, "\r\n", "\n"), "\n") {
		trimLine := strings.TrimSpace(line)
		if shebang == "" && len(bodyLines) == 0 && strings.HasPrefix(trimLine, "#!") {
			shebang = trimLine
			continue
		}
		if trimLine != addLine && trimLine != flushLine {
			bodyLines = append(bodyLines, line)
		}
	}
	var b strings.Builder
	if shebang != "" {
		b.WriteString(shebang + "\n")
	}
	b.WriteString(addLine + "\n" + flushLine + "\n")
	body := strings.TrimLeft(strings.Join(bodyLines, "\n"), "\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func ApplyAtomicNFT(ctx context.Context, runner Runner, script string, checkFirst bool) error {
	if strings.TrimSpace(script) == "" {
		return fmt.Errorf("fwtx: empty nftables batch script")
	}
	r := effectiveRunner(runner)
	if checkFirst {
		if out, err := r.RunStdin(ctx, script, "nft", "-c", "-f", "-"); err != nil {
			return fmt.Errorf("nftables dry-run check failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if out, err := r.RunStdin(ctx, script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("nftables atomic apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func DeleteNFTTableIdempotent(ctx context.Context, runner Runner, family, tableName string) error {
	if err := validateFamilyAndTable(family, tableName); err != nil {
		return err
	}
	out, err := effectiveRunner(runner).RunStdin(ctx, "", "nft", "delete", "table", family, tableName)
	if err == nil {
		return nil
	}
	msg := strings.ToLower(strings.TrimSpace(string(out)) + " " + err.Error())
	if strings.Contains(msg, "no such file or directory") || strings.Contains(msg, "does not exist") {
		return nil
	}
	return fmt.Errorf("nftables delete table %s %s failed: %w (%s)", family, tableName, err, strings.TrimSpace(string(out)))
}

func ApplyIPTablesRestoreNoFlush(ctx context.Context, runner Runner, ipv6 bool, batch string, testFirst bool) error {
	if strings.TrimSpace(batch) == "" {
		return fmt.Errorf("fwtx: empty iptables-restore batch")
	}
	hasCommit := false
	for line := range strings.SplitSeq(batch, "\n") {
		if strings.TrimSpace(line) == "COMMIT" {
			hasCommit = true
			break
		}
	}
	if !hasCommit {
		return fmt.Errorf("fwtx: iptables-restore batch missing COMMIT line")
	}
	bin := "iptables-restore"
	if ipv6 {
		bin = "ip6tables-restore"
	}
	r := effectiveRunner(runner)
	if testFirst {
		if out, err := r.RunStdin(ctx, batch, bin, "--noflush", "--test"); err != nil {
			return fmt.Errorf("%s syntax test failed: %w (%s)", bin, err, strings.TrimSpace(string(out)))
		}
	}
	out, err := r.RunStdin(ctx, batch, bin, "--noflush", "-w", "5")
	if err == nil {
		return nil
	}
	lowerOut := strings.ToLower(string(out))
	if strings.Contains(lowerOut, "unrecognized option") || strings.Contains(lowerOut, "unknown option") || strings.Contains(lowerOut, "invalid option") {
		if fbOut, fbErr := r.RunStdin(ctx, batch, bin, "--noflush"); fbErr == nil {
			return nil
		} else {
			return fmt.Errorf("%s --noflush failed: %w (%s)", bin, fbErr, strings.TrimSpace(string(fbOut)))
		}
	}
	return fmt.Errorf("%s --noflush -w 5 failed: %w (%s)", bin, err, strings.TrimSpace(string(out)))
}
