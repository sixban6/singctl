package fwtx_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"singctl/internal/platform/fwtx"
)

type recordedCall struct {
	Stdin, Name string
	Args        []string
}

type mockRunner struct {
	calls []recordedCall
	fn    func(stdin, name string, args ...string) ([]byte, error)
}

func (m *mockRunner) RunStdin(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, recordedCall{Stdin: stdin, Name: name, Args: append([]string(nil), args...)})
	if m.fn != nil {
		return m.fn(stdin, name, args...)
	}
	return nil, nil
}

func TestFwtx_AtomicNFTAndIPTablesRestore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. WrapAtomicNFTTable + idempotency + validation
	sample := "#!/usr/sbin/nft -f\ntable inet security {\n    chain input {\n        type filter hook input priority 0; policy accept;\n    }\n}\n"
	w1, err := fwtx.WrapAtomicNFTTable("inet", "security", sample)
	if err != nil {
		t.Fatal(err)
	}
	ia, ifl, it := strings.Index(w1, "add table inet security\n"), strings.Index(w1, "flush table inet security\n"), strings.Index(w1, "table inet security {")
	if ia < 0 || ifl <= ia || it <= ifl {
		t.Fatalf("invalid preamble order:\n%s", w1)
	}
	if w2, err := fwtx.WrapAtomicNFTTable("inet", "security", w1); err != nil || strings.Count(w2, "add table inet security") != 1 || strings.Count(w2, "flush table inet security") != 1 {
		t.Fatalf("not idempotent: err=%v\n%s", err, w2)
	}
	for _, bc := range [][3]string{{"invalid", "security", sample}, {"inet", "bad; rm -rf /", sample}, {"inet", "", sample}, {"inet", "security", ""}, {"inet", "security", "table inet other {}"}} {
		if _, err := fwtx.WrapAtomicNFTTable(bc[0], bc[1], bc[2]); err == nil {
			t.Fatalf("expected error for %v", bc)
		}
	}

	// 2. ApplyAtomicNFT two-phase check & abort
	script := "add table inet sing-box\nflush table inet sing-box\ntable inet sing-box {}\n"
	mr := &mockRunner{}
	if err := fwtx.ApplyAtomicNFT(ctx, mr, script, true); err != nil || len(mr.calls) != 2 ||
		mr.calls[0].Name != "nft" || strings.Join(mr.calls[0].Args, " ") != "-c -f -" || mr.calls[0].Stdin != script ||
		strings.Join(mr.calls[1].Args, " ") != "-f -" || mr.calls[1].Stdin != script {
		t.Fatalf("ApplyAtomicNFT failed: err=%v calls=%+v", err, mr.calls)
	}
	failCheck := &mockRunner{fn: func(_, _ string, a ...string) ([]byte, error) {
		if len(a) > 0 && a[0] == "-c" {
			return []byte("syntax error"), errors.New("exit 1")
		}
		return nil, nil
	}}
	if err := fwtx.ApplyAtomicNFT(ctx, failCheck, script, true); err == nil || len(failCheck.calls) != 1 {
		t.Fatalf("expected abort on -c fail: err=%v calls=%d", err, len(failCheck.calls))
	}
	if err := fwtx.ApplyAtomicNFT(ctx, mr, "   \n", true); err == nil {
		t.Fatal("expected blank script error")
	}

	// 3. DeleteNFTTableIdempotent
	if err := fwtx.DeleteNFTTableIdempotent(ctx, &mockRunner{fn: func(_, _ string, _ ...string) ([]byte, error) {
		return []byte("Error: No such file or directory\n"), errors.New("exit 1")
	}}, "inet", "security"); err != nil {
		t.Fatalf("missing table should return nil, got %v", err)
	}
	if err := fwtx.DeleteNFTTableIdempotent(ctx, &mockRunner{fn: func(_, _ string, _ ...string) ([]byte, error) {
		return []byte("Error: Operation not permitted"), errors.New("exit 1")
	}}, "inet", "security"); err == nil {
		t.Fatal("expected permission error")
	}

	// 4. ApplyIPTablesRestoreNoFlush: --test + -w 5, BusyBox no-wait fallback, reject missing COMMIT
	batch := "*mangle\n:SING_BOX - [0:0]\n-F SING_BOX\nCOMMIT\n"
	mr4 := &mockRunner{}
	if err := fwtx.ApplyIPTablesRestoreNoFlush(ctx, mr4, false, batch, true); err != nil || len(mr4.calls) != 2 ||
		mr4.calls[0].Name != "iptables-restore" || strings.Join(mr4.calls[0].Args, " ") != "--noflush --test" ||
		strings.Join(mr4.calls[1].Args, " ") != "--noflush -w 5" {
		t.Fatalf("iptables-restore failed: err=%v calls=%+v", err, mr4.calls)
	}
	noWait := &mockRunner{fn: func(_, n string, a ...string) ([]byte, error) {
		if n == "ip6tables-restore" && strings.Contains(strings.Join(a, " "), "-w 5") {
			return []byte("ip6tables-restore: unrecognized option: w"), errors.New("exit 2")
		}
		return nil, nil
	}}
	if err := fwtx.ApplyIPTablesRestoreNoFlush(ctx, noWait, true, batch, false); err != nil || len(noWait.calls) != 2 || strings.Join(noWait.calls[1].Args, " ") != "--noflush" {
		t.Fatalf("no-wait fallback failed: err=%v calls=%+v", err, noWait.calls)
	}
	if err := fwtx.ApplyIPTablesRestoreNoFlush(ctx, mr4, false, "*mangle\n-F SING_BOX\n", true); err == nil {
		t.Fatal("expected missing COMMIT error")
	}
}
