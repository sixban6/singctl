// 文件职责：覆盖 SSHPool 分桶复用、会话并发上限、IdleTTL 回收、保活与断线重拨、ControlMaster 参数与 RunFresh 逃生口测试。
package fleet_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

type fakeSSHServer struct {
	ln           net.Listener
	host         string
	port         int
	accepts      atomic.Int64
	keepalives   atomic.Int64
	activeSess   atomic.Int64
	peakSess     atomic.Int64
	mu           sync.Mutex
	conns        []net.Conn
	execDelay    time.Duration
	execOutput   string
	dropNextExec atomic.Bool
	wg           sync.WaitGroup
}

func startFakeSSHServer(t *testing.T, expectedPass string, allowedPub ssh.PublicKey) *fakeSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	testkit.AssertNoErr(t, err)
	signer, err := ssh.NewSignerFromKey(hostPriv)
	testkit.AssertNoErr(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if expectedPass != "" && string(pass) == expectedPass {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allowedPub != nil && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	testkit.AssertNoErr(t, err)
	port, err := strconv.Atoi(portStr)
	testkit.AssertNoErr(t, err)

	srv := &fakeSSHServer{ln: ln, host: host, port: port, execOutput: "ok\n"}
	t.Cleanup(srv.close)

	srv.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.accepts.Add(1)
			srv.mu.Lock()
			srv.conns = append(srv.conns, conn)
			srv.mu.Unlock()
			srv.wg.Go(func() { srv.handleConn(conn, cfg) })
		}
	})
	return srv
}

func (s *fakeSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sc.Close()

	var connWG sync.WaitGroup
	connWG.Go(func() {
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" {
				s.keepalives.Add(1)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	})

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, creqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		connWG.Go(func() { s.handleSession(ch, creqs) })
	}
	connWG.Wait()
}

func (s *fakeSSHServer) handleSession(ch ssh.Channel, creqs <-chan *ssh.Request) {
	defer ch.Close()
	cur := s.activeSess.Add(1)
	defer s.activeSess.Add(-1)
	for {
		peak := s.peakSess.Load()
		if cur <= peak || s.peakSess.CompareAndSwap(peak, cur) {
			break
		}
	}
	for req := range creqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		if s.dropNextExec.CompareAndSwap(true, false) {
			_ = ch.Close()
			return
		}
		scriptBytes, _ := io.ReadAll(ch)
		if s.execDelay > 0 {
			time.Sleep(s.execDelay)
		}
		out := s.execOutput
		if len(scriptBytes) > 0 && strings.Contains(string(scriptBytes), "ECHO:") {
			out = strings.TrimSpace(strings.TrimPrefix(string(scriptBytes), "ECHO:")) + "\n"
		}
		_, _ = io.WriteString(ch, out)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

func (s *fakeSSHServer) closeAllConns() {
	s.mu.Lock()
	conns := slices.Clone(s.conns)
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *fakeSSHServer) close() {
	_ = s.ln.Close()
	s.closeAllConns()
	s.wg.Wait()
}

func writeTempEd25519Key(t *testing.T, dir, name string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	testkit.AssertNoErr(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "test-key")
	testkit.AssertNoErr(t, err)
	p := filepath.Join(dir, name)
	testkit.WriteFile0600(t, p, pem.EncodeToMemory(block))
	sshPub, err := ssh.NewPublicKey(pub)
	testkit.AssertNoErr(t, err)
	return p, sshPub
}

func TestSSHPool_ReuseAndBucketIsolation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	dir := t.TempDir()
	keyPath, pub := writeTempEd25519Key(t, dir, "id_ed25519")
	srv := startFakeSSHServer(t, "pw1", pub)

	pool := fleet.NewSSHPool(fleet.WithIdleTTL(3 * time.Minute))
	defer pool.Close()

	nodeA := fleet.Node{ID: "n1", Host: srv.host, Port: srv.port, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"}
	for range 5 {
		out, _, err := pool.Run(ctx, nodeA, "ECHO:hello")
		testkit.AssertNoErr(t, err)
		if strings.TrimSpace(out) != "hello" {
			t.Fatalf("unexpected output %q", out)
		}
	}
	if got := srv.accepts.Load(); got != 1 {
		t.Fatalf("expected 1 pooled TCP/SSH connection, got %d", got)
	}

	// Changing nodeID opens a separate bucket connection.
	nodeB := nodeA
	nodeB.ID = "n2"
	_, _, err := pool.Run(ctx, nodeB, "ECHO:b")
	testkit.AssertNoErr(t, err)
	if got := srv.accepts.Load(); got != 2 {
		t.Fatalf("expected distinct bucket for different nodeID (accepts=2), got %d", got)
	}

	// Changing user opens a separate bucket connection.
	nodeUser := nodeA
	nodeUser.User = "ops"
	_, _, err = pool.Run(ctx, nodeUser, "ECHO:u")
	testkit.AssertNoErr(t, err)
	if got := srv.accepts.Load(); got != 3 {
		t.Fatalf("expected distinct bucket for different user (accepts=3), got %d", got)
	}

	// Key auth uses a separate bucket and rotates bucket when key content changes.
	nodeKey := fleet.Node{ID: "n1", Host: srv.host, Port: srv.port, User: "root", AuthType: fleet.AuthKeyFile, KeyPath: keyPath}
	_, _, err = pool.Run(ctx, nodeKey, "ECHO:k1")
	testkit.AssertNoErr(t, err)
	if got := srv.accepts.Load(); got != 4 {
		t.Fatalf("expected distinct bucket for key auth (accepts=4), got %d", got)
	}
	_, _, err = pool.Run(ctx, nodeKey, "ECHO:k2")
	testkit.AssertNoErr(t, err)
	if got := srv.accepts.Load(); got != 4 {
		t.Fatalf("expected key auth reuse (accepts=4), got %d", got)
	}
}

func TestSSHPool_MaxSessionsPerConn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	srv := startFakeSSHServer(t, "pw1", nil)
	srv.execDelay = 40 * time.Millisecond

	pool := fleet.NewSSHPool(fleet.WithMaxSessions(2), fleet.WithMaxConnsPerKey(2))
	defer pool.Close()

	node := fleet.Node{ID: "burst", Host: srv.host, Port: srv.port, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"}
	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	for range 6 {
		wg.Go(func() {
			_, _, err := pool.Run(ctx, node, "ECHO:ok")
			if err != nil {
				errCh <- err
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Run failed: %v", err)
	}
	if got := srv.accepts.Load(); got > 2 {
		t.Fatalf("expected at most maxConnsPerKey=2 connections, got %d", got)
	}
	if got := srv.accepts.Load(); got < 2 {
		t.Fatalf("expected overflow onto 2nd connection under burst with maxSessions=2, got %d", got)
	}
}

func TestSSHPool_IdleTTLKeepAliveAndDeadRedial(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	srv := startFakeSSHServer(t, "pw1", nil)
	pool := fleet.NewSSHPool(
		fleet.WithIdleTTL(180*time.Millisecond),
		fleet.WithKeepAliveInterval(40*time.Millisecond),
	)
	defer pool.Close()

	node := fleet.Node{ID: "ka", Host: srv.host, Port: srv.port, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"}
	_, _, err := pool.Run(ctx, node, "ECHO:1")
	testkit.AssertNoErr(t, err)
	if srv.accepts.Load() != 1 {
		t.Fatalf("expected 1 accept, got %d", srv.accepts.Load())
	}

	// Keepalive should fire before IdleTTL expires.
	time.Sleep(110 * time.Millisecond)
	if srv.keepalives.Load() < 1 {
		t.Fatalf("expected at least 1 keepalive@openssh.com request, got %d", srv.keepalives.Load())
	}

	// Wait past IdleTTL so idle connection is evicted and next Run redials.
	time.Sleep(240 * time.Millisecond)
	_, _, err = pool.Run(ctx, node, "ECHO:2")
	testkit.AssertNoErr(t, err)
	if srv.accepts.Load() != 2 {
		t.Fatalf("expected idle eviction + redial (accepts=2), got %d", srv.accepts.Load())
	}

	// Simulate abrupt server disconnect; next Run must detect dead conn and redial once.
	srv.closeAllConns()
	time.Sleep(30 * time.Millisecond)
	out, _, err := pool.Run(ctx, node, "ECHO:recovered")
	testkit.AssertNoErr(t, err)
	if strings.TrimSpace(out) != "recovered" {
		t.Fatalf("unexpected recovery output: %q", out)
	}
	if srv.accepts.Load() != 3 {
		t.Fatalf("expected single redial after dead conn (accepts=3), got %d", srv.accepts.Load())
	}
}

func TestSSHPool_RunFreshAndSSHRunnerNilFallback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	srv := startFakeSSHServer(t, "pw1", nil)
	pool := fleet.NewSSHPool()
	defer pool.Close()

	node := fleet.Node{ID: "fresh", Host: srv.host, Port: srv.port, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"}
	runner := &fleet.SSHRunner{Pool: pool}
	_, _, err := runner.Run(ctx, node, "ECHO:p1")
	testkit.AssertNoErr(t, err)
	_, _, err = runner.Run(ctx, node, "ECHO:p2")
	testkit.AssertNoErr(t, err)
	if srv.accepts.Load() != 1 {
		t.Fatalf("expected pooled runner accepts=1, got %d", srv.accepts.Load())
	}

	// RunFresh must bypass pool and open a brand-new TCP/SSH handshake.
	_, _, err = runner.RunFresh(ctx, node, "ECHO:f1")
	testkit.AssertNoErr(t, err)
	_, _, err = fleet.RunFresh(ctx, node, "ECHO:f2")
	testkit.AssertNoErr(t, err)
	if srv.accepts.Load() != 3 {
		t.Fatalf("expected RunFresh to bypass pool (accepts=3), got %d", srv.accepts.Load())
	}

	// Nil pool falls back cleanly to direct dial.
	nilRunner := &fleet.SSHRunner{}
	_, _, err = nilRunner.Run(ctx, node, "ECHO:direct")
	testkit.AssertNoErr(t, err)
	if srv.accepts.Load() != 4 {
		t.Fatalf("expected nil-pool fallback direct dial (accepts=4), got %d", srv.accepts.Load())
	}

	// After Close() via Manager.Close(), pooled Run rejects with ErrSSHPoolClosed.
	mgr := &fleet.Manager{Pool: pool}
	testkit.AssertNoErr(t, mgr.Close())
	if _, _, err := pool.Run(ctx, node, "ECHO:closed"); !errors.Is(err, fleet.ErrSSHPoolClosed) {
		t.Fatalf("expected ErrSSHPoolClosed after Close, got %v", err)
	}
}

func TestSSH_Alias(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ctrlDir := filepath.Join(t.TempDir(), "c")
	var mu sync.Mutex
	var calls [][]string
	pool := fleet.NewSSHPool(
		fleet.WithControlDir(ctrlDir),
		fleet.WithAliasExec(func(_ context.Context, args []string, _ string) (string, string, error) {
			mu.Lock()
			calls = append(calls, slices.Clone(args))
			mu.Unlock()
			return "ok", "", nil
		}),
	)
	node := fleet.Node{ID: "sg1", Host: "192.0.2.5", User: "root", AuthType: fleet.AuthSSHAlias, SSHAlias: "sg1"}
	_, _, err := pool.Run(ctx, node, "echo hi")
	testkit.AssertNoErr(t, err)

	info, err := os.Stat(ctrlDir)
	testkit.AssertNoErr(t, err)
	if info.Mode().Perm() != 0700 {
		t.Fatalf("expected control dir mode 0700, got %o", info.Mode().Perm())
	}

	mu.Lock()
	if len(calls) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 alias call, got %d", len(calls))
	}
	joined := strings.Join(calls[0], " ")
	var ctrlPath string
	for i, a := range calls[0] {
		if a == "-o" && i+1 < len(calls[0]) && strings.HasPrefix(calls[0][i+1], "ControlPath=") {
			ctrlPath = strings.TrimPrefix(calls[0][i+1], "ControlPath=")
		}
	}
	mu.Unlock()

	for _, want := range []string{"ControlMaster=auto", "ControlPersist=120s", "ControlPath="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected pooled ssh_alias args to contain %q, got %q", want, joined)
		}
	}
	if ctrlPath == "" || len(ctrlPath) >= 100 || !strings.HasPrefix(ctrlPath, ctrlDir) {
		t.Fatalf("invalid ControlPath %q (len=%d, dir=%q)", ctrlPath, len(ctrlPath), ctrlDir)
	}

	// Close() must clean up via -O exit with the same ControlPath.
	testkit.AssertNoErr(t, pool.Close())
	mu.Lock()
	hasExit := false
	for _, c := range calls {
		s := strings.Join(c, " ")
		if strings.Contains(s, "-O exit") && strings.Contains(s, "ControlPath="+ctrlPath) {
			hasExit = true
		}
	}
	mu.Unlock()
	if !hasExit {
		t.Fatalf("expected Close() to invoke ssh -O exit for %q, calls=%v", ctrlPath, calls)
	}

	// RunScriptFresh for AuthSSHAlias must pass ControlMaster=no and ControlPath=none.
	var freshArgs []string
	_, _, err = fleet.RunScriptFreshWithAliasExec(ctx, node, "echo fresh", func(_ context.Context, args []string, _ string) (string, string, error) {
		freshArgs = slices.Clone(args)
		return "ok", "", nil
	})
	testkit.AssertNoErr(t, err)
	freshJoined := strings.Join(freshArgs, " ")
	for _, want := range []string{"ControlMaster=no", "ControlPath=none"} {
		if !strings.Contains(freshJoined, want) {
			t.Fatalf("expected fresh ssh_alias args to contain %q, got %q", want, freshJoined)
		}
	}
}

func TestSecurityProbes_UseFreshRunner(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	s := fleet.NewStore(filepath.Join(t.TempDir(), "fleet.yaml"))
	_, err := s.Upsert(fleet.UpsertInput{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"})
	testkit.AssertNoErr(t, err)

	var mu sync.Mutex
	var pooledScripts, freshScripts []string
	mgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, _ fleet.Node, script string) (string, int, error) {
			mu.Lock()
			pooledScripts = append(pooledScripts, script)
			mu.Unlock()
			if strings.Contains(script, "singctl sr heal") {
				return `{"status":{"posture":"healthy","kernel":{"rebootRequired":true}},"execution":{"success":true,"summary":"needs reboot"}}`, 10, nil
			}
			return "SINGCTL_FW_OK_MARK=/tmp/m\nSINGCTL_FW_BAK=/tmp/b\n", 10, nil
		},
		FreshRunner: func(_ context.Context, _ fleet.Node, script string) (string, int, error) {
			mu.Lock()
			freshScripts = append(freshScripts, script)
			mu.Unlock()
			if strings.Contains(script, "fw status --json") {
				return `{"supported":true,"enabled":true,"kernelActive":true,"ruleFileExists":true,"unitFailed":false,"templateVersion":2,"expectedTemplateVersion":2,"templateDrifted":false}`, 10, nil
			}
			if strings.Contains(script, "doctor") {
				return "综合健康指数: 96 / 100", 10, nil
			}
			return "SINGCTL_FLEET_SSH_VERIFIED", 10, nil
		},
	}

	// 1. firewall_sync verification probe must use FreshRunner.
	rep, err := mgr.SyncFirewallFleet(ctx, nil)
	testkit.AssertNoErr(t, err)
	if !rep.Results[0].Success {
		t.Fatalf("fw sync failed: %+v", rep.Results[0])
	}
	mu.Lock()
	fwFreshOK := slices.ContainsFunc(freshScripts, func(sc string) bool { return strings.Contains(sc, "fw status --json") })
	fwPooledVerify := slices.ContainsFunc(pooledScripts, func(sc string) bool { return strings.Contains(sc, "fw status --json") })
	mu.Unlock()
	if !fwFreshOK || fwPooledVerify {
		t.Fatalf("expected fw status verify probe to use FreshRunner only (fresh=%v pooledVerify=%v)", fwFreshOK, fwPooledVerify)
	}

	// 2. heal post-reboot doctor probe must use FreshRunner.
	hRep, err := mgr.HealFleet(ctx, fleet.FleetHealOptions{
		AllowReboot:           true,
		RebootPollInterval:    5 * time.Millisecond,
		RebootRecoveryTimeout: 200 * time.Millisecond,
	})
	testkit.AssertNoErr(t, err)
	if hRep.RebootedNodes != 1 {
		t.Fatalf("expected 1 rebooted node, got %+v", hRep)
	}
	mu.Lock()
	healFreshOK := slices.ContainsFunc(freshScripts, func(sc string) bool { return strings.Contains(sc, "doctor") })
	healPooledDoctor := slices.ContainsFunc(pooledScripts, func(sc string) bool { return strings.Contains(sc, "doctor") })
	mu.Unlock()
	if !healFreshOK || healPooledDoctor {
		t.Fatalf("expected post-reboot doctor probe to use FreshRunner only (fresh=%v pooledDoctor=%v)", healFreshOK, healPooledDoctor)
	}
}

func startHangingSSHServer(t *testing.T, hangSession, hangKeepAlive bool) (addr string, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testkit.AssertNoErr(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	testkit.AssertNoErr(t, err)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
	}
	srvCfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				_, chans, reqs, hErr := ssh.NewServerConn(conn, srvCfg)
				if hErr != nil {
					return
				}
				wg.Go(func() {
					for req := range reqs {
						if hangKeepAlive && req.Type == "keepalive@openssh.com" {
							<-stopCh
							return
						}
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				})
				for ch := range chans {
					if hangSession && ch.ChannelType() == "session" {
						<-stopCh
						return
					}
					c, _, err := ch.Accept()
					if err == nil {
						_ = c.Close()
					}
				}
			})
		}
	})
	return ln.Addr().String(), func() {
		close(stopCh)
		_ = ln.Close()
		wg.Wait()
	}
}

func TestSSHPool_KeepAliveTimeout_NewSessionCancel_AndAliasAliveArgs(t *testing.T) {
	t.Parallel()

	// M1a: Hung keepalive must time out and evict dead connection instead of wedging kaInflight forever.
	kaAddr, kaStop := startHangingSSHServer(t, false, true)
	defer kaStop()
	_, kaPortStr, _ := net.SplitHostPort(kaAddr)
	kaPort := 0
	for _, b := range []byte(kaPortStr) {
		kaPort = kaPort*10 + int(b-'0')
	}
	kaPool := fleet.NewSSHPool(
		fleet.WithKeepAliveInterval(30*time.Millisecond),
		fleet.WithKeepAliveTimeout(80*time.Millisecond),
	)
	defer kaPool.Close()
	kaNode := fleet.Node{ID: "ka1", Host: "127.0.0.1", Port: kaPort, User: "root", AuthType: fleet.AuthPassword, Password: "pw"}
	// First call creates pooled conn (accept closes channel cleanly after session start error/EOF).
	_, _, _ = kaPool.Run(t.Context(), kaNode, "true")
	time.Sleep(350 * time.Millisecond)
	// After keepalive timeout eviction, Close should complete cleanly and quickly (no leaked blocked goroutine).
	doneClose := make(chan error, 1)
	go func() { doneClose <- kaPool.Close() }()
	select {
	case err := <-doneClose:
		testkit.AssertNoErr(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("SSHPool.Close blocked after hung keepalive")
	}

	// M1b: Hung NewSession must respect ctx.Done() and evict suspected half-open connection.
	hsAddr, hsStop := startHangingSSHServer(t, true, false)
	defer hsStop()
	_, hsPortStr, _ := net.SplitHostPort(hsAddr)
	hsPort := 0
	for _, b := range []byte(hsPortStr) {
		hsPort = hsPort*10 + int(b-'0')
	}
	hsPool := fleet.NewSSHPool()
	defer hsPool.Close()
	hsNode := fleet.Node{ID: "hs1", Host: "127.0.0.1", Port: hsPort, User: "root", AuthType: fleet.AuthPassword, Password: "pw"}
	reqCtx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, runErr := hsPool.Run(reqCtx, hsNode, "echo hi")
	if !errors.Is(runErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on hung NewSession, got %v", runErr)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("hung NewSession ignored ctx timeout (elapsed=%v)", elapsed)
	}
}

func TestAliasAlive(t *testing.T) {
	t.Parallel()
	// m2: AuthSSHAlias pooled args must include ServerAliveInterval=30 and ServerAliveCountMax=2.
	var aliasArgs []string
	aliasPool := fleet.NewSSHPool(
		fleet.WithControlDir(t.TempDir()),
		fleet.WithAliasExec(func(_ context.Context, args []string, _ string) (string, string, error) {
			if slices.Contains(args, "-O") {
				return "", "", nil
			}
			aliasArgs = append([]string(nil), args...)
			return "ok", "", nil
		}),
	)
	defer aliasPool.Close()
	_, _, err := aliasPool.Run(t.Context(), fleet.Node{ID: "a1", AuthType: fleet.AuthSSHAlias, SSHAlias: "vps-edge", User: "root"}, "echo ok")
	testkit.AssertNoErr(t, err)
	joined := strings.Join(aliasArgs, " ")
	for _, want := range []string{"ServerAliveInterval=30", "ServerAliveCountMax=2"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("alias args missing %q: %q", want, joined)
		}
	}
}
