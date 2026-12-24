// 文件职责：提供按凭据分桶的 SSH 长连接池、OpenSSH ControlMaster 复用与绕过连接池的 RunFresh 逃生口。
package fleet

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	DefaultSSHPoolIdleTTL     = 3 * time.Minute
	DefaultSSHPoolMaxSessions = 4
	DefaultSSHPoolKeepAlive        = 30 * time.Second
	DefaultSSHPoolKeepAliveTimeout = 8 * time.Second
	defaultSSHMaxConnsPerKey       = 2
	maxSSHControlPathLen           = 100
)

// ErrSSHPoolClosed 表示 SSH 连接池已关闭，不再接受复用请求。
var ErrSSHPoolClosed = errors.New("SSH 连接池已关闭")

// SSHAliasExecFunc 定义 OpenSSH ssh_alias 可注入执行器（用于单元测试隔离外部 ssh 命令）。
type SSHAliasExecFunc func(ctx context.Context, args []string, stdin string) (stdout string, stderr string, err error)

// SSHDialFunc 定义底层 TCP 拨号签名。
type SSHDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// SSHPoolOption 配置 SSHPool 参数。
type SSHPoolOption func(*SSHPool)

func WithIdleTTL(d time.Duration) SSHPoolOption {
	return func(p *SSHPool) {
		if d > 0 {
			p.idleTTL = d
		}
	}
}

func WithMaxSessions(n int) SSHPoolOption {
	return func(p *SSHPool) {
		if n > 0 {
			p.maxSessions = n
		}
	}
}

func WithMaxConnsPerKey(n int) SSHPoolOption {
	return func(p *SSHPool) {
		if n > 0 {
			p.maxConnsPerKey = n
		}
	}
}

func WithKeepAliveInterval(d time.Duration) SSHPoolOption {
	return func(p *SSHPool) {
		if d > 0 {
			p.keepAliveInterval = d
		}
	}
}

func WithKeepAliveTimeout(d time.Duration) SSHPoolOption {
	return func(p *SSHPool) {
		if d > 0 {
			p.keepAliveTimeout = d
		}
	}
}

func WithControlDir(dir string) SSHPoolOption {
	return func(p *SSHPool) {
		p.controlDir = strings.TrimSpace(dir)
	}
}

func WithAliasExec(fn SSHAliasExecFunc) SSHPoolOption {
	return func(p *SSHPool) {
		p.aliasExec = fn
	}
}

type sshPoolKey struct {
	nodeID   string
	host     string
	port     int
	user     string
	authType string
	credHash string
}

func (k sshPoolKey) shortHash() string {
	sum := sha256.Sum256([]byte(k.nodeID + "\x00" + k.host + "\x00" + strconv.Itoa(k.port) + "\x00" + k.user + "\x00" + k.authType + "\x00" + k.credHash))
	return hex.EncodeToString(sum[:6])
}

type pooledSSHConn struct {
	client     *ssh.Client
	active     int
	lastUsed   time.Time
	lastKA     time.Time
	kaInflight bool
	dead       bool
}

type aliasCtrlEntry struct {
	target      string
	controlPath string
}

// SSHPool 按 (nodeID, host, port, user, credHash) 分桶复用原生 *ssh.Client 与 OpenSSH ControlMaster。
type SSHPool struct {
	idleTTL           time.Duration
	maxSessions       int
	maxConnsPerKey    int
	keepAliveInterval time.Duration
	keepAliveTimeout  time.Duration
	controlDir        string
	aliasExec         SSHAliasExecFunc

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu            sync.Mutex
	closed        bool
	reaperStarted bool
	notifyCh      chan struct{}
	conns         map[sshPoolKey][]*pooledSSHConn
	dialing       map[sshPoolKey]int
	aliasCtrls    map[string]aliasCtrlEntry
}

func NewSSHPool(opts ...SSHPoolOption) *SSHPool {
	ctx, cancel := context.WithCancel(context.Background())
	p := &SSHPool{
		idleTTL:           DefaultSSHPoolIdleTTL,
		maxSessions:       DefaultSSHPoolMaxSessions,
		maxConnsPerKey:    defaultSSHMaxConnsPerKey,
		keepAliveInterval: DefaultSSHPoolKeepAlive,
		keepAliveTimeout:  DefaultSSHPoolKeepAliveTimeout,
		ctx:               ctx,
		cancel:            cancel,
		notifyCh:          make(chan struct{}),
		conns:             make(map[sshPoolKey][]*pooledSSHConn),
		dialing:           make(map[sshPoolKey]int),
		aliasCtrls:        make(map[string]aliasCtrlEntry),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

func (p *SSHPool) now() time.Time {
	return time.Now()
}

func (p *SSHPool) broadcastLocked() {
	close(p.notifyCh)
	p.notifyCh = make(chan struct{})
}

func (p *SSHPool) execAlias(ctx context.Context, args []string, stdin string) (string, string, error) {
	if p != nil && p.aliasExec != nil {
		return p.aliasExec(ctx, args, stdin)
	}
	return defaultSSHAliasExec(ctx, args, stdin)
}

func defaultSSHAliasExec(ctx context.Context, args []string, stdin string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "ssh", args...)
	var outBuf, errBuf bytes.Buffer
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func (p *SSHPool) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
}

func (p *SSHPool) ensureControlDirLocked() (string, error) {
	dir := strings.TrimSpace(p.controlDir)
	if dir == "" {
		uid := strconv.Itoa(os.Getuid())
		cand := filepath.Join(os.TempDir(), "sctl-ssh-"+uid)
		if len(filepath.Join(cand, "0123456789abcdef")) >= maxSSHControlPathLen {
			cand = filepath.Join("/tmp", "sctl-ssh-"+uid)
		}
		dir = cand
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("创建 SSH ControlMaster 目录失败: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return "", fmt.Errorf("设置 SSH ControlMaster 目录 0700 权限失败: %w", err)
	}
	return dir, nil
}

func resolveSSHAliasTarget(node Node) (target, effUser string, err error) {
	alias := cmp.Or(strings.TrimSpace(node.SSHAlias), strings.TrimSpace(node.Host))
	if err := ValidateHostTarget(alias); err != nil {
		return "", "", err
	}
	target, effUser = alias, strings.TrimSpace(node.User)
	if before, _, hasAt := strings.Cut(alias, "@"); hasAt {
		effUser = before
	} else if effUser != "" {
		target = effUser + "@" + alias
	}
	return target, effUser, nil
}

func hashCredMaterial(parts ...string) string {
	h := sha256.New()
	for i, part := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func prepareNativeSSHAuth(node Node) (authMethods []ssh.AuthMethod, credHash string, err error) {
	if err := ValidateHostTarget(node.Host); err != nil {
		return nil, "", err
	}
	switch node.AuthType {
	case AuthKeyFile, AuthInlineKey:
		keyBytes, rErr := os.ReadFile(expandHomePath(node.KeyPath))
		if rErr != nil {
			return nil, "", fmt.Errorf("读取 SSH 私钥失败: %w", rErr)
		}
		signer, pErr := ssh.ParsePrivateKey(keyBytes)
		if pErr != nil {
			return nil, "", fmt.Errorf("解析 SSH 私钥失败: %w", pErr)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, hashCredMaterial(node.AuthType, string(keyBytes)), nil
	case AuthPassword:
		if node.Password == "" {
			return nil, "", errors.New("未配置 SSH 密码")
		}
		pw := node.Password
		authMethods = append(authMethods, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			ans := make([]string, len(q))
			for i := range q {
				ans[i] = pw
			}
			return ans, nil
		}))
		return authMethods, hashCredMaterial(node.AuthType, pw), nil
	default:
		return nil, "", fmt.Errorf("未知认证类型: %s", node.AuthType)
	}
}

func dialNativeSSHClient(ctx context.Context, dialFn SSHDialFunc, node Node, authMethods []ssh.AuthMethod) (*ssh.Client, int, error) {
	start := time.Now()
	addr := net.JoinHostPort(strings.TrimSpace(node.Host), strconv.Itoa(validPortOr(node.Port, 22)))
	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, fmt.Errorf("TCP 连接 %s 失败: %w", addr, err)
	}
	rtt := int(time.Since(start).Milliseconds())
	hsDeadline := time.Now().Add(10 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(hsDeadline) {
		hsDeadline = ctxDL
	}
	_ = rawConn.SetDeadline(hsDeadline)
	sshCfg := &ssh.ClientConfig{
		User:            cmp.Or(node.User, "root"),
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, rtt, fmt.Errorf("SSH 握手失败: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), rtt, nil
}

func runSessionOnClient(ctx context.Context, client *ssh.Client, user, script string) (string, error, bool) {
	type sessResult struct {
		sess *ssh.Session
		err  error
	}
	resCh := make(chan sessResult, 1)
	go func() {
		s, err := client.NewSession()
		resCh <- sessResult{sess: s, err: err}
	}()
	var sess *ssh.Session
	select {
	case res := <-resCh:
		if res.err != nil {
			return "", fmt.Errorf("创建 SSH 会话失败: %w", res.err), true
		}
		sess = res.sess
	case <-ctx.Done():
		// 疑似半开连接：立即关闭底层 client 解除 NewSession 阻塞并摘除坏连接。
		_ = client.Close()
		go func() {
			if res := <-resCh; res.sess != nil {
				_ = res.sess.Close()
			}
		}()
		return "", fmt.Errorf("创建 SSH 会话超时或已取消: %w", ctx.Err()), true
	}
	defer sess.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
	})
	defer stopCancel()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout, sess.Stderr, sess.Stdin = &outBuf, &errBuf, strings.NewReader(script)
	if err := sess.Run(remoteShellCmd(cmp.Or(user, "root"))); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return outBuf.String(), fmt.Errorf("远程命令执行失败: %w", ctxErr), false
		}
		if errMsg := strings.TrimSpace(errBuf.String()); errMsg != "" {
			return outBuf.String(), fmt.Errorf("远程命令执行失败: %s", truncateLine(errMsg, 200)), false
		}
		return outBuf.String(), fmt.Errorf("远程命令执行失败: %w", err), false
	}
	return outBuf.String(), nil, false
}

func (p *SSHPool) startReaperLocked() {
	if p.reaperStarted || p.closed {
		return
	}
	p.reaperStarted = true
	tickDur := max(min(p.keepAliveInterval, p.idleTTL/2), 10*time.Millisecond)
	p.wg.Go(func() {
		ticker := time.NewTicker(tickDur)
		defer ticker.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				p.reapAndKeepAlive()
			}
		}
	})
}

func (p *SSHPool) reapAndKeepAlive() {
	now := p.now()
	var toClose []*ssh.Client
	type kaTarget struct {
		key sshPoolKey
		pc  *pooledSSHConn
	}
	var kaTargets []kaTarget

	p.mu.Lock()
	for key, list := range p.conns {
		kept := list[:0]
		for _, pc := range list {
			if pc.dead || (pc.active == 0 && now.Sub(pc.lastUsed) >= p.idleTTL) {
				pc.dead = true
				toClose = append(toClose, pc.client)
				continue
			}
			if !pc.kaInflight && now.Sub(pc.lastKA) >= p.keepAliveInterval {
				pc.kaInflight = true
				pc.lastKA = now
				kaTargets = append(kaTargets, kaTarget{key: key, pc: pc})
			}
			kept = append(kept, pc)
		}
		if len(kept) == 0 {
			delete(p.conns, key)
		} else {
			p.conns[key] = kept
		}
	}
	if len(toClose) > 0 {
		p.broadcastLocked()
	}
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	kaTimeout := p.keepAliveTimeout
	if kaTimeout <= 0 {
		kaTimeout = DefaultSSHPoolKeepAliveTimeout
	}
	for _, kt := range kaTargets {
		p.wg.Go(func() {
			done := make(chan error, 1)
			go func() {
				_, _, err := kt.pc.client.SendRequest("keepalive@openssh.com", true, nil)
				done <- err
			}()
			timer := time.NewTimer(kaTimeout)
			defer timer.Stop()
			select {
			case err := <-done:
				if err != nil {
					p.markDead(kt.key, kt.pc)
					return
				}
				p.mu.Lock()
				kt.pc.kaInflight = false
				p.mu.Unlock()
			case <-timer.C:
				p.markDead(kt.key, kt.pc)
			case <-p.ctx.Done():
				p.markDead(kt.key, kt.pc)
			}
		})
	}
}

func (p *SSHPool) markDead(key sshPoolKey, target *pooledSSHConn) {
	var toClose *ssh.Client
	p.mu.Lock()
	list := p.conns[key]
	for i, pc := range list {
		if pc == target {
			if !pc.dead {
				pc.dead = true
				toClose = pc.client
			}
			list = append(list[:i], list[i+1:]...)
			if len(list) == 0 {
				delete(p.conns, key)
			} else {
				p.conns[key] = list
			}
			p.broadcastLocked()
			break
		}
	}
	if toClose == nil && !target.dead {
		target.dead = true
		toClose = target.client
	}
	p.mu.Unlock()
	if toClose != nil {
		_ = toClose.Close()
	}
}

func (p *SSHPool) acquire(ctx context.Context, key sshPoolKey, node Node, authMethods []ssh.AuthMethod) (*pooledSSHConn, bool, int, error) {
	for {
		now := p.now()
		var toClose []*ssh.Client

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, 0, ErrSSHPoolClosed
		}
		list := p.conns[key]
		kept := list[:0]
		var picked *pooledSSHConn
		for _, pc := range list {
			if pc.dead || (pc.active == 0 && now.Sub(pc.lastUsed) >= p.idleTTL) {
				pc.dead = true
				toClose = append(toClose, pc.client)
				continue
			}
			kept = append(kept, pc)
			if pc.active < p.maxSessions && (picked == nil || pc.active < picked.active) {
				picked = pc
			}
		}
		if len(kept) == 0 {
			delete(p.conns, key)
		} else {
			p.conns[key] = kept
		}
		if picked != nil {
			picked.active++
			picked.lastUsed = now
			p.mu.Unlock()
			for _, c := range toClose {
				_ = c.Close()
			}
			return picked, true, 0, nil
		}
		if len(kept)+p.dialing[key] < p.maxConnsPerKey {
			p.dialing[key]++
			p.mu.Unlock()
			for _, c := range toClose {
				_ = c.Close()
			}
			client, rtt, err := dialNativeSSHClient(ctx, p.dial, node, authMethods)
			p.mu.Lock()
			p.dialing[key]--
			if err != nil {
				p.broadcastLocked()
				p.mu.Unlock()
				return nil, false, rtt, err
			}
			if p.closed {
				p.broadcastLocked()
				p.mu.Unlock()
				_ = client.Close()
				return nil, false, rtt, ErrSSHPoolClosed
			}
			dialNow := p.now()
			pc := &pooledSSHConn{client: client, active: 1, lastUsed: dialNow, lastKA: dialNow}
			p.conns[key] = append(p.conns[key], pc)
			p.startReaperLocked()
			p.wg.Go(func() {
				_ = client.Wait()
				p.markDead(key, pc)
			})
			p.broadcastLocked()
			p.mu.Unlock()
			return pc, false, rtt, nil
		}
		waitCh := p.notifyCh
		p.mu.Unlock()
		for _, c := range toClose {
			_ = c.Close()
		}
		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, false, 0, ctx.Err()
		}
	}
}

func (p *SSHPool) release(key sshPoolKey, pc *pooledSSHConn, dead bool) {
	var toClose *ssh.Client
	p.mu.Lock()
	if pc.active > 0 {
		pc.active--
	}
	pc.lastUsed = p.now()
	if dead {
		if !pc.dead {
			pc.dead = true
			toClose = pc.client
		}
		list := p.conns[key]
		for i, item := range list {
			if item == pc {
				list = append(list[:i], list[i+1:]...)
				if len(list) == 0 {
					delete(p.conns, key)
				} else {
					p.conns[key] = list
				}
				break
			}
		}
	}
	p.broadcastLocked()
	p.mu.Unlock()
	if toClose != nil {
		_ = toClose.Close()
	}
}

func (p *SSHPool) runAlias(ctx context.Context, node Node, script string) (string, int, error) {
	start := time.Now()
	target, effUser, err := resolveSSHAliasTarget(node)
	if err != nil {
		return "", 0, err
	}
	key := sshPoolKey{
		nodeID:   strings.TrimSpace(node.ID),
		host:     target,
		user:     effUser,
		authType: AuthSSHAlias,
		credHash: hashCredMaterial(AuthSSHAlias, target, effUser),
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return "", 0, ErrSSHPoolClosed
	}
	ctrlDir, err := p.ensureControlDirLocked()
	if err != nil {
		p.mu.Unlock()
		return "", 0, err
	}
	ctrlPath := filepath.Join(ctrlDir, key.shortHash())
	if len(ctrlPath) >= maxSSHControlPathLen {
		p.mu.Unlock()
		return "", 0, fmt.Errorf("SSH ControlPath 超出 %d 字节限制: %q", maxSSHControlPathLen, ctrlPath)
	}
	p.aliasCtrls[ctrlPath] = aliasCtrlEntry{target: target, controlPath: ctrlPath}
	p.mu.Unlock()

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=2",
		"-o", "ControlMaster=auto",
		"-o", "ControlPersist=120s",
		"-o", "ControlPath=" + ctrlPath,
		"--", target, remoteShellCmd(effUser),
	}
	stdout, stderr, runErr := p.execAlias(ctx, args, script)
	rtt := int(time.Since(start).Milliseconds())
	if runErr != nil {
		var errBuf bytes.Buffer
		errBuf.WriteString(stderr)
		return sshExecErr("SSH 执行失败", stdout, &errBuf, rtt, runErr)
	}
	return stdout, rtt, nil
}

// Run 执行远端脚本，自动按 (nodeID, host, port, user, credHash) 复用连接并在死连接时重拨一次。
func (p *SSHPool) Run(ctx context.Context, node Node, script string) (string, int, error) {
	if p == nil {
		return DefaultSSHRunner(ctx, node, script)
	}
	ctx = cmp.Or(ctx, context.Background())
	if node.AuthType == AuthSSHAlias {
		return p.runAlias(ctx, node, script)
	}
	authMethods, credHash, err := prepareNativeSSHAuth(node)
	if err != nil {
		return "", 0, err
	}
	key := sshPoolKey{
		nodeID:   strings.TrimSpace(node.ID),
		host:     strings.TrimSpace(node.Host),
		port:     validPortOr(node.Port, 22),
		user:     cmp.Or(strings.TrimSpace(node.User), "root"),
		authType: node.AuthType,
		credHash: credHash,
	}

	var retried bool
	for {
		pc, reused, rtt, acqErr := p.acquire(ctx, key, node, authMethods)
		if acqErr != nil {
			return "", rtt, acqErr
		}
		start := time.Now()
		out, runErr, sessionFailed := runSessionOnClient(ctx, pc.client, key.user, script)
		if rtt == 0 {
			rtt = int(time.Since(start).Milliseconds())
		}
		if sessionFailed && reused && !retried && ctx.Err() == nil {
			retried = true
			p.release(key, pc, true)
			continue
		}
		p.release(key, pc, sessionFailed)
		return out, rtt, runErr
	}
}

// RunFresh 绕过连接池与 ControlMaster，建立全新 TCP+SSH 握手执行远端脚本。
func (p *SSHPool) RunFresh(ctx context.Context, node Node, script string) (string, int, error) {
	var aliasExec SSHAliasExecFunc
	if p != nil {
		aliasExec = p.aliasExec
	}
	return runSSHDirect(ctx, node, script, true, aliasExec)
}

// Close 关闭全部池化原生 SSH 连接、停止保活协程并清理 OpenSSH ControlMaster 套接字。
func (p *SSHPool) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	var toClose []*ssh.Client
	for key, list := range p.conns {
		for _, pc := range list {
			pc.dead = true
			toClose = append(toClose, pc.client)
		}
		delete(p.conns, key)
	}
	ctrls := make([]aliasCtrlEntry, 0, len(p.aliasCtrls))
	for _, entry := range p.aliasCtrls {
		ctrls = append(ctrls, entry)
	}
	clear(p.aliasCtrls)
	p.broadcastLocked()
	p.mu.Unlock()

	p.cancel()
	var firstErr error
	for _, c := range toClose {
		if err := c.Close(); err != nil && firstErr == nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	for _, entry := range ctrls {
		exitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _, _ = p.execAlias(exitCtx, []string{"-o", "ControlPath=" + entry.controlPath, "-O", "exit", "--", entry.target}, "")
		cancel()
		_ = os.Remove(entry.controlPath)
	}
	p.wg.Wait()
	return firstErr
}

// SSHRunner 支持注入可选连接池的 SSH 执行器（Pool 为 nil 时回退直连）。
type SSHRunner struct {
	Pool *SSHPool
}

func (r *SSHRunner) Run(ctx context.Context, node Node, script string) (string, int, error) {
	if r != nil && r.Pool != nil {
		return r.Pool.Run(ctx, node, script)
	}
	return DefaultSSHRunner(ctx, node, script)
}

func (r *SSHRunner) RunFresh(ctx context.Context, node Node, script string) (string, int, error) {
	if r != nil && r.Pool != nil {
		return r.Pool.RunFresh(ctx, node, script)
	}
	return RunScriptFresh(ctx, node, script)
}

// RunFresh 绕过任何连接池与 ControlMaster，建立全新 TCP+SSH 握手执行远端脚本。
func RunFresh(ctx context.Context, node Node, script string) (string, int, error) {
	return RunScriptFresh(ctx, node, script)
}

// RunScriptFresh 绕过任何连接池与 ControlMaster，建立全新 TCP+SSH 握手执行远端脚本。
func RunScriptFresh(ctx context.Context, node Node, script string) (string, int, error) {
	return runSSHDirect(ctx, node, script, true, nil)
}

// RunScriptFreshWithAliasExec 与 RunScriptFresh 相同，支持注入 OpenSSH 命令执行替身（供单测隔离外部进程）。
func RunScriptFreshWithAliasExec(ctx context.Context, node Node, script string, aliasExec SSHAliasExecFunc) (string, int, error) {
	return runSSHDirect(ctx, node, script, true, aliasExec)
}

func runSSHDirect(ctx context.Context, node Node, script string, bypassControlMaster bool, aliasExec SSHAliasExecFunc) (string, int, error) {
	ctx = cmp.Or(ctx, context.Background())
	if node.AuthType == AuthSSHAlias {
		start := time.Now()
		target, effUser, err := resolveSSHAliasTarget(node)
		if err != nil {
			return "", 0, err
		}
		args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}
		if bypassControlMaster {
			args = append(args, "-o", "ControlMaster=no", "-o", "ControlPath=none")
		}
		args = append(args, "--", target, remoteShellCmd(effUser))
		execFn := aliasExec
		if execFn == nil {
			execFn = defaultSSHAliasExec
		}
		stdout, stderr, runErr := execFn(ctx, args, script)
		rtt := int(time.Since(start).Milliseconds())
		if runErr != nil {
			var errBuf bytes.Buffer
			errBuf.WriteString(stderr)
			return sshExecErr("SSH 执行失败", stdout, &errBuf, rtt, runErr)
		}
		return stdout, rtt, nil
	}

	authMethods, _, err := prepareNativeSSHAuth(node)
	if err != nil {
		return "", 0, err
	}
	client, rtt, err := dialNativeSSHClient(ctx, (&net.Dialer{Timeout: 10 * time.Second}).DialContext, node, authMethods)
	if err != nil {
		return "", rtt, err
	}
	defer client.Close()
	out, runErr, _ := runSessionOnClient(ctx, client, cmp.Or(node.User, "root"), script)
	return out, rtt, runErr
}
