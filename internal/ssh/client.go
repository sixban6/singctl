package ssh

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"golang.org/x/crypto/ssh"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

type Executor interface {
	Run(cmd string) (string, error)
	InjectPublicKey(pubKeyPath string) error
	Close() error
}
type Client struct {
	client *ssh.Client
	host   *Host
}

func loadKeyAuth(path, label string) (ssh.AuthMethod, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s %s: %w", label, path, err)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s %s: %w", label, path, err)
	}
	return ssh.PublicKeys(signer), nil
}
func dialSSHConn(h *Host, port int, timeout time.Duration, auth ssh.AuthMethod) (net.Conn, ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	addr := net.JoinHostPort(cmp.Or(h.Host, h.IP), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("TCP dial to %s failed: %w", addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: h.User, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: timeout,
	})
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, nil, fmt.Errorf("SSH handshake with %s failed: %w", addr, err)
	}
	return conn, sshConn, chans, reqs, nil
}
func DialHost(h *Host, port int, usePrivateKey bool) (*Client, error) {
	var auth ssh.AuthMethod
	var err error
	switch {
	case usePrivateKey:
		auth, err = loadKeyAuth(h.PrivateKey, "private key")
	case h.Auth.Key != "":
		auth, err = loadKeyAuth(h.Auth.Key, "auth key")
	case h.Auth.Password != "":
		auth = ssh.Password(h.Auth.Password)
	default:
		return nil, fmt.Errorf("no valid authentication method available for %s", h.Name)
	}
	if err != nil {
		return nil, err
	}
	_, sshConn, chans, reqs, err := dialSSHConn(h, port, h.Timeout, auth)
	if err != nil {
		return nil, err
	}
	return &Client{client: ssh.NewClient(sshConn, chans, reqs), host: h}, nil
}
func (c *Client) Close() error {
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}
func wrapSudo(user, cmd string) string {
	if user != "" && user != "root" && !strings.HasPrefix(strings.TrimSpace(cmd), "sudo") {
		return fmt.Sprintf("sudo -n sh -c %s", EscapeShellArg(cmd))
	}
	return cmd
}
func formatCmdErr(prefix string, err error, stderr string) error {
	if s := strings.TrimSpace(stderr); s != "" {
		return fmt.Errorf("%s failed: %v (stderr: %s)", prefix, err, s)
	}
	return fmt.Errorf("%s failed: %w", prefix, err)
}
func buildInjectKeyScript(pubKeyPath string) (string, error) {
	pubBytes, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return "", fmt.Errorf("cannot read local public key '%s': %w", pubKeyPath, err)
	}
	pubKeyStr := strings.TrimSpace(string(pubBytes))
	if pubKeyStr == "" {
		return "", fmt.Errorf("public key file '%s' is empty", pubKeyPath)
	}
	return fmt.Sprintf("set -e\nmkdir -p ~/.ssh && chmod 700 ~/.ssh\ntouch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys\nKEY=%s\nif ! grep -q -F \"$KEY\" ~/.ssh/authorized_keys; then\n    printf \"%%s\\n\" \"$KEY\" >> ~/.ssh/authorized_keys\nfi\n", EscapeShellArg(pubKeyStr)), nil
}
func (c *Client) Run(cmd string) (string, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()
	var stdoutBuf, stderrBuf bytes.Buffer
	session.Stdout, session.Stderr = &stdoutBuf, &stderrBuf
	if err := session.Run(wrapSudo(c.host.User, cmd)); err != nil {
		return stdoutBuf.String(), formatCmdErr(fmt.Sprintf("command '%s'", cmd), err, stderrBuf.String())
	}
	return stdoutBuf.String(), nil
}
func (c *Client) InjectPublicKey(pubKeyPath string) error {
	script, err := buildInjectKeyScript(pubKeyPath)
	if err != nil {
		return err
	}
	session, err := c.client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}
	defer session.Close()
	var stderrBuf bytes.Buffer
	session.Stderr = &stderrBuf
	if err := session.Run(fmt.Sprintf("sh -c %s", EscapeShellArg(script))); err != nil {
		return fmt.Errorf("failed to inject public key: %v (stderr: %s)", err, strings.TrimSpace(stderrBuf.String()))
	}
	return nil
}

type AliasClient struct{ host *Host }

func NewAliasClient(h *Host) *AliasClient { return &AliasClient{host: h} }
func (a *AliasClient) Close() error       { return nil }
func (a *AliasClient) Run(cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), a.host.Timeout)
	defer cancel()
	sshCmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", a.host.Alias, wrapSudo(a.host.User, cmd))
	var stdoutBuf, stderrBuf bytes.Buffer
	sshCmd.Stdout, sshCmd.Stderr = &stdoutBuf, &stderrBuf
	if err := sshCmd.Run(); err != nil {
		return stdoutBuf.String(), formatCmdErr(fmt.Sprintf("ssh alias '%s' command '%s'", a.host.Alias, cmd), err, stderrBuf.String())
	}
	return stdoutBuf.String(), nil
}
func (a *AliasClient) InjectPublicKey(pubKeyPath string) error {
	script, err := buildInjectKeyScript(pubKeyPath)
	if err != nil {
		return err
	}
	_, err = a.Run(script)
	return err
}
func ProbeAliasLogin(h *Host, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", h.Alias, "true").Run() == nil
}
func CreateExecutor(h *Host, port int, usePrivateKey bool) (Executor, error) {
	if h.IsAliasMode {
		return NewAliasClient(h), nil
	}
	return DialHost(h, port, usePrivateKey)
}
func TestTCPPort(hostOrIP string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(hostOrIP, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
func ProbeKeyLogin(h *Host, port int, timeout time.Duration) (bool, error) {
	if h.IsAliasMode {
		return ProbeAliasLogin(h, timeout), nil
	}
	auth, err := loadKeyAuth(h.PrivateKey, "private key")
	if err != nil {
		return false, err
	}
	conn, sshConn, chans, reqs, err := dialSSHConn(h, port, timeout, auth)
	if err != nil {
		return false, err
	}
	_ = conn.Close()
	_ = sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for c := range chans {
		_ = c.Reject(ssh.UnknownChannelType, "closing")
	}
	return true, nil
}
func ProbePasswordLogin(h *Host, port int, password string, timeout time.Duration) (bool, error) {
	if h.IsAliasMode {
		return !ProbeAliasLogin(h, timeout), nil
	}
	conn, sshConn, _, _, err := dialSSHConn(h, port, timeout, ssh.Password(cmp.Or(password, "invalid_probe_dummy_password_singctl")))
	if err != nil {
		return strings.Contains(err.Error(), "password"), nil
	}
	_ = conn.Close()
	_ = sshConn.Close()
	return true, nil
}
func EscapeShellArg(arg string) string { return "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'" }
func validateTCPPort(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid TCP port %d (must be 1..65535)", port)
	}
	return nil
}

type FirewallManager struct{ executor Executor }

func NewFirewallManager(executor Executor) *FirewallManager {
	return &FirewallManager{executor: executor}
}
func (f *FirewallManager) AllowPort(port int) error {
	if err := validateTCPPort(port); err != nil {
		return err
	}
	if out, err := f.executor.Run("command -v getenforce >/dev/null 2>&1 && getenforce || true"); err == nil {
		if st := strings.TrimSpace(out); st == "Enforcing" || st == "Permissive" {
			_, _ = f.executor.Run(fmt.Sprintf("if command -v semanage >/dev/null 2>&1; then if ! semanage port -l | grep -w ssh_port_t | grep -qw %d; then semanage port -a -t ssh_port_t -p tcp %d || semanage port -m -t ssh_port_t -p tcp %d; fi; fi", port, port, port))
		}
	}
	f.configurePort(port, true)
	return nil
}
func (f *FirewallManager) DisallowPort(port int) error {
	if err := validateTCPPort(port); err != nil {
		return err
	}
	f.configurePort(port, false)
	return nil
}
func (f *FirewallManager) configurePort(port int, allow bool) {
	rules := []struct{ probe, want, allowCmd, denyCmd string }{
		{"command -v ufw >/dev/null 2>&1 && ufw status | grep -qw active && echo 'active' || true", "active",
			fmt.Sprintf("ufw allow %d/tcp comment 'singctl-ssh'", port), fmt.Sprintf("ufw delete allow %d/tcp", port)},
		{"command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null || true", "running",
			fmt.Sprintf("firewall-cmd --permanent --add-port=%d/tcp && firewall-cmd --reload", port), fmt.Sprintf("firewall-cmd --permanent --remove-port=%d/tcp 2>/dev/null; firewall-cmd --reload", port)},
		{"command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -q -- '-P INPUT DROP' && echo drop_policy || true", "drop_policy",
			fmt.Sprintf("iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport %d -j ACCEPT", port, port), fmt.Sprintf("iptables -D INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || true", port)},
		{"command -v nft >/dev/null 2>&1 && nft list table inet filter 2>/dev/null | grep -q 'policy drop' && echo nft_drop || true", "nft_drop",
			fmt.Sprintf("nft list chain inet filter input 2>/dev/null | grep -Fq 'tcp dport %d accept' || nft add rule inet filter input tcp dport %d accept 2>/dev/null || true", port, port), ""},
	}
	for _, r := range rules {
		if out, err := f.executor.Run(r.probe); err == nil && strings.TrimSpace(out) == r.want {
			cmd := r.denyCmd
			if allow {
				cmd = r.allowCmd
			}
			if cmd != "" {
				_, _ = f.executor.Run(cmd)
			}
		}
	}
	if allow {
		// 同步放行 inet security 表（移除旧蜜罐误伤端口并把当前主控管理源 IP 加入白名单、清除速率桶）。
		_, _ = f.executor.Run(fmt.Sprintf(`if command -v nft >/dev/null 2>&1 && nft list table inet security >/dev/null 2>&1; then
    nft delete element inet security protected_ports { %d } 2>/dev/null || true
    CIP="${SSH_CLIENT%%%% *}"
    if [ -n "$CIP" ]; then
        case "$CIP" in
            *:*) nft add element inet security whitelist_ip6 { "$CIP" } 2>/dev/null || true; nft delete element inet security blocklist_ip6 { "$CIP" } 2>/dev/null || true; nft delete element inet security ssh_rate_v6 { "$CIP" } 2>/dev/null || true ;;
            *) nft add element inet security whitelist_ip { "$CIP" } 2>/dev/null || true; nft delete element inet security blocklist_ip4 { "$CIP" } 2>/dev/null || true; nft delete element inet security ssh_rate_v4 { "$CIP" } 2>/dev/null || true ;;
        esac
    fi
fi`, port))
	}
}

const (
	HardeningConfPath = "/etc/ssh/sshd_config.d/00-singctl-hardening.conf"
	MainSshdConfig    = "/etc/ssh/sshd_config"
)

type RemoteSshdInfo struct {
	Ports                    []int
	PasswordAuth, PubkeyAuth bool
}

func InspectRemoteSshd(executor Executor) (*RemoteSshdInfo, error) {
	out, err := executor.Run("sshd_bin=\"$(command -v sshd || echo '/usr/sbin/sshd')\"; [ -x \"$sshd_bin\" ] && \"$sshd_bin\" -T 2>/dev/null | grep -E '^(port|passwordauthentication|pubkeyauthentication) '")
	if err != nil {
		return nil, fmt.Errorf("failed to run sshd -T: %w", err)
	}
	info := &RemoteSshdInfo{PubkeyAuth: true}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch val := strings.ToLower(fields[1]); strings.ToLower(fields[0]) {
		case "port":
			var p int
			if _, err := fmt.Sscanf(val, "%d", &p); err == nil && p > 0 && !slices.Contains(info.Ports, p) {
				info.Ports = append(info.Ports, p)
			}
		case "passwordauthentication":
			info.PasswordAuth = val == "yes"
		case "pubkeyauthentication":
			info.PubkeyAuth = val == "yes"
		}
	}
	if len(info.Ports) == 0 {
		return nil, fmt.Errorf("sshd -T returned empty or unrecognized configuration")
	}
	return info, nil
}

type SshdHarden struct {
	executor     Executor
	snapDir      string
	commitMarker string
}

func NewSshdHarden(executor Executor) *SshdHarden {
	id := time.Now().UnixNano()
	return &SshdHarden{
		executor:     executor,
		snapDir:      fmt.Sprintf("/tmp/singctl-sshd-bak-%d", id),
		commitMarker: fmt.Sprintf("/tmp/singctl-sshd-ok-%d", id),
	}
}
func (s *SshdHarden) PrepareSshdConfigEnv() error {
	_, err := s.executor.Run(BuildPrepareSshdConfigScript(s.snapDir))
	return err
}
func (s *SshdHarden) ArmDeadManRollback(delaySec int) error {
	if err := s.PrepareSshdConfigEnv(); err != nil {
		return err
	}
	_, err := s.executor.Run(BuildArmDeadManRollbackScript(s.snapDir, s.commitMarker, delaySec))
	return err
}
func (s *SshdHarden) DisarmDeadManRollback() error {
	_, err := s.executor.Run(BuildDisarmDeadManScript(s.snapDir, s.commitMarker))
	return err
}
func (s *SshdHarden) TriggerImmediateRollback() error {
	_, err := s.executor.Run(BuildRestoreSnapshotScript(s.snapDir))
	return err
}
func (s *SshdHarden) SyncDownstream(targetPort int) error {
	_, err := s.executor.Run(BuildDownstreamSyncScript(targetPort))
	return err
}
func (s *SshdHarden) writeConfAndReload(confContent, label string, requiredPorts ...int) error {
	if _, err := s.executor.Run(fmt.Sprintf("cat << 'EOF' > %s\n%sEOF\n", HardeningConfPath, confContent)); err != nil {
		_, _ = s.executor.Run(BuildRestoreSnapshotScript(s.snapDir))
		return fmt.Errorf("failed to write %s configuration: %w", label, err)
	}
	if _, err := s.executor.Run(BuildSyntaxCheckScript(s.snapDir)); err != nil {
		return fmt.Errorf("sshd syntax check failed on %s configuration: %w", label, err)
	}
	info, err := InspectRemoteSshd(s.executor)
	if err != nil {
		_, _ = s.executor.Run(BuildRestoreSnapshotScript(s.snapDir))
		return fmt.Errorf("sshd -T verification failed on %s: %w", label, err)
	}
	for _, p := range requiredPorts {
		if !slices.Contains(info.Ports, p) {
			_, _ = s.executor.Run(BuildRestoreSnapshotScript(s.snapDir))
			return fmt.Errorf("sshd -T effective port check failed on %s: expected port %d, got %v", label, p, info.Ports)
		}
	}
	if !info.PubkeyAuth {
		_, _ = s.executor.Run(BuildRestoreSnapshotScript(s.snapDir))
		return fmt.Errorf("sshd -T disabled PubkeyAuthentication unexpectedly on %s", label)
	}
	_, err = s.executor.Run(BuildReloadSshdScript())
	return err
}
func (s *SshdHarden) EnableDualPort(currentPort, targetPort int) error {
	if currentPort <= 0 || currentPort > 65535 || targetPort <= 0 || targetPort > 65535 {
		return fmt.Errorf("ports must be in 1..65535 (current: %d, target: %d)", currentPort, targetPort)
	}
	if err := s.PrepareSshdConfigEnv(); err != nil {
		return fmt.Errorf("prepare sshd config environment failed: %w", err)
	}
	conf := fmt.Sprintf("Port %d\nPubkeyAuthentication yes\n", targetPort)
	required := []int{targetPort}
	if currentPort != targetPort {
		conf = fmt.Sprintf("Port %d\nPort %d\nPubkeyAuthentication yes\n", currentPort, targetPort)
		required = []int{currentPort, targetPort}
	}
	if err := s.writeConfAndReload(conf, "dual-port", required...); err != nil {
		return fmt.Errorf("sshd syntax check or reload failed on dual-port configuration: %w", err)
	}
	return nil
}
func (s *SshdHarden) RollbackToPort(safePort int) error {
	if safePort <= 0 || safePort > 65535 {
		safePort = 22
	}
	return s.writeConfAndReload(fmt.Sprintf("Port %d\nPubkeyAuthentication yes\n", safePort), "rollback", safePort)
}
func (s *SshdHarden) FinalizeHardening(targetPort int, disablePassword bool) error {
	if targetPort <= 0 || targetPort > 65535 {
		return fmt.Errorf("target port must be in 1..65535, got %d", targetPort)
	}
	if err := s.PrepareSshdConfigEnv(); err != nil {
		return fmt.Errorf("prepare sshd config environment failed: %w", err)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Port %d\nPubkeyAuthentication yes\nPermitRootLogin prohibit-password\nMaxAuthTries 3\nLoginGraceTime 30\nMaxStartups 10:30:60\nLogLevel VERBOSE\nX11Forwarding no\nClientAliveInterval 60\nClientAliveCountMax 3\n", targetPort)
	if disablePassword {
		sb.WriteString("AuthenticationMethods publickey\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\n")
	}
	if err := s.writeConfAndReload(sb.String(), "hardened sshd", targetPort); err != nil {
		return fmt.Errorf("sshd syntax check or reload failed during final hardening: %w", err)
	}
	return nil
}
