// 文件职责：负责 Fleet 新机主控 Ed25519 密钥对管理、防锁死双端口 SSH 基线加固与失败自动回滚。
package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const DefaultTargetSSHPort = 2222

func (s *Store) EnsureMasterKeypair() (privKeyPath string, pubKeyLine string, err error) {
	if err := os.MkdirAll(s.KeysDir, 0700); err != nil {
		return "", "", fmt.Errorf("创建舰队密钥目录失败: %w", err)
	}
	privKeyPath = filepath.Join(s.KeysDir, "master_ed25519")
	pubKeyPath := privKeyPath + ".pub"
	var sshPub ssh.PublicKey
	if rawPriv, readErr := os.ReadFile(privKeyPath); readErr == nil && len(bytes.TrimSpace(rawPriv)) > 0 {
		signer, parseErr := ssh.ParsePrivateKey(rawPriv)
		if parseErr != nil {
			return "", "", fmt.Errorf("解析现有主控密钥 %s 失败: %w", privKeyPath, parseErr)
		}
		sshPub = signer.PublicKey()
	} else {
		_, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return "", "", fmt.Errorf("生成主控 Ed25519 密钥失败: %w", genErr)
		}
		pemBlock, marshalErr := ssh.MarshalPrivateKey(priv, "singctl-fleet-master")
		if marshalErr != nil {
			return "", "", fmt.Errorf("序列化主控私钥失败: %w", marshalErr)
		}
		if err := os.WriteFile(privKeyPath, pem.EncodeToMemory(pemBlock), 0600); err != nil {
			return "", "", fmt.Errorf("写入主控私钥失败: %w", err)
		}
		var pubErr error
		if sshPub, pubErr = ssh.NewPublicKey(priv.Public()); pubErr != nil {
			return "", "", fmt.Errorf("派生主控公钥失败: %w", pubErr)
		}
	}
	_ = os.Chmod(privKeyPath, 0600)
	pubKeyLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " singctl-fleet-master"
	_ = os.WriteFile(pubKeyPath, []byte(pubKeyLine+"\n"), 0644)
	return privKeyPath, pubKeyLine, nil
}
func CollectMasterAuthorizedKeys(masterPubKey, extraKeys string) []string {
	var result []string
	seen := make(map[string]struct{})
	addLine := func(rawLine string) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return
		}
		wire := string(pub.Marshal())
		if _, exists := seen[wire]; exists {
			return
		}
		seen[wire] = struct{}{}
		formatted := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
		if c := strings.TrimSpace(comment); c != "" {
			formatted += " " + c
		}
		result = append(result, formatted)
	}
	addLine(masterPubKey)
	candidateFiles := []string{"/root/.ssh/authorized_keys"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if p := filepath.Join(home, ".ssh", "authorized_keys"); p != candidateFiles[0] {
			candidateFiles = append(candidateFiles, p)
		}
	}
	for _, p := range candidateFiles {
		if raw, err := os.ReadFile(p); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				addLine(line)
			}
		}
	}
	for line := range strings.SplitSeq(extraKeys, "\n") {
		addLine(line)
	}
	return result
}
func shouldHardenBootstrapSSH(in BootstrapInput, authType string) bool {
	return authType != AuthSSHAlias && (in.HardenSSH == nil || *in.HardenSSH)
}
func formatPortDirectives(ports ...int) string {
	var lines []string
	for _, p := range ports {
		if p > 0 {
			line := fmt.Sprintf("Port %d", p)
			if len(lines) == 0 || lines[0] != line {
				lines = append(lines, line)
			}
		}
	}
	return strings.Join(lines, "\n")
}
func (m *Manager) runSSHTimed(ctx context.Context, node Node, timeout time.Duration, script string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, _, err := m.runner()(c, node, script)
	return out, err
}
func (m *Manager) runSSHFreshTimed(ctx context.Context, node Node, timeout time.Duration, script string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, _, err := m.RunFresh(c, node, script)
	return out, err
}
func (m *Manager) hardenBootstrapSSH(ctx context.Context, initialNode Node, targetPort int, extraKeys string) (Node, error) {
	targetPort, currentPort := validPortOr(targetPort, DefaultTargetSSHPort), validPortOr(initialNode.Port, 22)
	masterKeyPath, masterPubLine, err := m.Store.EnsureMasterKeypair()
	if err != nil {
		return Node{}, err
	}
	pubKeys := CollectMasterAuthorizedKeys(masterPubLine, extraKeys)
	if len(pubKeys) == 0 {
		return Node{}, fmt.Errorf("未能生成有效的 SSH 授权公钥")
	}
	keysB64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(pubKeys, "\n") + "\n"))
	stage1Out, err := m.runSSHTimed(ctx, initialNode, 45*time.Second, RenderSSHStage1Script(keysB64, targetPort, formatPortDirectives(currentPort, targetPort)))
	if err != nil {
		return Node{}, fmt.Errorf("SSH 免密注入与双端口预备阶段失败: %w", err)
	}
	localSSHPort := parseDetectedLocalSSHPort(stage1Out, currentPort)
	hardenedNode := initialNode
	hardenedNode.Port, hardenedNode.AuthType, hardenedNode.KeyPath, hardenedNode.Password, hardenedNode.HasCredential = targetPort, AuthKeyFile, masterKeyPath, "", true
	var verifyOut string
	var verifyErr error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-ctx.Done():
				return Node{}, ctx.Err()
			}
		}
		if verifyOut, verifyErr = m.runSSHFreshTimed(ctx, hardenedNode, 12*time.Second, "echo SINGCTL_FLEET_SSH_VERIFIED"); verifyErr == nil && strings.Contains(verifyOut, "SINGCTL_FLEET_SSH_VERIFIED") {
			break
		}
	}
	if (verifyErr != nil || !strings.Contains(verifyOut, "SINGCTL_FLEET_SSH_VERIFIED")) && currentPort != 22 && targetPort != currentPort {
		fallbackNode := hardenedNode
		fallbackNode.Port = currentPort
		if fOut, fErr := m.runSSHFreshTimed(ctx, fallbackNode, 12*time.Second, "echo SINGCTL_FLEET_SSH_VERIFIED"); fErr == nil && strings.Contains(fOut, "SINGCTL_FLEET_SSH_VERIFIED") {
			hardenedNode, targetPort, verifyOut, verifyErr = fallbackNode, currentPort, fOut, nil
		}
	}
	if verifyErr != nil || !strings.Contains(verifyOut, "SINGCTL_FLEET_SSH_VERIFIED") {
		_, _ = m.runSSHTimed(context.Background(), initialNode, 15*time.Second, RenderSSHRollbackScript(formatPortDirectives(localSSHPort, currentPort)))
		return Node{}, fmt.Errorf("新 SSH 端口 %d 外部免密验证未通过（请检查云厂商安全组/防火墙是否已放行 TCP %d），已自动回滚保留原端口 %d，未锁死服务器: %v",
			targetPort, targetPort, currentPort, verifyErr)
	}
	finalPortDirectives, effectiveOldPort := fmt.Sprintf("Port %d", targetPort), currentPort
	if targetPort == currentPort && localSSHPort > 0 && localSSHPort != targetPort {
		finalPortDirectives, effectiveOldPort = formatPortDirectives(localSSHPort, targetPort), targetPort
	}
	if _, finErr := m.runSSHTimed(ctx, hardenedNode, 25*time.Second, RenderSSHFinalizeScript(finalPortDirectives, effectiveOldPort, targetPort)); finErr != nil {
		return Node{}, fmt.Errorf("SSH 最终收口加固失败: %w", finErr)
	}
	return hardenedNode, nil
}
func parseDetectedLocalSSHPort(stage1Out string, fallbackPort int) int {
	if p, err := strconv.Atoi(extractKVVal(stage1Out, "SINGCTL_LOCAL_SSH_PORT=")); err == nil && p > 0 && p <= 65535 {
		return p
	}
	return fallbackPort
}
