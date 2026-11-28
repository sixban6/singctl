//go:build !lite

// 文件职责：服务端初始化向导的 SSH 公钥扫描、摘要格式化、0600 安全落盘及强制人工防锁死确认逻辑。
package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"singctl/internal/common/fsx"
	"singctl/internal/common/tui"
)

// SSHKeySummary 描述宿主机已授权的一条 OpenSSH 公钥摘要。
type SSHKeySummary struct {
	FilePath string
	KeyType  string
	Preview  string
	Comment  string
}

// ValidateSSHPublicKeyLine 校验单行 OpenSSH 公钥格式，拦截多行/控制字符与非法前缀。
func ValidateSSHPublicKeyLine(line string) error {
	if strings.ContainsAny(line, "\r\n") {
		return fmt.Errorf("SSH 公钥只能为单行，禁止包含换行符")
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return fmt.Errorf("SSH 公钥不能为空")
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return fmt.Errorf("SSH 公钥格式不完整（示例: ssh-ed25519 AAAA... user@host）")
	}
	switch fields[0] {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
	default:
		return fmt.Errorf("不支持的 SSH 公钥类型 %q（常见前缀为 ssh-ed25519 或 ssh-rsa）", fields[0])
	}
	if len(fields[1]) < 16 {
		return fmt.Errorf("SSH 公钥主体数据过短，请检查是否复制完整")
	}
	return nil
}

// AppendAuthorizedKey0600 校验并将 OpenSSH 公钥以 0700/0600 安全权限幂等写入 authorized_keys。
func AppendAuthorizedKey0600(path, pubKey string) error {
	if err := ValidateSSHPublicKeyLine(pubKey); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(pubKey)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建 SSH 目录失败: %w", err)
	}
	_ = os.Chmod(dir, 0700)

	existingBytes, _ := os.ReadFile(path)
	existing := string(existingBytes)
	fields := strings.Fields(trimmed)
	keyBody := fields[0] + " " + fields[1]
	if strings.Contains(existing, keyBody) {
		_ = os.Chmod(path, 0600)
		return nil
	}

	var b strings.Builder
	b.WriteString(existing)
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(trimmed)
	b.WriteByte('\n')

	if err := fsx.WriteAtomic0600(path, []byte(b.String())); err != nil {
		return fmt.Errorf("写入 authorized_keys 失败: %w", err)
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		_ = exec.Command("restorecon", "-F", dir, path).Run()
	}
	return nil
}

func defaultAuthKeysPaths() []string {
	var paths []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	add("/root/.ssh/authorized_keys")
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			add(filepath.Join(u.HomeDir, ".ssh", "authorized_keys"))
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(filepath.Join(home, ".ssh", "authorized_keys"))
	}
	return paths
}

// ListAuthorizedKeys 扫描候选 authorized_keys 文件并提取每条合法公钥的脱敏摘要、类型与备注。
func ListAuthorizedKeys(paths []string) ([]SSHKeySummary, string) {
	if len(paths) == 0 {
		paths = defaultAuthKeysPaths()
	}
	var summaries []SSHKeySummary
	var primaryTarget string
	for _, p := range paths {
		if primaryTarget == "" {
			primaryTarget = p
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			fields := strings.Fields(t)
			if len(fields) < 2 {
				continue
			}
			// 处理带 options 前缀（如 command="..."）的情况，定位 ssh-/ecdsa-/sk- 密钥类型字段
			typeIdx := 0
			for i, f := range fields {
				if strings.HasPrefix(f, "ssh-") || strings.HasPrefix(f, "ecdsa-") || strings.HasPrefix(f, "sk-") {
					typeIdx = i
					break
				}
			}
			if typeIdx+1 >= len(fields) {
				continue
			}
			keyType := fields[typeIdx]
			blob := fields[typeIdx+1]
			preview := blob
			if len(blob) > 16 {
				preview = blob[:8] + "..." + blob[len(blob)-8:]
			}
			comment := ""
			if typeIdx+2 < len(fields) {
				comment = strings.Join(fields[typeIdx+2:], " ")
			}
			summaries = append(summaries, SSHKeySummary{
				FilePath: p,
				KeyType:  keyType,
				Preview:  preview,
				Comment:  comment,
			})
			if len(summaries) == 1 {
				primaryTarget = p
			}
		}
	}
	if primaryTarget == "" {
		primaryTarget = "/root/.ssh/authorized_keys"
	}
	return summaries, primaryTarget
}

func confirmSSHPublicKeys(ui *tui.UI, paths []string, autoYes bool) (int, string, error) {
	keys, targetPath := ListAuthorizedKeys(paths)
	if autoYes {
		return len(keys), targetPath, nil
	}

	if len(keys) > 0 {
		for {
			var lines []string
			lines = append(lines, ui.Danger("后续部署将禁用 SSH 密码登录并修改 SSH 端口，请务必核对："))
			for i, k := range keys {
				label := fmt.Sprintf("[%d] %s %s", i+1, ui.Highlight(k.KeyType), k.Preview)
				if k.Comment != "" {
					label += " (" + k.Comment + ")"
				}
				label += " — " + k.FilePath
				lines = append(lines, label)
			}
			ui.WarnCallout("SSH 公钥防锁死核对", lines...)
			ui.NoticeStep("请人工确认 SSH 公钥授权后继续")

			choice, ok := ui.PromptSelect("SSH 公钥防锁死确认", []tui.SelectOption{
				{
					Label: "确认以上公钥包含我当前电脑，继续部署",
					Hint:  "保留现有授权公钥",
				},
				{
					Label: "追加粘贴我当前电脑的新 SSH 公钥",
					Hint:  fmt.Sprintf("安全写入 %s (0600)", targetPath),
				},
			}, 0)
			if !ok {
				return len(keys), targetPath, fmt.Errorf("未完成 SSH 公钥确认，已中止以防锁死服务器")
			}
			if choice == 0 {
				ui.Done(fmt.Sprintf("SSH 公钥已人工确认 (%d 把)", len(keys)), targetPath)
				return len(keys), targetPath, nil
			}
			pubIn, pOK := ui.PromptLine("请粘贴要追加的 SSH 公钥 (ssh-ed25519 / ssh-rsa ...)", "")
			if !pOK {
				return len(keys), targetPath, fmt.Errorf("未完成 SSH 公钥追加，已中止")
			}
			if pubIn == "" {
				ui.Error("公钥不能为空，请粘贴完整 SSH 公钥或返回选择确认")
				continue
			}
			if err := AppendAuthorizedKey0600(targetPath, pubIn); err != nil {
				ui.Error(err.Error())
				continue
			}
			keys, targetPath = ListAuthorizedKeys(paths)
			ui.Done("已安全追加 SSH 公钥并确认授权", fmt.Sprintf("%s (当前共 %d 把, 0600)", targetPath, len(keys)))
			return len(keys), targetPath, nil
		}
	}

	ui.Warn("当前未检测到任何 SSH 公钥！")
	ui.DangerCallout("高危防锁死警告",
		ui.Danger("后续部署将禁用密码登录并变更 SSH 端口，缺少公钥会立即导致失联！"),
		"请在个人电脑终端执行 "+ui.Highlight("cat ~/.ssh/id_ed25519.pub")+" 复制后粘贴到下方",
		"如确需稍后手工配置，请输入 "+ui.Danger("skip")+"（不推荐）",
	)
	ui.NoticeStep("请立即注入本机 SSH 公钥")
	for {
		pubIn, ok := ui.PromptLine("请粘贴本机 SSH 公钥 (禁止留空跳过)", "")
		if !ok {
			return 0, targetPath, fmt.Errorf("未输入 SSH 公钥，已中止以防锁死服务器")
		}
		if strings.EqualFold(pubIn, "skip") {
			ui.Warn("已强制跳过 SSH 公钥注入，执行 deploy 前请务必先配置 authorized_keys")
			return 0, targetPath, nil
		}
		if pubIn == "" {
			ui.Error("为防锁死，禁止直接回车跳过！请粘贴 SSH 公钥，或输入 skip 强制跳过")
			continue
		}
		if err := AppendAuthorizedKey0600(targetPath, pubIn); err != nil {
			ui.Error(err.Error())
			continue
		}
		keys, targetPath = ListAuthorizedKeys(paths)
		ui.Done("SSH 公钥已安全写入 (0600)", fmt.Sprintf("%s (共 %d 把)", targetPath, len(keys)))
		return len(keys), targetPath, nil
	}
}
