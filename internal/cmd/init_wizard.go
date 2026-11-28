//go:build !lite

// 文件职责：服务端首次交互/非交互初始化向导（cf_token 前置指引与校验、Cloudflare 自动选域及灰云 DNS 分配、SSH 防锁死公钥兜底）。
package cmd

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"singctl/configs"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/logger"
)

// ServerInitFlags 描述 singctl sr init 的 CLI 标志入参。
type ServerInitFlags struct {
	Domain         string
	CFToken        string
	Tag            string
	SNI            string
	SubstoreDomain string
	AdminUser      string
	AutoYes        bool
}

// ServerInitDeps 封装初始化向导的显式 I/O 与外部依赖，方便单测全量 Mock 与隔离。
type ServerInitDeps struct {
	In             io.Reader
	Out            io.Writer
	DetectPublicIP func() (ipv4, ipv6 string)
	DetectNodeTag  func(ip string) string
	CFClient       *fleet.CloudflareDNSClient
	LookupIP       func(host string) ([]net.IP, error)
	AuthKeysPaths  []string
	RunPreflight   func(cfg *config.Config, fixBBR bool) (*deploy.PreflightReport, error)
}

var (
	cfGlobalAPIKeyHexRe = regexp.MustCompile(`^[0-9a-fA-F]{37}$`)
	initSafeLabelRe     = regexp.MustCompile(`[^a-z0-9-]+`)
)

// ValidateCFTokenFormat 对输入的 Cloudflare API Token 执行格式防呆校验（拦截占位符、空白及误填的 37 位 Global API Key）。
func ValidateCFTokenFormat(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("Cloudflare API Token 不能为空")
	}
	if strings.EqualFold(trimmed, "your_cloudflare_api_token") {
		return fmt.Errorf("不能使用示例占位符 your_cloudflare_api_token，请填入真实的 Cloudflare API Token")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return fmt.Errorf("Token 中包含多余空白或换行符，请重新干净复制")
	}
	if cfGlobalAPIKeyHexRe.MatchString(trimmed) {
		return fmt.Errorf("检测到 37 位十六进制串，这是旧版 Global API Key 而非 API Token；请在 api-tokens 页面使用「Edit zone DNS」模板创建")
	}
	if len(trimmed) < 16 {
		return fmt.Errorf("Token 长度过短，请确认完整复制了 Cloudflare API Token")
	}
	return nil
}

// ResolveInitDomainInput 解析初始化向导中用户的域名输入（回车采纳推荐域名，短标签自动补全为 <label>.cdn.<zone>，完整域名规范化小写）。
func ResolveInitDomainInput(input, suggestedFQDN, zoneName string) string {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(input)), ".")
	if trimmed == "" {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(suggestedFQDN)), ".")
	}
	if !strings.Contains(trimmed, ".") {
		zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".")
		label := strings.Trim(initSafeLabelRe.ReplaceAllString(trimmed, "-"), "-")
		if zone != "" && label != "" {
			return label + ".cdn." + zone
		}
	}
	return trimmed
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

func inspectAuthorizedKeys(paths []string) (ready bool, targetPath string) {
	if len(paths) == 0 {
		paths = defaultAuthKeysPaths()
	}
	for _, p := range paths {
		if targetPath == "" {
			targetPath = p
		}
		if raw, err := os.ReadFile(p); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				t := strings.TrimSpace(line)
				if t != "" && !strings.HasPrefix(t, "#") {
					return true, p
				}
			}
		}
	}
	if targetPath == "" {
		targetPath = "/root/.ssh/authorized_keys"
	}
	return false, targetPath
}

func maskCFToken(tok string) string {
	trimmed := strings.TrimSpace(tok)
	if len(trimmed) > 8 {
		return trimmed[:4] + "..." + trimmed[len(trimmed)-4:]
	}
	return trimmed
}

func readWizardLine(r *bufio.Reader) (string, bool) {
	if r == nil {
		return "", false
	}
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", false
	}
	return strings.TrimSpace(line), true
}

func printTokenGuide(out io.Writer) {
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "📌 如何获取 Cloudflare API Token（约 30 秒，填完后程序可自动选域名并写灰云 DNS）：")
	fmt.Fprintln(out, "   1) 打开 https://dash.cloudflare.com/profile/api-tokens")
	fmt.Fprintln(out, "   2) 点击「Create Token」→ 选模板「Edit zone DNS (编辑区域 DNS)」→「Use template」")
	fmt.Fprintln(out, "   3) Zone Resources 选 Include → All zones（或指定你的根域名）")
	fmt.Fprintln(out, "   4) 点击「Continue to summary」→「Create Token」并复制粘贴到下方")
	fmt.Fprintln(out, "   ⚠️ 注意：勿填旧版 37 位十六进制 Global API Key！")
}

func resolveZoneForHost(zones []fleet.CFZone, host string) *fleet.CFZone {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	var best *fleet.CFZone
	for i := range zones {
		zn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zones[i].Name)), ".")
		if zn != "" && (clean == zn || strings.HasSuffix(clean, "."+zn)) {
			if best == nil || len(zn) > len(best.Name) {
				cp := zones[i]
				cp.Name = zn
				best = &cp
			}
		}
	}
	return best
}

// RunServerInitWizard 执行服务端向导式初始化配置（支持先填 cf_token 后全自动识别根域名并写入灰云 DNS）。
func RunServerInitWizard(ctx context.Context, resolvedPath string, flags ServerInitFlags, deps ServerInitDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	out := deps.Out
	if out == nil {
		out = os.Stdout
	}
	detectIP := deps.DetectPublicIP
	if detectIP == nil {
		detectIP = deploy.DetectServerPublicIP
	}
	detectTag := deps.DetectNodeTag
	if detectTag == nil {
		detectTag = config.DiscoverLocationTag
	}
	cfClient := deps.CFClient
	if cfClient == nil {
		cfClient = fleet.NewCloudflareDNSClient()
	}
	lookupIP := deps.LookupIP
	if lookupIP == nil {
		lookupIP = net.LookupIP
	}
	runPreflight := deps.RunPreflight
	if runPreflight == nil {
		runPreflight = deploy.RunPreflight
	}

	var reader *bufio.Reader
	if !flags.AutoYes {
		in := deps.In
		if in == nil {
			var inputReader io.Reader = os.Stdin
			if tty, err := os.Open("/dev/tty"); err == nil {
				defer tty.Close()
				inputReader = tty
			}
			in = inputReader
		}
		reader = bufio.NewReader(in)
	}

	cfg, err := config.Load(resolvedPath)
	if err != nil || cfg == nil {
		cfg = &config.Config{}
	}

	existingToken := strings.TrimSpace(cfg.Server.CFDNSKey)
	if ValidateCFTokenFormat(existingToken) != nil {
		existingToken = ""
	}
	existingDomain := strings.TrimSpace(cfg.Server.GetNodeDomain())
	if strings.EqualFold(existingDomain, "node.example.com") || strings.EqualFold(existingDomain, "node.yourdomain.com") {
		existingDomain = ""
	}

	// Step 0: 静默探测宿主机公网 IP、地区代号与 SSH 公钥状态
	pubIPv4, pubIPv6 := detectIP()
	primaryIP := cmp.Or(pubIPv4, pubIPv6)
	recTypeLabel := "A (IPv4 优先)"
	if pubIPv4 == "" && pubIPv6 != "" {
		recTypeLabel = "AAAA (纯 IPv6)"
	}

	autoTag := strings.TrimSpace(flags.Tag)
	if autoTag == "" && strings.TrimSpace(cfg.Server.NodeTag) != "" {
		autoTag = strings.TrimSpace(cfg.Server.NodeTag)
	}
	if autoTag == "" && primaryIP != "" {
		autoTag = strings.TrimSpace(detectTag(primaryIP))
	}
	autoTag = strings.Trim(initSafeLabelRe.ReplaceAllString(strings.ToLower(autoTag), "-"), "-")
	if autoTag == "" {
		autoTag = "node"
	}

	authReady, authTargetPath := inspectAuthorizedKeys(deps.AuthKeysPaths)

	if !flags.AutoYes {
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "================ SingCtl 服务端首次部署准备自检 ================")
		if pubIPv4 != "" {
			fmt.Fprintf(out, "  • 公网 IPv4 : %s\n", pubIPv4)
		} else if pubIPv6 == "" {
			fmt.Fprintln(out, "  • 公网 IP   : 暂未探测到（稍后可手动配置域名解析）")
		}
		if pubIPv6 != "" {
			fmt.Fprintf(out, "  • 公网 IPv6 : %s\n", pubIPv6)
		}
		fmt.Fprintf(out, "  • 地区代号  : %s\n", autoTag)
		fmt.Fprintln(out, "  • 安全组提示: 请在云厂商控制台放行 443/TCP、443/UDP (Hysteria2)、80/TCP")
		if authReady {
			fmt.Fprintf(out, "  • SSH 公钥  : ✓ 已就绪 (%s)\n", authTargetPath)
		} else {
			fmt.Fprintln(out, "  • SSH 公钥  : ⚠ 暂未检测到 authorized_keys（稍后需填入，防止禁用密码后锁死）")
		}
		fmt.Fprintln(out, "================================================================")
	}

	// Step 1: Cloudflare API Token (cf_token 优先输入并实时校验 + 自动拉取根域名)
	cfToken := strings.TrimSpace(flags.CFToken)
	var zones []fleet.CFZone
	cfVerified := false

	if cfToken != "" {
		if err := ValidateCFTokenFormat(cfToken); err != nil {
			return err
		}
		ok, msg := cfClient.VerifyToken(ctx, cfToken)
		if ok {
			cfVerified = true
			fmt.Fprintf(out, "✓ Cloudflare API Token 校验通过: %s\n", msg)
			if listed, zErr := cfClient.ListActiveZones(ctx, cfToken); zErr == nil {
				zones = listed
			}
		} else if flags.AutoYes && strings.TrimSpace(flags.Domain) == "" && existingDomain == "" {
			return fmt.Errorf("Cloudflare API Token 在线校验失败且未指定 --domain: %s", msg)
		} else {
			logger.Warn("Cloudflare API Token 校验警告: %s", msg)
		}
	} else {
		if existingToken == "" {
			printTokenGuide(out)
		}
		var pendingToken string
		for {
			prompt := "➜ 请输入 Cloudflare API Token (cf_dns_key)"
			if existingToken != "" {
				prompt += fmt.Sprintf(" [回车保留: %s]", maskCFToken(existingToken))
			}
			fmt.Fprintf(out, "\n%s: ", prompt)
			input, ok := readWizardLine(reader)
			if !ok {
				if pendingToken != "" {
					cfToken = pendingToken
					break
				}
				return fmt.Errorf("未读取到 Cloudflare API Token 输入")
			}
			if strings.EqualFold(input, "ignore") && pendingToken != "" {
				cfToken = pendingToken
				fmt.Fprintln(out, "  ⚠️ 已跳过 Cloudflare 在线校验，稍后请手动输入节点域名")
				break
			}
			cand := input
			if strings.EqualFold(input, "r") && pendingToken != "" {
				cand = pendingToken
			} else if cand == "" {
				cand = existingToken
			}
			if cand == "" {
				fmt.Fprintln(out, "  ❌ Token 不能为空")
				printTokenGuide(out)
				continue
			}
			if fErr := ValidateCFTokenFormat(cand); fErr != nil {
				fmt.Fprintf(out, "  ❌ Token 格式有误: %v\n", fErr)
				printTokenGuide(out)
				continue
			}

			pendingToken = cand
			fmt.Fprintln(out, "  ➜ 正在在线校验 Token 并获取可管理的 Cloudflare 根域名...")
			vOK, vMsg := cfClient.VerifyToken(ctx, cand)
			if !vOK {
				fmt.Fprintf(out, "  ❌ %s\n", vMsg)
				fmt.Fprintln(out, "  提示: 直接粘贴新 Token，输入 r 重试，或输入 ignore 跳过在线校验继续")
				continue
			}
			fmt.Fprintf(out, "  ✓ %s\n", vMsg)
			cfToken = cand
			cfVerified = true
			if listed, zErr := cfClient.ListActiveZones(ctx, cand); zErr != nil {
				fmt.Fprintf(out, "  ⚠️ Token 有效，但未能自动读取根域名列表 (%v)，将切换手动填写域名\n", zErr)
			} else {
				zones = listed
			}
			break
		}
	}

	// Step 2: 域名自动识别/选择 + 自动写入灰云 DNS (<tag>.cdn.<zone>)
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(flags.Domain)), ".")
	selectedZone := (*fleet.CFZone)(nil)

	if domain != "" {
		selectedZone = resolveZoneForHost(zones, domain)
	} else if len(zones) > 0 {
		if len(zones) == 1 || flags.AutoYes {
			cp := zones[0]
			cp.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cp.Name)), ".")
			selectedZone = &cp
			fmt.Fprintf(out, "✓ 已自动识别 Cloudflare 根域名: %s\n", selectedZone.Name)
		} else {
			fmt.Fprintln(out, "\n检测到当前 Token 名下有多个可用根域名:")
			for i, z := range zones {
				fmt.Fprintf(out, "  [%d] %s\n", i+1, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z.Name)), "."))
			}
			for {
				fmt.Fprintf(out, "➜ 请选择主域名编号 [1-%d, 回车默认 1]: ", len(zones))
				choiceStr, ok := readWizardLine(reader)
				if !ok || choiceStr == "" {
					cp := zones[0]
					selectedZone = &cp
					break
				}
				if idx, convErr := strconv.Atoi(choiceStr); convErr == nil && idx >= 1 && idx <= len(zones) {
					cp := zones[idx-1]
					selectedZone = &cp
					break
				}
				fmt.Fprintf(out, "  ❌ 请输入 1 到 %d 之间的数字\n", len(zones))
			}
			selectedZone.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(selectedZone.Name)), ".")
		}

		suggested := fmt.Sprintf("%s.cdn.%s", autoTag, selectedZone.Name)
		alreadyMatched := false
		if primaryIP != "" {
			if cand, matched, sErr := cfClient.SuggestFreeSubdomain(ctx, cfToken, selectedZone.ID, selectedZone.Name, autoTag, primaryIP); sErr == nil && cand != "" {
				suggested = cand
				alreadyMatched = matched
			}
		}

		if flags.AutoYes {
			domain = suggested
		} else {
			for {
				var promptLine string
				if existingDomain != "" {
					promptLine = fmt.Sprintf("➜ 请输入节点主域名 [回车保留: %s；或输入短前缀自动配 <prefix>.cdn.%s]", existingDomain, selectedZone.Name)
				} else if primaryIP != "" {
					statusHint := "自动新建灰云解析"
					if alreadyMatched {
						statusHint = "已指向本机"
					}
					promptLine = fmt.Sprintf("➜ 节点域名 [回车自动使用并解析: %s -> %s (%s, %s)]\n  (也可输入自定义前缀如 us1，或完整域名)", suggested, primaryIP, recTypeLabel, statusHint)
				} else {
					promptLine = fmt.Sprintf("➜ 节点域名 [回车使用: %s]", suggested)
				}
				fmt.Fprintf(out, "\n%s: ", promptLine)
				input, ok := readWizardLine(reader)
				if !ok {
					domain = cmp.Or(existingDomain, suggested)
					break
				}
				fallbackDefault := cmp.Or(existingDomain, suggested)
				candDomain := ResolveInitDomainInput(input, fallbackDefault, selectedZone.Name)
				if candDomain == "" {
					fmt.Fprintln(out, "  ❌ 节点域名不能为空")
					continue
				}
				// 检查手动填入的同 Zone 域名是否指向其他服务器 IP
				zMatch := resolveZoneForHost(zones, candDomain)
				if zMatch != nil && primaryIP != "" && candDomain != suggested {
					if recs, rErr := cfClient.InspectDomainRecords(ctx, cfToken, zMatch.ID, candDomain); rErr == nil && len(recs) > 0 {
						hasCNAME := false
						var otherIPs []string
						for _, r := range recs {
							rt := strings.ToUpper(strings.TrimSpace(r.Type))
							if rt == "CNAME" {
								hasCNAME = true
							} else if (rt == "A" || rt == "AAAA") && strings.TrimSpace(r.Content) != primaryIP {
								otherIPs = append(otherIPs, r.Content)
							}
						}
						if hasCNAME {
							fmt.Fprintf(out, "  ❌ 域名 %s 已存在 CNAME 记录，请换一个域名或前缀\n", candDomain)
							continue
						}
						if len(otherIPs) > 0 {
							fmt.Fprintf(out, "  ⚠️ 域名 %s 当前已指向其他 IP (%s)，而非本机 (%s)\n", candDomain, strings.Join(otherIPs, ", "), primaryIP)
							fmt.Fprint(out, "  是否确认将其改指到当前服务器？[y/N]: ")
							confirm, _ := readWizardLine(reader)
							if !strings.EqualFold(confirm, "y") && !strings.EqualFold(confirm, "yes") {
								continue
							}
						}
					}
				}
				domain = candDomain
				selectedZone = zMatch
				break
			}
		}
	} else {
		// 降级：手动填写域名 + 本地 DNS 解析检查
		for !flags.AutoYes {
			prompt := "➜ 请输入节点主域名 (如 los.cdn.example.com)"
			if existingDomain != "" {
				prompt += fmt.Sprintf(" [回车保留: %s]", existingDomain)
			}
			fmt.Fprintf(out, "\n%s: ", prompt)
			input, ok := readWizardLine(reader)
			if !ok {
				domain = existingDomain
				break
			}
			if input != "" {
				domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(input)), ".")
			} else {
				domain = existingDomain
			}
			if domain == "" {
				fmt.Fprintln(out, "  ❌ 节点域名不能为空")
				continue
			}
			for {
				ips, lErr := lookupIP(domain)
				if lErr != nil || len(ips) == 0 {
					if primaryIP != "" {
						fmt.Fprintf(out, "  ⚠️ 域名 [%s] 暂未解析；请在 Cloudflare 添加 %s 记录 -> %s (仅 DNS 灰云)\n", domain, recTypeLabel, primaryIP)
					} else {
						fmt.Fprintf(out, "  ⚠️ 域名 [%s] 暂未解析 (%v)\n", domain, lErr)
					}
					fmt.Fprint(out, "  配好后按 [回车] 原地重测，或输入 s 暂时跳过: ")
					retryIn, ok := readWizardLine(reader)
					if !ok || strings.EqualFold(retryIn, "s") || strings.EqualFold(retryIn, "skip") {
						break
					}
					continue
				}
				cfProxied := false
				for _, ip := range ips {
					if deploy.IsCloudflareIP(ip) {
						cfProxied = true
						break
					}
				}
				if cfProxied {
					fmt.Fprintf(out, "  ⚠️ 检测到 [%s] 解析到了 Cloudflare 代理节点 (已开启小黄云)！请关闭代理改为【仅 DNS 灰云】\n", domain)
					fmt.Fprint(out, "  改好后按 [回车] 重新检测，或输入 s 暂时跳过: ")
					retryIn, ok := readWizardLine(reader)
					if !ok || strings.EqualFold(retryIn, "s") || strings.EqualFold(retryIn, "skip") {
						break
					}
					continue
				}
				fmt.Fprintf(out, "  ✓ 域名 [%s] 解析正常 (%v)\n", domain, ips)
				break
			}
			break
		}
		if domain == "" {
			domain = existingDomain
		}
	}

	if domain == "" {
		return fmt.Errorf("节点域名 (node_domain) 不能为空")
	}

	// 若 Token 已在线校验且目标域名归属某个 Zone 且已知本机公网 IP，自动写入/修正灰云 DNS 解析
	if cfVerified && primaryIP != "" && resolveZoneForHost(zones, domain) != nil {
		provDomain, _, pErr := cfClient.ProvisionNodeDNS(ctx, cfToken, "", autoTag, domain, primaryIP)
		if pErr != nil {
			logger.Warn("自动写入 Cloudflare DNS 解析失败 (%s -> %s): %v", domain, primaryIP, pErr)
		} else {
			domain = provDomain
			fmt.Fprintf(out, "✓ 已自动配置 Cloudflare 灰云 DNS: %s -> %s (%s, proxied=false)\n", domain, primaryIP, recTypeLabel)
		}
	}

	// Step 3: SSH 公钥防锁死兜底（仅当宿主机尚未存在任何 authorized_keys 时询问）
	if !flags.AutoYes && !authReady {
		fmt.Fprintln(out, "\n⚠️ 当前未检测到 SSH 公钥；后续部署将禁用密码登录并切换端口。")
		fmt.Fprintf(out, "➜ 请粘贴本机 SSH 公钥以写入 %s (回车跳过): ", authTargetPath)
		for {
			pubIn, ok := readWizardLine(reader)
			if !ok || pubIn == "" {
				break
			}
			if aErr := AppendAuthorizedKey0600(authTargetPath, pubIn); aErr != nil {
				fmt.Fprintf(out, "  ❌ %v，请重新粘贴或回车跳过: ", aErr)
				continue
			}
			fmt.Fprintf(out, "  ✓ SSH 公钥已安全写入 %s (0600)\n", authTargetPath)
			break
		}
	}

	// Step 4: 可选进阶参数（均有安全默认值）
	tag := strings.TrimSpace(flags.Tag)
	if tag == "" && !flags.AutoYes {
		current := strings.TrimSpace(cfg.Server.NodeTag)
		prompt := fmt.Sprintf("➜ 节点地区标识 [回车默认: %s]", cmp.Or(current, autoTag))
		fmt.Fprintf(out, "\n%s: ", prompt)
		if input, ok := readWizardLine(reader); ok && input != "" {
			tag = input
		} else {
			tag = current
		}
	}

	sni := strings.TrimSpace(flags.SNI)
	if sni == "" {
		defSNI := cmp.Or(strings.TrimSpace(cfg.Server.Sni), "swdist.apple.com")
		if flags.AutoYes {
			sni = defSNI
		} else {
			fmt.Fprintf(out, "➜ VLESS Reality 伪装域名 SNI [回车默认: %s]: ", defSNI)
			if input, ok := readWizardLine(reader); ok && input != "" {
				sni = input
			} else {
				sni = defSNI
			}
		}
	}

	substoreDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(flags.SubstoreDomain)), ".")
	if substoreDomain == "" && !flags.AutoYes {
		current := strings.TrimSpace(cfg.Server.SubstoreDomain)
		prompt := "➜ 订阅聚合专属域名 (可选，回车与节点域名共用)"
		if current != "" && current != domain {
			prompt += fmt.Sprintf(" [回车保留: %s]", current)
		}
		fmt.Fprintf(out, "%s: ", prompt)
		if input, ok := readWizardLine(reader); ok && input != "" {
			substoreDomain = strings.TrimSuffix(strings.ToLower(input), ".")
		} else if current != domain {
			substoreDomain = current
		}
	}
	if substoreDomain != "" && substoreDomain != domain && cfVerified && primaryIP != "" && resolveZoneForHost(zones, substoreDomain) != nil {
		if _, _, sErr := cfClient.ProvisionNodeDNS(ctx, cfToken, "", autoTag+"-sub", substoreDomain, primaryIP); sErr == nil {
			fmt.Fprintf(out, "✓ 已同步配置订阅域名灰云 DNS: %s -> %s\n", substoreDomain, primaryIP)
		}
	}

	adminUser := strings.TrimSpace(flags.AdminUser)
	if adminUser == "" && !flags.AutoYes {
		current := cfg.Server.GetWebAdminUsername()
		if current == "admin" || current == "" {
			current = "singctl"
		}
		fmt.Fprintf(out, "➜ 服务端 Web 管理面板用户名 (禁止默认 admin) [回车默认: %s]: ", current)
		if input, ok := readWizardLine(reader); ok && input != "" {
			adminUser = input
		} else {
			adminUser = current
		}
	}

	// 应用并原子保存 0600 配置
	cfg.Server.NodeDomain = domain
	cfg.Server.CFDNSKey = cfToken
	cfg.Server.NodeTag = tag
	cfg.Server.Sni = sni
	cfg.Server.SubstoreDomain = substoreDomain
	if adminUser != "" {
		cfg.Server.WebAdmin.Username = adminUser
	}
	cfg.Server.EnsureWebAdminCredentials()

	if !cfg.HasRealSubs() {
		_ = os.MkdirAll(filepath.Dir(resolvedPath), 0755)
		_ = os.WriteFile(resolvedPath, configs.ServerConfigYAML, 0600)
	}
	if err := config.Save(resolvedPath, cfg); err != nil {
		return fmt.Errorf("保存配置文件失败: %w", err)
	}
	logger.Success("配置文件保存成功: %s (权限: 0600)", resolvedPath)

	fmt.Fprintln(out)
	_, _ = runPreflight(cfg, true)

	fmt.Fprintln(out, "========================================================")
	fmt.Fprintln(out, "🎉 服务端初始化完成！")
	fmt.Fprintln(out, "接下来请直接运行一键全量部署:")
	fmt.Fprintln(out, "   singctl sr install")
	fmt.Fprintln(out, "========================================================")
	return nil
}
