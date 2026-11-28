//go:build !lite

// 文件职责：服务端首次交互/非交互初始化向导（确定项零打断自动采纳、仅二义性/缺失项发问、强制 SSH 公钥确认、Clack UI 与 3 秒自动部署倒计时）。
package cmd

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"singctl/configs"
	"singctl/internal/common/tui"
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
	Deploy         bool
	Verbose        bool
}

// ServerInitDeps 封装初始化向导的显式 I/O 与外部依赖，方便单测全量 Mock 与隔离。
type ServerInitDeps struct {
	In               io.Reader
	Out              io.Writer
	DetectPublicIP   func() (ipv4, ipv6 string)
	DetectNodeTag    func(ip string) string
	CFClient         *fleet.CloudflareDNSClient
	LookupIP         func(host string) ([]net.IP, error)
	AuthKeysPaths    []string
	RunPreflight     func(cfg *config.Config, fixBBR bool) (*deploy.PreflightReport, error)
	DeployFunc       func() error
	EnvCFToken       func() string
	CountdownSeconds int
	NoDelay          bool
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

func resolveTokenCandidate(ui *tui.UI, ctx context.Context, cfClient *fleet.CloudflareDNSClient, flags ServerInitFlags, existingToken, existingDomain string, envCFToken func() string) (cfToken string, zones []fleet.CFZone, verified bool, err error) {
	presetToken := strings.TrimSpace(flags.CFToken)
	if presetToken == "" && envCFToken != nil {
		if envTok := strings.TrimSpace(envCFToken()); ValidateCFTokenFormat(envTok) == nil {
			presetToken = envTok
		}
	}
	if presetToken == "" && existingToken != "" {
		presetToken = existingToken
	}

	if presetToken != "" {
		if fErr := ValidateCFTokenFormat(presetToken); fErr != nil {
			if flags.CFToken != "" || flags.AutoYes {
				return "", nil, false, fErr
			}
			presetToken = ""
		}
	}

	if presetToken != "" {
		var ok bool
		var msg string
		_ = ui.Spin(ctx, "正在在线校验现有 Cloudflare Token 与域名列表...", func() error {
			ok, msg = cfClient.VerifyToken(ctx, presetToken)
			if ok {
				if listed, zErr := cfClient.ListActiveZones(ctx, presetToken); zErr == nil {
					zones = listed
				}
			}
			return nil
		})
		if ok {
			ui.Done("Cloudflare Token 已自动验证通过", fmt.Sprintf("%s (%s)", msg, tui.MaskSecret(presetToken)))
			return presetToken, zones, true, nil
		}
		if flags.AutoYes {
			if strings.TrimSpace(flags.Domain) == "" && existingDomain == "" {
				return "", nil, false, fmt.Errorf("Cloudflare API Token 在线校验失败且未指定 --domain: %s", msg)
			}
			logger.Warn("Cloudflare API Token 校验警告: %s", msg)
			return presetToken, nil, false, nil
		}
		ui.Warn(fmt.Sprintf("已保存的 Cloudflare Token 验证未通过 (%s)，请重新输入", msg))
	}

	if flags.AutoYes {
		return "", nil, false, fmt.Errorf("非交互模式未提供有效 Cloudflare API Token")
	}

	ui.Callout("获取 Cloudflare Token (约 30 秒)",
		"1. 打开 "+ui.Link("dash.cloudflare.com", "https://dash.cloudflare.com/profile/api-tokens"),
		"2. Create Token -> 模板「Edit zone DNS」-> Zone Resources 选 All zones",
		"3. 复制粘贴到下方 ("+ui.Danger("勿填 37 位 Global API Key")+")",
	)

	var pendingToken string
	for {
		input, ok := ui.PromptSecret("请输入 Cloudflare API Token (cf_dns_key)", "")
		if !ok {
			if pendingToken != "" {
				return pendingToken, nil, false, nil
			}
			return "", nil, false, fmt.Errorf("未读取到 Cloudflare API Token 输入")
		}
		if strings.EqualFold(input, "ignore") && pendingToken != "" {
			ui.Warn("已跳过 Cloudflare 在线校验，将切换手动填写节点域名")
			return pendingToken, nil, false, nil
		}
		cand := input
		if strings.EqualFold(input, "r") && pendingToken != "" {
			cand = pendingToken
		}
		if fErr := ValidateCFTokenFormat(cand); fErr != nil {
			ui.Error(fErr.Error())
			continue
		}

		pendingToken = cand
		var vOK bool
		var vMsg string
		var zErr error
		_ = ui.Spin(ctx, "正在在线校验 Token 并拉取可管理根域名...", func() error {
			vOK, vMsg = cfClient.VerifyToken(ctx, cand)
			if vOK {
				zones, zErr = cfClient.ListActiveZones(ctx, cand)
			}
			return nil
		})
		if !vOK {
			ui.Error(vMsg + "（直接粘贴新 Token，输入 r 重试，或输入 ignore 跳过在线校验）")
			continue
		}
		if zErr != nil {
			ui.Warn(fmt.Sprintf("Token 有效但读取根域名列表失败 (%v)，将切换手动填写域名", zErr))
			zones = nil
		} else {
			ui.Done("Cloudflare Token 校验通过", fmt.Sprintf("检测到 %d 个可用根域名", len(zones)))
		}
		return cand, zones, true, nil
	}
}

func resolveManualDomain(ui *tui.UI, readerLookup func(host string) ([]net.IP, error), existingDomain, primaryIP, recTypeLabel string, autoYes bool) (string, error) {
	if existingDomain != "" {
		return existingDomain, nil
	}
	if autoYes {
		return "", fmt.Errorf("节点域名 (node_domain) 不能为空")
	}

	for {
		domainIn, ok := ui.PromptLine("请输入节点主域名 (例如 los.cdn.example.com)", "")
		if !ok || domainIn == "" {
			if !ok {
				return "", fmt.Errorf("节点域名 (node_domain) 不能为空")
			}
			ui.Error("节点域名不能为空")
			continue
		}
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domainIn)), ".")
		for {
			ips, lErr := readerLookup(clean)
			if lErr != nil || len(ips) == 0 {
				if primaryIP != "" {
					ui.Warn(fmt.Sprintf("域名 [%s] 暂未解析；请在 Cloudflare 添加 %s 记录 → %s (仅 DNS 灰云)", clean, recTypeLabel, primaryIP))
				} else {
					ui.Warn(fmt.Sprintf("域名 [%s] 暂未解析 (%v)", clean, lErr))
				}
				ans, retryOK := ui.PromptLine("配好后直接 [回车] 重测，或输入 s 跳过检测", "retry")
				if !retryOK || strings.EqualFold(ans, "s") || strings.EqualFold(ans, "skip") {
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
				ui.Warn(fmt.Sprintf("检测到 [%s] 开启了 Cloudflare 小黄云代理！请关闭代理改为【仅 DNS 灰云】", clean))
				ans, retryOK := ui.PromptLine("改好后直接 [回车] 重测，或输入 s 跳过检测", "retry")
				if !retryOK || strings.EqualFold(ans, "s") || strings.EqualFold(ans, "skip") {
					break
				}
				continue
			}
			ui.Done("手动域名 DNS 校验通过", fmt.Sprintf("%s → %v", clean, ips))
			break
		}
		return clean, nil
	}
}

func provisionGreyCloudDNS(ctx context.Context, ui *tui.UI, cfClient *fleet.CloudflareDNSClient, cfVerified bool, cfToken, autoTag, domain, substoreDomain, primaryIP, recTypeLabel string, zones []fleet.CFZone) string {
	if !cfVerified || primaryIP == "" {
		return domain
	}
	if resolveZoneForHost(zones, domain) != nil {
		var provDomain string
		var pErr error
		_ = ui.Spin(ctx, fmt.Sprintf("正在配置灰云 DNS (%s)...", domain), func() error {
			provDomain, _, pErr = cfClient.ProvisionNodeDNS(ctx, cfToken, "", autoTag, domain, primaryIP)
			return nil
		})
		if pErr != nil {
			ui.Warn(fmt.Sprintf("自动写入 Cloudflare DNS 解析失败 (%s → %s): %v", domain, primaryIP, pErr))
		} else {
			domain = provDomain
			ui.Done("灰云 DNS 已自动配置", fmt.Sprintf("%s → %s (%s, proxied=false)", domain, primaryIP, recTypeLabel))
		}
	}
	if substoreDomain != "" && substoreDomain != domain && resolveZoneForHost(zones, substoreDomain) != nil {
		if _, _, sErr := cfClient.ProvisionNodeDNS(ctx, cfToken, "", autoTag+"-sub", substoreDomain, primaryIP); sErr == nil {
			ui.Done("订阅域名灰云 DNS 已同步", fmt.Sprintf("%s → %s", substoreDomain, primaryIP))
		}
	}
	return domain
}

func editAdvancedServerOptions(ui *tui.UI, cfg *config.Config, selectedZoneName string) bool {
	ui.Step("自定义高级参数（直接回车保留当前值）")

	tag, _ := ui.PromptLine("节点地区标识 (node_tag)", cfg.Server.NodeTag)
	tag = strings.Trim(initSafeLabelRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(tag)), "-"), "-")
	if tag == "" {
		tag = cfg.Server.NodeTag
	}

	domPromptHint := cfg.Server.GetNodeDomain()
	domIn, _ := ui.PromptLine("节点域名（可填完整域名或短前缀如 sg2）", domPromptHint)
	newDomain := ResolveInitDomainInput(domIn, domPromptHint, selectedZoneName)
	if newDomain == "" {
		newDomain = domPromptHint
	}

	sniIn, _ := ui.PromptLine("Reality 伪装域名 SNI", cmp.Or(cfg.Server.Sni, "swdist.apple.com"))
	if strings.TrimSpace(sniIn) == "" {
		sniIn = "swdist.apple.com"
	}

	subDefault := cfg.Server.SubstoreDomain
	subIn, _ := ui.PromptLine("订阅聚合专属域名（可选，回车留空与主域名共用）", subDefault)
	subIn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(subIn)), ".")

	adminDefault := cfg.Server.GetWebAdminUsername()
	if adminDefault == "" || adminDefault == "admin" {
		adminDefault = "singctl"
	}
	adminIn, _ := ui.PromptLine("Web 管理面板用户名（禁止默认 admin）", adminDefault)
	if strings.TrimSpace(adminIn) == "" || strings.EqualFold(strings.TrimSpace(adminIn), "admin") {
		adminIn = adminDefault
	}

	domainChanged := newDomain != cfg.Server.GetNodeDomain() || (subIn != "" && subIn != cfg.Server.SubstoreDomain)
	cfg.Server.NodeTag = tag
	cfg.Server.NodeDomain = newDomain
	cfg.Server.Sni = strings.TrimSpace(sniIn)
	cfg.Server.SubstoreDomain = subIn
	cfg.Server.WebAdmin.Username = strings.TrimSpace(adminIn)
	return domainChanged
}

// RunServerInitWizard 执行服务端向导式初始化配置（确定项静默采纳、仅二义性/缺失项交互、强制确认 SSH 公钥、3 秒倒计时自动部署）。
func RunServerInitWizard(ctx context.Context, resolvedPath string, flags ServerInitFlags, deps ServerInitDeps) error {
	if ctx == nil {
		ctx = context.Background()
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
	envCFToken := deps.EnvCFToken
	if envCFToken == nil {
		envCFToken = func() string { return os.Getenv("CF_DNS_KEY") }
	}

	var inReader io.Reader = deps.In
	if !flags.AutoYes && inReader == nil {
		if tty, err := os.Open("/dev/tty"); err == nil {
			defer tty.Close()
			inReader = tty
		} else {
			inReader = os.Stdin
		}
	}
	outWriter := deps.Out
	if outWriter == nil {
		outWriter = os.Stdout
	}
	ui := tui.New(inReader, outWriter)
	ui.NoDelay = deps.NoDelay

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

	if !flags.AutoYes {
		ui.Banner("SingCtl 服务端部署向导", "确定项自动采纳 · 仅缺省或歧义时询问 · SSH 防锁死必核对")
	}

	// Step 0: 自动探测公网 IP 与地区代号（确定即采纳，零打断）
	var pubIPv4, pubIPv6 string
	_ = ui.Spin(ctx, "正在探测公网 IP 与机房地区代号...", func() error {
		pubIPv4, pubIPv6 = detectIP()
		return nil
	})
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

	if !flags.AutoYes {
		var details []string
		if pubIPv4 != "" {
			details = append(details, fmt.Sprintf("公网 IPv4: %s  ·  地区代号: %s (自动采纳)", pubIPv4, autoTag))
		} else if pubIPv6 == "" {
			details = append(details, fmt.Sprintf("公网 IP: 暂未探测到  ·  地区代号: %s", autoTag))
		}
		if pubIPv6 != "" {
			details = append(details, fmt.Sprintf("公网 IPv6: %s", pubIPv6))
		}
		details = append(details, "安全组放行提示: 443/TCP · 443/UDP (Hysteria2) · 80/TCP")
		ui.Done("环境自检完成", details...)
	}

	// Step 1: Cloudflare API Token（有效复用，缺失/失效时提示）
	cfToken, zones, cfVerified, err := resolveTokenCandidate(ui, ctx, cfClient, flags, existingToken, existingDomain, envCFToken)
	if err != nil {
		return err
	}

	// Step 2: 节点域名自动决策（唯一根域直接分配 <tag>.cdn.<zone>，多根域仅选主域）
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(flags.Domain)), ".")
	selectedZone := (*fleet.CFZone)(nil)
	if domain != "" {
		selectedZone = resolveZoneForHost(zones, domain)
	} else if len(zones) > 0 {
		if len(zones) == 1 || flags.AutoYes {
			cp := zones[0]
			cp.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cp.Name)), ".")
			selectedZone = &cp
			ui.Done("已自动选定 Cloudflare 根域名", selectedZone.Name)
		} else {
			ui.NoticeStep("发现多个 Cloudflare 根域名，请选择节点归属")
			opts := make([]tui.SelectOption, 0, len(zones))
			for _, z := range zones {
				zn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z.Name)), ".")
				opts = append(opts, tui.SelectOption{
					Label: zn,
					Hint:  fmt.Sprintf("→ 将自动分配 %s.cdn.%s", autoTag, zn),
				})
			}
			idx, ok := ui.PromptSelect("请选择要绑定的根域名", opts, 0)
			if !ok {
				idx = 0
			}
			cp := zones[idx]
			cp.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cp.Name)), ".")
			selectedZone = &cp
			ui.Done("已选定根域名", selectedZone.Name)
		}

		if existingDomain != "" && resolveZoneForHost([]fleet.CFZone{*selectedZone}, existingDomain) != nil {
			domain = existingDomain
		} else {
			domain = fmt.Sprintf("%s.cdn.%s", autoTag, selectedZone.Name)
			if primaryIP != "" {
				if cand, _, sErr := cfClient.SuggestFreeSubdomain(ctx, cfToken, selectedZone.ID, selectedZone.Name, autoTag, primaryIP); sErr == nil && cand != "" {
					domain = cand
				}
			}
		}
	} else {
		domain, err = resolveManualDomain(ui, lookupIP, existingDomain, primaryIP, recTypeLabel, flags.AutoYes)
		if err != nil {
			return err
		}
	}
	if domain == "" {
		return fmt.Errorf("节点域名 (node_domain) 不能为空")
	}

	// Step 3: 默认参数全自动采纳（可通过总览卡按 e 修改）
	sni := cmp.Or(strings.TrimSpace(flags.SNI), strings.TrimSpace(cfg.Server.Sni), "swdist.apple.com")
	substoreDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(flags.SubstoreDomain)), ".")
	if substoreDomain == "" {
		curSub := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Server.SubstoreDomain)), ".")
		if curSub != "" && curSub != existingDomain {
			substoreDomain = curSub
		}
	}
	adminUser := strings.TrimSpace(flags.AdminUser)
	if adminUser == "" {
		curUser := strings.TrimSpace(cfg.Server.GetWebAdminUsername())
		if curUser != "" && !strings.EqualFold(curUser, "admin") {
			adminUser = curUser
		} else {
			adminUser = "singctl"
		}
	}

	// 自动写入 Cloudflare 灰云 DNS
	domain = provisionGreyCloudDNS(ctx, ui, cfClient, cfVerified, cfToken, autoTag, domain, substoreDomain, primaryIP, recTypeLabel, zones)

	// Step 4: 强制人工核对 SSH 公钥（防锁死铁律：交互模式永远不静默跳过）
	sshCount, sshTargetPath, err := confirmSSHPublicKeys(ui, deps.AuthKeysPaths, flags.AutoYes)
	if err != nil {
		return err
	}

	// 写入配置 (0600)
	cfg.Server.NodeDomain = domain
	cfg.Server.CFDNSKey = cfToken
	cfg.Server.NodeTag = autoTag
	cfg.Server.Sni = sni
	cfg.Server.SubstoreDomain = substoreDomain
	cfg.Server.WebAdmin.Username = adminUser
	cfg.Server.EnsureWebAdminCredentials()

	saveConfig := func() error {
		if !cfg.HasRealSubs() {
			_ = os.MkdirAll(filepath.Dir(resolvedPath), 0755)
			_ = os.WriteFile(resolvedPath, configs.ServerConfigYAML, 0600)
		}
		return config.Save(resolvedPath, cfg)
	}
	if err := saveConfig(); err != nil {
		return fmt.Errorf("保存配置文件失败: %w", err)
	}

	// Step 5: 渲染部署方案总览卡 + 3 秒自动推进倒计时（e 编辑高级项 / q 仅保存退出）
	countdownSec := deps.CountdownSeconds
	if countdownSec <= 0 {
		countdownSec = 3
	}
	selectedZoneName := ""
	if selectedZone != nil {
		selectedZoneName = selectedZone.Name
	}

	for {
		dnsDesc := cfg.Server.GetNodeDomain()
		if cfVerified && primaryIP != "" && resolveZoneForHost(zones, dnsDesc) != nil {
			dnsDesc = fmt.Sprintf("%s → %s (灰云已配)", dnsDesc, primaryIP)
		}
		sshDesc := fmt.Sprintf("已人工核对 (%d 把, %s)", sshCount, sshTargetPath)
		if sshCount == 0 {
			sshDesc = "⚠️ 未写入公钥 (部署前请确认 authorized_keys)"
		}
		webPanel := fmt.Sprintf("https://%s (用户: %s)", cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain()), cfg.Server.GetWebAdminUsername())
		ui.SummaryCard("部署方案总览", [][2]string{
			{"节点域名", dnsDesc},
			{"地区标识", cfg.Server.NodeTag},
			{"Reality SNI", cfg.Server.Sni},
			{"Web 面板", webPanel},
			{"SSH 防锁死", sshDesc},
			{"安全组放行", "443/TCP · 443/UDP (Hysteria2) · 80/TCP"},
		})

		if flags.AutoYes {
			break
		}
		promptText := "自动继续完成初始化并保存配置"
		if flags.Deploy {
			promptText = "自动开始四核组件全量部署"
		}
		act := ui.CountdownConfirm(ctx, countdownSec, promptText)
		if act == tui.ActionQuit {
			ui.Done("配置已安全保存 (0600)，暂不执行组件部署", "确认无误后可随时运行: singctl sr install")
			return nil
		}
		if act == tui.ActionEdit {
			if editAdvancedServerOptions(ui, cfg, selectedZoneName) {
				cfg.Server.NodeDomain = provisionGreyCloudDNS(
					ctx, ui, cfClient, cfVerified, cfToken, cfg.Server.NodeTag,
					cfg.Server.NodeDomain, cfg.Server.SubstoreDomain, primaryIP, recTypeLabel, zones,
				)
			}
			if err := saveConfig(); err != nil {
				return fmt.Errorf("更新配置文件失败: %w", err)
			}
			continue
		}
		break
	}

	logger.Success("配置文件保存成功: %s (权限: 0600)", resolvedPath)
	_, _ = runPreflight(cfg, true)

	if flags.Deploy && deps.DeployFunc != nil {
		return deps.DeployFunc()
	}

	ui.Done("服务端初始化就绪", "下一步执行一键全量部署: singctl sr install")
	return nil
}
