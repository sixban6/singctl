// 文件职责：负责 Fleet 新机纳管预检方案推导（BootstrapPlan）、嵌入式 POSIX 安装/SSH 加固脚本渲染与无人值守初始化流程。
package fleet

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"singctl/internal/constant"
	"strings"
	"text/template"
	"time"
)

var (
	//go:embed scripts/ssh_stage1.sh
	sshStage1Script string
	//go:embed scripts/ssh_rollback.sh
	sshRollbackScript string
	//go:embed scripts/ssh_finalize.sh
	sshFinalizeScript string
	//go:embed scripts/bootstrap_install.sh
	bootstrapInstallScript string
	sshStage1Tmpl          = template.Must(template.New("ssh_stage1").Parse(sshStage1Script))
	sshRollbackTmpl        = template.Must(template.New("ssh_rollback").Parse(sshRollbackScript))
	sshFinalizeTmpl        = template.Must(template.New("ssh_finalize").Parse(sshFinalizeScript))
	bootstrapInstallTmpl   = template.Must(template.New("bootstrap_install").Parse(bootstrapInstallScript))
)

func execScriptTemplate(tmpl *template.Template, data any) string {
	var buf bytes.Buffer
	_ = tmpl.Execute(&buf, data)
	return buf.String()
}
func RenderSSHStage1Script(keysB64 string, targetPort int, portDirectives string) string {
	return execScriptTemplate(sshStage1Tmpl, struct {
		KeysB64        string
		TargetPort     int
		PortDirectives string
	}{KeysB64: keysB64, TargetPort: targetPort, PortDirectives: portDirectives})
}
func RenderSSHRollbackScript(rbPortDirectives string) string {
	return execScriptTemplate(sshRollbackTmpl, struct{ RBPortDirectives string }{RBPortDirectives: rbPortDirectives})
}
func RenderSSHFinalizeScript(finalPortDirectives string, oldPort, targetPort int) string {
	return execScriptTemplate(sshFinalizeTmpl, struct {
		FinalPortDirectives string
		OldPort, TargetPort int
	}{FinalPortDirectives: finalPortDirectives, OldPort: oldPort, TargetPort: targetPort})
}
func RenderBootstrapInstallScript(repoURL, cfgB64 string, sshPort, hy2Port, vlessPort int) string {
	envPrefix := fmt.Sprintf("SSH_PORT=%d ", sshPort)
	if hy2Port > 0 && hy2Port != 443 {
		envPrefix += fmt.Sprintf("HY2_PORT=%d ", hy2Port)
	}
	if vlessPort > 0 && vlessPort != 443 {
		envPrefix += fmt.Sprintf("VLESS_PORT=%d ", vlessPort)
	}
	return execScriptTemplate(bootstrapInstallTmpl, struct{ RepoURL, CfgB64, InstallEnvPrefix string }{RepoURL: repoURL, CfgB64: cfgB64, InstallEnvPrefix: envPrefix})
}
func (m *Manager) GetBootstrapDefaults(ctx context.Context) BootstrapDefaults {
	cfg := m.loadMasterConfig()
	masterDom := strings.TrimSpace(cfg.Server.GetNodeDomain())
	hasCF := strings.TrimSpace(cfg.Server.CFDNSKey) != ""
	rootZone := guessRootDomain(masterDom)
	if hasCF && m.CFClient != nil {
		zCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if z, err := m.CFClient.FindZone(zCtx, cfg.Server.CFDNSKey, masterDom, false); err == nil && z != nil {
			rootZone = z.Name
		}
		cancel()
	}
	return BootstrapDefaults{HasMasterCFToken: hasCF, MasterNodeDomain: masterDom, SuggestedRootZone: rootZone, DefaultSNI: cmp.Or(strings.TrimSpace(cfg.Server.Sni), "swdist.apple.com"), DefaultTargetSSHPort: DefaultTargetSSHPort, Hy2Up: cmp.Or(cfg.Hy2.Up, 50), Hy2Down: cmp.Or(cfg.Hy2.Down, 300)}
}
func guessRootDomain(d string) string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if d == "" || d == "node.yourdomain.com" || d == "node.example.com" {
		return ""
	}
	if parts := strings.Split(d, "."); len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return d
}

type BootstrapPlan struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Host             string `json:"host"`
	Domain           string `json:"domain"`
	DomainAutoDerive bool   `json:"domainAutoDerive"`
	CFDNSKey         string `json:"-"`
	InheritCFToken   bool   `json:"inheritCfToken"`
	MasterDomain     string `json:"masterDomain,omitempty"`
	SNI              string `json:"sni"`
	SubstoreDomain   string `json:"substoreDomain,omitempty"`
	MirrorURL        string `json:"mirrorUrl"`
	Hy2Up            int    `json:"hy2Up"`
	Hy2Down          int    `json:"hy2Down"`
	NodeTag          string `json:"nodeTag"`
	Hy2Port          int    `json:"hy2Port"`
	VlessPort        int    `json:"vlessPort"`
	TargetSSHPort    int    `json:"targetSshPort"`
}

func validPortOr(p, def int) int {
	if p <= 0 || p > 65535 {
		return def
	}
	return p
}
func (m *Manager) PreviewBootstrapNode(ctx context.Context, in BootstrapInput) (BootstrapPlan, error) {
	reqID, rawHostInput, reqHost := strings.ToLower(strings.TrimSpace(in.ID)), cmp.Or(strings.TrimSpace(in.Host), strings.TrimSpace(in.SSHAlias)), normalizeFleetTargetHost(in.Host)
	var existingNodes []Node
	if m.Store != nil {
		if existing, err := m.Store.List(); err == nil {
			existingNodes = existing
		}
	}
	var matchedByID, matchedByHost *Node
	for i := range existingNodes {
		n := &existingNodes[i]
		if reqID != "" && strings.EqualFold(strings.TrimSpace(n.ID), reqID) {
			matchedByID = n
		}
		if nHost := normalizeFleetTargetHost(n.Host); reqHost != "" && nHost != "" && nHost == reqHost {
			matchedByHost = n
		} else if in.Host == "" && strings.TrimSpace(in.SSHAlias) != "" && strings.EqualFold(strings.TrimSpace(n.SSHAlias), strings.TrimSpace(in.SSHAlias)) {
			matchedByHost = n
		}
	}
	if matchedByID != nil && matchedByHost != nil && !strings.EqualFold(matchedByID.ID, matchedByHost.ID) {
		return BootstrapPlan{}, fmt.Errorf("指定代号 %q 与目标主机 %s 分别属于不同已纳管节点 (%s vs %s)", in.ID, cmp.Or(reqHost, rawHostInput), matchedByID.ID, matchedByHost.ID)
	}
	matchedNode := cmp.Or(matchedByID, matchedByHost)
	if matchedNode != nil && !in.Reprovision {
		return BootstrapPlan{}, fmt.Errorf("节点 %s (%s) 已在舰队清单中纳管：若服务器未重装系统、仅需修复网关或终端服务，请直接登录节点执行修复（如 'singctl sr term install' / 'singctl sr doctor'）；若该 VPS 已重装空白系统需原地重开并轮换凭据，请显式加上 --reprovision 参数", matchedNode.ID, cmp.Or(strings.TrimSpace(matchedNode.Host), matchedNode.Name))
	}
	if matchedNode != nil && in.Reprovision {
		in.ID, in.Name = cmp.Or(strings.TrimSpace(in.ID), matchedNode.ID), cmp.Or(strings.TrimSpace(in.Name), matchedNode.Name)
		if rawHostInput == "" {
			in.Host, in.SSHAlias = matchedNode.Host, matchedNode.SSHAlias
			rawHostInput = cmp.Or(strings.TrimSpace(in.Host), strings.TrimSpace(in.SSHAlias))
		}
		if strings.TrimSpace(in.NodeDomain) == "" && strings.TrimSpace(matchedNode.Domain) != "" {
			in.NodeDomain = matchedNode.Domain
		}
	}
	if err := ValidateHostTarget(rawHostInput); err != nil {
		return BootstrapPlan{}, err
	}
	masterCfg := m.loadMasterConfig()
	masterDom := strings.TrimSpace(masterCfg.Server.GetNodeDomain())
	if masterDom == "node.yourdomain.com" || masterDom == "node.example.com" {
		masterDom = ""
	}
	takenIDs := make(map[string]bool)
	if mTag := strings.ToLower(strings.TrimSpace(masterCfg.Server.NodeTag)); mTag != "" {
		takenIDs[mTag] = true
	}
	for _, n := range existingNodes {
		if !(in.Reprovision && matchedNode != nil && strings.EqualFold(n.ID, matchedNode.ID)) {
			takenIDs[strings.ToLower(strings.TrimSpace(n.ID))] = true
		}
	}
	var geo GeoInfo
	if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.Name) == "" {
		prober := m.GeoProber
		if prober == nil {
			prober = DefaultGeoProber
		}
		if strings.TrimSpace(in.Host) != "" {
			geo = prober(ctx, in.Host)
		} else {
			geo = GeoInfo{Tag: "node", DisplayName: "边缘节点"}
		}
	}
	allocID, allocName := AllocateUniqueIDAndName(in.ID, in.Name, geo.Tag, geo.DisplayName, takenIDs)
	if !validNodeIDRe.MatchString(allocID) {
		return BootstrapPlan{}, fmt.Errorf("无效的子节点代号 %q (仅允许字母、数字、连字符和下划线，最长 32 位)", allocID)
	}
	explicitCF, masterCF := cmp.Or(strings.TrimSpace(in.CFDNSKey), strings.TrimSpace(os.Getenv("CF_DNS_API_TOKEN"))), strings.TrimSpace(masterCfg.Server.CFDNSKey)
	cfKey := cmp.Or(explicitCF, masterCF)
	if cfKey == "" {
		return BootstrapPlan{}, errors.New("未检测到 Cloudflare DNS API Token：主控 /etc/singctl/singctl.yaml 未配置 cf_dns_key，请通过 --cf-token 传入")
	}
	explicitDom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.NodeDomain)), ".")
	domainAuto, resolvedDom := false, explicitDom
	if explicitDom != "" {
		if unsafeHostChars.MatchString(explicitDom) {
			return BootstrapPlan{}, errors.New("节点域名包含非法字符")
		}
	} else {
		domainAuto = true
		rootZone := guessRootDomain(masterDom)
		if m.CFClient != nil {
			zCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if z, zErr := m.CFClient.FindZone(zCtx, cfKey, masterDom, false); zErr == nil && z != nil {
				rootZone = z.Name
			}
			cancel()
		}
		if rootZone != "" {
			resolvedDom = FormatAutoCDNSubdomain(allocID, rootZone)
		}
	}
	return BootstrapPlan{
		ID: allocID, Name: allocName, Host: rawHostInput, Domain: resolvedDom, DomainAutoDerive: domainAuto,
		CFDNSKey: cfKey, InheritCFToken: explicitCF == "" && masterCF != "", MasterDomain: masterDom,
		SNI:            cmp.Or(strings.TrimSpace(in.SNI), strings.TrimSpace(masterCfg.Server.Sni), "swdist.apple.com"),
		SubstoreDomain: cmp.Or(strings.TrimSpace(in.SubstoreDomain), resolvedDom),
		MirrorURL:      cmp.Or(strings.TrimSpace(masterCfg.GitHub.MirrorURL), "https://gh-proxy.com"),
		Hy2Up:          cmp.Or(masterCfg.Hy2.Up, 50), Hy2Down: cmp.Or(masterCfg.Hy2.Down, 300),
		NodeTag:   cmp.Or(strings.TrimSpace(in.NodeTag), allocID),
		Hy2Port:   validPortOr(in.Hy2Port, 443),
		VlessPort: validPortOr(in.VlessPort, 443), TargetSSHPort: validPortOr(in.TargetSSHPort, DefaultTargetSSHPort),
	}, nil
}
func (m *Manager) BootstrapNode(ctx context.Context, in BootstrapInput) (NodeActionResult, error) {
	var prevReprovisionNode *Node
	reprovisionOrigDomain, reprovisionAutoDNS := strings.TrimSpace(in.NodeDomain) == "", false
	plan, err := m.PreviewBootstrapNode(ctx, in)
	if err != nil {
		return NodeActionResult{}, err
	}
	in.ID, in.Name = plan.ID, plan.Name
	if strings.TrimSpace(in.Host) == "" && strings.TrimSpace(in.SSHAlias) == "" {
		in.Host = plan.Host
	}
	if in.Reprovision && m.Store != nil {
		if prev, ok, _ := m.Store.Get(plan.ID); ok {
			prevCopy := prev
			prevReprovisionNode = &prevCopy
			reprovisionAutoDNS = prev.DNSAutoManaged && reprovisionOrigDomain && strings.TrimSpace(prev.Domain) != ""
		}
	}
	initialNode, err := NormalizeUpsertInput(in.UpsertInput)
	if err != nil {
		return NodeActionResult{}, err
	}
	if initialNode.AuthType == AuthKeyFile && initialNode.KeyPath == "" {
		initialNode.KeyPath = defaultLocalSSHKeyPath()
	}
	if initialNode.AuthType == AuthInlineKey {
		if initialNode, err = m.Store.Upsert(in.UpsertInput); err != nil {
			return NodeActionResult{}, err
		}
	}
	upsertIn, sshHardenedMsg := in.UpsertInput, ""
	if shouldHardenBootstrapSSH(in, initialNode.AuthType) {
		hardenedNode, hErr := m.hardenBootstrapSSH(ctx, initialNode, plan.TargetSSHPort, in.ExtraAuthorizedKeys)
		if hErr != nil {
			return NodeActionResult{ID: initialNode.ID, Name: initialNode.Name, Message: "SSH 安全基线加固未完成: " + hErr.Error()}, nil
		}
		if initialNode.AuthType == AuthInlineKey {
			_ = os.Remove(filepath.Join(m.Store.KeysDir, initialNode.ID+".pem"))
		}
		upsertIn.Port, upsertIn.AuthType, upsertIn.KeyPath, upsertIn.Password, upsertIn.PrivateKey = hardenedNode.Port, AuthKeyFile, hardenedNode.KeyPath, "", ""
		sshHardenedMsg = fmt.Sprintf("（SSH 已收敛至 %d 免密并禁用密码）", hardenedNode.Port)
	}
	finalDomain, dnsAutoManaged, dnsMsg := plan.Domain, false, ""
	explicitDNSArg := in.NodeDomain
	if explicitDNSArg == "" && in.Reprovision && prevReprovisionNode != nil {
		explicitDNSArg = strings.TrimSpace(prevReprovisionNode.Domain)
	}
	if !in.SkipDNS && m.CFClient != nil && strings.TrimSpace(in.Host) != "" {
		dnsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		provDom, autoManaged, dnsErr := m.CFClient.ProvisionNodeDNS(dnsCtx, plan.CFDNSKey, plan.MasterDomain, plan.ID, explicitDNSArg, in.Host)
		cancel()
		if dnsErr != nil && plan.DomainAutoDerive {
			return NodeActionResult{}, fmt.Errorf("自动创建 Cloudflare DNS 解析失败: %w", dnsErr)
		}
		if dnsErr == nil && provDom != "" {
			finalDomain, dnsAutoManaged = provDom, autoManaged || reprovisionAutoDNS
			if dnsAutoManaged {
				dnsMsg = fmt.Sprintf("（DNS %s 已自动绑定灰云解析）", finalDomain)
			}
		}
	}
	if finalDomain == "" {
		return NodeActionResult{}, errors.New("无法自动推导节点域名，请通过 --domain 显式指定")
	}
	upsertIn.Domain, upsertIn.Hy2Port, upsertIn.VlessPort, upsertIn.DNSAutoManaged = finalDomain, plan.Hy2Port, plan.VlessPort, &dnsAutoManaged
	node, err := m.Store.Upsert(upsertIn)
	if err != nil {
		return NodeActionResult{}, err
	}
	portYAML := ""
	if plan.Hy2Port > 0 && plan.Hy2Port != 443 {
		portYAML += fmt.Sprintf("  hy2_port: %d\n", plan.Hy2Port)
	}
	if plan.VlessPort > 0 && plan.VlessPort != 443 {
		portYAML += fmt.Sprintf("  vless_port: %d\n", plan.VlessPort)
	}
	yamlContent := fmt.Sprintf("server:\n  node_tag: %q\n  node_domain: %q\n%s  substore_domain: %q\n  cf_dns_key: %q\n  sni: %q\n  web_terminal:\n    ssh_port: %d\n",
		plan.NodeTag, finalDomain, portYAML, cmp.Or(strings.TrimSpace(in.SubstoreDomain), finalDomain), plan.CFDNSKey, plan.SNI, node.Port)
	bootstrapScript := RenderBootstrapInstallScript(constant.GitHubRepoURL, base64.StdEncoding.EncodeToString([]byte(yamlContent)), node.Port, plan.Hy2Port, plan.VlessPort)
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, rtt, runErr := m.runner()(callCtx, node, bootstrapScript); runErr != nil {
		_, _ = m.Store.UpdateRuntimeState(node.ID, func(n *Node) { n.Online, n.LastError = false, runErr.Error() })
		return NodeActionResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, Message: "远端自动化部署失败: " + runErr.Error()}, nil
	}
	syncRes := m.syncNodeObj(ctx, node)
	if syncRes.Success {
		syncRes.Message = fmt.Sprintf("新机 [%s] 自动化部署成功%s%s，已纳管 %d 个节点至总订阅", node.ID, sshHardenedMsg, dnsMsg, syncRes.SyncedNodes)
	}
	return syncRes, nil
}
