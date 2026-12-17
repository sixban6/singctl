// 文件职责：负责 Fleet 节点清单（fleet.yaml / 历史 fleet.json 自动迁移）持久化、多认证凭据策略、灾备密钥净化与探测内存覆盖。
package fleet

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"regexp"
	"singctl/internal/common/fsx"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var validNodeIDRe, unsafeHostChars = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`), regexp.MustCompile(`[\s;|&$` + "`" + `\\'"]`)

const AuthKeyFile, AuthInlineKey, AuthSSHAlias, AuthPassword, fleetYAMLHeader = "key_file", "inline_key", "ssh_alias", "password", "# SingCtl 全球节点舰队清单 (由 singctl fleet 自动维护，支持人工查阅编辑，请保持 0600 权限)\n"

type Node struct {
	ID             string   `json:"id" yaml:"id"`
	Name           string   `json:"name" yaml:"name"`
	Host           string   `json:"host" yaml:"host"`
	Domain         string   `json:"domain,omitempty" yaml:"domain,omitempty"`
	Hy2Port        int      `json:"hy2Port,omitempty" yaml:"hy2_port,omitempty"`
	VlessPort      int      `json:"vlessPort,omitempty" yaml:"vless_port,omitempty"`
	DNSAutoManaged bool     `json:"dnsAutoManaged,omitempty" yaml:"dns_auto_managed,omitempty"`
	Port           int      `json:"port" yaml:"port"`
	User           string   `json:"user" yaml:"user"`
	AuthType       string   `json:"authType" yaml:"auth_type"`
	SSHAlias       string   `json:"sshAlias,omitempty" yaml:"ssh_alias,omitempty"`
	KeyPath        string   `json:"keyPath,omitempty" yaml:"key_path,omitempty"`
	Password       string   `json:"password,omitempty" yaml:"password,omitempty"`
	HasCredential  bool     `json:"hasCredential" yaml:"-"`
	Enabled        bool     `json:"enabled" yaml:"enabled"`
	AddedAt        string   `json:"addedAt,omitempty" yaml:"added_at,omitempty"`
	LastSyncAt     string   `json:"lastSyncAt,omitempty" yaml:"last_sync_at,omitempty"`
	LastProbeAt    string   `json:"lastProbeAt,omitempty" yaml:"last_probe_at,omitempty"`
	ProbeStatus    string   `json:"probeStatus,omitempty" yaml:"probe_status,omitempty"`
	CertDaysLeft   int      `json:"certDaysLeft,omitempty" yaml:"cert_days_left,omitempty"`
	Online         bool     `json:"online" yaml:"online"`
	LastError      string   `json:"lastError,omitempty" yaml:"last_error,omitempty"`
	LatencyMs      int      `json:"latencyMs" yaml:"latency_ms,omitempty"`
	SingctlVersion string   `json:"singctlVersion,omitempty" yaml:"singctl_version,omitempty"`
	DoctorScore    int      `json:"doctorScore" yaml:"doctor_score,omitempty"`
	DoctorSummary  string   `json:"doctorSummary,omitempty" yaml:"doctor_summary,omitempty"`
	CPULoad        string   `json:"cpuLoad,omitempty" yaml:"cpu_load,omitempty"`
	MemPercent     float64  `json:"memPercent" yaml:"mem_percent,omitempty"`
	BBREnabled              bool     `json:"bbrEnabled" yaml:"bbr_enabled,omitempty"`
	SyncedNodes             int      `json:"syncedNodes" yaml:"synced_nodes,omitempty"`
	Protocols               []string `json:"protocols,omitempty" yaml:"protocols,omitempty"`
	FirewallStatus          string   `json:"firewallStatus,omitempty" yaml:"firewall_status,omitempty"`
	FirewallTemplateVersion int      `json:"firewallTemplateVersion,omitempty" yaml:"firewall_template_version,omitempty"`
	FirewallDrifted         bool     `json:"firewallDrifted,omitempty" yaml:"firewall_drifted,omitempty"`
}

func (n Node) PublicView() Node {
	cp := n
	cp.HasCredential = cp.Password != "" || cp.KeyPath != "" || cp.SSHAlias != ""
	cp.Password = ""
	if cp.AuthType == AuthInlineKey {
		cp.KeyPath = ""
	}
	if cp.Protocols == nil {
		cp.Protocols = []string{}
	}
	return cp
}

type UpsertInput struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Host           string `json:"host"`
	Domain         string `json:"domain,omitempty"`
	Hy2Port        int    `json:"hy2Port,omitzero"`
	VlessPort      int    `json:"vlessPort,omitzero"`
	DNSAutoManaged *bool  `json:"dnsAutoManaged,omitzero"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	AuthType       string `json:"authType"`
	SSHAlias       string `json:"sshAlias"`
	KeyPath        string `json:"keyPath"`
	PrivateKey     string `json:"privateKey"`
	Password       string `json:"password"`
	Enabled        *bool  `json:"enabled,omitzero"`
}
type BootstrapInput struct {
	UpsertInput
	NodeDomain          string `json:"nodeDomain"`
	SubstoreDomain      string `json:"substoreDomain"`
	CFDNSKey            string `json:"cfDnsKey"`
	NodeTag             string `json:"nodeTag"`
	SNI                 string `json:"sni"`
	SkipDNS             bool   `json:"skipDns,omitzero"`
	HardenSSH           *bool  `json:"hardenSsh,omitzero"`
	TargetSSHPort       int    `json:"targetSshPort,omitzero"`
	ExtraAuthorizedKeys string `json:"extraAuthorizedKeys,omitzero"`
	Reprovision         bool   `json:"reprovision,omitzero"`
}
type BootstrapDefaults struct {
	HasMasterCFToken     bool   `json:"hasMasterCfToken"`
	MasterNodeDomain     string `json:"masterNodeDomain,omitempty"`
	SuggestedRootZone    string `json:"suggestedRootZone,omitempty"`
	DefaultSNI           string `json:"defaultSni"`
	DefaultTargetSSHPort int    `json:"defaultTargetSshPort"`
	Hy2Up                int    `json:"hy2Up"`
	Hy2Down              int    `json:"hy2Down"`
}
type fleetFileDoc struct {
	Version string `json:"version" yaml:"version"`
	Nodes   []Node `json:"nodes" yaml:"nodes"`
}
type probeMemOverlay struct {
	LastProbeAt   string
	LatencyMs     int
	LastPersisted time.Time
}
type fleetFileStatKey struct {
	path          string
	exists        bool
	size, modNano int64
}
type Store struct {
	FilePath, KeysDir string
	mu                sync.RWMutex
	probeMem          map[string]probeMemOverlay
	rev               atomic.Uint64
	diskParseCount    atomic.Int64
	cachedKey         fleetFileStatKey
	cachedRawNodes    []Node
	cachedRawValid    bool
}

func (s *Store) Revision() uint64 {
	if s == nil {
		return 0
	}
	return s.rev.Load()
}
func (s *Store) DiskParseCount() int64 {
	if s == nil {
		return 0
	}
	return s.diskParseCount.Load()
}
func (s *Store) ResetDiskParseCount() {
	if s != nil {
		s.diskParseCount.Store(0)
	}
}
func ResolveFleetFilePath(configPath string) string {
	if strings.TrimSpace(configPath) != "" {
		return filepath.Join(filepath.Dir(configPath), "fleet.yaml")
	}
	if st, err := os.Stat("/etc/singctl"); err == nil && st.IsDir() {
		return "/etc/singctl/fleet.yaml"
	}
	return filepath.Join(os.TempDir(), "singctl-fleet", "fleet.yaml")
}
func NewStore(filePath string) *Store {
	filePath = cmp.Or(strings.TrimSpace(filePath), ResolveFleetFilePath(""))
	s := &Store{FilePath: filePath, KeysDir: filepath.Join(filepath.Dir(filePath), "fleet_keys"), probeMem: make(map[string]probeMemOverlay)}
	s.migrateLegacyJSONIfNeeded()
	return s
}
func (s *Store) legacyJSONPath() string {
	if ext := strings.ToLower(filepath.Ext(s.FilePath)); ext == ".yaml" || ext == ".yml" {
		return filepath.Join(filepath.Dir(s.FilePath), "fleet.json")
	}
	return ""
}
func (s *Store) migrateLegacyJSONIfNeeded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	legacyPath := s.legacyJSONPath()
	if legacyPath == "" {
		return
	}
	if _, err := os.Stat(s.FilePath); err == nil {
		return
	}
	if raw, err := os.ReadFile(legacyPath); err == nil {
		if nodes, err := parseFleetBytes(raw, legacyPath); err == nil && s.writeLocked(nodes) == nil {
			_ = os.Remove(legacyPath)
		}
	}
}
func ParseFleetBytes(raw []byte, sourcePath string) ([]Node, error) {
	return parseFleetBytes(raw, sourcePath)
}
func parseFleetBytes(raw []byte, sourcePath string) ([]Node, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []Node{}, nil
	}
	var doc fleetFileDoc
	if !((trimmed[0] == '{' || strings.EqualFold(filepath.Ext(sourcePath), ".json")) && json.Unmarshal(trimmed, &doc) == nil) {
		if err := yaml.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("解析舰队配置 %s 失败: %w", filepath.Base(sourcePath), err)
		}
	}
	for i := range doc.Nodes {
		doc.Nodes[i].HasCredential = doc.Nodes[i].Password != "" || doc.Nodes[i].KeyPath != "" || doc.Nodes[i].SSHAlias != ""
	}
	if doc.Nodes == nil {
		return []Node{}, nil
	}
	return doc.Nodes, nil
}
func ValidateHostTarget(val string) error {
	val = strings.TrimSpace(val)
	switch {
	case val == "":
		return errors.New("主机地址或别名不能为空")
	case strings.HasPrefix(val, "-"):
		return errors.New("主机地址或别名不能以 '-' 开头")
	case unsafeHostChars.MatchString(val):
		return errors.New("主机地址或别名包含非法字符")
	}
	return nil
}
func SubHubSourceName(nodeID string) string { return "fleet_" + strings.TrimSpace(nodeID) }
func (s *Store) applyProbeMemOverlayLocked(nodes []Node) []Node {
	if len(s.probeMem) == 0 || len(nodes) == 0 {
		return nodes
	}
	for i := range nodes {
		if ov, ok := s.probeMem[nodes[i].ID]; ok && ov.LastProbeAt != "" && ov.LastProbeAt >= nodes[i].LastProbeAt {
			nodes[i].LastProbeAt = ov.LastProbeAt
			if ov.LatencyMs > 0 {
				nodes[i].LatencyMs = ov.LatencyMs
			}
		}
	}
	return nodes
}
func statFleetFileKey(path string) fleetFileStatKey {
	if info, err := os.Stat(path); err == nil {
		return fleetFileStatKey{path: path, exists: true, size: info.Size(), modNano: info.ModTime().UnixNano()}
	}
	return fleetFileStatKey{path: path}
}
func cloneNodesDeep(nodes []Node) []Node {
	out := slices.Clone(nodes)
	for i := range out {
		if len(out[i].Protocols) > 0 {
			out[i].Protocols = slices.Clone(out[i].Protocols)
		}
	}
	return out
}
func (s *Store) activeStatKey() fleetFileStatKey {
	if key := statFleetFileKey(s.FilePath); key.exists {
		return key
	}
	if legacy := s.legacyJSONPath(); legacy != "" {
		if lKey := statFleetFileKey(legacy); lKey.exists {
			return lKey
		}
	}
	return fleetFileStatKey{path: s.FilePath}
}
func (s *Store) parseRawFromDiskLocked() ([]Node, error) {
	raw, err := os.ReadFile(s.FilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if legacy := s.legacyJSONPath(); legacy != "" {
				if legacyRaw, lErr := os.ReadFile(legacy); lErr == nil {
					s.diskParseCount.Add(1)
					return parseFleetBytes(legacyRaw, legacy)
				}
			}
			return []Node{}, nil
		}
		return nil, err
	}
	s.diskParseCount.Add(1)
	return parseFleetBytes(raw, s.FilePath)
}
func (s *Store) readLocked() ([]Node, error) {
	activeKey := s.activeStatKey()
	if s.cachedRawValid && s.cachedKey == activeKey {
		return s.applyProbeMemOverlayLocked(cloneNodesDeep(s.cachedRawNodes)), nil
	}
	rawNodes, err := s.parseRawFromDiskLocked()
	if err != nil {
		return nil, err
	}
	s.cachedKey, s.cachedRawNodes, s.cachedRawValid = activeKey, cloneNodesDeep(rawNodes), true
	s.rev.Add(1)
	return s.applyProbeMemOverlayLocked(cloneNodesDeep(rawNodes)), nil
}
func (s *Store) writeLocked(nodes []Node) error {
	if err := os.MkdirAll(filepath.Dir(s.FilePath), 0700); err != nil {
		return err
	}
	doc := fleetFileDoc{Version: "1", Nodes: nodes}
	var out []byte
	if strings.EqualFold(filepath.Ext(s.FilePath), ".json") {
		var err error
		if out, err = json.MarshalIndent(doc, "", "  "); err != nil {
			return err
		}
	} else {
		var buf bytes.Buffer
		buf.WriteString(fleetYAMLHeader)
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return err
		}
		_ = enc.Close()
		out = buf.Bytes()
	}
	if err := fsx.WriteAtomic0600(s.FilePath, out); err != nil {
		return err
	}
	s.cachedKey, s.cachedRawNodes, s.cachedRawValid = statFleetFileKey(s.FilePath), cloneNodesDeep(nodes), true
	s.rev.Add(1)
	return nil
}
func (s *Store) List() ([]Node, error) {
	activeKey := s.activeStatKey()
	s.mu.RLock()
	if s.cachedRawValid && s.cachedKey == activeKey {
		nodes := s.applyProbeMemOverlayLocked(cloneNodesDeep(s.cachedRawNodes))
		s.mu.RUnlock()
		return nodes, nil
	}
	s.mu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked()
}
func (s *Store) ListPublic() ([]Node, error) {
	nodes, err := s.List()
	if err != nil {
		return nil, err
	}
	pub := make([]Node, len(nodes))
	for i, n := range nodes {
		pub[i] = n.PublicView()
	}
	return pub, nil
}
func (s *Store) Get(id string) (Node, bool, error) {
	nodes, err := s.List()
	if err != nil {
		return Node{}, false, err
	}
	if idx := slices.IndexFunc(nodes, func(n Node) bool { return n.ID == id }); idx >= 0 {
		return nodes[idx], true, nil
	}
	return Node{}, false, nil
}
func normalizeOptionalServicePort(p int) int {
	if p < 0 || p > 65535 || p == 443 {
		return 0
	}
	return p
}
func NormalizeUpsertInput(in UpsertInput) (Node, error) {
	id := strings.ToLower(strings.TrimSpace(in.ID))
	if id == "" && strings.TrimSpace(in.Name) != "" {
		id = strings.Trim(cleanIDCharsRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(in.Name)), "-"), "-")
	}
	if !validNodeIDRe.MatchString(id) {
		return Node{}, errors.New("节点代号格式不合法（仅允许字母、数字、下划线或连字符，1-32 位）")
	}
	authType := strings.ToLower(strings.TrimSpace(in.AuthType))
	if authType == "" {
		switch {
		case strings.TrimSpace(in.SSHAlias) != "":
			authType = AuthSSHAlias
		case strings.TrimSpace(in.PrivateKey) != "":
			authType = AuthInlineKey
		case strings.TrimSpace(in.Password) != "" && strings.TrimSpace(in.KeyPath) == "":
			authType = AuthPassword
		default:
			authType = AuthKeyFile
		}
	}
	hostCheck := in.Host
	if authType == AuthSSHAlias {
		hostCheck = cmp.Or(in.SSHAlias, in.Host)
	}
	if err := ValidateHostTarget(hostCheck); err != nil {
		return Node{}, err
	}
	if ValidateHostTarget(cmp.Or(strings.TrimSpace(in.User), "root")) != nil {
		return Node{}, errors.New("SSH 用户名包含非法字符")
	}
	return Node{
		ID: id, Name: cmp.Or(strings.TrimSpace(in.Name), id), Host: strings.TrimSpace(in.Host),
		Hy2Port: normalizeOptionalServicePort(in.Hy2Port), VlessPort: normalizeOptionalServicePort(in.VlessPort),
		Port: validPortOr(in.Port, 22), User: cmp.Or(strings.TrimSpace(in.User), "root"),
		AuthType: authType, SSHAlias: strings.TrimSpace(in.SSHAlias),
		KeyPath: expandHomePath(strings.TrimSpace(in.KeyPath)), Password: in.Password, Enabled: in.Enabled == nil || *in.Enabled,
	}, nil
}
func (s *Store) Upsert(in UpsertInput) (Node, error) {
	parsed, err := NormalizeUpsertInput(in)
	if err != nil {
		return Node{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nodes, err := s.readLocked()
	if err != nil {
		return Node{}, err
	}
	idx := slices.IndexFunc(nodes, func(n Node) bool { return n.ID == parsed.ID })
	target := Node{ID: parsed.ID, AddedAt: time.Now().Format(time.RFC3339), Enabled: true}
	if idx >= 0 {
		target = nodes[idx]
	}
	target.Name = cmp.Or(strings.TrimSpace(in.Name), target.Name, parsed.ID)
	if strings.TrimSpace(in.Domain) != "" {
		target.Domain = strings.ToLower(strings.TrimSpace(in.Domain))
	}
	if in.Hy2Port > 0 && in.Hy2Port <= 65535 {
		target.Hy2Port = normalizeOptionalServicePort(in.Hy2Port)
	}
	if in.VlessPort > 0 && in.VlessPort <= 65535 {
		target.VlessPort = normalizeOptionalServicePort(in.VlessPort)
	}
	if in.DNSAutoManaged != nil {
		target.DNSAutoManaged = *in.DNSAutoManaged
	}
	target.AuthType, target.Port, target.User = parsed.AuthType, parsed.Port, parsed.User
	if in.Enabled != nil {
		target.Enabled = *in.Enabled
	}
	if err := applyAuthCredentialWithRegistry(s, parsed.ID, in, parsed, &target, nil); err != nil {
		return Node{}, err
	}
	target.HasCredential = target.Password != "" || target.KeyPath != "" || target.SSHAlias != ""
	if idx >= 0 {
		nodes[idx] = target
	} else {
		nodes = append(nodes, target)
	}
	if err := s.writeLocked(nodes); err != nil {
		return Node{}, err
	}
	delete(s.probeMem, target.ID)
	if legacy := s.legacyJSONPath(); legacy != "" {
		_ = os.Remove(legacy)
	}
	return target, nil
}
func (s *Store) UpdateRuntimeState(id string, mutator func(*Node)) (Node, error) {
	return s.UpdateProbeRuntimeState(id, mutator, 0)
}
func (s *Store) UpdateProbeRuntimeState(id string, mutator func(*Node), minPersistInterval time.Duration) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nodes, err := s.readLocked()
	if err != nil {
		return Node{}, err
	}
	idx := slices.IndexFunc(nodes, func(n Node) bool { return n.ID == id })
	if idx < 0 {
		return Node{}, fmt.Errorf("未找到子节点 %q", id)
	}
	before := nodes[idx]
	mutator(&nodes[idx])
	after := nodes[idx]
	if s.probeMem == nil {
		s.probeMem = make(map[string]probeMemOverlay)
	}
	ov := s.probeMem[id]
	stateChanged := before.Online != after.Online || before.ProbeStatus != after.ProbeStatus ||
		before.CertDaysLeft != after.CertDaysLeft || before.LastError != after.LastError ||
		before.SingctlVersion != after.SingctlVersion || before.LastSyncAt != after.LastSyncAt || before.LastProbeAt == ""
	now := time.Now()
	if minPersistInterval <= 0 || stateChanged || ov.LastPersisted.IsZero() || now.Sub(ov.LastPersisted) >= minPersistInterval {
		if err := s.writeLocked(nodes); err != nil {
			return Node{}, err
		}
		ov.LastPersisted = now
	}
	ov.LastProbeAt, ov.LatencyMs = after.LastProbeAt, after.LatencyMs
	s.probeMem[id] = ov
	s.rev.Add(1)
	return after, nil
}
func (s *Store) Delete(id string) error {
	id = strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	nodes, err := s.readLocked()
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(nodes, func(n Node) bool { return n.ID == id })
	if idx < 0 {
		return fmt.Errorf("未找到子节点 %q", id)
	}
	removed := nodes[idx]
	nodes = slices.Delete(nodes, idx, idx+1)
	if err := s.writeLocked(nodes); err != nil {
		return err
	}
	delete(s.probeMem, id)
	if removed.AuthType == AuthInlineKey {
		_ = os.Remove(filepath.Join(s.KeysDir, id+".pem"))
	}
	return nil
}
func expandHomePath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
func defaultLocalSSHKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	for _, name := range []string{"id_ed25519", "id_rsa"} {
		candidate := filepath.Join(home, ".ssh", name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return filepath.Join(home, ".ssh", "id_ed25519")
}

// --- Auth credential strategy registry & backup key sanitization ---
type AuthCredentialApplier func(s *Store, id string, in UpsertInput, parsed Node, target *Node) error
type authCredentialApplier = AuthCredentialApplier

var defaultAuthAppliers = map[string]authCredentialApplier{
	AuthSSHAlias: func(_ *Store, _ string, _ UpsertInput, parsed Node, target *Node) error {
		alias := cmp.Or(parsed.SSHAlias, parsed.Host)
		target.SSHAlias, target.Host, target.Password = alias, cmp.Or(parsed.Host, alias), ""
		return nil
	},
	AuthInlineKey: func(s *Store, id string, in UpsertInput, parsed Node, target *Node) error {
		target.Host, target.SSHAlias = parsed.Host, ""
		if strings.TrimSpace(in.PrivateKey) != "" {
			if err := os.MkdirAll(s.KeysDir, 0700); err != nil {
				return fmt.Errorf("创建密钥目录失败: %w", err)
			}
			_ = os.Chmod(s.KeysDir, 0700)
			keyFile := filepath.Join(s.KeysDir, id+".pem")
			if err := os.WriteFile(keyFile, []byte(strings.TrimSpace(in.PrivateKey)+"\n"), 0600); err != nil {
				return fmt.Errorf("保存 SSH 私钥失败: %w", err)
			}
			_ = os.Chmod(keyFile, 0600)
			target.KeyPath, target.Password = keyFile, ""
			return nil
		}
		if target.KeyPath == "" {
			return errors.New("请提供 SSH 私钥内容")
		}
		return nil
	},
	AuthKeyFile: func(_ *Store, _ string, _ UpsertInput, parsed Node, target *Node) error {
		target.Host, target.SSHAlias, target.Password = parsed.Host, "", ""
		target.KeyPath = cmp.Or(parsed.KeyPath, target.KeyPath, defaultLocalSSHKeyPath())
		return nil
	},
	AuthPassword: func(_ *Store, _ string, in UpsertInput, parsed Node, target *Node) error {
		target.Host, target.SSHAlias = parsed.Host, ""
		if in.Password != "" {
			target.Password = in.Password
			return nil
		}
		if target.Password == "" {
			return errors.New("请提供 SSH 登录密码")
		}
		return nil
	},
}

func ApplyAuthCredentialWithRegistry(s *Store, id string, in UpsertInput, parsed Node, target *Node, overrides map[string]AuthCredentialApplier) error {
	return applyAuthCredentialWithRegistry(s, id, in, parsed, target, overrides)
}
func applyAuthCredentialWithRegistry(s *Store, id string, in UpsertInput, parsed Node, target *Node, overrides map[string]authCredentialApplier) error {
	applier := overrides[parsed.AuthType]
	if applier == nil {
		applier = defaultAuthAppliers[parsed.AuthType]
	}
	if applier != nil {
		return applier(s, id, in, parsed, target)
	}
	return fmt.Errorf("不支持的认证方式: %s", parsed.AuthType)
}

// SanitizeKeyFilename 校验并净化备份包中的舰队密钥文件名，严禁路径分隔符与目录穿越。
func SanitizeKeyFilename(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, `/\`) {
		return "", errors.New("invalid fleet key filename")
	}
	base := filepath.Base(trimmed)
	if base != trimmed || base == "" || base == "." || base == ".." {
		return "", errors.New("invalid fleet key filename")
	}
	return base, nil
}

// RewriteRestoredKeyPaths 若灾备恢复目标主机的 KeysDir 变更，将受管 fleet_keys 路径自动对齐至当前 KeysDir。
func RewriteRestoredKeyPaths(rawFleetYAML, targetKeysDir string, bundledKeys map[string][]byte) string {
	if targetKeysDir == "" || len(bundledKeys) == 0 {
		return rawFleetYAML
	}
	var doc map[string]any
	if yaml.Unmarshal([]byte(rawFleetYAML), &doc) != nil {
		return rawFleetYAML
	}
	nodesRaw, ok := doc["nodes"].([]any)
	if !ok {
		return rawFleetYAML
	}
	changed := false
	for _, item := range nodesRaw {
		if nodeMap, ok := item.(map[string]any); ok {
			if kp, _ := nodeMap["key_path"].(string); kp != "" {
				if base := filepath.Base(kp); bundledKeys[base] != nil {
					if newPath := filepath.Join(targetKeysDir, base); newPath != kp {
						nodeMap["key_path"], changed = newPath, true
					}
				}
			}
		}
	}
	if !changed {
		return rawFleetYAML
	}
	if out, err := yaml.Marshal(doc); err == nil {
		return string(out)
	}
	return rawFleetYAML
}
