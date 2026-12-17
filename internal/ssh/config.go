package ssh

import (
	"cmp"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"singctl/internal/common/fsx"
	"strings"
	"time"
)

const (
	DefaultConfigFile  = "ssh-init.yaml"
	DefaultUser        = "root"
	DefaultCurrentPort = 22
	DefaultTargetPort  = 2222
	DefaultTimeoutSec  = 15
)

type Config struct {
	Version  string     `yaml:"version"`
	Defaults Defaults   `yaml:"defaults"`
	Hosts    []HostItem `yaml:"hosts"`
}
type Defaults struct {
	User, IdentityFile, PrivateKey                             string
	CurrentPort, TargetPort, TimeoutSeconds                    int
	DisablePasswordAuth, ManageFirewall, StrictHostKeyChecking *bool
}
type AuthConfig struct {
	Password string `yaml:"password"`
	Key      string `yaml:"key"`
}
type HostItem struct {
	Name                  string     `yaml:"name"`
	Host                  string     `yaml:"host"`
	IP                    string     `yaml:"ip"`
	Alias                 string     `yaml:"alias"`
	User                  string     `yaml:"user"`
	CurrentPort           int        `yaml:"current_port"`
	TargetPort            int        `yaml:"target_port"`
	IdentityFile          string     `yaml:"identity_file"`
	PrivateKey            string     `yaml:"private_key"`
	DisablePasswordAuth   *bool      `yaml:"disable_password_auth"`
	ManageFirewall        *bool      `yaml:"manage_firewall"`
	StrictHostKeyChecking *bool      `yaml:"strict_host_key_checking"`
	TimeoutSeconds        int        `yaml:"timeout_seconds"`
	Auth                  AuthConfig `yaml:"auth"`
}
type Host struct {
	Name, Host, IP, Alias, User, IdentityFile, PrivateKey string
	ProxyCommand                                          string
	IsAliasMode, HasExplicitTargetPort                    bool
	CurrentPort, TargetPort                               int
	DisablePasswordAuth, ManageFirewall                   bool
	StrictHostKeyChecking                                 bool
	Timeout                                               time.Duration
	Auth                                                  AuthConfig
}
type ExecutionStatus string

const (
	StatusSuccess ExecutionStatus = "SUCCESS"
	StatusWarning ExecutionStatus = "WARNING"
	StatusFailed  ExecutionStatus = "FAILED"
	StatusSkipped ExecutionStatus = "SKIPPED"
)

type HostResult struct {
	Host                                                                        *Host
	Status                                                                      ExecutionStatus
	InitialPort, FinalPort                                                      int
	KeyPushed, KeyVerified, PasswordDisabled, FirewallConfigured, ConfigUpdated bool
	Error                                                                       error
	WarningMsg                                                                  string
	Duration                                                                    time.Duration
}
type TestResult struct {
	Host                                                                       *Host
	CurrentPortOpen, Port22Open, TargetPortOpen, KeyAuthWork, PasswordAuthWork bool
	Details                                                                    string
	Error                                                                      error
	Duration                                                                   time.Duration
}

const DefaultTemplateYAML = `# singctl ssh 初始化与安全加固配置清单
# 支持环境变量展开 (${ROOT_PASS}), 采用双端口过渡防失联机制

version: "1.0"

defaults:
  user: root
  current_port: 22
  target_port: 2222
  identity_file: ~/.ssh/id_ed25519.pub
  private_key: ~/.ssh/id_ed25519
  disable_password_auth: true
  manage_firewall: true
  strict_host_key_checking: false
  timeout_seconds: 15

hosts:
  - name: hk-prod-01
    host: 203.0.113.10
    auth:
      password: "${HK_ROOT_PASS:-InitialPassword123}"

  - alias: edge-tunnel-01

  - name: us-gpu-02
    host: gpu.us.example.com
    user: ubuntu
    target_port: 22222
    auth:
      password: "InitTempPassword123"

  - name: jp-edge-03
    host: 198.51.100.20
    auth:
      key: ~/.ssh/old_temp_rsa
`

func GenerateTemplate(outputPath string, force bool) error {
	cleanPath := filepath.Clean(cmp.Or(outputPath, DefaultConfigFile))
	if _, err := os.Stat(cleanPath); !force && err == nil {
		return fmt.Errorf("file %s already exists. Use --force to overwrite", cleanPath)
	}
	if dir := filepath.Dir(cleanPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(cleanPath, []byte(DefaultTemplateYAML), 0644); err != nil {
		return fmt.Errorf("failed to write template to %s: %w", cleanPath, err)
	}
	return nil
}
func ExpandPath(path string) string {
	if strings.HasPrefix(path, "~/") || path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
func ResolveConfigFile(configPath string) (string, error) {
	if configPath != "" {
		cleanPath := filepath.Clean(configPath)
		if _, err := os.Stat(cleanPath); err != nil {
			return "", fmt.Errorf("configuration file '%s' not found: %w", cleanPath, err)
		}
		return cleanPath, nil
	}
	cands := []string{DefaultConfigFile}
	if home, err := os.UserHomeDir(); err == nil {
		cands = append(cands, filepath.Join(home, DefaultConfigFile))
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("configuration file '%s' not found in current directory or user home directory (~).\n💡 Tip: Run 'singctl ssh tpl' to generate a template or specify one using -f <path>", DefaultConfigFile)
}

var envWithDefPattern = regexp.MustCompile(`\$\{([a-zA-Z_][a-zA-Z0-9_]*)(?::-([^}]*))?\}`)

func ExpandEnv(s string) string {
	expanded := envWithDefPattern.ReplaceAllStringFunc(s, func(match string) string {
		sub := envWithDefPattern.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		if val, ok := os.LookupEnv(sub[1]); ok && val != "" {
			return val
		}
		if len(sub) >= 3 {
			return sub[2]
		}
		return ""
	})
	return os.ExpandEnv(expanded)
}
func ResolveAliasConfig(alias string) (user, host string, port int, proxyCmd string, err error) {
	out, err := exec.Command("ssh", "-G", alias).Output()
	if err != nil {
		return "", "", 0, "", fmt.Errorf("ssh -G %s failed: %w", alias, err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		val := strings.Join(parts[1:], " ")
		switch strings.ToLower(parts[0]) {
		case "user":
			user = val
		case "hostname":
			host = val
		case "port":
			_, _ = fmt.Sscanf(val, "%d", &port)
		case "proxycommand":
			if val != "none" {
				proxyCmd = val
			}
		}
	}
	return user, host, port, proxyCmd, nil
}
func boolOrDefault(ptr *bool, def bool) bool {
	if ptr != nil {
		return *ptr
	}
	return def
}
func LoadConfig(configPath string) (*Config, []*Host, error) {
	resolvedPath, err := ResolveConfigFile(configPath)
	if err != nil {
		return nil, nil, err
	}
	rawBytes, err := os.ReadFile(resolvedPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read %s: %w", resolvedPath, err)
	}
	var cfg Config
	if err := yaml.Unmarshal([]byte(ExpandEnv(string(rawBytes))), &cfg); err != nil {
		return nil, nil, fmt.Errorf("failed to parse YAML in %s: %w", resolvedPath, err)
	}
	if len(cfg.Hosts) == 0 {
		return nil, nil, fmt.Errorf("no hosts defined in %s", resolvedPath)
	}
	d := cfg.Defaults
	d.User = cmp.Or(d.User, DefaultUser)
	d.CurrentPort, d.TargetPort, d.TimeoutSeconds = cmp.Or(d.CurrentPort, DefaultCurrentPort), cmp.Or(d.TargetPort, DefaultTargetPort), cmp.Or(d.TimeoutSeconds, DefaultTimeoutSec)
	d.IdentityFile, d.PrivateKey = cmp.Or(d.IdentityFile, "~/.ssh/id_ed25519.pub"), cmp.Or(d.PrivateKey, "~/.ssh/id_ed25519")
	cfg.Defaults = d
	defDisablePass, defManageFw, defStrictHost := boolOrDefault(d.DisablePasswordAuth, true), boolOrDefault(d.ManageFirewall, true), boolOrDefault(d.StrictHostKeyChecking, false)
	hosts, seen := make([]*Host, 0, len(cfg.Hosts)), make(map[string]bool, len(cfg.Hosts))
	for idx, item := range cfg.Hosts {
		alias := strings.TrimSpace(item.Alias)
		isAlias, name := alias != "", cmp.Or(strings.TrimSpace(item.Name), alias)
		if name == "" {
			return nil, nil, fmt.Errorf("hosts[%d]: 'name' (or 'alias') cannot be empty", idx)
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("hosts[%d]: duplicate host name '%s'", idx, name)
		}
		seen[name] = true
		hostVal, user, curPort := cmp.Or(strings.TrimSpace(item.Host), strings.TrimSpace(item.IP)), cmp.Or(item.User, d.User), cmp.Or(max(0, item.CurrentPort), d.CurrentPort)
		proxyCmd := ""
		if isAlias {
			if ru, rh, rp, rpc, err := ResolveAliasConfig(alias); err == nil {
				proxyCmd = rpc
				if item.User == "" && ru != "" {
					user = ru
				}
				if hostVal == "" && rh != "" {
					hostVal = rh
				}
				if item.CurrentPort <= 0 && rp > 0 {
					curPort = rp
				}
			}
		}
		if !isAlias && hostVal == "" {
			return nil, nil, fmt.Errorf("hosts[%s]: 'host' (or 'ip') cannot be empty", name)
		}
		if curPort < 1 || curPort > 65535 {
			return nil, nil, fmt.Errorf("hosts[%s]: invalid current_port %d", name, curPort)
		}
		targetPort := cmp.Or(max(0, item.TargetPort), d.TargetPort)
		if item.TargetPort <= 0 && isAlias {
			targetPort = curPort
		}
		if targetPort < 1 || targetPort > 65535 {
			return nil, nil, fmt.Errorf("hosts[%s]: invalid target_port %d", name, targetPort)
		}
		auth := AuthConfig{Password: item.Auth.Password, Key: ExpandPath(item.Auth.Key)}
		if !isAlias && auth.Password == "" && auth.Key == "" {
			return nil, nil, fmt.Errorf("hosts[%s]: either auth.password or auth.key must be specified", name)
		}
		hosts = append(hosts, &Host{
			Name: name, Host: hostVal, IP: hostVal, Alias: alias, ProxyCommand: proxyCmd, IsAliasMode: isAlias, HasExplicitTargetPort: item.TargetPort > 0, User: strings.TrimSpace(user),
			CurrentPort: curPort, TargetPort: targetPort, IdentityFile: ExpandPath(cmp.Or(item.IdentityFile, d.IdentityFile)),
			PrivateKey:          ExpandPath(cmp.Or(item.PrivateKey, d.PrivateKey)),
			DisablePasswordAuth: boolOrDefault(item.DisablePasswordAuth, defDisablePass), ManageFirewall: boolOrDefault(item.ManageFirewall, defManageFw),
			StrictHostKeyChecking: boolOrDefault(item.StrictHostKeyChecking, defStrictHost), Timeout: time.Duration(cmp.Or(max(0, item.TimeoutSeconds), d.TimeoutSeconds)) * time.Second, Auth: auth,
		})
	}
	return &cfg, hosts, nil
}

var (
	managedHostParseRe = regexp.MustCompile(`(?s)# === BEGIN SINGCTL MANAGED HOST: ([^\n]+) ===\n(.*?)\n# === END SINGCTL MANAGED HOST: [^\n]+ ===`)
	managedHostAllRe   = regexp.MustCompile(`(?s)# === BEGIN SINGCTL MANAGED HOST: [^\n]+ ===\n.*?\n# === END SINGCTL MANAGED HOST: [^\n]+ ===\n?`)
)

func managedHostPattern(name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	return regexp.MustCompile(fmt.Sprintf(`(?s)# === BEGIN SINGCTL MANAGED HOST: %s ===.*?# === END SINGCTL MANAGED HOST: %s ===\n?`, q, q))
}

type ManagedHost struct {
	Name, HostName, User, IdentityFile string
	Port                               int
}
type LocalConfigManager struct{ configPath string }

func NewLocalConfigManager(customPath string) *LocalConfigManager {
	if customPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			customPath = filepath.Join(home, ".ssh", "config")
		} else {
			customPath = filepath.Clean("~/.ssh/config")
		}
	}
	return &LocalConfigManager{configPath: customPath}
}
func (m *LocalConfigManager) GetConfigPath() string { return m.configPath }
func (m *LocalConfigManager) readIfExists() (string, bool, error) {
	data, err := os.ReadFile(m.configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("failed to read %s: %w", m.configPath, err)
	}
	return string(data), true, nil
}
func (m *LocalConfigManager) SyncHosts(hosts []*Host) error {
	var toSync []*Host
	for _, h := range hosts {
		if !h.IsAliasMode {
			toSync = append(toSync, h)
		}
	}
	if len(toSync) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.configPath), 0700); err != nil {
		return fmt.Errorf("failed to create ~/.ssh directory %s: %w", filepath.Dir(m.configPath), err)
	}
	content, ok, err := m.readIfExists()
	if err != nil {
		return err
	}
	if ok && strings.TrimSpace(content) != "" {
		_ = fsx.WriteAtomic0600(fmt.Sprintf("%s.bak.%s", m.configPath, time.Now().Format("20060102_150405")), []byte(content))
	}
	for _, h := range toSync {
		block := fmt.Sprintf("# === BEGIN SINGCTL MANAGED HOST: %s ===\nHost %s\n    HostName %s\n    User %s\n    Port %d\n    IdentityFile %s\n    IdentitiesOnly yes\n# === END SINGCTL MANAGED HOST: %s ===\n",
			h.Name, h.Name, cmp.Or(h.Host, h.IP), h.User, h.TargetPort, h.PrivateKey, h.Name)
		if pat := managedHostPattern(h.Name); pat.MatchString(content) {
			content = pat.ReplaceAllString(content, block)
		} else {
			if content != "" && !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			content += block
		}
	}
	if err := fsx.WriteAtomic0600(m.configPath, []byte(content)); err != nil {
		return fmt.Errorf("failed to write ~/.ssh/config: %w", err)
	}
	return nil
}
func (m *LocalConfigManager) ListManagedHosts() ([]ManagedHost, error) {
	content, ok, err := m.readIfExists()
	if err != nil || !ok {
		return nil, err
	}
	var list []ManagedHost
	for _, match := range managedHostParseRe.FindAllStringSubmatch(content, -1) {
		mh := ManagedHost{Name: strings.TrimSpace(match[1])}
		for line := range strings.SplitSeq(match[2], "\n") {
			if parts := strings.Fields(line); len(parts) >= 2 {
				switch strings.ToLower(parts[0]) {
				case "hostname":
					mh.HostName = parts[1]
				case "user":
					mh.User = parts[1]
				case "port":
					_, _ = fmt.Sscanf(parts[1], "%d", &mh.Port)
				case "identityfile":
					mh.IdentityFile = parts[1]
				}
			}
		}
		list = append(list, mh)
	}
	return list, nil
}
func (m *LocalConfigManager) CleanManagedHosts(targetName string) (int, error) {
	content, ok, err := m.readIfExists()
	if err != nil || !ok {
		return 0, err
	}
	pattern := managedHostAllRe
	if targetName != "" {
		pattern = managedHostPattern(targetName)
	}
	count := len(pattern.FindAllString(content, -1))
	if count == 0 {
		return 0, nil
	}
	_ = fsx.WriteAtomic0600(fmt.Sprintf("%s.bak.%s", m.configPath, time.Now().Format("20060102_150405")), []byte(content))
	cleaned := strings.TrimSpace(pattern.ReplaceAllString(content, ""))
	if cleaned != "" {
		cleaned += "\n"
	}
	if err := fsx.WriteAtomic0600(m.configPath, []byte(cleaned)); err != nil {
		return 0, fmt.Errorf("failed to write cleaned ~/.ssh/config: %w", err)
	}
	return count, nil
}
