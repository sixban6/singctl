package deploy

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"singctl/internal/common/semver"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox"
	"singctl/internal/subhub"
	"strings"
	"time"
)

var ReleaseClient *http.Client

func NormalizeVersion(v string) string { return semver.Normalize(v) }
func parseVersionField(raw, label string, reverse bool) (string, error) {
	firstLine, _, _ := strings.Cut(strings.TrimSpace(raw), "\n")
	fields := strings.Fields(strings.TrimSpace(firstLine))
	if len(fields) == 0 {
		return "", fmt.Errorf("unexpected %s version output: %q", label, raw)
	}
	for idx := range fields {
		i := idx
		if reverse {
			i = len(fields) - 1 - idx
		}
		if clean := NormalizeVersion(fields[i]); len(clean) > 0 && clean[0] >= '0' && clean[0] <= '9' && strings.Contains(clean, ".") {
			return clean, nil
		}
	}
	fb := fields[0]
	if reverse {
		fb = fields[len(fields)-1]
	}
	return NormalizeVersion(fb), nil
}
func ParseCaddyVersion(raw string) (string, error) { return parseVersionField(raw, "caddy", false) }
func ParseWireproxyVersion(raw string) (string, error) {
	return parseVersionField(raw, "wireproxy", true)
}
func execParsedVersion(fallback string, candidates []string, label string, reverse bool, flags ...string) string {
	binPath := locateFirstBin(fallback, candidates...)
	if binPath == "" {
		return ""
	}
	for _, flag := range flags {
		if out, err := exec.Command(binPath, flag).Output(); err == nil {
			ver, _ := parseVersionField(string(out), label, reverse)
			return ver
		}
	}
	return ""
}
func GetInstalledSingBoxVersion() string {
	binPath := locateFirstBin("sing-box", constant.SingBoxInstallDir)
	if binPath == "" {
		return ""
	}
	if out, err := exec.Command(binPath, "version").Output(); err == nil {
		ver, _ := singbox.ParseSingBoxVersionOutput(string(out))
		return ver
	}
	return ""
}
func GetInstalledCaddyVersion() string {
	return execParsedVersion("caddy", []string{"/usr/bin/caddy", "/usr/local/bin/caddy"}, "caddy", false, "version")
}
func GetInstalledWarpVersion() string {
	return execParsedVersion("wireproxy", []string{DefaultWireproxyBin, "/usr/bin/wireproxy"}, "wireproxy", true, "--version", "-v")
}
func GetInstalledSubhubVersion() string {
	if resp, err := (&http.Client{Timeout: 500 * time.Millisecond}).Get("http://" + subhub.DefaultListenAddr + "/"); err == nil {
		defer resp.Body.Close()
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		if _, after, ok := strings.Cut(string(buf[:n]), `name="version" content="`); ok {
			if ver, _, ok := strings.Cut(after, `"`); ok {
				return NormalizeVersion(ver)
			}
		}
	}
	return GetDiskSingctlVersion()
}
func GetDiskSingctlVersion() string {
	for _, p := range []string{"/usr/local/bin/singctl", "/usr/bin/singctl"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if out, err := exec.Command(p, "version").CombinedOutput(); err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				if _, after, ok := strings.Cut(line, "SingCtl v"); ok {
					if fields := strings.Fields("SingCtl v" + after); len(fields) >= 2 {
						return NormalizeVersion(fields[1])
					}
				}
			}
		}
	}
	return ""
}
func GetCoreServiceVersions() map[string]string {
	all := ServerRegistry().All()
	versions := make(map[string]string, len(all))
	for _, comp := range all {
		if ver, ok := comp.(component.Versioned); ok {
			versions[comp.ID()] = ver.InstalledVersion()
		}
	}
	return versions
}
func getMirrorURL(cfg *config.Config) string {
	if cfg != nil {
		return cfg.GitHub.MirrorURL
	}
	return ""
}
