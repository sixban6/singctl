// 文件职责：负责托管服务环境变量白名单防注入校验，以及向 systemd Unit 与 OpenWrt procd 脚本无损渲染环境变量。
package servicemgr

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func ValidateEnvMap(env map[string]string) error {
	for k, v := range env {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("invalid service environment key %q", k)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("invalid control character in service environment %q", k)
			}
			if strings.ContainsRune("`$;|&<>'\"\\", r) {
				return fmt.Errorf("unsafe metacharacter %q in service environment %q", r, k)
			}
		}
	}
	return nil
}

func RenderSystemdBody(spec UnitSpec) (string, error) {
	if err := ValidateEnvMap(spec.Env); err != nil {
		return "", err
	}
	if len(spec.Env) == 0 {
		return spec.SystemdBody, nil
	}
	var envLines []string
	for _, k := range slices.Sorted(maps.Keys(spec.Env)) {
		if line := fmt.Sprintf(`Environment="%s=%s"`, k, spec.Env[k]); !strings.Contains(spec.SystemdBody, line) {
			envLines = append(envLines, line)
		}
	}
	if len(envLines) == 0 {
		return spec.SystemdBody, nil
	}
	lines := strings.Split(spec.SystemdBody, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "[Service]" {
			out := slices.Concat(lines[:i+1], envLines, lines[i+1:])
			return strings.Join(out, "\n"), nil
		}
	}
	sep := ""
	if spec.SystemdBody != "" && !strings.HasSuffix(spec.SystemdBody, "\n") {
		sep = "\n"
	}
	return spec.SystemdBody + sep + "[Service]\n" + strings.Join(envLines, "\n") + "\n", nil
}

func RenderProcdBody(spec UnitSpec) (string, error) {
	if err := ValidateEnvMap(spec.Env); err != nil {
		return "", err
	}
	if len(spec.Env) == 0 {
		return spec.ProcdBody, nil
	}
	tokens := make([]string, 0, len(spec.Env))
	for _, k := range slices.Sorted(maps.Keys(spec.Env)) {
		v := spec.Env[k]
		if strings.ContainsAny(v, " \t") {
			tokens = append(tokens, fmt.Sprintf(`"%s=%s"`, k, v))
		} else {
			tokens = append(tokens, k+"="+v)
		}
	}
	directive := "procd_set_param env " + strings.Join(tokens, " ")
	if strings.Contains(spec.ProcdBody, directive) {
		return spec.ProcdBody, nil
	}
	lines := strings.Split(spec.ProcdBody, "\n")
	insertLine := func(idx int) string {
		indent := lines[idx][:len(lines[idx])-len(strings.TrimLeft(lines[idx], " \t"))]
		if indent == "" {
			indent = "    "
		}
		return strings.Join(slices.Insert(slices.Clone(lines), idx, indent+directive), "\n")
	}
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "procd_close_instance") {
			return insertLine(i), nil
		}
	}
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "procd_set_param command") {
			return insertLine(i + 1), nil
		}
	}
	sep := ""
	if spec.ProcdBody != "" && !strings.HasSuffix(spec.ProcdBody, "\n") {
		sep = "\n"
	}
	return spec.ProcdBody + sep + "    " + directive + "\n", nil
}
