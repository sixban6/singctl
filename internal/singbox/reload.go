// 文件职责：提供 sing-box 配置文件语法预校验、沙盒路径重写、两阶段原子替换与 SIGHUP 热重载原语。
package singbox

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/constant"
	"singctl/internal/singbox/sboption"
	"slices"
	"strconv"
	"strings"
	"time"
)

type docMarshalMode uint8

const (
	marshalPretty docMarshalMode = iota
	marshalPrettyNL
	marshalCompact
)

func patchDocumentJSON(rawJSON string, mode docMarshalMode, skipBlank bool, errPrefix string, mutate func(*sboption.Document) (bool, error)) (string, bool, error) {
	if skipBlank && strings.TrimSpace(rawJSON) == "" {
		return rawJSON, false, nil
	}
	doc, err := sboption.ParseDocument([]byte(rawJSON))
	if err != nil {
		if errPrefix != "" {
			return "", false, fmt.Errorf("%s: %w", errPrefix, err)
		}
		return "", false, err
	}
	changed, err := mutate(doc)
	if err != nil || !changed {
		return rawJSON, false, err
	}
	var out string
	if mode == marshalCompact {
		out, err = doc.MarshalCompact()
	} else {
		out, err = doc.MarshalPretty()
		if err == nil && mode == marshalPrettyNL {
			out += "\n"
		}
	}
	if err != nil {
		return "", false, err
	}
	return out, true, nil
}

var LookPathFunc = exec.LookPath

func FindSingBoxBin() string {
	if info, err := os.Stat(constant.SingBoxInstallDir); err == nil && !info.IsDir() {
		return constant.SingBoxInstallDir
	}
	if p, err := LookPathFunc("sing-box"); err == nil {
		return p
	}
	return ""
}
func CheckSingBoxConfigFile(ctx context.Context, path string) error {
	sbBin := FindSingBoxBin()
	if sbBin == "" {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(checkCtx, sbBin, "check", "-c", path).CombinedOutput()
	if err != nil {
		msg := cmp.Or(strings.TrimSpace(string(out)), err.Error())
		if len(msg) > 800 {
			msg = msg[:800] + "…"
		}
		return fmt.Errorf("sing-box check failed: %w (%s)", err, msg)
	}
	return nil
}
func CheckSingBoxConfigContent(ctx context.Context, content string) error {
	if FindSingBoxBin() == "" {
		return nil
	}
	tmp, err := os.CreateTemp("", "sbcheck-*.json")
	if err != nil {
		return fmt.Errorf("创建临时校验文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入临时校验文件失败: %w", err)
	}
	_ = tmp.Close()
	_ = os.Chmod(tmpName, 0600)
	return CheckSingBoxConfigFile(ctx, tmpName)
}
func RewriteSandboxWorkConfig(rawJSON, srcDir, workDir string) string {
	srcDir = filepath.ToSlash(strings.TrimRight(srcDir, "/\\"))
	workDir = filepath.ToSlash(strings.TrimRight(workDir, "/\\"))
	var pairs []string
	addPair := func(base, name string) {
		if base != "" && base != workDir {
			pairs = append(pairs, `"`+base+`/`+name+`"`, `"`+workDir+`/`+name+`"`)
		}
	}
	for _, name := range []string{"cache.db", "ui", "dashboard"} {
		addPair("/etc/sing-box", name)
		if srcDir != "/etc/sing-box" {
			addPair(srcDir, name)
		}
	}
	if workDir != "" && workDir+"/cache.db" != TmpCacheFilePath {
		pairs = append(pairs, `"`+TmpCacheFilePath+`"`, `"`+workDir+`/cache.db"`)
	}
	if len(pairs) == 0 {
		return rawJSON
	}
	return strings.NewReplacer(pairs...).Replace(rawJSON)
}
func ValidateAndReplaceSingBoxConfig(ctx context.Context, dstPath, content, tmpSuffix string) error {
	atomicTmp := dstPath + cmp.Or(strings.TrimSpace(tmpSuffix), ".stage.tmp")
	if err := os.WriteFile(atomicTmp, []byte(content), 0600); err != nil {
		return err
	}
	_ = os.Chmod(atomicTmp, 0600)
	if err := CheckSingBoxConfigFile(ctx, atomicTmp); err != nil {
		_ = os.Remove(atomicTmp)
		return err
	}
	if err := os.Rename(atomicTmp, dstPath); err != nil {
		_ = os.Remove(atomicTmp)
		return err
	}
	_ = os.Chmod(dstPath, 0600)
	return nil
}
func SyncSandboxWorkConfig(ctx context.Context, sbConfigPath, sbWorkConfigPath, updatedJSON, tmpSuffix string) error {
	workPath := strings.TrimSpace(sbWorkConfigPath)
	if workPath == "" || workPath == sbConfigPath {
		return nil
	}
	if info, err := os.Stat(workPath); err != nil || info.IsDir() {
		return nil
	}
	workJSON := RewriteSandboxWorkConfig(updatedJSON, filepath.Dir(sbConfigPath), filepath.Dir(workPath))
	return ValidateAndReplaceSingBoxConfig(ctx, workPath, workJSON, tmpSuffix)
}
func FindSingBoxRunPIDs(procRoot string) []int {
	root := cmp.Or(strings.TrimSpace(procRoot), "/proc")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var pids []int
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, pErr := strconv.Atoi(ent.Name())
		if pErr != nil || pid <= 0 {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(root, ent.Name(), "cmdline"))
		if rErr != nil || len(raw) == 0 {
			continue
		}
		parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
		if len(parts) >= 2 && filepath.Base(string(parts[0])) == "sing-box" && string(parts[1]) == "run" {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids
}
func isRunningUnderGoTest() bool {
	if len(os.Args) == 0 {
		return false
	}
	base := filepath.Base(os.Args[0])
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
		return true
	}
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.") {
			return true
		}
	}
	return false
}
func ReloadSingBoxProcess() {
	if isRunningUnderGoTest() {
		return
	}
	if runtime.GOOS == "linux" {
		for _, pid := range FindSingBoxRunPIDs("/proc") {
			_ = sendSIGHUPToPID(pid)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := exec.LookPath("pkill"); err == nil {
		if exec.CommandContext(ctx, "pkill", "-HUP", "-f", "sing-box run").Run() != nil {
			_ = exec.CommandContext(ctx, "pkill", "-HUP", "-x", "sing-box").Run()
		}
	}
}
func ApplyLiveSingBoxConfig(ctx context.Context, sbConfigPath, sbWorkConfigPath, updatedJSON, tag string) error {
	rawBytes, err := os.ReadFile(sbConfigPath)
	if err != nil {
		return err
	}
	cleanTag := cmp.Or(strings.Trim(tag, ". "), "reload")
	tmpSuffix, bakPath := "."+cleanTag+".tmp", sbConfigPath+"."+cleanTag+".bak"
	if err := ValidateAndReplaceSingBoxConfig(ctx, sbConfigPath, updatedJSON, tmpSuffix); err != nil {
		return err
	}
	_ = os.WriteFile(bakPath, rawBytes, 0600)
	_ = os.Chmod(bakPath, 0600)
	if err := SyncSandboxWorkConfig(ctx, sbConfigPath, sbWorkConfigPath, updatedJSON, tmpSuffix); err != nil {
		return err
	}
	CleanupLegacyFlashCacheDB(sbConfigPath, updatedJSON)
	ReloadSingBoxProcess()
	return nil
}
