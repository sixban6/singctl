package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindows_InstallScriptDocsAndBatScripts(t *testing.T) {
	ps1, err := os.ReadFile(filepath.Join("..", "install.ps1"))
	ok(t, err)
	hasAll(t, string(ps1), "#Requires -RunAsAdministrator", "api.github.com/repos/$GitHubRepo/releases/latest", "arm64", "Expand-Archive", `$env:LOCALAPPDATA\Programs\singctl`, `$env:LOCALAPPDATA\singctl`, `Registry::HKEY_CURRENT_USER\Environment`, "singctl.yaml", "Native Windows sing-box support", "exit 1", "Write-Info", "Write-Host")
	noSub(t, string(ps1), "wsl --install", "WSL2", "Ubuntu", "Debian", "wsl -d")
	var docs strings.Builder
	for _, p := range []string{filepath.Join("..", "README.md"), filepath.Join("..", "docs", "client.md")} {
		b, e := os.ReadFile(p)
		ok(t, e)
		docs.Write(b)
	}
	hasAll(t, docs.String(), "Windows", "install.ps1", "powershell")
	noSub(t, docs.String(), "WSL2 and Ubuntu environment", "system restart", "WSL2 environment")
	for _, tc := range []struct {
		file string
		want []string
	}{
		{"start_singbox_windows.bat", []string{`CONFIG_FILE=%LOCALAPPDATA%\sing-box\config.json`, `SING_BOX_EXE=%LOCALAPPDATA%\Programs\sing-box\sing-box.exe`, `tasklist /FI "IMAGENAME eq sing-box.exe"`, `start /B "" "%SING_BOX_EXE%" run`}},
		{"stop_singbox_windows.bat", []string{`tasklist /FI "IMAGENAME eq sing-box.exe"`, `taskkill /IM sing-box.exe`, `taskkill /F /IM sing-box.exe`}},
	} {
		b, e := os.ReadFile(filepath.Join("..", "internal", "singbox", "scripts", tc.file))
		ok(t, e)
		hasAll(t, string(b), tc.want...)
	}
}

func TestInstallScriptConsistency(t *testing.T) { t.Skip("Skipping legacy script consistency test") }
