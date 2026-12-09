// 文件职责：负责 SQM/CAKE 参数安全校验、Linux/OpenWrt tc qdisc 命令拼装、依赖单包按需安装与 tc 统计 JSON 解析。
package sqm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strconv"
	"strings"
	"time"
)

const ifbDeviceName = "ifb4singctl"

var validIfaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

type TCQueueStats struct {
	Kind       string `json:"kind"`
	Handle     string `json:"handle,omitempty"`
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	Drops      uint64 `json:"drops"`
	Overlimits uint64 `json:"overlimits"`
}

func ValidateInterface(iface string) (string, error) {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" || !validIfaceRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid network interface name %q", iface)
	}
	return trimmed, nil
}

func ValidateConfig(cfg config.SQMConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.Interface) != "" {
		if _, err := ValidateInterface(cfg.Interface); err != nil {
			return err
		}
	}
	if cfg.UploadKbps <= 0 && cfg.DownloadKbps <= 0 {
		return errors.New("upload_kbps 和 download_kbps 不能同时为 0")
	}
	if cfg.UploadKbps < 0 || cfg.UploadKbps > 10_000_000 || cfg.DownloadKbps < 0 || cfg.DownloadKbps > 10_000_000 {
		return errors.New("带宽上限超出合法范围 (0 ~ 10,000,000 kbps)")
	}
	if cfg.Overhead < 0 || cfg.Overhead > 128 {
		return errors.New("链路开销 (overhead) 超出合法范围 [0, 128]")
	}
	if q := strings.ToLower(strings.TrimSpace(cfg.Qdisc)); q != "" && q != config.SQMQdiscCAKE {
		return fmt.Errorf("不支持的队列算法 %q（仅支持 cake）", cfg.Qdisc)
	}
	return nil
}

func BuildCakeEgressArgs(cfg config.SQMConfig) []string {
	iface := strings.TrimSpace(cfg.Interface)
	args := []string{
		"qdisc", "replace", "dev", iface, "root", "cake",
		"bandwidth", strconv.Itoa(cfg.UploadKbps) + "kbit",
		cfg.EffectiveDiffServ(),
		"dual-srchost",
	}
	if cfg.EffectiveNAT() {
		args = append(args, "nat")
	}
	if cfg.EffectiveAckFilter() {
		args = append(args, "ack-filter")
	}
	if ov := cfg.EffectiveOverhead(); ov > 0 {
		args = append(args, "overhead", strconv.Itoa(ov))
	}
	return args
}

func BuildCakeIngressArgs(wanIface, ifbDev string, cfg config.SQMConfig) []string {
	args := []string{
		"qdisc", "replace", "dev", ifbDev, "root", "cake",
		"bandwidth", strconv.Itoa(cfg.DownloadKbps) + "kbit",
		cfg.EffectiveDiffServ(),
		"dual-dsthost",
		"ingress",
	}
	if cfg.EffectiveNAT() {
		args = append(args, "nat")
	}
	if ov := cfg.EffectiveOverhead(); ov > 0 {
		args = append(args, "overhead", strconv.Itoa(ov))
	}
	return args
}

func ParseTCStats(raw string) (TCQueueStats, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return TCQueueStats{}, errors.New("empty tc output")
	}
	var items []struct {
		Kind       string `json:"kind"`
		Handle     string `json:"handle"`
		Bytes      uint64 `json:"bytes"`
		Packets    uint64 `json:"packets"`
		Drops      uint64 `json:"drops"`
		Overlimits uint64 `json:"overlimits"`
	}
	if err := json.Unmarshal([]byte(trimmed), &items); err == nil {
		for _, item := range items {
			if strings.EqualFold(item.Kind, "cake") {
				return TCQueueStats{
					Kind:       item.Kind,
					Handle:     item.Handle,
					Bytes:      item.Bytes,
					Packets:    item.Packets,
					Drops:      item.Drops,
					Overlimits: item.Overlimits,
				}, nil
			}
		}
		return TCQueueStats{}, errors.New("no active cake qdisc found")
	}
	// Fallback parse when older tc prints text lines without JSON support.
	for line := range strings.SplitSeq(trimmed, "\n") {
		if strings.Contains(line, "qdisc cake") {
			return TCQueueStats{Kind: "cake"}, nil
		}
	}
	return TCQueueStats{}, errors.New("unrecognized tc qdisc output")
}

func (s *Service) detectPackageManager() string {
	for _, pm := range []string{"apk", "opkg", "apt-get", "dnf", "yum"} {
		if s.hasCommand(pm) {
			return pm
		}
	}
	return ""
}

func (s *Service) detectDefaultWANInterface(ctx context.Context) string {
	if s.deps.WANIfFn != nil {
		if v := strings.TrimSpace(s.deps.WANIfFn()); v != "" {
			return v
		}
	}
	if s.hasCommand("ip") {
		qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		out, err := s.runCmd(qCtx, "ip", "-4", "route", "show", "default")
		if err == nil {
			fields := strings.Fields(string(out))
			if idx := slices.Index(fields, "dev"); idx >= 0 && idx+1 < len(fields) {
				return fields[idx+1]
			}
		}
	}
	return ""
}

func (s *Service) installSQMPackages(ctx context.Context, needIFB bool) error {
	pm := s.detectPackageManager()
	if pm == "" {
		return errors.New("未检测到系统包管理器，请手动安装 iproute2/tc 与 sch_cake 内核模块")
	}
	runSteps := func(steps ...[]string) error {
		for _, args := range steps {
			if out, err := s.runCmd(ctx, args[0], args[1:]...); err != nil {
				detail := strings.TrimSpace(string(out))
				if detail != "" {
					return fmt.Errorf("%s %s 失败: %w (%s)", args[0], strings.Join(args[1:], " "), err, detail)
				}
				return fmt.Errorf("%s %s 失败: %w", args[0], strings.Join(args[1:], " "), err)
			}
		}
		return nil
	}
	switch pm {
	case "apk":
		if err := runSteps([]string{"apk", "update"}); err != nil {
			return err
		}
		pkgs := []string{"kmod-sched-cake"}
		if needIFB {
			pkgs = append(pkgs, "kmod-ifb")
		}
		if err := runSteps(append([]string{"apk", "add", "--no-cache"}, append(pkgs, "tc-tiny")...)); err != nil {
			logger.Warn("[SQM] tc-tiny 安装失败 (%v)，尝试回退 tc-full", err)
			return runSteps(append([]string{"apk", "add", "--no-cache"}, append(pkgs, "tc-full")...))
		}
		return nil
	case "opkg":
		if err := runSteps([]string{"opkg", "update"}); err != nil {
			return err
		}
		pkgs := []string{"kmod-sched-cake"}
		if needIFB {
			pkgs = append(pkgs, "kmod-ifb")
		}
		if err := runSteps(append([]string{"opkg", "install"}, append(pkgs, "tc-tiny")...)); err != nil {
			logger.Warn("[SQM] tc-tiny 安装失败 (%v)，尝试回退 tc-full", err)
			return runSteps(append([]string{"opkg", "install"}, append(pkgs, "tc-full")...))
		}
		return nil
	case "apt-get":
		return runSteps([]string{"apt-get", "update", "-qq"}, []string{"apt-get", "install", "-y", "--no-install-recommends", "iproute2"})
	case "dnf":
		return runSteps([]string{"dnf", "install", "-y", "iproute-tc"})
	case "yum":
		return runSteps([]string{"yum", "install", "-y", "iproute-tc"})
	default:
		return fmt.Errorf("unsupported package manager %q", pm)
	}
}
