// 文件职责：提供客户端设备审计「手动同人多设备归属分组」的校验、增改、快捷关联、解绑与删除纯配置方法。
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxAuditPersonGroups    = 32
	MaxAuditPersonDevices   = 16
	MaxAuditPersonNameRunes = 32
	maxAuditPersonIDLen     = 48
)

func cloneAuditPersonGroup(g AuditPersonGroup) AuditPersonGroup {
	g.DeviceIPs = slices.Clone(g.DeviceIPs)
	return g
}

// ClonePersons 返回同人分组列表的深拷贝，保证返回非 nil 切片以便稳定 JSON 序列化。
func (a AuditConfig) ClonePersons() []AuditPersonGroup {
	if len(a.Persons) == 0 {
		return []AuditPersonGroup{}
	}
	return cloneSliceWith(a.Persons, cloneAuditPersonGroup)
}

func normalizeAuditPersonName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("成员名称不能为空")
	}
	if !utf8.ValidString(name) {
		return "", errors.New("成员名称包含无效 UTF-8 字符")
	}
	if utf8.RuneCountInString(name) > MaxAuditPersonNameRunes {
		return "", fmt.Errorf("成员名称不能超过 %d 个字符", MaxAuditPersonNameRunes)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("成员名称不能包含控制字符或换行符")
		}
	}
	return name, nil
}

func isValidAuditPersonID(id string) bool {
	if len(id) == 0 || len(id) > maxAuditPersonIDLen {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func normalizeAuditPersonIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "/") {
		return "", fmt.Errorf("无效的设备 IP 地址: %q", raw)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", fmt.Errorf("无效的设备 IP 地址: %q", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return "", fmt.Errorf("不支持将环回、未指定或组播地址加入同人分组: %s", addr.String())
	}
	return addr.String(), nil
}

func normalizeAuditPersonIPList(rawIPs []string) ([]string, error) {
	out := make([]string, 0, len(rawIPs))
	for _, raw := range rawIPs {
		norm, err := normalizeAuditPersonIP(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if len(out) < 2 {
		return nil, errors.New("同人分组至少需要 2 台不同的有效设备 IP")
	}
	if len(out) > MaxAuditPersonDevices {
		return nil, fmt.Errorf("单个同人分组最多支持 %d 台设备", MaxAuditPersonDevices)
	}
	return out, nil
}

func generateAuditPersonID(existing []AuditPersonGroup, ips []string) string {
	sorted := slices.Clone(ips)
	slices.Sort(sorted)
	seed := strings.Join(sorted, ",")
	used := make(map[string]struct{}, len(existing))
	for _, g := range existing {
		if id := strings.TrimSpace(g.ID); id != "" {
			used[id] = struct{}{}
		}
	}
	for attempt := 0; ; attempt++ {
		input := seed
		if attempt > 0 {
			input = fmt.Sprintf("%s#%d", seed, attempt)
		}
		sum := sha256.Sum256([]byte(input))
		cand := "p_" + hex.EncodeToString(sum[:6])
		if _, exists := used[cand]; !exists {
			return cand
		}
	}
}

func nextDefaultAuditPersonName(existing []AuditPersonGroup) string {
	used := make(map[string]struct{}, len(existing))
	for _, g := range existing {
		used[strings.TrimSpace(g.Name)] = struct{}{}
	}
	for n := 1; ; n++ {
		cand := fmt.Sprintf("成员 %d", n)
		if _, exists := used[cand]; !exists {
			return cand
		}
	}
}

func auditPersonGroupContainsIP(g AuditPersonGroup, normIP string) bool {
	return slices.ContainsFunc(g.DeviceIPs, func(item string) bool {
		if norm, err := normalizeAuditPersonIP(item); err == nil {
			return norm == normIP
		}
		return strings.TrimSpace(item) == normIP
	})
}

// UpsertPersonGroup 新建或按 ID 更新同人多设备分组；强制保证单台设备最多归属一个分组，迁移后不足 2 台的旧分组自动解散。
func (a *AuditConfig) UpsertPersonGroup(id, name string, deviceIPs []string) (AuditPersonGroup, error) {
	if a == nil {
		return AuditPersonGroup{}, errors.New("audit config is nil")
	}
	normName, err := normalizeAuditPersonName(name)
	if err != nil {
		return AuditPersonGroup{}, err
	}
	normIPs, err := normalizeAuditPersonIPList(deviceIPs)
	if err != nil {
		return AuditPersonGroup{}, err
	}
	targetID := strings.TrimSpace(id)
	if targetID != "" && !isValidAuditPersonID(targetID) {
		return AuditPersonGroup{}, errors.New("同人分组 ID 格式非法")
	}

	existingIdx := -1
	if targetID != "" {
		existingIdx = slices.IndexFunc(a.Persons, func(g AuditPersonGroup) bool {
			return strings.TrimSpace(g.ID) == targetID
		})
	}

	claimed := make(map[string]struct{}, len(normIPs))
	for _, ip := range normIPs {
		claimed[ip] = struct{}{}
	}

	next := make([]AuditPersonGroup, 0, len(a.Persons)+1)
	var saved AuditPersonGroup
	for i, g := range a.Persons {
		if i == existingIdx {
			saved = AuditPersonGroup{
				ID:        targetID,
				Name:      normName,
				DeviceIPs: slices.Clone(normIPs),
			}
			next = append(next, saved)
			continue
		}
		remaining := make([]string, 0, len(g.DeviceIPs))
		for _, item := range g.DeviceIPs {
			key := strings.TrimSpace(item)
			if norm, nErr := normalizeAuditPersonIP(item); nErr == nil {
				key = norm
			}
			if _, taken := claimed[key]; !taken && key != "" && !slices.Contains(remaining, key) {
				remaining = append(remaining, key)
			}
		}
		if len(remaining) >= 2 {
			gCopy := g
			gCopy.DeviceIPs = remaining
			next = append(next, gCopy)
		}
	}

	if existingIdx < 0 {
		if targetID == "" {
			targetID = generateAuditPersonID(next, normIPs)
		}
		saved = AuditPersonGroup{
			ID:        targetID,
			Name:      normName,
			DeviceIPs: slices.Clone(normIPs),
		}
		next = append(next, saved)
	}

	if len(next) > MaxAuditPersonGroups {
		return AuditPersonGroup{}, fmt.Errorf("同人分组数量已达上限（最多 %d 组）", MaxAuditPersonGroups)
	}
	a.Persons = next
	return cloneAuditPersonGroup(saved), nil
}

// LinkPersonDevices 一键将两台设备指定为同一人：若一方或双方已有归属，自动并入/合并分组；否则创建新分组并自动命名。
func (a *AuditConfig) LinkPersonDevices(ipA, ipB, name string) (AuditPersonGroup, error) {
	if a == nil {
		return AuditPersonGroup{}, errors.New("audit config is nil")
	}
	normA, err := normalizeAuditPersonIP(ipA)
	if err != nil {
		return AuditPersonGroup{}, fmt.Errorf("设备 A 无效: %w", err)
	}
	normB, err := normalizeAuditPersonIP(ipB)
	if err != nil {
		return AuditPersonGroup{}, fmt.Errorf("设备 B 无效: %w", err)
	}
	if normA == normB {
		return AuditPersonGroup{}, errors.New("不能将同一台设备与自身关联")
	}

	var customName string
	if strings.TrimSpace(name) != "" {
		customName, err = normalizeAuditPersonName(name)
		if err != nil {
			return AuditPersonGroup{}, err
		}
	}

	idxA := slices.IndexFunc(a.Persons, func(g AuditPersonGroup) bool { return auditPersonGroupContainsIP(g, normA) })
	idxB := slices.IndexFunc(a.Persons, func(g AuditPersonGroup) bool { return auditPersonGroupContainsIP(g, normB) })

	switch {
	case idxA < 0 && idxB < 0:
		targetName := customName
		if targetName == "" {
			targetName = nextDefaultAuditPersonName(a.Persons)
		}
		return a.UpsertPersonGroup("", targetName, []string{normA, normB})

	case idxA >= 0 && idxA == idxB:
		g := a.Persons[idxA]
		targetName := g.Name
		if customName != "" {
			targetName = customName
		}
		return a.UpsertPersonGroup(g.ID, targetName, g.DeviceIPs)

	case idxA >= 0 && idxB < 0:
		g := a.Persons[idxA]
		targetName := g.Name
		if customName != "" {
			targetName = customName
		}
		return a.UpsertPersonGroup(g.ID, targetName, append(slices.Clone(g.DeviceIPs), normB))

	case idxA < 0 && idxB >= 0:
		g := a.Persons[idxB]
		targetName := g.Name
		if customName != "" {
			targetName = customName
		}
		return a.UpsertPersonGroup(g.ID, targetName, append(slices.Clone(g.DeviceIPs), normA))

	default:
		gA, gB := a.Persons[idxA], a.Persons[idxB]
		targetName := gA.Name
		if customName != "" {
			targetName = customName
		}
		merged := slices.Concat(slices.Clone(gA.DeviceIPs), gB.DeviceIPs)
		return a.UpsertPersonGroup(gA.ID, targetName, merged)
	}
}

// UnbindPersonDevice 解除一个或多个 IP（含漂移关联 IP）的同人归属；若分组剩余设备不足 2 台则自动解散。
func (a *AuditConfig) UnbindPersonDevice(ips ...string) bool {
	if a == nil || len(a.Persons) == 0 || len(ips) == 0 {
		return false
	}
	targets := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		if norm, err := normalizeAuditPersonIP(raw); err == nil {
			targets[norm] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return false
	}

	changed := false
	next := make([]AuditPersonGroup, 0, len(a.Persons))
	for _, g := range a.Persons {
		remaining := make([]string, 0, len(g.DeviceIPs))
		for _, item := range g.DeviceIPs {
			key := strings.TrimSpace(item)
			if norm, err := normalizeAuditPersonIP(item); err == nil {
				key = norm
			}
			if _, drop := targets[key]; drop {
				changed = true
				continue
			}
			if key != "" && !slices.Contains(remaining, key) {
				remaining = append(remaining, key)
			}
		}
		if len(remaining) >= 2 {
			gCopy := g
			gCopy.DeviceIPs = remaining
			next = append(next, gCopy)
		}
	}
	if !changed {
		return false
	}
	if len(next) == 0 {
		a.Persons = nil
	} else {
		a.Persons = next
	}
	return true
}

// DeletePersonGroup 按 ID 删除整个同人分组。
func (a *AuditConfig) DeletePersonGroup(id string) bool {
	if a == nil || len(a.Persons) == 0 {
		return false
	}
	targetID := strings.TrimSpace(id)
	if targetID == "" {
		return false
	}
	idx := slices.IndexFunc(a.Persons, func(g AuditPersonGroup) bool {
		return strings.TrimSpace(g.ID) == targetID
	})
	if idx < 0 {
		return false
	}
	next := slices.Delete(slices.Clone(a.Persons), idx, idx+1)
	if len(next) == 0 {
		a.Persons = nil
	} else {
		a.Persons = next
	}
	return true
}
