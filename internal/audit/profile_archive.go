// 文件职责：实现审计画像历史空间优先自适应预算、热/温/冷三级月度压缩归档、安全水位 FIFO 淘汰与按文件指纹惰性读取缓存。
package audit

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
)

const (
	profileArchiveDirName       = "audit-history-archive"
	profileArchiveIndexName     = "index.json"
	profileArchiveSchemaVersion = 1
	profileHotRetentionDays     = 14
	profileWarmMaxAgeDays       = 90
	profileColdMaxAgeDays       = 365
	profileWarmMaxApps          = 10
	profileColdMaxApps          = 6

	ArchiveTierHotOnly  = "hot_only"
	ArchiveTierStandard = "standard"
	ArchiveTierSpacious = "spacious"
	ArchiveTierCustom   = "custom"

	archiveTightFlashBytes               uint64 = 32 << 20  // 32 MiB
	archiveSpaciousFlashBytes            uint64 = 256 << 20 // 256 MiB
	archiveSafetyFloorBytes              uint64 = 16 << 20  // 16 MiB
	archiveStandardCapBytes              int64  = 2 << 20   // 2 MiB
	archiveSpaciousCapBytes              int64  = 8 << 20   // 8 MiB
	archiveDiskPctNum, archiveDiskPctDen uint64 = 2, 100
	archiveBudgetCacheTTL                       = 60 * time.Second
	archiveMetaBurstTTL                         = 250 * time.Millisecond
	maxCachedArchiveMonths                      = 12
	maxArchiveDecompressedBytes          int64  = 16 << 20
)

// ProfileStorageBudget 描述宿主机空间、内存与可选配置联合计算得到的画像分层配额。
type ProfileStorageBudget struct {
	TierMode                            string
	HotDays, HotMaxBytes, RetentionDays int
	ArchiveEnabled, DiskKnown           bool
	ArchiveMaxBytes                     int64
	DiskAvailBytes                      uint64
}

// ComputeProfileStorageBudget 按宿主机可用磁盘、内存档位与用户可选覆盖计算空间优先的分层存储预算。
func ComputeProfileStorageBudget(lowMem, ultraLowMem bool, hotMaxBytesOverride int, disk sysinfo.DiskSpace, diskErr error, auditCfg config.AuditConfig) ProfileStorageBudget {
	hotMax := DefaultProfileHistoryMaxBytes
	if ultraLowMem {
		hotMax = UltraLowMemProfileHistoryMaxBytes
	} else if lowMem {
		hotMax = LowMemProfileHistoryMaxBytes
	}
	if hotMaxBytesOverride > 0 {
		hotMax = hotMaxBytesOverride
	}
	diskKnown := diskErr == nil
	b := ProfileStorageBudget{
		TierMode: ArchiveTierHotOnly, HotDays: profileHotRetentionDays, HotMaxBytes: hotMax,
		RetentionDays: profileHotRetentionDays, DiskAvailBytes: disk.AvailBytes, DiskKnown: diskKnown,
	}
	if ultraLowMem {
		return b
	}
	if diskKnown {
		pctCap := int64((disk.AvailBytes * archiveDiskPctNum) / archiveDiskPctDen)
		switch {
		case disk.AvailBytes < archiveTightFlashBytes:
			if hotMaxBytesOverride <= 0 {
				b.HotMaxBytes = min(b.HotMaxBytes, LowMemProfileHistoryMaxBytes)
			}
		case disk.AvailBytes < archiveSpaciousFlashBytes:
			b.TierMode, b.RetentionDays = ArchiveTierStandard, profileWarmMaxAgeDays
			b.ArchiveMaxBytes = min(archiveStandardCapBytes, pctCap)
			b.ArchiveEnabled = b.ArchiveMaxBytes > 0
		default:
			b.TierMode, b.RetentionDays = ArchiveTierSpacious, profileColdMaxAgeDays
			b.ArchiveMaxBytes = min(archiveSpaciousCapBytes, pctCap)
			b.ArchiveEnabled = b.ArchiveMaxBytes > 0
		}
	}
	cfgMaxMB, cfgRetDays := auditCfg.EffectiveHistoryMaxMB(), auditCfg.EffectiveHistoryRetentionDays()
	if cfgMaxMB == 0 && cfgRetDays == 0 {
		return b
	}
	b.TierMode = ArchiveTierCustom
	if cfgRetDays > 0 {
		b.RetentionDays = cfgRetDays
	}
	if b.RetentionDays <= profileHotRetentionDays {
		if cfgRetDays > 0 {
			b.ArchiveEnabled, b.ArchiveMaxBytes = false, 0
			return b
		}
		b.RetentionDays = profileWarmMaxAgeDays
	}
	wantBytes := b.ArchiveMaxBytes
	if cfgMaxMB > 0 {
		wantBytes = int64(cfgMaxMB) << 20
	} else if wantBytes <= 0 {
		wantBytes = archiveStandardCapBytes
	}
	if diskKnown {
		if disk.AvailBytes <= archiveSafetyFloorBytes {
			b.ArchiveEnabled, b.ArchiveMaxBytes = false, 0
			return b
		}
		wantBytes = min(wantBytes, int64(disk.AvailBytes-archiveSafetyFloorBytes))
	}
	b.ArchiveMaxBytes, b.ArchiveEnabled = wantBytes, wantBytes > 0
	return b
}

type monthlyProfileArchive struct {
	SchemaVersion int                              `json:"schemaVersion"`
	Month         string                           `json:"month"`
	Tier          string                           `json:"tier,omitempty"`
	UpdatedUnix   int64                            `json:"updatedUnix,omitempty"`
	Days          map[string]*dailyProfileSnapshot `json:"days,omitempty"`
}

type archiveIndexEntry struct {
	Size      int64  `json:"size"`
	MtimeNano int64  `json:"mtimeNano"`
	Days      int    `json:"days"`
	Tier      string `json:"tier,omitempty"`
}

type archiveIndexFile struct {
	SchemaVersion int                          `json:"schemaVersion"`
	Months        map[string]archiveIndexEntry `json:"months,omitempty"`
}

type cachedArchiveMonth struct {
	fp, tier string
	size     int64
	days     map[string]*dailyProfileSnapshot
}

type archiveDiskFile struct {
	month, path string
	info        os.FileInfo
}

type profileArchiveStore struct {
	dir, budgetCfgKey, lastMaintainDate, indexFp string
	cachedBudget                                 ProfileStorageBudget
	budgetCheckedAt, statsCheckedMono            time.Time
	hasBudget                                    bool
	months                                       map[string]*cachedArchiveMonth
	indexEntries                                 map[string]archiveIndexEntry
	statsDays                                    int
	statsBytes                                   int64
}

func (s *profileArchiveStore) invalidateBudget() {
	if s != nil {
		s.hasBudget, s.budgetCheckedAt, s.lastMaintainDate, s.statsCheckedMono = false, time.Time{}, "", time.Time{}
	}
}

func (c *Collector) SetStatfsForTest(fn func(path string) (sysinfo.DiskSpace, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statfsFunc = fn
	c.archiveStore.invalidateBudget()
	c.profileSeq++
}

func (c *Collector) ensureArchiveStoreLocked() *profileArchiveStore {
	wantDir := ""
	if strings.TrimSpace(c.profileHistoryPath) != "" {
		wantDir = filepath.Join(filepath.Dir(c.profileHistoryPath), profileArchiveDirName)
	}
	if c.archiveStore == nil || c.archiveStore.dir != wantDir {
		c.archiveStore = &profileArchiveStore{dir: wantDir, months: make(map[string]*cachedArchiveMonth, 6)}
	}
	return c.archiveStore
}

func (c *Collector) probeDiskSpaceLocked(dir string) (sysinfo.DiskSpace, error) {
	if strings.TrimSpace(dir) == "" {
		return sysinfo.DiskSpace{}, os.ErrNotExist
	}
	if c.statfsFunc != nil {
		return c.statfsFunc(dir)
	}
	return sysinfo.Statfs(dir)
}

func (c *Collector) resolveStorageBudgetLocked(cfg *config.Config, forceProbe bool) ProfileStorageBudget {
	cfg = cmp.Or(cfg, c.cfg)
	st := c.ensureArchiveStoreLocked()
	var auditCfg config.AuditConfig
	if cfg != nil {
		auditCfg = cfg.Audit
	}
	cfgKey := fmt.Sprintf("%d|%d|%d", c.profileHistoryMaxBytesOverride, auditCfg.HistoryMaxMB, auditCfg.HistoryRetentionDays)
	monoNow := time.Now()
	if !forceProbe && st.hasBudget && st.budgetCfgKey == cfgKey && !st.budgetCheckedAt.IsZero() && monoNow.Sub(st.budgetCheckedAt) < archiveBudgetCacheTTL {
		return st.cachedBudget
	}
	ds, err := c.probeDiskSpaceLocked(filepath.Dir(c.profileHistoryPath))
	if strings.TrimSpace(c.profileHistoryPath) == "" {
		ds, err = sysinfo.DiskSpace{}, os.ErrNotExist
	}
	budget := ComputeProfileStorageBudget(c.lowMemory, c.ultraLowMemory, c.profileHistoryMaxBytesOverride, ds, err, auditCfg)
	st.cachedBudget, st.budgetCfgKey, st.budgetCheckedAt, st.hasBudget = budget, cfgKey, monoNow, true
	return budget
}

func parseArchiveMonthFilename(name string) (string, bool) {
	if len(name) != 15 || !strings.HasSuffix(name, ".json.gz") {
		return "", false
	}
	_, err := time.Parse("2006-01", name[:7])
	return name[:7], err == nil
}

func isValidArchiveDateKey(d string) bool {
	_, err := time.Parse("2006-01-02", d)
	return len(d) == 10 && err == nil
}

func archiveFileFp(fi os.FileInfo) string {
	return strconv.FormatInt(fi.ModTime().UnixNano(), 10) + "|" + strconv.FormatInt(fi.Size(), 10)
}

func readMonthlyArchiveFile(path string) (*monthlyProfileArchive, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	body, err := io.ReadAll(io.LimitReader(gz, maxArchiveDecompressedBytes+1))
	if err != nil || int64(len(body)) > maxArchiveDecompressedBytes {
		return nil, cmp.Or(err, fmt.Errorf("archive %s exceeds max decompressed size", filepath.Base(path)))
	}
	var arch monthlyProfileArchive
	if err := json.Unmarshal(body, &arch); err != nil {
		return nil, err
	}
	if arch.Days == nil {
		arch.Days = make(map[string]*dailyProfileSnapshot)
	}
	for d, snap := range arch.Days {
		if snap == nil || !isValidArchiveDateKey(d) {
			delete(arch.Days, d)
			continue
		}
		snap.Date = cmp.Or(snap.Date, d)
		if snap.Devices == nil {
			snap.Devices = make(map[string]*dailyDeviceRollup)
		}
	}
	return &arch, nil
}

func writeMonthlyArchiveFile(dir, month string, arch *monthlyProfileArchive) (os.FileInfo, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0700)
	arch.SchemaVersion, arch.Month = profileArchiveSchemaVersion, month
	rawJSON, err := json.Marshal(arch)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(rawJSON); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, month+".json.gz")
	if err := fsx.WriteAtomic0600(path, buf.Bytes()); err != nil {
		return nil, err
	}
	return os.Stat(path)
}

func compactDailyApps(apps map[string]*dailyAppRollup, limit int) map[string]*dailyAppRollup {
	if len(apps) == 0 {
		return nil
	}
	kept, _ := trimTopKMap(apps, limit, func(ka string, a *dailyAppRollup, kb string, b *dailyAppRollup) int {
		return cmp.Or(cmp.Compare(b.FgMins, a.FgMins), cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes), cmp.Compare(ka, kb))
	})
	out := make(map[string]*dailyAppRollup, len(kept))
	for k, a := range kept {
		if a != nil {
			cp := *a
			cp.SampleTargets = nil
			out[k] = &cp
		}
	}
	return out
}

func compactSnapshotForTier(snap *dailyProfileSnapshot, cold bool) *dailyProfileSnapshot {
	if snap == nil {
		return nil
	}
	out := &dailyProfileSnapshot{Date: snap.Date, Devices: make(map[string]*dailyDeviceRollup, len(snap.Devices))}
	for dk, dev := range snap.Devices {
		if dev == nil {
			continue
		}
		if cold {
			out.Devices[dk] = &dailyDeviceRollup{
				DeviceIP: dev.DeviceIP, AssociatedIPs: slices.Clone(dev.AssociatedIPs),
				DeviceName: dev.DeviceName, DeviceMAC: dev.DeviceMAC, DeviceRole: dev.DeviceRole,
				FgMins: dev.FgMins, UploadBytes: dev.UploadBytes, DownloadBytes: dev.DownloadBytes,
				ProxyBytes: dev.ProxyBytes, DirectBytes: dev.DirectBytes,
				HourlyActiveMins: dev.HourlyActiveMins, HourlyKB: dev.HourlyKB,
				Apps: compactDailyApps(dev.Apps, profileColdMaxApps),
			}
			continue
		}
		cp := *dev
		cp.AssociatedIPs, cp.Apps = slices.Clone(dev.AssociatedIPs), compactDailyApps(dev.Apps, profileWarmMaxApps)
		out.Devices[dk] = &cp
	}
	return out
}

func isColdCompactedSnapshot(snap *dailyProfileSnapshot) bool {
	if snap == nil {
		return true
	}
	for _, dev := range snap.Devices {
		if dev == nil {
			continue
		}
		if dev.ActiveQtrMins != "" || dev.OnlineQtrMask != "" || len(dev.Apps) > profileColdMaxApps {
			return false
		}
		for _, a := range dev.Apps {
			if a != nil && len(a.SampleTargets) > 0 {
				return false
			}
		}
	}
	return true
}

func (s *profileArchiveStore) loadIndexLocked() map[string]archiveIndexEntry {
	if s.dir == "" {
		return nil
	}
	idxPath := filepath.Join(s.dir, profileArchiveIndexName)
	fi, err := os.Stat(idxPath)
	if err != nil {
		s.indexFp, s.indexEntries = "", nil
		return nil
	}
	fp := archiveFileFp(fi)
	if s.indexFp == fp && s.indexEntries != nil {
		return s.indexEntries
	}
	var idx archiveIndexFile
	if raw, err := os.ReadFile(idxPath); err == nil && json.Unmarshal(raw, &idx) == nil && idx.Months != nil {
		s.indexFp, s.indexEntries = fp, idx.Months
		return s.indexEntries
	}
	return nil
}

func (s *profileArchiveStore) saveIndexLocked(entries map[string]archiveIndexEntry) {
	if s.dir == "" {
		return
	}
	idxPath := filepath.Join(s.dir, profileArchiveIndexName)
	if len(entries) == 0 {
		_ = os.Remove(idxPath)
		s.indexFp, s.indexEntries = "", nil
		return
	}
	if os.MkdirAll(s.dir, 0700) != nil {
		return
	}
	_ = os.Chmod(s.dir, 0700)
	if raw, err := json.Marshal(archiveIndexFile{SchemaVersion: profileArchiveSchemaVersion, Months: entries}); err == nil && fsx.WriteAtomic0600(idxPath, raw) == nil {
		if fi, statErr := os.Stat(idxPath); statErr == nil {
			s.indexFp, s.indexEntries = archiveFileFp(fi), maps.Clone(entries)
		}
	}
}

func (s *profileArchiveStore) cloneIndexLocked() map[string]archiveIndexEntry {
	if m := maps.Clone(s.loadIndexLocked()); m != nil {
		return m
	}
	return make(map[string]archiveIndexEntry)
}

func (s *profileArchiveStore) writeAndRecordMonthLocked(month string, arch *monthlyProfileArchive, idx map[string]archiveIndexEntry) (os.FileInfo, bool) {
	fi, err := writeMonthlyArchiveFile(s.dir, month, arch)
	if err != nil {
		return nil, false
	}
	s.cacheMonthEntryLocked(month, fi, arch)
	idx[month] = archiveIndexEntry{Size: fi.Size(), MtimeNano: fi.ModTime().UnixNano(), Days: len(arch.Days), Tier: arch.Tier}
	return fi, true
}

func (s *profileArchiveStore) cacheMonthEntryLocked(month string, fi os.FileInfo, arch *monthlyProfileArchive) {
	if len(s.months) >= maxCachedArchiveMonths {
		clear(s.months)
	}
	s.months[month] = &cachedArchiveMonth{fp: archiveFileFp(fi), size: fi.Size(), tier: arch.Tier, days: arch.Days}
}

func (s *profileArchiveStore) removeMonthFileLocked(f archiveDiskFile, idx map[string]archiveIndexEntry) {
	_ = os.Remove(f.path)
	delete(s.months, f.month)
	delete(idx, f.month)
}

func (s *profileArchiveStore) loadMonthLocked(month string) *cachedArchiveMonth {
	if s.dir == "" {
		return nil
	}
	path := filepath.Join(s.dir, month+".json.gz")
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		delete(s.months, month)
		return nil
	}
	if cached := s.months[month]; cached != nil && cached.fp == archiveFileFp(fi) {
		return cached
	}
	arch, err := readMonthlyArchiveFile(path)
	if err != nil {
		return nil
	}
	s.cacheMonthEntryLocked(month, fi, arch)
	return s.months[month]
}

func listArchiveDiskFiles(dir string) []archiveDiskFile {
	entries, err := os.ReadDir(dir)
	if dir == "" || err != nil {
		return nil
	}
	out := make([]archiveDiskFile, 0, len(entries))
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		if month, ok := parseArchiveMonthFilename(de.Name()); ok {
			if fi, infoErr := de.Info(); infoErr == nil {
				out = append(out, archiveDiskFile{month: month, path: filepath.Join(dir, de.Name()), info: fi})
			}
		}
	}
	slices.SortFunc(out, func(a, b archiveDiskFile) int { return cmp.Compare(a.month, b.month) })
	return out
}

func (s *profileArchiveStore) archiveStatsLocked() (days int, totalBytes int64) {
	if s == nil || s.dir == "" {
		return 0, 0
	}
	monoNow := time.Now()
	if !s.statsCheckedMono.IsZero() && monoNow.Sub(s.statsCheckedMono) < archiveMetaBurstTTL {
		return s.statsDays, s.statsBytes
	}
	files := listArchiveDiskFiles(s.dir)
	if len(files) == 0 {
		s.statsDays, s.statsBytes, s.statsCheckedMono = 0, 0, monoNow
		return 0, 0
	}
	idx := s.loadIndexLocked()
	for _, f := range files {
		totalBytes += f.info.Size()
		fp := archiveFileFp(f.info)
		if cm := s.months[f.month]; cm != nil && cm.fp == fp {
			days += len(cm.days)
		} else if ie, ok := idx[f.month]; ok && ie.Size == f.info.Size() && ie.MtimeNano == f.info.ModTime().UnixNano() {
			days += ie.Days
		} else if cm := s.loadMonthLocked(f.month); cm != nil {
			days += len(cm.days)
		}
	}
	s.statsDays, s.statsBytes, s.statsCheckedMono = days, totalBytes, monoNow
	return days, totalBytes
}

func (c *Collector) pruneAndArchiveProfileDaysLocked(hist *persistedProfileHistory, now time.Time) bool {
	if hist == nil || len(hist.Days) == 0 {
		return false
	}
	hotCutoff := now.AddDate(0, 0, -(profileHotRetentionDays - 1)).Format("2006-01-02")
	var aged map[string]*dailyProfileSnapshot
	removed := false
	for dateKey, snap := range hist.Days {
		if snap == nil || dateKey == "" {
			delete(hist.Days, dateKey)
			removed = true
		} else if dateKey < hotCutoff {
			if isValidArchiveDateKey(dateKey) && len(snap.Devices) > 0 {
				if aged == nil {
					aged = make(map[string]*dailyProfileSnapshot)
				}
				aged[dateKey] = snap
			}
			delete(hist.Days, dateKey)
			removed = true
		}
	}
	if len(aged) > 0 {
		c.archiveAgedDaysLocked(aged, now)
	}
	return removed
}

func normalizeMonthTier(days map[string]*dailyProfileSnapshot, warmCutoff string) (tier string, changed bool) {
	allCold := len(days) > 0
	for d, snap := range days {
		if d < warmCutoff {
			if !isColdCompactedSnapshot(snap) {
				days[d], changed = compactSnapshotForTier(snap, true), true
			}
		} else {
			allCold = false
		}
	}
	if allCold {
		return "cold", changed
	}
	return "warm", changed
}

func (c *Collector) archiveAgedDaysLocked(aged map[string]*dailyProfileSnapshot, now time.Time) {
	if len(aged) == 0 || strings.TrimSpace(c.profileHistoryPath) == "" {
		return
	}
	budget := c.resolveStorageBudgetLocked(c.cfg, false)
	if !budget.ArchiveEnabled || budget.RetentionDays <= profileHotRetentionDays {
		return
	}
	st := c.ensureArchiveStoreLocked()
	retentionCutoff := now.AddDate(0, 0, -(budget.RetentionDays - 1)).Format("2006-01-02")
	warmCutoff := now.AddDate(0, 0, -(profileWarmMaxAgeDays - 1)).Format("2006-01-02")

	byMonth := make(map[string]map[string]*dailyProfileSnapshot)
	for dStr, snap := range aged {
		if dStr < retentionCutoff {
			continue
		}
		month := dStr[:7]
		if byMonth[month] == nil {
			byMonth[month] = make(map[string]*dailyProfileSnapshot)
		}
		byMonth[month][dStr] = compactSnapshotForTier(snap, dStr < warmCutoff)
	}
	if len(byMonth) == 0 {
		return
	}
	idxEntries := st.cloneIndexLocked()
	wroteAny := false
	for _, month := range slices.Sorted(maps.Keys(byMonth)) {
		days := make(map[string]*dailyProfileSnapshot, len(byMonth[month]))
		if existing := st.loadMonthLocked(month); existing != nil {
			for d, snap := range existing.days {
				if d >= retentionCutoff {
					days[d] = snap
				}
			}
		}
		maps.Copy(days, byMonth[month])
		tier, _ := normalizeMonthTier(days, warmCutoff)
		arch := &monthlyProfileArchive{Tier: tier, UpdatedUnix: now.Unix(), Days: days}
		if _, ok := st.writeAndRecordMonthLocked(month, arch, idxEntries); ok {
			wroteAny = true
		}
	}
	if wroteAny {
		st.saveIndexLocked(idxEntries)
		st.statsCheckedMono = time.Time{}
		c.enforceArchiveLimitsLocked(now, true)
	}
}

func (c *Collector) enforceArchiveLimitsLocked(now time.Time, force bool) {
	if strings.TrimSpace(c.profileHistoryPath) == "" {
		return
	}
	st := c.ensureArchiveStoreLocked()
	files := listArchiveDiskFiles(st.dir)
	if len(files) == 0 {
		return
	}
	todayStr := now.Format("2006-01-02")
	idxEntries := st.cloneIndexLocked()
	mutated := false

	// 1. 优先执行磁盘安全水位 (< 16 MiB) 按月 FIFO 淘汰，防止临时空间紧张触发全量清空
	probeDir, safetyEvicted := filepath.Dir(c.profileHistoryPath), false
	for len(files) > 0 {
		ds, err := c.probeDiskSpaceLocked(probeDir)
		if err != nil || ds.AvailBytes >= archiveSafetyFloorBytes {
			break
		}
		st.removeMonthFileLocked(files[0], idxEntries)
		files, mutated, safetyEvicted = files[1:], true, true
	}

	budget := c.resolveStorageBudgetLocked(c.cfg, force || safetyEvicted)
	explicitRet := c.cfg != nil && c.cfg.Audit.EffectiveHistoryRetentionDays() > 0

	// 2. 保留天数裁剪 & Warm -> Cold 每日一次降采样（避免闪存写放大）
	if (force || safetyEvicted || st.lastMaintainDate != todayStr) && (budget.ArchiveEnabled || c.ultraLowMemory || explicitRet) {
		retentionCutoff := now.AddDate(0, 0, -(budget.RetentionDays - 1)).Format("2006-01-02")
		warmCutoff := now.AddDate(0, 0, -(profileWarmMaxAgeDays - 1)).Format("2006-01-02")
		kept := make([]archiveDiskFile, 0, len(files))
		for _, f := range files {
			if f.month < retentionCutoff[:7] {
				st.removeMonthFileLocked(f, idxEntries)
				mutated = true
				continue
			}
			ie, hasIdx := idxEntries[f.month]
			alreadyCold := hasIdx && ie.Tier == "cold" && ie.Size == f.info.Size() && ie.MtimeNano == f.info.ModTime().UnixNano()
			if f.month == retentionCutoff[:7] || (f.month <= warmCutoff[:7] && !alreadyCold) {
				if cm := st.loadMonthLocked(f.month); cm != nil {
					before := len(cm.days)
					maps.DeleteFunc(cm.days, func(d string, _ *dailyProfileSnapshot) bool { return d < retentionCutoff })
					if len(cm.days) == 0 {
						st.removeMonthFileLocked(f, idxEntries)
						mutated = true
						continue
					}
					wantTier, coldChanged := normalizeMonthTier(cm.days, warmCutoff)
					if len(cm.days) != before || coldChanged || cm.tier != wantTier {
						if fi, ok := st.writeAndRecordMonthLocked(f.month, &monthlyProfileArchive{Tier: wantTier, UpdatedUnix: now.Unix(), Days: cm.days}, idxEntries); ok {
							f.info, mutated = fi, true
						}
					}
				}
			}
			kept = append(kept, f)
		}
		files, st.lastMaintainDate = kept, todayStr
	}

	// 3. 归档总配额超限时严格 FIFO 淘汰最旧月归档
	if budget.ArchiveEnabled {
		var totalBytes int64
		for _, f := range files {
			totalBytes += f.info.Size()
		}
		for len(files) > 0 && totalBytes > budget.ArchiveMaxBytes {
			totalBytes -= files[0].info.Size()
			st.removeMonthFileLocked(files[0], idxEntries)
			files, mutated = files[1:], true
		}
	}

	if mutated {
		st.saveIndexLocked(idxEntries)
		st.invalidateBudget()
		c.profileSeq++
	}
}

func (c *Collector) buildMergedHistoryForRangeLocked(hotHist *persistedProfileHistory, now time.Time, spanDays int) *persistedProfileHistory {
	if spanDays <= profileHotRetentionDays || strings.TrimSpace(c.profileHistoryPath) == "" {
		return hotHist
	}
	st := c.ensureArchiveStoreLocked()
	startDate := now.AddDate(0, 0, -(spanDays - 1))
	endDate := now.AddDate(0, 0, -profileHotRetentionDays)
	if endDate.Before(startDate) {
		return hotHist
	}
	startStr := startDate.Format("2006-01-02")
	var archivedDays map[string]*dailyProfileSnapshot
	cur := time.Date(startDate.Year(), startDate.Month(), 1, 0, 0, 0, 0, now.Location())
	endMonth := time.Date(endDate.Year(), endDate.Month(), 1, 0, 0, 0, 0, now.Location())
	for !cur.After(endMonth) {
		if cm := st.loadMonthLocked(cur.Format("2006-01")); cm != nil {
			for dStr, snap := range cm.days {
				if snap != nil && dStr >= startStr {
					if archivedDays == nil {
						archivedDays = make(map[string]*dailyProfileSnapshot, spanDays)
					}
					archivedDays[dStr] = snap
				}
			}
		}
		cur = cur.AddDate(0, 1, 0)
	}
	if len(archivedDays) == 0 {
		return hotHist
	}
	hotCount := 0
	if hotHist != nil {
		hotCount = len(hotHist.Days)
	}
	mergedDays := make(map[string]*dailyProfileSnapshot, len(archivedDays)+hotCount)
	maps.Copy(mergedDays, archivedDays)
	merged := &persistedProfileHistory{SchemaVersion: profileHistorySchemaVersion, Days: mergedDays}
	if hotHist != nil {
		maps.Copy(mergedDays, hotHist.Days)
		merged.UpdatedUnix, merged.IdentityLinks, merged.IdentityExclusions, merged.PendingPolicyRevocations = hotHist.UpdatedUnix, hotHist.IdentityLinks, hotHist.IdentityExclusions, hotHist.PendingPolicyRevocations
	}
	return merged
}

func (c *Collector) clearDeviceFromArchivesLocked(normIP, mac string) bool {
	if strings.TrimSpace(c.profileHistoryPath) == "" {
		return false
	}
	st := c.ensureArchiveStoreLocked()
	files := listArchiveDiskFiles(st.dir)
	if len(files) == 0 {
		return false
	}
	idxEntries := st.cloneIndexLocked()
	anyRemoved := false
	for _, f := range files {
		arch, err := readMonthlyArchiveFile(f.path)
		if err != nil {
			continue
		}
		monthChanged := false
		for dStr, snap := range arch.Days {
			if snap == nil {
				continue
			}
			for dk, dr := range snap.Devices {
				if dr != nil && profileMatchesDevice(dr.DeviceIP, dr.DeviceMAC, dr.AssociatedIPs, normIP, mac) {
					delete(snap.Devices, dk)
					monthChanged = true
				}
			}
			if len(snap.Devices) == 0 {
				delete(arch.Days, dStr)
			}
		}
		if !monthChanged {
			continue
		}
		anyRemoved = true
		if len(arch.Days) == 0 {
			st.removeMonthFileLocked(f, idxEntries)
			continue
		}
		arch.UpdatedUnix = c.currentTimeLocked().Unix()
		st.writeAndRecordMonthLocked(f.month, arch, idxEntries)
	}
	if anyRemoved {
		st.saveIndexLocked(idxEntries)
		st.statsCheckedMono = time.Time{}
	}
	return anyRemoved
}

func (c *Collector) buildProfileStorageLocked(cfg *config.Config, hotHist *persistedProfileHistory, hotBytes int) DeviceProfileStorage {
	budget := c.resolveStorageBudgetLocked(cfg, false)
	hotDays := 0
	if hotHist != nil {
		hotDays = len(hotHist.Days)
	}
	archDays, archBytes := c.ensureArchiveStoreLocked().archiveStatsLocked()
	return DeviceProfileStorage{
		RetentionDays: budget.RetentionDays, HistoryDays: hotDays + archDays, HistoryBytes: hotBytes,
		MaxHistoryBytes: budget.HotMaxBytes, AutoCleanup: true, HotDays: hotDays,
		ArchiveDays: archDays, ArchiveBytes: archBytes, ArchiveMaxBytes: budget.ArchiveMaxBytes, TierMode: budget.TierMode,
	}
}
