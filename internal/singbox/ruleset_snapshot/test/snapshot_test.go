// 文件职责：验证规则集快照在标准完整构建（!lite）与轻量构建（lite）下的清单契约、流式解压校验及回退行为。
package ruleset_snapshot_test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"singctl/internal/singbox/ruleset_snapshot"
)

func chk(t testing.TB, cond bool, msg string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(msg, args...)
	}
}
func pickLargestSnapshotTag(t testing.TB, snap *ruleset_snapshot.Snapshot) string {
	t.Helper()
	var bestTag string
	var bestSize int64
	for _, tag := range snap.Tags() {
		if sz, ok := snap.EntrySize(tag); ok && sz > bestSize {
			bestSize, bestTag = sz, tag
		}
	}
	chk(t, bestTag != "", "expected non-empty embedded snapshot manifest")
	return bestTag
}

func TestSnapshot_LoadConcurrencyAndBuildVariantContract(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if ruleset_snapshot.Load() == nil {
				t.Errorf("Load() returned nil")
			}
		})
	}
	wg.Wait()
	snap := ruleset_snapshot.Load()
	if ruleset_snapshot.IsLite {
		missingDest := filepath.Join(t.TempDir(), "lite-missing.srs")
		_, _, _, lookupOK := snap.Lookup("geoip-cn", "https://example.com/geoip-cn.srs")
		sz, sizeOK := snap.EntrySize("geoip-cn")
		_, eExt := snap.Extract("geoip-cn")
		eFile := snap.ExtractToFile("geoip-cn", missingDest, 0644)
		_, sErr := os.Stat(missingDest)
		chk(t, snap.Count() == 0 && snap.GeneratedAt() == "" && len(snap.Tags()) == 0 && !lookupOK && !sizeOK && sz == 0 && eExt != nil && eFile != nil && os.IsNotExist(sErr), "lite contract")
		return
	}
	chk(t, snap.Count() > 0, "expected non-zero snapshot entries")
	_, _, _, hasAd2 := snap.Lookup("geosite-ad2", "")
	_, _, _, hasAd1 := snap.Lookup("geosite-ad1", "")
	_, _, _, hasCN := snap.Lookup("geosite-cn", "")
	chk(t, !hasAd2 && hasAd1 && hasCN && snap.Count() == 45, "geosite-ad2 must be excluded from embedded snapshot (count=%d hasAd2=%v hasAd1=%v hasCN=%v)", snap.Count(), hasAd2, hasAd1, hasCN)
	tag := pickLargestSnapshotTag(t, snap)
	matched, url, format, okLU := snap.Lookup(tag, "")
	wantBytes, err := snap.Extract(tag)
	destPath, missingPath := filepath.Join(t.TempDir(), "nested", "rule.srs"), filepath.Join(t.TempDir(), "should-not-exist.srs")
	eWrite := snap.ExtractToFile(tag, destPath, 0640)
	gotBytes, eRead := os.ReadFile(destPath)
	info, eStat := os.Stat(destPath)
	eMiss := snap.ExtractToFile("nonexistent-ruleset-tag-xyz", missingPath, 0644)
	_, mStat := os.Stat(missingPath)
	chk(t, okLU && matched == tag && url != "" && format != "" && err == nil && len(wantBytes) > 0 && eWrite == nil &&
		eRead == nil && bytes.Equal(gotBytes, wantBytes) && eStat == nil && info.Mode().Perm() == 0640 && eMiss != nil && os.IsNotExist(mStat), "snapshot contract")
}

func BenchmarkSnapshot_Extract(b *testing.B) {
	if ruleset_snapshot.IsLite {
		b.Skip("skipping embedded ruleset benchmark in lite build")
	}
	snap := ruleset_snapshot.Load()
	tag := pickLargestSnapshotTag(b, snap)
	b.ReportAllocs()
	for b.Loop() {
		if raw, err := snap.Extract(tag); err != nil || len(raw) == 0 {
			b.Fatalf("Extract failed: err=%v len=%d", err, len(raw))
		}
	}
}

func BenchmarkSnapshot_ExtractToFile(b *testing.B) {
	if ruleset_snapshot.IsLite {
		b.Skip("skipping embedded ruleset benchmark in lite build")
	}
	snap := ruleset_snapshot.Load()
	tag := pickLargestSnapshotTag(b, snap)
	destPath := filepath.Join(b.TempDir(), "bench.srs")
	b.ReportAllocs()
	for b.Loop() {
		if err := snap.ExtractToFile(tag, destPath, 0644); err != nil {
			b.Fatalf("ExtractToFile failed: %v", err)
		}
	}
}
