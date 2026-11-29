// 文件职责：验证 release 信任锚直连元数据、镜像防投毒 SHA256 强校验、防 Zip-Slip 解压与小内存流式二进制提取 ExtractBinaryStream。
package release_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/common/release"
)

func makeTarGzArchive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range entries {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(content))})
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func TestRelease_TrustAnchorMirrorExtractAndValidation(t *testing.T) {
	mirrorHitAPI, apiHits := false, 0
	archiveBytes := makeTarGzArchive(t, map[string]string{"README.md": "docs", "nested/dir/wireproxy": "binary-payload-12345"})
	sum := sha256.Sum256(archiveBytes)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits++
		if strings.HasPrefix(r.URL.Path, "/mirror/") {
			if strings.Contains(r.URL.Path, "/repos/") {
				mirrorHitAPI = true
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			_, _ = w.Write(archiveBytes)
			return
		}
		switch r.URL.Path {
		case "/repos/example/demo/releases/latest":
			_ = json.NewEncoder(w).Encode(release.Info{TagName: "v1.4.2", Assets: []release.Asset{{Name: "demo-linux-amd64.tar.gz", Size: int64(len(archiveBytes)), Digest: digest, BrowserDownloadURL: srvURL + "/dl/demo-linux-amd64.tar.gz"}}})
		case "/repos/example/demo/releases":
			_ = json.NewEncoder(w).Encode([]release.Info{{TagName: "v1.5.0-rc.1", Assets: []release.Asset{{Name: "SFM-1.5.0-Apple.pkg", BrowserDownloadURL: "https://example.com/SFM.pkg"}}}})
		case "/repos/example/demo/releases/tags/singbox-lite-latest":
			_ = json.NewEncoder(w).Encode(release.Info{TagName: "singbox-lite-latest", Assets: []release.Asset{{Name: "sing-box-1.14.4-linux-arm64-lite.tar.gz", Size: 1024}, {Name: "checksums.txt", Size: 128}}})
		case "/pkg.tar.gz":
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	c := release.NewClient(srv.URL + "/mirror")
	c.APIBase, c.DLBase, c.HTTP, c.DirectFirst = srv.URL, srv.URL, srv.Client(), false
	tag, err1 := c.FetchLatestTag(t.Context(), "example/demo")
	guiURL, err2 := c.FindAssetURL(t.Context(), "example/demo", func(n string) bool { return strings.HasPrefix(n, "SFM-") })
	info, err3 := c.FetchLatest(t.Context(), "example/demo")
	res, err4 := c.Download(t.Context(), info.Assets[0], t.TempDir())
	tagInfo, err5 := c.FetchTag(t.Context(), "example/demo", "singbox-lite-latest")
	_, nfErr := c.FetchTag(t.Context(), "example/demo", "non-existent-tag")
	if err1 != nil || tag != "1.4.2" || err2 != nil || guiURL != "https://example.com/SFM.pkg" || err3 != nil || err4 != nil || !res.ViaMirror || !res.SHA256Verified || err5 != nil || tagInfo.TagName != "singbox-lite-latest" || mirrorHitAPI || !release.IsNotFound(nfErr) {
		t.Fatalf("release checks: %v %v %v %v %v %v mirror=%v", err1, err2, err3, err4, err5, nfErr, mirrorHitAPI)
	}
	hitsBefore := apiHits
	for _, tc := range [][2]string{{"", "singbox-lite-latest"}, {"example/demo", "   "}, {"exampleOnly", "v1.0.0"}, {"example/../evil", "v1.0.0"}, {"example/demo", "../../latest"}, {"example/demo", "foo/bar"}, {"example/demo", "v1.0.0?per_page=100"}, {"example/demo", "v1.0.0#frag"}} {
		if _, err := c.FetchTag(t.Context(), tc[0], tc[1]); err == nil {
			t.Fatalf("expected err for %v", tc)
		}
	}
	dir := t.TempDir()
	destBin, arcFile := filepath.Join(dir, "bin", "wireproxy"), filepath.Join(dir, "pkg.tar.gz")
	_ = os.WriteFile(arcFile, archiveBytes, 0600)
	evil := makeTarGzArchive(t, map[string]string{"../../outside/wireproxy": "evil"})
	if apiHits != hitsBefore || release.ExtractBinaryStream(bytes.NewReader(archiveBytes), "wireproxy", destBin, 1024*1024) != nil ||
		release.ExtractBinaryStream(bytes.NewReader(archiveBytes), "wireproxy", destBin, 8) == nil || release.ExtractBinaryStream(bytes.NewReader(evil), "wireproxy", filepath.Join(dir, "out", "wireproxy"), 1024) == nil ||
		release.ExtractBinary(arcFile, "wireproxy", filepath.Join(dir, "fromfile", "wireproxy")) != nil || release.DownloadAndExtractBinary(t.Context(), srv.Client(), srv.URL+"/pkg.tar.gz", "", "wireproxy", filepath.Join(dir, "fromhttp", "wireproxy")) != nil {
		t.Fatal("ExtractBinary/validation failed")
	}
	if got, _ := os.ReadFile(destBin); string(got) != "binary-payload-12345" {
		t.Fatalf("got=%q", got)
	}
}
