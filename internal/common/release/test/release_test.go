// 文件职责：验证 release 信任锚直连元数据、镜像防投毒 SHA256 强校验、防 Zip-Slip 解压与小内存流式二进制提取 ExtractBinaryStream。
package release_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
	"singctl/internal/common/release"
)

type tarFixtureEntry struct {
	Name, Linkname, Body string
	Typeflag             byte
}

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

func makeTarXzArchive(t *testing.T, entries []tarFixtureEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	xw, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatalf("xz.NewWriter: %v", err)
	}
	tw := tar.NewWriter(xw)
	for _, e := range entries {
		tf := e.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.Name, Typeflag: tf, Mode: 0o755, Linkname: e.Linkname}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(e.Body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", e.Name, err)
		}
		if tf == tar.TypeReg && len(e.Body) > 0 {
			if _, err := tw.Write([]byte(e.Body)); err != nil {
				t.Fatalf("tar Write(%s): %v", e.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("xz Close: %v", err)
	}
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

func TestRelease_TarXzStreamAndExtract(t *testing.T) {
	xzArchive := makeTarXzArchive(t, []tarFixtureEntry{
		{Name: "pkg/README.md", Body: "readme"},
		{Name: "pkg/sing-box", Body: "xz-binary-payload-987654321"},
		{Name: "pkg/tailscaled", Body: "ts-daemon-payload"},
		{Name: "pkg/tailscale", Typeflag: tar.TypeSymlink, Linkname: "tailscaled"},
	})
	evilXz := makeTarXzArchive(t, []tarFixtureEntry{
		{Name: "../../outside/evil", Body: "pwned"},
	})

	dir := t.TempDir()
	destBin := filepath.Join(dir, "bin", "sing-box")
	if err := release.ExtractBinaryStream(bytes.NewReader(xzArchive), "sing-box", destBin, 1024*1024); err != nil {
		t.Fatalf("ExtractBinaryStream(.tar.xz): %v", err)
	}
	if got, err := os.ReadFile(destBin); err != nil || string(got) != "xz-binary-payload-987654321" {
		t.Fatalf("extracted binary mismatch: got=%q err=%v", string(got), err)
	}
	if err := release.ExtractBinaryStream(bytes.NewReader(xzArchive), "sing-box", filepath.Join(dir, "too-big"), 8); err == nil {
		t.Fatal("expected maxBytes limit error on .tar.xz stream")
	}
	if err := release.ExtractBinaryStream(bytes.NewReader(evilXz), "evil", filepath.Join(dir, "escape"), 1024); err == nil {
		t.Fatal("expected Zip-Slip error on .tar.xz stream")
	}
	if err := release.ExtractBinaryStream(bytes.NewReader([]byte("not-a-valid-archive-stream")), "sing-box", filepath.Join(dir, "bad"), 1024); err == nil {
		t.Fatal("expected unsupported magic header error on invalid stream")
	}

	var sawDaemon, sawSymlink bool
	if err := release.WalkTarGzStream(bytes.NewReader(xzArchive), func(hdr *tar.Header, _ io.Reader) error {
		switch filepath.Base(hdr.Name) {
		case "tailscaled":
			sawDaemon = true
		case "tailscale":
			sawSymlink = hdr.Typeflag == tar.TypeSymlink && hdr.Linkname == "tailscaled"
		}
		return nil
	}); err != nil || !sawDaemon || !sawSymlink {
		t.Fatalf("WalkTarGzStream(.tar.xz): err=%v sawDaemon=%v sawSymlink=%v", err, sawDaemon, sawSymlink)
	}

	for _, ext := range []string{".tar.xz", ".txz"} {
		arcFile := filepath.Join(dir, "bundle"+ext)
		outDir := filepath.Join(dir, "extracted-"+strings.TrimPrefix(ext, "."))
		if err := os.WriteFile(arcFile, xzArchive, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := release.Extract(arcFile, outDir); err != nil {
			t.Fatalf("Extract(%s): %v", ext, err)
		}
		if got, err := os.ReadFile(filepath.Join(outDir, "pkg", "sing-box")); err != nil || string(got) != "xz-binary-payload-987654321" {
			t.Fatalf("Extract(%s) file mismatch: got=%q err=%v", ext, string(got), err)
		}
		if lnk, err := os.Readlink(filepath.Join(outDir, "pkg", "tailscale")); err != nil || lnk != "tailscaled" {
			t.Fatalf("Extract(%s) symlink mismatch: lnk=%q err=%v", ext, lnk, err)
		}
	}

	evilFile := filepath.Join(dir, "evil.tar.xz")
	_ = os.WriteFile(evilFile, evilXz, 0o600)
	if err := release.Extract(evilFile, filepath.Join(dir, "evil-out")); err == nil {
		t.Fatal("expected Zip-Slip error in Extract(.tar.xz)")
	}
}
