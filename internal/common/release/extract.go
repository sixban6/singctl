// 文件职责：提供带路径穿越（Zip-Slip）防护与最大解压尺寸保护的归档全量解压及小内存流式二进制提取。
package release

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

const DefaultMaxBinaryBytes int64 = 256 << 20

var xzMagicHeader = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}

func Extract(archive, destDir string) error {
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	switch lower := strings.ToLower(archive); {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archive, destDir)
	case strings.HasSuffix(lower, ".tar.xz"), strings.HasSuffix(lower, ".txz"),
		strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return extractTar(archive, destDir, true)
	case strings.HasSuffix(lower, ".tar"):
		return extractTar(archive, destDir, false)
	default:
		return fmt.Errorf("unsupported archive format: %s", archive)
	}
}

func ExtractBinary(archivePath, binaryName, destPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	return ExtractBinaryStream(f, binaryName, destPath, DefaultMaxBinaryBytes)
}

var errExtractDone = errors.New("extract done")

func ExtractBinaryStream(r io.Reader, binaryName, destPath string, maxBytes int64) error {
	if r == nil {
		return errors.New("nil archive stream")
	}
	targetName, cleanDest := strings.TrimSpace(binaryName), strings.TrimSpace(destPath)
	if targetName == "" || cleanDest == "" {
		return errors.New("binaryName and destPath must not be empty")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBinaryBytes
	}
	found := false
	err := walkTarStream(r, true, func(hdr *tar.Header, body io.Reader) error {
		if (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) ||
			(hdr.Name != targetName && filepath.Base(filepath.FromSlash(hdr.Name)) != targetName) {
			return nil
		}
		if hdr.Size > maxBytes {
			return fmt.Errorf("archive binary %s size %d exceeds limit %d", targetName, hdr.Size, maxBytes)
		}
		if err := writeModeAtomic(body, cleanDest, 0755, maxBytes); err != nil {
			return err
		}
		found = true
		return errExtractDone
	})
	if errors.Is(err, errExtractDone) && found {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("executable %s not found in archive stream", targetName)
}

func WalkTarGzStream(r io.Reader, fn func(hdr *tar.Header, body io.Reader) error) error {
	if r == nil || fn == nil {
		return errors.New("nil stream or visitor")
	}
	return walkTarStream(r, true, fn)
}

func walkTarStream(r io.Reader, compressed bool, fn func(hdr *tar.Header, body io.Reader) error) error {
	src := r
	var gz *gzip.Reader
	if compressed {
		br := bufio.NewReader(r)
		magic2, err := br.Peek(2)
		if err != nil {
			return fmt.Errorf("open compressed archive stream: %w", err)
		}
		if magic2[0] == 0x1f && magic2[1] == 0x8b {
			if gz, err = gzip.NewReader(br); err != nil {
				return fmt.Errorf("open gzip stream: %w", err)
			}
			defer gz.Close()
			src = gz
		} else if magic6, peekErr := br.Peek(len(xzMagicHeader)); peekErr == nil && bytes.Equal(magic6, xzMagicHeader) {
			xr, xErr := xz.NewReader(br)
			if xErr != nil {
				return fmt.Errorf("open xz stream: %w", xErr)
			}
			src = xr
		} else {
			return fmt.Errorf("open compressed archive stream: unsupported magic header")
		}
	}
	for tr := tar.NewReader(src); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr == nil {
			continue
		}
		if err := validateEntryPath(hdr.Name); err != nil {
			return err
		}
		if err := fn(hdr, tr); err != nil {
			return err
		}
	}
	if gz != nil {
		return gz.Close()
	}
	return nil
}

func DownloadAndExtractBinary(ctx context.Context, httpClient *http.Client, directURL, mirrorURL, binaryName, destPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	directURL, mirrorURL = strings.TrimSpace(directURL), strings.TrimSpace(mirrorURL)
	if mirrorURL == "https://github.com" || mirrorURL == "https://github.com/" {
		mirrorURL = ""
	}
	urls := []string{directURL}
	if mirrorURL != "" {
		urls = []string{strings.TrimSuffix(mirrorURL, "/") + "/" + directURL, directURL}
	}
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("download %s returned status %s", u, resp.Status)
			continue
		}
		extErr := ExtractBinaryStream(resp.Body, binaryName, destPath, DefaultMaxBinaryBytes)
		_ = resp.Body.Close()
		if extErr == nil {
			return nil
		}
		lastErr = fmt.Errorf("extract from %s: %w", u, extErr)
	}
	return lastErr
}

func validateEntryPath(name string) error {
	slashName := filepath.ToSlash(name)
	if strings.HasPrefix(slashName, "/") {
		return fmt.Errorf("archive entry has absolute path: %s", name)
	}
	for seg := range strings.SplitSeq(slashName, "/") {
		if seg == ".." {
			return fmt.Errorf("archive entry escapes destination dir: %s", name)
		}
	}
	cleaned := filepath.Clean(filepath.FromSlash(name))
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) || strings.HasPrefix(cleaned, string(os.PathSeparator)) {
		return fmt.Errorf("archive entry escapes destination dir: %s", name)
	}
	return nil
}

func safeJoin(destDir, name string) (string, error) {
	if err := validateEntryPath(name); err != nil {
		return "", err
	}
	target := filepath.Join(destDir, filepath.Clean(filepath.FromSlash(name)))
	cleanDest := filepath.Clean(destDir)
	if target == cleanDest || !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
		return "", fmt.Errorf("archive entry escapes destination dir: %s", name)
	}
	return target, nil
}

func extractZip(archive, destDir string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()
	for _, f := range r.File {
		target, err := safeJoin(destDir, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("open zip entry %s: %w", f.Name, err)
		}
		err = writeModeAtomic(rc, target, f.Mode(), DefaultMaxBinaryBytes)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func extractTar(archive, destDir string, gzipped bool) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	return walkTarStream(f, gzipped, func(hdr *tar.Header, body io.Reader) error {
		target, err := safeJoin(destDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			return os.MkdirAll(target, 0755)
		case tar.TypeReg, tar.TypeRegA:
			return writeModeAtomic(body, target, os.FileMode(hdr.Mode), DefaultMaxBinaryBytes)
		case tar.TypeSymlink:
			if err := validateEntryPath(hdr.Linkname); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			_ = os.Symlink(hdr.Linkname, target)
		}
		return nil
	})
}

func writeModeAtomic(r io.Reader, target string, mode os.FileMode, maxBytes int64) error {
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	perm := mode.Perm()
	if perm == 0 {
		perm = 0644
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".ext-*")
	if err != nil {
		return err
	}
	tmpName, cleanup := tmp.Name(), true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	n, copyErr := io.Copy(tmp, io.LimitReader(r, maxBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return copyErr
	}
	if n > maxBytes {
		return fmt.Errorf("extracted entry %s exceeds size limit %d bytes", filepath.Base(target), maxBytes)
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(target, perm)
}
