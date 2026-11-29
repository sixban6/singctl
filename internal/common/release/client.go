// 文件职责：提供信任锚直连 GitHub Release API 元数据查询、镜像加速资产下载及官方 SHA256 强制完整性校验。
package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultAPIBase = "https://api.github.com"
	defaultDLBase  = "https://github.com"
	downloadRetry  = 2
)

type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	ID                 int64  `json:"id"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

type Info struct {
	TagName string  `json:"tag_name"`
	Assets  []Asset `json:"assets"`
}

type Client struct {
	APIBase, DLBase, Mirror string
	HTTP                    *http.Client
	DirectFirst, SkipSHA256 bool
}

func NewClient(mirror string) *Client {
	if mirror = strings.TrimSpace(mirror); mirror == "https://github.com" || mirror == "https://github.com/" {
		mirror = ""
	}
	return &Client{APIBase: defaultAPIBase, DLBase: defaultDLBase, Mirror: mirror, HTTP: &http.Client{Timeout: 60 * time.Second}}
}

func (c *Client) apiBase() string { return strings.TrimSuffix(cmpOr(c.APIBase, defaultAPIBase), "/") }
func (c *Client) dlBase() string  { return strings.TrimSuffix(cmpOr(c.DLBase, defaultDLBase), "/") }
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

type StatusError struct {
	StatusCode  int
	Status, URL string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("github api returned status: %s (%s)", e.Status, e.URL)
}
func IsNotFound(err error) bool {
	se, ok := errors.AsType[*StatusError](err)
	return ok && se.StatusCode == http.StatusNotFound
}

func validateRepoSlug(repo string) (string, error) {
	if repo = strings.TrimSpace(repo); repo == "" {
		return "", errors.New("repo must not be empty")
	}
	if strings.Contains(repo, "..") || strings.ContainsAny(repo, "\\?# \t\r\n") {
		return "", fmt.Errorf("invalid repo slug: %q", repo)
	}
	if owner, name, ok := strings.Cut(repo, "/"); !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("repo must be in owner/name format: %q", repo)
	}
	return repo, nil
}

func validateTagSlug(tag string) (string, error) {
	if tag = strings.TrimSpace(tag); tag == "" || tag == "." || strings.Contains(tag, "..") || strings.ContainsAny(tag, "/\\?# \t\r\n") {
		return "", fmt.Errorf("invalid release tag: %q", tag)
	}
	return tag, nil
}

func (c *Client) doGetResp(ctx context.Context, url, accept string) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return c.httpClient().Do(req)
}

func (c *Client) getDirectJSON(ctx context.Context, url, netErrCtx, decErrCtx string, target any) error {
	resp, err := c.doGetResp(ctx, url, "application/vnd.github+json")
	if err != nil {
		return fmt.Errorf("%s: %w", netErrCtx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &StatusError{StatusCode: resp.StatusCode, Status: resp.Status, URL: url}
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return fmt.Errorf("%s: %w", decErrCtx, err)
	}
	return nil
}

func (c *Client) fetchInfo(ctx context.Context, url string) (*Info, error) {
	var info Info
	if err := c.getDirectJSON(ctx, url, "fetch release metadata (direct, no mirror)", "decode release metadata", &info); err != nil {
		return nil, err
	}
	if info.TagName == "" {
		return nil, fmt.Errorf("release metadata has empty tag_name (%s)", url)
	}
	return &info, nil
}

func (c *Client) FetchLatest(ctx context.Context, repo string) (*Info, error) {
	cleanRepo, err := validateRepoSlug(repo)
	if err != nil {
		return nil, err
	}
	return c.fetchInfo(ctx, fmt.Sprintf("%s/repos/%s/releases/latest", c.apiBase(), cleanRepo))
}

func (c *Client) FetchLatestTag(ctx context.Context, repo string) (string, error) {
	info, err := c.FetchLatest(ctx, repo)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(strings.TrimSpace(info.TagName), "v"), nil
}

func (c *Client) FetchTag(ctx context.Context, repo, tag string) (*Info, error) {
	cleanRepo, err := validateRepoSlug(repo)
	if err != nil {
		return nil, err
	}
	cleanTag, err := validateTagSlug(tag)
	if err != nil {
		return nil, err
	}
	return c.fetchInfo(ctx, fmt.Sprintf("%s/repos/%s/releases/tags/%s", c.apiBase(), cleanRepo, cleanTag))
}

func (c *Client) FetchReleases(ctx context.Context, repo string, perPage int) ([]Info, error) {
	if repo = strings.TrimSpace(repo); repo == "" {
		return nil, errors.New("repo must not be empty")
	}
	if perPage <= 0 {
		perPage = 10
	}
	var list []Info
	err := c.getDirectJSON(ctx, fmt.Sprintf("%s/repos/%s/releases?per_page=%d", c.apiBase(), repo, perPage), "fetch releases list (direct, no mirror)", "decode releases list", &list)
	return list, err
}

func (c *Client) FindAssetURL(ctx context.Context, repo string, filter func(name string) bool) (string, error) {
	if filter == nil {
		return "", errors.New("asset filter must not be nil")
	}
	releases, err := c.FetchReleases(ctx, repo, 10)
	if err != nil {
		return "", err
	}
	for _, rel := range releases {
		for _, a := range rel.Assets {
			if filter(a.Name) {
				return a.BrowserDownloadURL, nil
			}
		}
	}
	return "", fmt.Errorf("no matching asset found in %s", repo)
}

type DownloadResult struct {
	Path                                   string
	ViaMirror, SHA256Verified, SizeChecked bool
}

func (c *Client) Download(ctx context.Context, asset Asset, destDir string) (*DownloadResult, error) {
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return nil, err
	}
	dest := filepath.Join(destDir, asset.Name)
	directURL := cmpOr(asset.BrowserDownloadURL, fmt.Sprintf("%s/%s", c.dlBase(), asset.Name))
	algo, digestHex, hasCut := strings.Cut(strings.ToLower(strings.TrimSpace(asset.Digest)), ":")
	hasDigest := hasCut && algo == "sha256" && digestHex != ""

	type cand struct {
		url    string
		mirror bool
	}
	order := []cand{{directURL, false}}
	if c.Mirror != "" {
		m := cand{strings.TrimSuffix(c.Mirror, "/") + "/" + directURL, true}
		if c.DirectFirst {
			order = append(order, m)
		} else {
			order = []cand{m, {directURL, false}}
		}
	}

	var lastErr error
	for _, cd := range order {
		if err := c.downloadTo(ctx, cd.url, dest); err != nil {
			lastErr = fmt.Errorf("download from %s: %w", cd.url, err)
			continue
		}
		if asset.Size > 0 {
			if info, err := os.Stat(dest); err != nil {
				lastErr = err
				continue
			} else if info.Size() != asset.Size {
				_ = os.Remove(dest)
				lastErr = fmt.Errorf("size mismatch for %s: got %d bytes, official metadata says %d (downloaded from %s)", asset.Name, info.Size(), asset.Size, cd.url)
				continue
			}
		}
		if hasDigest && !c.SkipSHA256 {
			if err := VerifySHA256(dest, digestHex); err != nil {
				_ = os.Remove(dest)
				lastErr = fmt.Errorf("sha256 mismatch for %s against official digest (downloaded from %s): %w", asset.Name, cd.url, err)
				continue
			}
			return &DownloadResult{Path: dest, ViaMirror: cd.mirror, SHA256Verified: true, SizeChecked: asset.Size > 0}, nil
		}
		return &DownloadResult{Path: dest, ViaMirror: cd.mirror, SizeChecked: asset.Size > 0}, nil
	}
	return nil, fmt.Errorf("all download attempts failed: %w", lastErr)
}

func (c *Client) downloadTo(ctx context.Context, url, dest string) error {
	var lastErr error
	for range downloadRetry {
		resp, err := c.doGetResp(ctx, url, "")
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("status: %s", resp.Status)
			continue
		}
		tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".part-*")
		if err != nil {
			_ = resp.Body.Close()
			return err
		}
		tmpName := tmp.Name()
		_, copyErr := io.Copy(tmp, resp.Body)
		closeErr := tmp.Close()
		_ = resp.Body.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpName)
			lastErr = errors.Join(copyErr, closeErr)
			continue
		}
		if err := os.Rename(tmpName, dest); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		return nil
	}
	return lastErr
}

func (c *Client) FetchChecksums(ctx context.Context, repo, tag string, asset *Asset, info *Info) (map[string]string, error) {
	if asset == nil && info != nil {
		for i := range info.Assets {
			if n := strings.ToLower(info.Assets[i].Name); n == "checksums.txt" || n == "sha256sums" || n == "sha256sums.txt" {
				asset = &info.Assets[i]
				break
			}
		}
	}
	if asset == nil {
		return nil, fmt.Errorf("no checksums asset found for %s@%s", repo, tag)
	}
	if asset.ID > 0 {
		if resp, err := c.doGetResp(ctx, fmt.Sprintf("%s/repos/%s/releases/assets/%d", c.apiBase(), repo, asset.ID), "application/octet-stream"); err == nil {
			data, rErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && rErr == nil {
				return ParseChecksums(data), nil
			}
		}
	}
	url := cmpOr(asset.BrowserDownloadURL, fmt.Sprintf("%s/%s/releases/download/%s/%s", c.dlBase(), repo, tag, asset.Name))
	resp, err := c.doGetResp(ctx, url, "")
	if err != nil {
		return nil, fmt.Errorf("fetch checksums directly from GitHub (mirrors are never used for checksums): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch checksums: status %s (%s)", resp.Status, url)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return ParseChecksums(data), nil
}

func ParseChecksums(data []byte) map[string]string {
	sums := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if name := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, fields[0])), "*"); name != "" {
			sums[name] = strings.ToLower(strings.TrimPrefix(fields[0], "*"))
		}
	}
	return sums
}

func VerifySHA256(path, expected string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if actual := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(actual, strings.TrimSpace(expected)) {
		return fmt.Errorf("sha256 mismatch for %s: got %s, want %s", filepath.Base(path), actual, expected)
	}
	return nil
}
