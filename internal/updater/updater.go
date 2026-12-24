package updater

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultMihomoRepo       = "MetaCubeX/mihomo"
	DefaultMihomoVersion    = "v1.19.35"
	DefaultMUIRepo          = "666OS/m-ui"
	DefaultAPIBaseURL       = "https://api.github.com"
	DefaultDownloadBaseURL  = "https://github.com"
	DefaultMaxDownloadBytes = 256 << 20
	DefaultMaxChecksumBytes = 1 << 20
)

var allowedGitHubHosts = map[string]struct{}{
	"api.github.com":                       {},
	"github.com":                           {},
	"objects.githubusercontent.com":        {},
	"release-assets.githubusercontent.com": {},
}

func ValidateAllowedGitHubURL(raw string) error {
	if err := ValidateHTTPSURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := allowedGitHubHosts[host]; !ok {
		return fmt.Errorf("refusing URL host %q outside allowed GitHub domains", host)
	}
	return nil
}

var (
	pinnedMihomoSHA256 = map[string]string{
		"amd64": "798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f",
		"arm64": "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94",
	}

	versionRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$`)
	rawVerRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

type Release struct {
	TagName string  `json:"tag_name"`
	Assets  []Asset `json:"assets"`
}

type Asset struct {
	Name               string `json:"name"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type Client struct {
	HTTPClient      *http.Client
	APIBaseURL      string
	DownloadBaseURL string
	MaxBytes        int64
}

func NewClient() *Client {
	c := &Client{
		APIBaseURL:      DefaultAPIBaseURL,
		DownloadBaseURL: DefaultDownloadBaseURL,
		MaxBytes:        DefaultMaxDownloadBytes,
	}
	c.HTTPClient = &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := c.validateRedirectURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	return c
}

func (c *Client) validateRedirectURL(raw string) error {
	if err := ValidateHTTPSURL(raw); err != nil {
		return err
	}
	if c == nil || (c.apiBase() == DefaultAPIBaseURL && c.downloadBase() == DefaultDownloadBaseURL) {
		return ValidateAllowedGitHubURL(raw)
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	for _, base := range []string{c.apiBase(), c.downloadBase()} {
		if bu, err := url.Parse(base); err == nil && strings.ToLower(bu.Hostname()) == host {
			return nil
		}
	}
	return ValidateAllowedGitHubURL(raw)
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return NewClient().HTTPClient
}

func (c *Client) apiBase() string {
	if c != nil && c.APIBaseURL != "" {
		return strings.TrimRight(c.APIBaseURL, "/")
	}
	return DefaultAPIBaseURL
}

func (c *Client) downloadBase() string {
	if c != nil && c.DownloadBaseURL != "" {
		return strings.TrimRight(c.DownloadBaseURL, "/")
	}
	return DefaultDownloadBaseURL
}

func (c *Client) maxBytes() int64 {
	if c != nil && c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return DefaultMaxDownloadBytes
}

func ValidateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("refusing non-HTTPS URL %q", raw)
	}
	return nil
}

func NormalizeRepo(repo string) (string, error) {
	r := strings.TrimSpace(repo)
	if !repoRe.MatchString(r) {
		return "", fmt.Errorf("invalid repository %q (expected owner/repo)", repo)
	}
	return r, nil
}

func NormalizeArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64":
		return "amd64", nil
	case "arm64", "aarch64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q (supported: amd64, arm64)", raw)
	}
}

func NormalizeVersion(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("version cannot be empty")
	}
	if v == "latest" {
		return "latest", nil
	}
	if rawVerRe.MatchString(v) {
		v = "v" + v
	}
	if !versionRe.MatchString(v) {
		return "", fmt.Errorf("invalid version %q (expected tag like v1.19.35 or 'latest')", raw)
	}
	return v, nil
}

func MihomoAssetName(arch, tag string) (string, error) {
	normArch, err := NormalizeArch(arch)
	if err != nil {
		return "", err
	}
	normTag, err := NormalizeVersion(tag)
	if err != nil || normTag == "latest" {
		return "", fmt.Errorf("concrete release tag required for mihomo asset, got %q", tag)
	}
	if normArch == "amd64" {
		return fmt.Sprintf("mihomo-linux-amd64-compatible-%s.gz", normTag), nil
	}
	return fmt.Sprintf("mihomo-linux-arm64-%s.gz", normTag), nil
}

func PinnedMihomoSHA256(arch, tag string) (string, bool) {
	if tag != DefaultMihomoVersion {
		return "", false
	}
	normArch, err := NormalizeArch(arch)
	if err != nil {
		return "", false
	}
	d, ok := pinnedMihomoSHA256[normArch]
	return d, ok
}

func NormalizeSHA256(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "sha256:")
	if !sha256Re.MatchString(d) {
		return "", fmt.Errorf("invalid SHA256 digest %q (expected 64 hex characters)", raw)
	}
	return d, nil
}

func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func VerifySHA256(path, expected string) error {
	want, err := NormalizeSHA256(expected)
	if err != nil {
		return err
	}
	got, err := FileSHA256(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("SHA256 mismatch for %s: expected %s, got %s", filepath.Base(path), want, got)
	}
	return nil
}

func ParseSHA256File(r io.Reader, assetName string) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		hash, err := NormalizeSHA256(fields[0])
		if err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == assetName {
			return hash, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("checksum entry for %q not found", assetName)
}

func (c *Client) FetchRelease(ctx context.Context, repo, version string) (*Release, error) {
	normRepo, err := NormalizeRepo(repo)
	if err != nil {
		return nil, err
	}
	normVer, err := NormalizeVersion(version)
	if err != nil {
		return nil, err
	}
	var endpoint string
	if normVer == "latest" {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/latest", c.apiBase(), normRepo)
	} else {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", c.apiBase(), normRepo, normVer)
	}
	if err := ValidateHTTPSURL(endpoint); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "m-ui-updater")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release lookup failed (%s): HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var rel Release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("invalid release JSON: %w", err)
	}
	if rel.TagName == "" {
		return nil, errors.New("release metadata missing tag_name")
	}
	return &rel, nil
}

func (c *Client) DownloadHTTPS(ctx context.Context, rawURL, dstPath string) (string, int64, error) {
	return c.downloadHTTPSWithLimit(ctx, rawURL, dstPath, c.maxBytes())
}

func (c *Client) downloadHTTPSWithLimit(ctx context.Context, rawURL, dstPath string, limit int64) (string, int64, error) {
	if err := ValidateHTTPSURL(rawURL); err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "m-ui-updater")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download failed (%s): HTTP %d", rawURL, resp.StatusCode)
	}

	out, err := os.Create(dstPath)
	if err != nil {
		return "", 0, err
	}
	if limit <= 0 {
		limit = DefaultMaxDownloadBytes
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(resp.Body, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return "", 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return "", 0, closeErr
	}
	if n > limit {
		_ = os.Remove(dstPath)
		return "", 0, fmt.Errorf("download exceeded maximum allowed size (%d bytes)", limit)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (c *Client) ResolveExpectedSHA256(ctx context.Context, rel *Release, assetName string) (string, error) {
	if rel != nil {
		for _, a := range rel.Assets {
			if a.Name == assetName && a.Digest != "" {
				return NormalizeSHA256(a.Digest)
			}
		}
		for _, a := range rel.Assets {
			lower := strings.ToLower(a.Name)
			if !strings.Contains(lower, "sha256") && !strings.Contains(lower, "checksum") {
				continue
			}
			if err := c.validateChecksumURL(a.BrowserDownloadURL); err != nil {
				continue
			}
			tmp, err := os.CreateTemp("", "m-ui-checksums-*")
			if err != nil {
				return "", err
			}
			tmpPath := tmp.Name()
			_ = tmp.Close()
			defer os.Remove(tmpPath)

			if _, _, err := c.downloadHTTPSWithLimit(ctx, a.BrowserDownloadURL, tmpPath, DefaultMaxChecksumBytes); err != nil {
				continue
			}
			f, err := os.Open(tmpPath)
			if err != nil {
				continue
			}
			d, parseErr := ParseSHA256File(f, assetName)
			_ = f.Close()
			if parseErr == nil {
				return d, nil
			}
		}
	}
	return "", fmt.Errorf("no SHA256 digest available for asset %q; refusing to install unverified binary", assetName)
}

func (c *Client) validateChecksumURL(raw string) error {
	if err := ValidateHTTPSURL(raw); err != nil {
		return err
	}
	if c != nil && c.DownloadBaseURL != "" && strings.TrimRight(c.DownloadBaseURL, "/") != DefaultDownloadBaseURL {
		if strings.HasPrefix(raw, strings.TrimRight(c.DownloadBaseURL, "/")+"/") {
			return nil
		}
	}
	return ValidateAllowedGitHubURL(raw)
}

func (c *Client) DownloadURL(repo, tag, assetName string) (string, error) {
	normRepo, err := NormalizeRepo(repo)
	if err != nil {
		return "", err
	}
	normTag, err := NormalizeVersion(tag)
	if err != nil || normTag == "latest" {
		return "", fmt.Errorf("concrete release tag required, got %q", tag)
	}
	u := fmt.Sprintf("%s/%s/releases/download/%s/%s", c.downloadBase(), normRepo, normTag, assetName)
	if err := ValidateHTTPSURL(u); err != nil {
		return "", err
	}
	return u, nil
}

func DecompressGzip(srcPath, dstPath string, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDownloadBytes
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	gr, err := gzip.NewReader(in)
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gr.Close()

	out, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(gr, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	if n > maxBytes {
		_ = os.Remove(dstPath)
		return fmt.Errorf("decompressed binary exceeded maximum allowed size (%d bytes)", maxBytes)
	}
	return nil
}

type AtomicInstallOptions struct {
	SourcePath     string
	TargetPath     string
	ExpectedSHA256 string
	PreCheck       func(candidatePath string) error
	PostCheck      func(targetPath string) error
	DryRun         bool
}

type InstallResult struct {
	TargetPath string `json:"target_path"`
	BackupPath string `json:"backup_path,omitempty"`
	SHA256     string `json:"sha256"`
	DryRun     bool   `json:"dry_run"`
	RolledBack bool   `json:"rolled_back,omitempty"`
}

func AtomicInstall(opts AtomicInstallOptions) (*InstallResult, error) {
	if opts.SourcePath == "" || opts.TargetPath == "" {
		return nil, errors.New("source and target paths are required")
	}
	actualSHA, err := FileSHA256(opts.SourcePath)
	if err != nil {
		return nil, err
	}
	if opts.ExpectedSHA256 != "" {
		want, err := NormalizeSHA256(opts.ExpectedSHA256)
		if err != nil {
			return nil, err
		}
		if actualSHA != want {
			return nil, fmt.Errorf("SHA256 mismatch for %s: expected %s, got %s", filepath.Base(opts.SourcePath), want, actualSHA)
		}
	}

	res := &InstallResult{
		TargetPath: opts.TargetPath,
		SHA256:     actualSHA,
		DryRun:     opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}

	dir := filepath.Dir(opts.TargetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(opts.TargetPath)+".tmp-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	src, err := os.Open(opts.SourcePath)
	if err != nil {
		_ = tmp.Close()
		return nil, err
	}
	_, copyErr := io.Copy(tmp, src)
	_ = src.Close()
	syncErr := tmp.Sync()
	chmodErr := tmp.Chmod(0o755)
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, syncErr, chmodErr, closeErr); err != nil {
		return nil, err
	}

	if opts.PreCheck != nil {
		if err := opts.PreCheck(tmpPath); err != nil {
			return nil, fmt.Errorf("pre-install check failed: %w", err)
		}
	}

	hadExisting := false
	backupPath := opts.TargetPath + ".bak"
	if info, err := os.Stat(opts.TargetPath); err == nil && info.Mode().IsRegular() {
		if err := copyFileAtomic(opts.TargetPath, backupPath, info.Mode().Perm()); err != nil {
			return nil, fmt.Errorf("failed to backup existing binary: %w", err)
		}
		hadExisting = true
		res.BackupPath = backupPath
	}

	if err := os.Rename(tmpPath, opts.TargetPath); err != nil {
		return nil, fmt.Errorf("atomic rename failed: %w", err)
	}
	keepTmp = true

	if opts.PostCheck != nil {
		if err := opts.PostCheck(opts.TargetPath); err != nil {
			res.RolledBack = true
			if hadExisting {
				if rbErr := copyFileAtomic(backupPath, opts.TargetPath, 0o755); rbErr != nil {
					return res, fmt.Errorf("post-install check failed (%v) and rollback failed (%v)", err, rbErr)
				}
			} else {
				_ = os.Remove(opts.TargetPath)
			}
			return res, fmt.Errorf("post-install check failed (rolled back): %w", err)
		}
	}

	return res, nil
}

func copyFileAtomic(srcPath, dstPath string, mode os.FileMode) error {
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dstPath)+".bak-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	src, err := os.Open(srcPath)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	_, copyErr := io.Copy(tmp, src)
	_ = src.Close()
	syncErr := tmp.Sync()
	chmodErr := tmp.Chmod(mode)
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, syncErr, chmodErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
