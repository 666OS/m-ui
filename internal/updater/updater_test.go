package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(b); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestValidateHTTPSURLAndHelpers(t *testing.T) {
	if err := ValidateHTTPSURL("https://github.com/MetaCubeX/mihomo"); err != nil {
		t.Fatalf("expected https valid: %v", err)
	}
	for _, bad := range []string{"http://github.com/a", "file:///etc/passwd", "ftp://example.com/a", "https://"} {
		if err := ValidateHTTPSURL(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}

	if got, err := NormalizeArch("x86_64"); err != nil || got != "amd64" {
		t.Fatalf("NormalizeArch(x86_64) = %q, %v", got, err)
	}
	if got, err := NormalizeArch("aarch64"); err != nil || got != "arm64" {
		t.Fatalf("NormalizeArch(aarch64) = %q, %v", got, err)
	}
	if _, err := NormalizeArch("s390x"); err == nil {
		t.Fatal("expected unsupported arch error")
	}

	if got, err := MihomoAssetName("amd64", "1.19.35"); err != nil || got != "mihomo-linux-amd64-compatible-v1.19.35.gz" {
		t.Fatalf("MihomoAssetName amd64 = %q, %v", got, err)
	}
	if got, err := MihomoAssetName("arm64", "v1.19.35"); err != nil || got != "mihomo-linux-arm64-v1.19.35.gz" {
		t.Fatalf("MihomoAssetName arm64 = %q, %v", got, err)
	}
	if _, err := NormalizeVersion("../evil"); err == nil {
		t.Fatal("expected invalid version error")
	}
}

func TestSHA256VerificationAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(src, []byte("new-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old-payload"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := AtomicInstall(AtomicInstallOptions{
		SourcePath:     src,
		TargetPath:     target,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if err == nil {
		t.Fatal("expected SHA256 mismatch error")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-payload" {
		t.Fatalf("target was modified on SHA256 mismatch: %q", string(got))
	}

	res, err := AtomicInstall(AtomicInstallOptions{
		SourcePath:     src,
		TargetPath:     target,
		ExpectedSHA256: "sha256:" + strings.ToUpper(shaHex([]byte("new-payload"))),
	})
	if err != nil {
		t.Fatalf("AtomicInstall failed: %v", err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "new-payload" {
		t.Fatalf("unexpected target content: %q", string(got))
	}
	bak, _ := os.ReadFile(res.BackupPath)
	if string(bak) != "old-payload" {
		t.Fatalf("unexpected backup content: %q", string(bak))
	}
}

func TestAtomicInstallDryRunAndRollback(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	target := filepath.Join(dir, "target.bin")
	_ = os.WriteFile(src, []byte("candidate"), 0o644)
	_ = os.WriteFile(target, []byte("stable"), 0o755)

	res, err := AtomicInstall(AtomicInstallOptions{
		SourcePath: src,
		TargetPath: target,
		DryRun:     true,
		PreCheck: func(string) error {
			t.Fatal("PreCheck must not run in dry-run")
			return nil
		},
	})
	if err != nil || !res.DryRun {
		t.Fatalf("unexpected dry-run result: res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "stable" {
		t.Fatalf("dry-run modified target: %q", string(got))
	}
	if _, err := os.Stat(target + ".bak"); !os.IsNotExist(err) {
		t.Fatal("dry-run created backup file")
	}

	res, err = AtomicInstall(AtomicInstallOptions{
		SourcePath: src,
		TargetPath: target,
		PostCheck: func(string) error {
			return errors.New("config validation failed")
		},
	})
	if err == nil || !res.RolledBack {
		t.Fatalf("expected rollback on PostCheck error, got res=%+v err=%v", res, err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "stable" {
		t.Fatalf("target was not rolled back: %q", string(got))
	}
}

func TestMockHTTPSReleaseAndChecksumFailClosed(t *testing.T) {
	payload := []byte("fake-mihomo-binary")
	gz := gzipBytes(t, payload)
	gzHash := shaHex(gz)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/MetaCubeX/mihomo/releases/tags/v1.9.9":
			_ = json.NewEncoder(w).Encode(Release{
				TagName: "v1.9.9",
				Assets: []Asset{
					{Name: "mihomo-linux-amd64-compatible-v1.9.9.gz", Digest: "sha256:" + gzHash},
				},
			})
		case "/repos/MetaCubeX/mihomo/releases/tags/v1.9.8":
			_ = json.NewEncoder(w).Encode(Release{
				TagName: "v1.9.8",
				Assets:  []Asset{{Name: "mihomo-linux-amd64-compatible-v1.9.8.gz"}},
			})
		case "/MetaCubeX/mihomo/releases/download/v1.9.9/mihomo-linux-amd64-compatible-v1.9.9.gz":
			_, _ = w.Write(gz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &Client{
		HTTPClient:      srv.Client(),
		APIBaseURL:      srv.URL,
		DownloadBaseURL: srv.URL,
		MaxBytes:        1 << 20,
	}

	ctx := context.Background()
	rel, err := c.FetchRelease(ctx, DefaultMihomoRepo, "v1.9.9")
	if err != nil {
		t.Fatalf("FetchRelease v1.9.9: %v", err)
	}
	wantSHA, err := c.ResolveExpectedSHA256(ctx, rel, "mihomo-linux-amd64-compatible-v1.9.9.gz")
	if err != nil || wantSHA != gzHash {
		t.Fatalf("ResolveExpectedSHA256 = %q, %v (want %q)", wantSHA, err, gzHash)
	}
	dir := t.TempDir()
	dlPath := filepath.Join(dir, "dl.gz")
	binPath := filepath.Join(dir, "mihomo")
	dlURL, err := c.DownloadURL(DefaultMihomoRepo, "v1.9.9", "mihomo-linux-amd64-compatible-v1.9.9.gz")
	if err != nil {
		t.Fatal(err)
	}
	gotSHA, _, err := c.DownloadHTTPS(ctx, dlURL, dlPath)
	if err != nil || gotSHA != wantSHA {
		t.Fatalf("DownloadHTTPS = %q, %v", gotSHA, err)
	}
	if err := DecompressGzip(dlPath, binPath, 1<<20); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != string(payload) {
		t.Fatalf("decompressed mismatch: %q", string(got))
	}

	relNoHash, err := c.FetchRelease(ctx, DefaultMihomoRepo, "v1.9.8")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ResolveExpectedSHA256(ctx, relNoHash, "mihomo-linux-amd64-compatible-v1.9.8.gz"); err == nil {
		t.Fatal("expected fail-closed error when release has no SHA256 digest")
	}

	if _, _, err := c.DownloadHTTPS(ctx, "http://example.com/a.gz", filepath.Join(dir, "x")); err == nil {
		t.Fatal("expected non-HTTPS download to be rejected")
	}
}

func TestAllowedGitHubHostsAndChecksumLimit(t *testing.T) {
	for _, ok := range []string{
		"https://github.com/666OS/m-ui/releases/download/v0.1.0/SHA256SUMS",
		"https://api.github.com/repos/666OS/m-ui/releases/latest",
		"https://objects.githubusercontent.com/abc",
		"https://release-assets.githubusercontent.com/xyz",
	} {
		if err := ValidateAllowedGitHubURL(ok); err != nil {
			t.Fatalf("expected allowed URL %q, got %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://github.com/666OS/m-ui",
		"https://evil.example/SHA256SUMS",
		"https://github.com.evil.example/SHA256SUMS",
	} {
		if err := ValidateAllowedGitHubURL(bad); err == nil {
			t.Fatalf("expected rejected URL %q", bad)
		}
	}

	defClient := NewClient()
	evilReq, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/file", nil)
	if err := defClient.HTTPClient.CheckRedirect(evilReq, []*http.Request{evilReq}); err == nil {
		t.Fatal("expected redirect to non-GitHub HTTPS host blocked")
	}
	okReq, _ := http.NewRequest(http.MethodGet, "https://release-assets.githubusercontent.com/file", nil)
	if err := defClient.HTTPClient.CheckRedirect(okReq, []*http.Request{okReq}); err != nil {
		t.Fatalf("expected allowed GitHub redirect accepted, got %v", err)
	}

	big := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), DefaultMaxChecksumBytes+10))
	}))
	defer big.Close()
	c := &Client{HTTPClient: big.Client(), APIBaseURL: big.URL, DownloadBaseURL: big.URL}
	dst := filepath.Join(t.TempDir(), "sums.txt")
	if _, _, err := c.downloadHTTPSWithLimit(context.Background(), big.URL+"/SHA256SUMS", dst, DefaultMaxChecksumBytes); err == nil {
		t.Fatal("expected error when checksum file exceeds 1 MiB")
	}
}
