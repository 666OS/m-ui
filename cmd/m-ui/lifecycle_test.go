package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

func TestLifecycleCoreStatusAndOfflineInstall(t *testing.T) {
	dir := t.TempDir()
	fakeTarget := filepath.Join(dir, "mihomo")
	fakeNew := filepath.Join(dir, "mihomo-new")

	writeScript := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeScript(fakeTarget, `echo "Mihomo Meta 1.19.34 darwin arm64"`)
	writeScript(fakeNew, `echo "Mihomo Meta 1.19.35 darwin arm64"`)

	newBytes, _ := os.ReadFile(fakeNew)
	sum := sha256.Sum256(newBytes)
	newSHA := hex.EncodeToString(sum[:])

	code, env, _ := runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "status")
	if code != exitOK {
		t.Fatalf("core status failed: code=%d env=%#v", code, env)
	}
	data := env["data"].(map[string]any)
	if data["exists"] != true || !strings.Contains(data["version"].(string), "1.19.34") {
		t.Fatalf("unexpected core status: %#v", data)
	}

	code, env, _ = runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "install", "--from-file", fakeNew, "--sha256", newSHA, "--dry-run")
	if code != exitOK {
		t.Fatalf("core install dry-run failed: code=%d env=%#v", code, env)
	}
	cur, _ := os.ReadFile(fakeTarget)
	if !strings.Contains(string(cur), "1.19.34") {
		t.Fatalf("dry-run modified target: %s", string(cur))
	}

	code, _, _ = runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "install", "--from-file", fakeNew, "--sha256", strings.Repeat("a", 64))
	if code != exitBusinessErr {
		t.Fatalf("expected exit 1 on wrong sha256, got %d", code)
	}
	cur, _ = os.ReadFile(fakeTarget)
	if !strings.Contains(string(cur), "1.19.34") {
		t.Fatalf("wrong sha256 modified target: %s", string(cur))
	}

	code, env, _ = runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "install", "--from-file", fakeNew, "--sha256", newSHA)
	if code != exitOK {
		t.Fatalf("core install offline failed: code=%d env=%#v", code, env)
	}
	cur, _ = os.ReadFile(fakeTarget)
	if !strings.Contains(string(cur), "1.19.35") {
		t.Fatalf("target not updated: %s", string(cur))
	}
	bak, _ := os.ReadFile(fakeTarget + ".bak")
	if !strings.Contains(string(bak), "1.19.34") {
		t.Fatalf("backup missing old binary: %s", string(bak))
	}
}

func TestLifecycleUninstallRequiresYesAndDryRun(t *testing.T) {
	dir := t.TempDir()

	code, env, _ := runCLI(t, dir, dir, "uninstall")
	if code != exitUsageErr {
		t.Fatalf("expected exit 2 without --yes, got %d (%#v)", code, env)
	}
	if env["error"] != "usage_error" {
		t.Fatalf("expected usage_error, got %#v", env)
	}

	code, env, _ = runCLI(t, dir, dir, "uninstall", "--yes", "--dry-run")
	if code != exitOK {
		t.Fatalf("uninstall dry-run failed: code=%d env=%#v", code, env)
	}
	data := env["data"].(map[string]any)
	if data["dry_run"] != true || data["kept_data"] != true {
		t.Fatalf("unexpected uninstall dry-run payload: %#v", data)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("dry-run removed data dir: %v", err)
	}
}

func TestWaitServiceHealthy(t *testing.T) {
	ctx := context.Background()

	ts200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts200.Close()
	if err := waitServiceHealthy(ctx, func(pCtx context.Context) error {
		return probeHTTPHealth(pCtx, ts200.URL)
	}, 200*time.Millisecond, 10*time.Millisecond); err != nil {
		t.Fatalf("expected HTTP 200 healthy, got %v", err)
	}

	var calls atomic.Int32
	ts401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts401.Close()
	if err := waitServiceHealthy(ctx, func(pCtx context.Context) error {
		return probeHTTPHealth(pCtx, ts401.URL)
	}, 300*time.Millisecond, 10*time.Millisecond); err != nil {
		t.Fatalf("expected HTTP 401 after retry to be healthy, got %v", err)
	}

	ts503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts503.Close()
	if err := waitServiceHealthy(ctx, func(pCtx context.Context) error {
		return probeHTTPHealth(pCtx, ts503.URL)
	}, 80*time.Millisecond, 15*time.Millisecond); err == nil {
		t.Fatal("expected timeout error on persistent 503")
	}
}

func TestValidatePurgeDataDir(t *testing.T) {
	for _, bad := range []string{"", "/", "/etc", "/var", "/var/lib", "/usr", "/opt", "/home", "/root", "/tmp", "/bin"} {
		if err := validatePurgeDataDir(bad); err == nil {
			t.Fatalf("expected dangerous path %q to be rejected", bad)
		}
	}

	arbitrary := t.TempDir()
	if err := validatePurgeDataDir(arbitrary); err == nil {
		t.Fatalf("expected arbitrary directory %q to be rejected", arbitrary)
	}

	named := filepath.Join(t.TempDir(), "m-ui")
	if err := os.MkdirAll(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validatePurgeDataDir(named); err != nil {
		t.Fatalf("expected directory ending in m-ui allowed: %v", err)
	}

	withDB := t.TempDir()
	if err := os.WriteFile(filepath.Join(withDB, "m-ui.db"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validatePurgeDataDir(withDB); err != nil {
		t.Fatalf("expected directory containing m-ui.db allowed: %v", err)
	}
}

func TestProbeUnixSocketHealth(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mui-h-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "m-ui.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/auth/me" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(int(status.Load()))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx := context.Background()
	if err := probeUnixSocketHealth(ctx, sockPath); err != nil {
		t.Fatalf("expected 200 over unix socket healthy, got %v", err)
	}
	status.Store(http.StatusUnauthorized)
	if err := probeUnixSocketHealth(ctx, sockPath); err != nil {
		t.Fatalf("expected 401 over unix socket healthy, got %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	if err := probeUnixSocketHealth(ctx, sockPath); err == nil {
		t.Fatal("expected 503 over unix socket to fail")
	}
	missing := filepath.Join(sockDir, "missing.sock")
	if err := waitServiceHealthy(ctx, func(pCtx context.Context) error {
		return probeUnixSocketHealth(pCtx, missing)
	}, 60*time.Millisecond, 15*time.Millisecond); err == nil {
		t.Fatal("expected timeout on missing unix socket")
	}
}

func TestCreatePreUpdateBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")

	got, err := createPreUpdateBackup(ctx, paths)
	if err != nil {
		t.Fatalf("expected nil error when db missing, got %v", err)
	}
	if got != "" {
		t.Fatalf("expected empty backup path when db missing, got %q", got)
	}

	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	_ = st.Close()

	bakPath, err := createPreUpdateBackup(ctx, paths)
	if err != nil {
		t.Fatalf("createPreUpdateBackup failed: %v", err)
	}
	if bakPath != preUpdateBackupPath(paths) {
		t.Fatalf("unexpected backup path %q, want %q", bakPath, preUpdateBackupPath(paths))
	}
	info, err := os.Stat(bakPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
	if err := store.CheckSQLiteHeader(bakPath); err != nil {
		t.Fatalf("backup is not valid sqlite: %v", err)
	}
	if _, err := createPreUpdateBackup(ctx, paths); err != nil {
		t.Fatalf("rotating pre-update backup failed: %v", err)
	}
}

func TestResolveMihomoBinPriorityAndBareFilenameGuard(t *testing.T) {
	dir := t.TempDir()
	unitFile := filepath.Join(dir, "m-ui.service")
	dropIn := filepath.Join(dir, "override.conf")
	dataDir := filepath.Join(dir, "data")
	defaultBin := filepath.Join(dataDir, "bin", "mihomo")
	if err := os.MkdirAll(filepath.Dir(defaultBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultBin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(unitFile, []byte("[Service]\nExecStart=/usr/local/bin/m-ui serve --mihomo-bin /var/lib/m-ui/bin/mihomo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nExecStart=\nExecStart=/usr/local/bin/m-ui serve --mihomo-bin=/opt/mihomo/mihomo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	noLook := func(string) (string, error) { return "", os.ErrNotExist }
	yesLook := func(string) (string, error) { return "/usr/local/bin/mihomo", nil }

	// 1. Explicit flag wins over everything.
	if got := resolveMihomoBin("/custom/explicit", true, dataDir, []string{unitFile, dropIn}, yesLook, isRegularFile); got != "/custom/explicit" {
		t.Fatalf("expected explicit path, got %q", got)
	}
	// 2. Drop-in ExecStart overrides base unit file.
	if got := resolveMihomoBin("", false, dataDir, []string{unitFile, dropIn}, yesLook, isRegularFile); got != "/opt/mihomo/mihomo" {
		t.Fatalf("expected drop-in path /opt/mihomo/mihomo, got %q", got)
	}
	// 3. Base unit file wins over default dataDir/bin/mihomo and PATH.
	if got := resolveMihomoBin("", false, dataDir, []string{unitFile}, yesLook, isRegularFile); got != "/var/lib/m-ui/bin/mihomo" {
		t.Fatalf("expected unit path /var/lib/m-ui/bin/mihomo, got %q", got)
	}
	// 4. Fallback to <dataDir>/bin/mihomo when no unit file present.
	if got := resolveMihomoBin("", false, dataDir, []string{filepath.Join(dir, "missing.service")}, yesLook, isRegularFile); got != defaultBin {
		t.Fatalf("expected defaultBin %q, got %q", defaultBin, got)
	}
	// 5. Fallback to PATH lookup.
	if got := resolveMihomoBin("", false, filepath.Join(dir, "empty"), []string{filepath.Join(dir, "missing.service")}, yesLook, isRegularFile); got != "/usr/local/bin/mihomo" {
		t.Fatalf("expected PATH lookup result, got %q", got)
	}
	// 6. Unresolvable returns empty string (never bare "mihomo").
	if got := resolveMihomoBin("", false, filepath.Join(dir, "empty"), []string{filepath.Join(dir, "missing.service")}, noLook, isRegularFile); got != "" {
		t.Fatalf("expected empty string when unresolvable, got %q", got)
	}

	// Bare filename must be rejected without touching CWD.
	cwd := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	fakeNew := filepath.Join(dir, "mihomo-new")
	if err := os.WriteFile(fakeNew, []byte("#!/bin/sh\necho Mihomo v1.19.36\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t, dir, dir, "--mihomo-bin", "mihomo", "core", "install", "--from-file", fakeNew)
	if code != exitUsageErr {
		t.Fatalf("expected usage error for bare filename, got %d", code)
	}
	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected CWD untouched, found: %v", entries)
	}
}

func TestCoreUpdateDefaultsToLatestAndInstallKeepsDefault(t *testing.T) {
	dir := t.TempDir()
	fakeTarget := filepath.Join(dir, "mihomo")

	code, env, _ := runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "update", "--dry-run")
	if code != exitOK {
		t.Fatalf("core update --dry-run failed: code=%d env=%#v", code, env)
	}
	if got := env["data"].(map[string]any)["version"]; got != "latest" {
		t.Fatalf("expected core update default version 'latest', got %#v", got)
	}

	code, env, _ = runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "update", "--version", "v1.19.35", "--dry-run")
	if code != exitOK {
		t.Fatalf("core update --version v1.19.35 --dry-run failed: code=%d env=%#v", code, env)
	}
	if got := env["data"].(map[string]any)["version"]; got != "v1.19.35" {
		t.Fatalf("expected explicit version 'v1.19.35', got %#v", got)
	}

	code, env, _ = runCLI(t, dir, dir, "--mihomo-bin", fakeTarget, "core", "install", "--dry-run")
	if code != exitOK {
		t.Fatalf("core install --dry-run failed: code=%d env=%#v", code, env)
	}
	if got := env["data"].(map[string]any)["version"]; got != defaultCoreVer {
		t.Fatalf("expected core install default version %q, got %#v", defaultCoreVer, got)
	}
}

func TestResolvedPathsAndDoctorUsesDataDirMihomo(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(binDir, "mihomo")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho Mihomo Meta v1.19.36 linux amd64\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Doctor without --mihomo-bin resolves <dataDir>/bin/mihomo instead of bare "mihomo".
	_, env, _ := runCLI(t, dir, dir, "doctor")
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("expected doctor data payload, got %#v", env)
	}
	checks, _ := data["checks"].([]any)
	foundOK := false
	for _, raw := range checks {
		chk, _ := raw.(map[string]any)
		if chk["name"] == "mihomo_bin" {
			if chk["status"] != "ok" || !strings.Contains(chk["message"].(string), fakeBin) {
				t.Fatalf("expected mihomo_bin ok with %q, got %#v", fakeBin, chk)
			}
			foundOK = true
		}
	}
	if !foundOK {
		t.Fatalf("missing mihomo_bin check in doctor report: %#v", checks)
	}

	// resolvedPaths preserves empty string instead of turning it back into bare "mihomo".
	emptyDir := t.TempDir()
	p := resolvedPaths(nil, &cliOpts{dataDir: emptyDir, socketDir: emptyDir, mihomoBin: "mihomo", mihomoBinSet: false})
	if p.MihomoBin == "mihomo" {
		t.Fatalf("resolvedPaths must not fall back to bare 'mihomo', got %q", p.MihomoBin)
	}
	// Explicit flag wins.
	pExp := resolvedPaths(nil, &cliOpts{dataDir: dir, socketDir: dir, mihomoBin: "/opt/custom/mihomo", mihomoBinSet: true})
	if pExp.MihomoBin != "/opt/custom/mihomo" {
		t.Fatalf("expected explicit path, got %q", pExp.MihomoBin)
	}
}

func TestRunSystemctlActionFeedbackAndFailure(t *testing.T) {
	ctx := context.Background()

	// 1. Success with active status.
	var out, errBuf bytes.Buffer
	err := runSystemctlAction(ctx, "restart", false, &out, &errBuf, func(_ context.Context, args ...string) (string, error) {
		if args[0] == "is-active" {
			return "active", nil
		}
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out.String(), "restart completed (status: active)") {
		t.Fatalf("expected active feedback, got %q", out.String())
	}

	// 2. Stop returning inactive (systemctl is-active exits non-zero with "inactive" on stdout).
	out.Reset()
	err = runSystemctlAction(ctx, "stop", true, &out, &errBuf, func(_ context.Context, args ...string) (string, error) {
		if args[0] == "is-active" {
			return "inactive", errors.New("exit status 3")
		}
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error on stop: %v", err)
	}
	if !strings.Contains(out.String(), `"state":"inactive"`) {
		t.Fatalf("expected json state=inactive, got %q", out.String())
	}

	// 3. State query fails with empty output -> honestly reports unknown.
	out.Reset()
	err = runSystemctlAction(ctx, "start", false, &out, &errBuf, func(_ context.Context, args ...string) (string, error) {
		if args[0] == "is-active" {
			return "", errors.New("dbus unavailable")
		}
		return "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error on unknown state: %v", err)
	}
	if !strings.Contains(out.String(), "status: unknown") || !strings.Contains(out.String(), "dbus unavailable") {
		t.Fatalf("expected honest unknown status message, got %q", out.String())
	}

	// 4. Action failure prints once and returns printed exitError.
	out.Reset()
	errBuf.Reset()
	err = runSystemctlAction(ctx, "restart", false, &out, &errBuf, func(_ context.Context, _ ...string) (string, error) {
		return "permission denied", errors.New("exit status 1")
	})
	var ee *exitError
	if !errors.As(err, &ee) || !ee.printed {
		t.Fatalf("expected printed exitError, got %#v", err)
	}
	if got := strings.Count(errBuf.String(), "error:"); got != 1 {
		t.Fatalf("expected error printed once to stderr, got %d: %q", got, errBuf.String())
	}
}

func TestUninstallArtifactsAndPurgeActions(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "m-ui.service")
	bin := filepath.Join(dir, "m-ui")
	bak := filepath.Join(dir, "m-ui.bak")
	dropIn := filepath.Join(dir, "m-ui.service.d")
	runDir := filepath.Join(dir, "run")

	for _, f := range []string{unit, bin, bak} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(dropIn, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropIn, "proxy.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeUninstallArtifacts(unit, bin, bak, dropIn, runDir); err != nil {
		t.Fatalf("removeUninstallArtifacts failed: %v", err)
	}
	for _, p := range []string{unit, bin, bak, dropIn, runDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, stat err=%v", p, err)
		}
	}
	// Idempotent when already removed.
	if err := removeUninstallArtifacts(unit, bin, bak, dropIn, runDir); err != nil {
		t.Fatalf("expected idempotent remove on missing files, got %v", err)
	}

	// Verify dry-run action lists for non-purge and purge.
	code, env, _ := runCLI(t, dir, dir, "uninstall", "--yes", "--dry-run")
	if code != exitOK {
		t.Fatalf("uninstall dry-run failed: code=%d env=%#v", code, env)
	}
	joined := fmt.Sprint(env["data"].(map[string]any)["actions"])
	for _, want := range []string{installedMUIBak, systemdDropInDir, defaultRunDir} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected non-purge actions to include %q, got %s", want, joined)
		}
	}
	if strings.Contains(joined, "userdel") || strings.Contains(joined, "groupdel") {
		t.Fatalf("did not expect userdel/groupdel without --purge, got %s", joined)
	}

	code, env, _ = runCLI(t, dir, dir, "uninstall", "--yes", "--purge", "--dry-run")
	if code != exitOK {
		t.Fatalf("uninstall purge dry-run failed: code=%d env=%#v", code, env)
	}
	joinedPurge := fmt.Sprint(env["data"].(map[string]any)["actions"])
	for _, want := range []string{"userdel m-ui", "groupdel m-ui"} {
		if !strings.Contains(joinedPurge, want) {
			t.Fatalf("expected purge actions to include %q, got %s", want, joinedPurge)
		}
	}
}

func TestCoreRestartTextJSONAndFailure(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "m-ui.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	failNext := false
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/system/restart" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if failNext {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ok":false,"error":"mihomo_unavailable","message":"supervisor not running","hint":"start m-ui"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"mihomo_running":true,"mihomo_version":"1.19.36"}}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := newLocalClient(sockPath, "127.0.0.1:26660")

	// 1. Text success.
	var out, errBuf bytes.Buffer
	if err := runCoreRestart(context.Background(), &cliOpts{}, client, &out, &errBuf); err != nil {
		t.Fatalf("core restart text failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "Mihomo core restarted (running, v1.19.36)." {
		t.Fatalf("unexpected text output: %q", got)
	}

	// 2. JSON success.
	out.Reset()
	errBuf.Reset()
	if err := runCoreRestart(context.Background(), &cliOpts{asJSON: true}, client, &out, &errBuf); err != nil {
		t.Fatalf("core restart json failed: %v", err)
	}
	if !strings.Contains(out.String(), `"ok":true`) || !strings.Contains(out.String(), `"mihomo_version":"1.19.36"`) {
		t.Fatalf("unexpected json output: %q", out.String())
	}

	// 3. Backend error prints once and returns printed exitError.
	failNext = true
	out.Reset()
	errBuf.Reset()
	err = runCoreRestart(context.Background(), &cliOpts{}, client, &out, &errBuf)
	var ee *exitError
	if !errors.As(err, &ee) || !ee.printed {
		t.Fatalf("expected printed exitError on backend failure, got %#v", err)
	}
	if got := strings.Count(errBuf.String(), "error:"); got != 1 {
		t.Fatalf("expected single error line, got %d: %q", got, errBuf.String())
	}

	// 4. Unreachable socket fails cleanly and prints once.
	badClient := newLocalClient(filepath.Join(dir, "missing.sock"), "127.0.0.1:26660")
	errBuf.Reset()
	err = runCoreRestart(context.Background(), &cliOpts{}, badClient, &out, &errBuf)
	if !errors.As(err, &ee) || !ee.printed {
		t.Fatalf("expected printed exitError on unreachable socket, got %#v", err)
	}
	if got := strings.Count(errBuf.String(), "error:"); got != 1 {
		t.Fatalf("expected single error line on unreachable socket, got %d: %q", got, errBuf.String())
	}
}

func TestCoreUpdateAutoRestartBranches(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. Service not running (socket unreachable) -> succeeds cleanly with next-start hint.
	pathsMissing := config.DefaultPaths(dir, filepath.Join(dir, "no-sock"), "/var/lib/m-ui/bin/mihomo")
	payload := map[string]any{}
	var out, errBuf bytes.Buffer
	if err := maybeAutoRestartCore(ctx, &cliOpts{}, pathsMissing, payload, &out, &errBuf, func(context.Context) (json.RawMessage, error) {
		t.Fatal("restartFn must not be called when admin socket is unreachable")
		return nil, nil
	}); err != nil {
		t.Fatalf("expected nil error when service stopped, got %v", err)
	}
	if payload["restarted"] != false || !strings.Contains(fmt.Sprint(payload["restart_hint"]), "next start") {
		t.Fatalf("unexpected stopped-service payload: %#v", payload)
	}

	// Start real unix admin socket for branches 2 & 3.
	sockDir, err := os.MkdirTemp("/tmp", "mui-s-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	paths := config.DefaultPaths(dir, sockDir, "/var/lib/m-ui/bin/mihomo")
	ln, err := net.Listen("unix", paths.AdminSocketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	failRestart := false
	restarts := 0
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/system/restart" {
			restarts++
			w.Header().Set("Content-Type", "application/json")
			if failRestart {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"ok":false,"error":"mihomo_unavailable","message":"restart timed out"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"mihomo_running":true,"mihomo_version":"1.19.36"}}`))
			return
		}
		http.NotFound(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 2. Service running -> auto restart succeeds and reports new version.
	payload = map[string]any{}
	if err := maybeAutoRestartCore(ctx, &cliOpts{listen: "127.0.0.1:26660"}, paths, payload, &out, &errBuf, nil); err != nil {
		t.Fatalf("expected auto restart success, got %v", err)
	}
	if payload["restarted"] != true || payload["restart_hint"] != "Mihomo core restarted (running, v1.19.36)." {
		t.Fatalf("unexpected auto-restart payload: %#v", payload)
	}

	// 3. Binary updated, but auto restart fails -> honest error printed once, non-zero exitError.
	failRestart = true
	errBuf.Reset()
	payload = map[string]any{}
	err = maybeAutoRestartCore(ctx, &cliOpts{listen: "127.0.0.1:26660"}, paths, payload, &out, &errBuf, nil)
	var ee *exitError
	if !errors.As(err, &ee) || !ee.printed {
		t.Fatalf("expected printed exitError when restart fails, got %#v", err)
	}
	if !strings.Contains(errBuf.String(), "updated, but automatic restart failed") {
		t.Fatalf("expected honest failure message, got %q", errBuf.String())
	}
	if got := strings.Count(errBuf.String(), "error:"); got != 1 {
		t.Fatalf("expected single error line, got %d: %q", got, errBuf.String())
	}

	// 4. Failed install/checksum never triggers restart.
	restartsBefore := restarts
	fakeTarget := filepath.Join(dir, "mihomo")
	fakeBad := filepath.Join(dir, "mihomo-bad")
	if err := os.WriteFile(fakeBad, []byte("not-a-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t, dir, sockDir, "--mihomo-bin", fakeTarget, "core", "update", "--from-file", fakeBad, "--sha256", strings.Repeat("0", 64))
	if code == exitOK {
		t.Fatal("expected failed update on checksum mismatch")
	}
	if restarts != restartsBefore {
		t.Fatalf("failed update must never call restart, got %d calls", restarts-restartsBefore)
	}
}

func TestCoreUpdateShortCircuitForceProgressAndShortSHA(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "mui-s-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	targetBin := filepath.Join(dir, "mihomo")
	makeFakeMihomo := func(ver string) []byte {
		return []byte("#!/bin/sh\necho Mihomo Meta " + ver + " linux amd64\n")
	}
	v36 := makeFakeMihomo("v1.19.36")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(v36)
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	sumArr := sha256.Sum256(gzBytes)
	fullSHA := hex.EncodeToString(sumArr[:])

	var downloads atomic.Int32
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".gz"):
			downloads.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(gzBytes)
		case strings.Contains(r.URL.Path, "/releases/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v1.19.36","assets":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()

	client := &updater.Client{
		HTTPClient:      gh.Client(),
		APIBaseURL:      gh.URL,
		DownloadBaseURL: gh.URL,
	}

	// Start mock admin socket to confirm zero restarts on short-circuit.
	paths := config.DefaultPaths(dir, sockDir, targetBin)
	ln, err := net.Listen("unix", paths.AdminSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var restarts atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		restarts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"mihomo_running":true,"mihomo_version":"1.19.36"}}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Seed local binary at v1.19.36.
	if err := os.WriteFile(targetBin, v36, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Short-circuit (text): zero downloads, zero restarts.
	var out, errBuf bytes.Buffer
	opts := &cliOpts{dataDir: dir, socketDir: sockDir, mihomoBin: targetBin, mihomoBinSet: true, listen: "127.0.0.1:26660"}
	if err := runCoreInstall(ctx, opts, &out, &errBuf, "update", "latest", "", fullSHA, false, client, "amd64"); err != nil {
		t.Fatalf("short-circuit text failed: %v", err)
	}
	if downloads.Load() != 0 || restarts.Load() != 0 {
		t.Fatalf("expected 0 downloads and 0 restarts on short-circuit, got dl=%d restart=%d", downloads.Load(), restarts.Load())
	}
	if !strings.Contains(out.String(), "already up to date (v1.19.36)") {
		t.Fatalf("expected up-to-date message, got:\n%s", out.String())
	}

	// 2. Short-circuit (JSON): strictly valid JSON, zero progress lines.
	out.Reset()
	optsJSON := *opts
	optsJSON.asJSON = true
	if err := runCoreInstall(ctx, &optsJSON, &out, &errBuf, "update", "latest", "", fullSHA, false, client, "amd64"); err != nil {
		t.Fatalf("short-circuit json failed: %v", err)
	}
	var scEnv map[string]any
	if err := json.Unmarshal(out.Bytes(), &scEnv); err != nil {
		t.Fatalf("short-circuit JSON polluted: %v\n%s", err, out.String())
	}
	scData := scEnv["data"].(map[string]any)
	if scData["up_to_date"] != true || scData["changed"] != false {
		t.Fatalf("unexpected short-circuit JSON payload: %#v", scData)
	}

	// 3. --force bypasses short-circuit, shows progress & short SHA in text.
	out.Reset()
	if err := runCoreInstall(ctx, opts, &out, &errBuf, "update", "latest", "", fullSHA, true, client, "amd64"); err != nil {
		t.Fatalf("--force update failed: %v", err)
	}
	if downloads.Load() != 1 || restarts.Load() != 1 {
		t.Fatalf("expected 1 download and 1 restart with --force, got dl=%d restart=%d", downloads.Load(), restarts.Load())
	}
	for _, want := range []string{
		"Checking Mihomo release...",
		"Current: v1.19.36 · Target: v1.19.36",
		"Downloading Mihomo v1.19.36...",
		"Verifying SHA-256 and installing...",
		"Restarting Mihomo core...",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing progress line %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), fullSHA) {
		t.Fatalf("text output should show short sha256, not full 64-char hash:\n%s", out.String())
	}

	// 4. --json on real install (missing local binary) is pure JSON with full 64-char sha256.
	_ = os.Remove(targetBin)
	out.Reset()
	if err := runCoreInstall(ctx, &optsJSON, &out, &errBuf, "update", "latest", "", fullSHA, false, client, "amd64"); err != nil {
		t.Fatalf("json install with missing local binary failed: %v", err)
	}
	if downloads.Load() != 2 {
		t.Fatalf("expected download when local binary missing, got %d", downloads.Load())
	}
	var instEnv map[string]any
	if err := json.Unmarshal(out.Bytes(), &instEnv); err != nil {
		t.Fatalf("install JSON polluted: %v\n%s", err, out.String())
	}
	instData := instEnv["data"].(map[string]any)
	gotSHA := fmt.Sprint(instData["sha256"])
	if len(gotSHA) != 64 {
		t.Fatalf("expected full 64-char sha256 in JSON, got %q", gotSHA)
	}
}
