package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
)

type fakeValidator struct {
	fail      bool
	safePaths string
	calls     int
}

func (f *fakeValidator) TestConfig(_ context.Context, _, _, safePaths string) error {
	f.calls++
	f.safePaths = safePaths
	if f.fail {
		return errs.New(errs.CodeConfigTestFailed, "syntax error", "fix config", nil)
	}
	return nil
}

type fakeController struct {
	reloadCalls int
	failReload  bool
	lastPath    string
}

func (f *fakeController) Version(_ context.Context) (VersionInfo, error) {
	return VersionInfo{Meta: true, Version: "v1.19.20"}, nil
}

func (f *fakeController) ReloadConfig(_ context.Context, configPath string) error {
	f.reloadCalls++
	f.lastPath = configPath
	if f.failReload {
		f.failReload = false
		return errs.New(errs.CodeConfigReloadFail, "reload rejected", "restored previous", nil)
	}
	return nil
}

func (f *fakeController) DeleteConnection(context.Context, string) error { return nil }

func testPaths(t *testing.T) config.Paths {
	t.Helper()
	base := t.TempDir()
	return config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
}

func TestRenderConfigZeroPresetDeterministic(t *testing.T) {
	spec := ConfigSpec{SocketPath: "/run/m-ui/mihomo.sock"}

	y1, h1, err := RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	y2, h2, err := RenderConfig(spec)
	if err != nil {
		t.Fatalf("second RenderConfig failed: %v", err)
	}
	if string(y1) != string(y2) || h1 != h2 {
		t.Fatalf("expected deterministic output and hash")
	}

	var parsed map[string]any
	if err := yaml.Unmarshal(y1, &parsed); err != nil {
		t.Fatalf("invalid rendered YAML: %v", err)
	}
	for _, forbidden := range []string{"port", "socks-port", "mixed-port", "external-controller"} {
		if _, exists := parsed[forbidden]; exists {
			t.Fatalf("zero-preset config must not contain %q", forbidden)
		}
	}
	if got := parsed["external-controller-unix"]; got != "/run/m-ui/mihomo.sock" {
		t.Fatalf("unexpected external-controller-unix: %v", got)
	}
	if got := parsed["mode"]; got != "rule" {
		t.Fatalf("expected mode=rule, got %v", got)
	}
	if got := parsed["find-process-mode"]; got != "off" {
		t.Fatalf("expected find-process-mode=off, got %v", got)
	}
	if got := parsed["tcp-concurrent"]; got != true {
		t.Fatalf("expected tcp-concurrent=true, got %v", got)
	}
	profileMap, ok := parsed["profile"].(map[string]any)
	if !ok || profileMap["store-selected"] != true {
		t.Fatalf("expected profile.store-selected=true, got %#v", parsed["profile"])
	}
	if _, hasFakeIP := profileMap["store-fake-ip"]; hasFakeIP {
		t.Fatalf("did not expect store-fake-ip in profile: %#v", profileMap)
	}
	listeners, ok := parsed["listeners"].([]any)
	if !ok || len(listeners) != 0 {
		t.Fatalf("expected empty listeners slice, got %#v", parsed["listeners"])
	}
	rules, ok := parsed["rules"].([]any)
	if !ok || len(rules) != 1 || rules[0] != "MATCH,DIRECT" {
		t.Fatalf("expected rules=[MATCH,DIRECT], got %#v", parsed["rules"])
	}
	for _, omitted := range []string{"keep-alive-idle", "keep-alive-interval", "geo-auto-update", "geo-update-interval"} {
		if _, exists := parsed[omitted]; exists {
			t.Fatalf("default config must omit %q, got %v", omitted, parsed[omitted])
		}
	}
}

func TestRenderConfigRuntimeFieldsAndMihomoValidate(t *testing.T) {
	tcpFalse := false
	spec := ConfigSpec{
		SocketPath:        "/run/m-ui/mihomo.sock",
		LogLevel:          "warning",
		TCPConcurrent:     &tcpFalse,
		KeepAliveIdle:     120,
		KeepAliveInterval: 15,
		GeoAutoUpdate:     true,
		GeoUpdateInterval: 24,
	}
	data, _, err := RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	if parsed["tcp-concurrent"] != false {
		t.Fatalf("expected tcp-concurrent=false, got %v", parsed["tcp-concurrent"])
	}
	if parsed["keep-alive-idle"] != 120 || parsed["keep-alive-interval"] != 15 {
		t.Fatalf("unexpected keep-alive fields: idle=%v interval=%v", parsed["keep-alive-idle"], parsed["keep-alive-interval"])
	}
	if parsed["geo-auto-update"] != true || parsed["geo-update-interval"] != 24 {
		t.Fatalf("unexpected geo fields: auto=%v interval=%v", parsed["geo-auto-update"], parsed["geo-update-interval"])
	}

	if _, err := os.Stat("/opt/homebrew/bin/mihomo"); err == nil {
		tmpDir := t.TempDir()
		cfgPath := filepath.Join(tmpDir, "config.yaml")
		if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := NewExecValidator("/opt/homebrew/bin/mihomo").TestConfig(context.Background(), cfgPath, tmpDir, tmpDir); err != nil {
			t.Fatalf("mihomo -t failed: %v\nYAML:\n%s", err, string(data))
		}
	}
}

func TestRenderConfigOrderedEntryKeys(t *testing.T) {
	spec := ConfigSpec{
		SocketPath: "/run/m-ui/mihomo.sock",
		Listeners: []map[string]any{
			{
				"alpn":        []string{"h3"},
				"certificate": "/var/lib/m-ui/certs/cert-1.crt",
				"listen":      "0.0.0.0",
				"name":        "hy2-1",
				"port":        24229,
				"private-key": "/var/lib/m-ui/certs/cert-1.key",
				"type":        "hysteria2",
			},
		},
		Proxies: []map[string]any{
			{
				"cipher": "2022-blake3-aes-128-gcm",
				"name":   "edge-1",
				"port":   443,
				"server": "example.com",
				"type":   "ss",
			},
		},
		Groups: []map[string]any{
			{
				"proxies": []string{"edge-1"},
				"name":    "auto",
				"type":    "select",
			},
		},
	}

	data, _, err := RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	got := string(data)
	for _, want := range []string{
		"listeners:\n    - name: hy2-1\n      type: hysteria2\n      listen: 0.0.0.0\n      port: 24229\n      alpn:",
		"proxies:\n    - name: edge-1\n      type: ss\n      server: example.com\n      port: 443\n      cipher:",
		"proxy-groups:\n    - name: auto\n      type: select\n      proxies:",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected rendered YAML to contain:\n%s\n\ngot:\n%s", want, got)
		}
	}
}

type modeCaptureValidator struct {
	mode    os.FileMode
	tmpPath string
	out     string
	err     error
}

func (v *modeCaptureValidator) TestConfigOutput(_ context.Context, configPath, _, _ string) (string, error) {
	v.tmpPath = configPath
	if info, err := os.Stat(configPath); err == nil {
		v.mode = info.Mode().Perm()
	}
	return v.out, v.err
}

func (v *modeCaptureValidator) TestConfig(ctx context.Context, configPath, homeDir, safePaths string) error {
	_, err := v.TestConfigOutput(ctx, configPath, homeDir, safePaths)
	return err
}

func TestValidateSpecTempFile0600CleanupAndNoSideEffects(t *testing.T) {
	paths := testPaths(t)
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	orig := []byte("mode: rule\nallow-lan: false\n")
	if err := os.WriteFile(paths.ConfigPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := &fakeController{}
	val := &modeCaptureValidator{out: "configuration file test is successful"}
	p := NewPipeline(paths, val, ctrl)

	res, err := p.ValidateSpec(context.Background(), ConfigSpec{SocketPath: paths.SocketPath, LogLevel: "debug", IPv6: true})
	if err != nil {
		t.Fatalf("ValidateSpec error: %v", err)
	}
	if !res.Valid || len(res.SHA256) != 64 || !strings.Contains(res.Output, "successful") {
		t.Fatalf("unexpected ValidateResult: %+v", res)
	}
	if val.mode != 0o600 {
		t.Fatalf("expected temp file mode 0600, got %o", val.mode)
	}
	if _, err := os.Stat(val.tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s to be deleted after ValidateSpec", val.tmpPath)
	}
	after, err := os.ReadFile(paths.ConfigPath)
	if err != nil || string(after) != string(orig) {
		t.Fatalf("active config.yaml was modified during ValidateSpec")
	}
	if ctrl.reloadCalls != 0 {
		t.Fatalf("expected 0 reload calls, got %d", ctrl.reloadCalls)
	}
	if p.LastHash() != "" {
		t.Fatalf("expected lastHash unchanged, got %q", p.LastHash())
	}

	longOut := strings.Repeat("x", MaxValidateOutputBytes+100)
	got := truncateOutput(longOut, MaxValidateOutputBytes)
	if len(got) > MaxValidateOutputBytes {
		t.Fatalf("expected truncated output <= %d bytes, got %d", MaxValidateOutputBytes, len(got))
	}
	if !strings.Contains(got, "truncated") {
		t.Fatalf("expected truncation marker in output")
	}
}

func TestPipelineIdempotentAndSafePaths(t *testing.T) {
	paths := testPaths(t)
	v := &fakeValidator{}
	c := &fakeController{}
	p := NewPipeline(paths, v, c)
	spec := ConfigSpec{SocketPath: paths.SocketPath, LogLevel: "info"}

	res1, err := p.ApplySpec(context.Background(), spec, true)
	if err != nil {
		t.Fatalf("first ApplySpec failed: %v", err)
	}
	if res1.Skipped {
		t.Fatal("first ApplySpec must not be skipped")
	}
	if !strings.Contains(v.safePaths, paths.MihomoDir) || !strings.Contains(v.safePaths, paths.CertsDir) {
		t.Fatalf("expected SAFE_PATHS to include mihomo and certs dirs, got %q", v.safePaths)
	}
	if c.reloadCalls != 1 {
		t.Fatalf("expected 1 reload call, got %d", c.reloadCalls)
	}

	res2, err := p.ApplySpec(context.Background(), spec, true)
	if err != nil {
		t.Fatalf("second ApplySpec failed: %v", err)
	}
	if !res2.Skipped || res2.Hash != res1.Hash {
		t.Fatalf("expected idempotent skip with matching hash, got %+v", res2)
	}
	if c.reloadCalls != 1 || v.calls != 1 {
		t.Fatalf("expected no extra validate/reload on identical config, got validate=%d reload=%d", v.calls, c.reloadCalls)
	}

	info, err := os.Stat(paths.SocketDir)
	if err != nil {
		t.Fatalf("stat socket dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected socket dir perm 0700, got %04o", perm)
	}
}

func TestPipelineValidationFailurePreservesActive(t *testing.T) {
	paths := testPaths(t)
	v := &fakeValidator{}
	c := &fakeController{}
	p := NewPipeline(paths, v, c)

	good := ConfigSpec{SocketPath: paths.SocketPath, LogLevel: "info"}
	if _, err := p.ApplySpec(context.Background(), good, true); err != nil {
		t.Fatalf("seed good config: %v", err)
	}
	goodBytes, _ := os.ReadFile(paths.ConfigPath)

	v.fail = true
	_, err := p.ApplyRaw(context.Background(), []byte("invalid: [yaml"), true)
	if err == nil {
		t.Fatal("expected validation failure")
	}
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConfigTestFailed || appErr.Hint == "" {
		t.Fatalf("expected structured AppError with hint, got %v", err)
	}

	afterBytes, _ := os.ReadFile(paths.ConfigPath)
	if string(afterBytes) != string(goodBytes) {
		t.Fatal("active config.yaml was modified after failed validation")
	}
	if _, err := os.Stat(paths.TempPath); !os.IsNotExist(err) {
		t.Fatal("temporary config file should be removed after failed validation")
	}
}

func TestPipelineReloadFailureRollsBackToPrev(t *testing.T) {
	paths := testPaths(t)
	v := &fakeValidator{}
	c := &fakeController{}
	p := NewPipeline(paths, v, c)

	good := ConfigSpec{SocketPath: paths.SocketPath, LogLevel: "info"}
	res1, err := p.ApplySpec(context.Background(), good, true)
	if err != nil {
		t.Fatalf("seed good config: %v", err)
	}
	goodBytes, _ := os.ReadFile(paths.ConfigPath)

	c.failReload = true
	next := ConfigSpec{SocketPath: paths.SocketPath, LogLevel: "debug"}
	_, err = p.ApplySpec(context.Background(), next, true)
	if err == nil {
		t.Fatal("expected reload failure")
	}
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConfigReloadFail || appErr.Hint == "" {
		t.Fatalf("expected CodeConfigReloadFail with hint, got %v", err)
	}

	afterBytes, _ := os.ReadFile(paths.ConfigPath)
	if string(afterBytes) != string(goodBytes) {
		t.Fatalf("expected config.yaml rolled back to previous content")
	}
	if p.LastHash() != res1.Hash {
		t.Fatalf("expected LastHash rolled back to %s, got %s", res1.Hash, p.LastHash())
	}
	if c.reloadCalls != 3 {
		t.Fatalf("expected 3 reload calls (seed + failed apply + rollback), got %d", c.reloadCalls)
	}
}

func TestUnixSocketClientAndPermissions(t *testing.T) {
	paths := testPaths(t)
	sockDir, err := os.MkdirTemp("/tmp", "mui-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	paths.SocketDir = sockDir
	paths.SocketPath = filepath.Join(sockDir, "mihomo.sock")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	ln, err := net.Listen("unix", paths.SocketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	if err := EnforceSocketPermissions(paths.SocketDir, paths.SocketPath); err != nil {
		t.Fatalf("EnforceSocketPermissions: %v", err)
	}
	if fi, err := os.Stat(paths.SocketPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected socket perm 0600, err=%v fi=%v", err, fi)
	}

	var gotForce atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(VersionInfo{Meta: true, Version: "v1.19.20"})
	})
	mux.HandleFunc("PUT /configs", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("force") == "true" {
			gotForce.Store(true)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := NewClient(paths.SocketPath)
	ver, err := client.Version(context.Background())
	if err != nil {
		t.Fatalf("Version failed: %v", err)
	}
	if !ver.Meta || ver.Version != "v1.19.20" {
		t.Fatalf("unexpected version: %+v", ver)
	}
	if err := client.ReloadConfig(context.Background(), paths.ConfigPath); err != nil {
		t.Fatalf("ReloadConfig failed: %v", err)
	}
	if !gotForce.Load() {
		t.Fatal("expected force=true query param on PUT /configs")
	}
}

func TestClientSelectProxyAndNowsOverUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "mui")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotPath, gotBody string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.EscapedPath(), "/proxies/"):
			b, _ := io.ReadAll(r.Body)
			gotPath, gotBody = r.URL.EscapedPath(), string(b)
			if strings.Contains(gotPath, "missing") {
				http.Error(w, `{"message":"Selector not found"}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{
				"sel": map[string]any{"now": "out-b"},
				"lb":  map[string]any{"type": "LoadBalance"},
			}})
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	c := NewClient(sock)
	ctx := context.Background()
	if err := c.SelectProxy(ctx, "my group/1", "out-b"); err != nil {
		t.Fatalf("SelectProxy: %v", err)
	}
	mu.Lock()
	if gotPath != "/proxies/my%20group%2F1" || gotBody != `{"name":"out-b"}` {
		t.Fatalf("unexpected request %q %q", gotPath, gotBody)
	}
	mu.Unlock()
	if err := c.SelectProxy(ctx, "missing", "x"); err == nil {
		t.Fatal("expected error on 404")
	}
	nows, err := c.ProxyNows(ctx)
	if err != nil || len(nows) != 1 || nows["sel"] != "out-b" {
		t.Fatalf("ProxyNows: %v %v", nows, err)
	}
}
