package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

type stubVersionController struct {
	version string
}

func (s stubVersionController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Version: s.version, Meta: true}, nil
}
func (s stubVersionController) ReloadConfig(context.Context, string) error     { return nil }
func (s stubVersionController) DeleteConnection(context.Context, string) error { return nil }

func newUpdatesTestServer(t *testing.T, muiVer, mihomoVer string, mockClient *updater.Client, nowFn func() time.Time) (*Server, *http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, stubVersionController{version: mihomoVer}).WithVersion(muiVer)
	if _, _, err := app.EnsureAdminInitialized(context.Background()); err != nil {
		t.Fatal(err)
	}
	sess, err := app.Sessions().Create("admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(app, nil)
	srv.updatesClient = mockClient
	srv.nowFn = nowFn
	_ = st.SetSetting(context.Background(), store.SettingMustChangePassword, "false")
	return srv, &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}
}

func TestGetUpdatesAuthAvailableUpToDateAndCache(t *testing.T) {
	var hits atomic.Int32
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/repos/666OS/m-ui/releases/latest":
			_ = json.NewEncoder(w).Encode(updater.Release{TagName: "v0.2.0"})
		case "/repos/MetaCubeX/mihomo/releases/latest":
			_ = json.NewEncoder(w).Encode(updater.Release{TagName: "v1.19.35"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()

	mockClient := &updater.Client{
		HTTPClient:      gh.Client(),
		APIBaseURL:      gh.URL,
		DownloadBaseURL: gh.URL,
	}

	now := time.Unix(1_700_000_000, 0)
	srv, cookie := newUpdatesTestServer(t, "v0.1.0", "1.19.34", mockClient, func() time.Time { return now })

	req := httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var wrap struct {
		OK   bool                  `json:"ok"`
		Data updater.UpdatesReport `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &wrap); err != nil {
		t.Fatal(err)
	}
	rep := wrap.Data
	if !rep.MUI.UpdateAvailable || rep.MUI.Command != "sudo m-ui update --version v0.2.0" {
		t.Fatalf("unexpected m-ui report: %+v", rep.MUI)
	}
	if !rep.Mihomo.UpdateAvailable || rep.Mihomo.Command != "sudo m-ui core update --version v1.19.35" {
		t.Fatalf("unexpected mihomo report: %+v", rep.Mihomo)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 GitHub API hits, got %d", hits.Load())
	}

	now = now.Add(5 * time.Minute)
	req = httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 cached, got %d", rr.Code)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected cache hit (still 2 hits), got %d", hits.Load())
	}
}

func TestGetUpdatesUpToDateDegradedAndInvalidTag(t *testing.T) {
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/666OS/m-ui/releases/latest":
			_ = json.NewEncoder(w).Encode(updater.Release{TagName: "v0.2.0"})
		case "/repos/MetaCubeX/mihomo/releases/latest":
			_ = json.NewEncoder(w).Encode(updater.Release{TagName: "v1.19.35; rm -rf /"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()

	mockClient := &updater.Client{
		HTTPClient:      gh.Client(),
		APIBaseURL:      gh.URL,
		DownloadBaseURL: gh.URL,
	}

	srv, cookie := newUpdatesTestServer(t, "v0.2.0", "1.19.35", mockClient, time.Now)
	req := httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var wrap struct {
		OK   bool                  `json:"ok"`
		Data updater.UpdatesReport `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &wrap); err != nil {
		t.Fatal(err)
	}
	rep := wrap.Data
	if rep.MUI.UpdateAvailable || rep.MUI.Command != "" {
		t.Fatalf("expected m-ui up to date, got %+v", rep.MUI)
	}
	if rep.Mihomo.UpdateAvailable || rep.Mihomo.Command != "" || rep.Mihomo.Error == "" {
		t.Fatalf("expected invalid tag rejected with error and empty command, got %+v", rep.Mihomo)
	}

	gh.Close()
	srvDown, cookieDown := newUpdatesTestServer(t, "v0.2.0", "1.19.35", mockClient, time.Now)
	req = httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
	req.AddCookie(cookieDown)
	rr = httptest.NewRecorder()
	srvDown.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected degraded 200 on network error, got %d", rr.Code)
	}
	var downWrap struct {
		OK   bool                  `json:"ok"`
		Data updater.UpdatesReport `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &downWrap); err != nil {
		t.Fatal(err)
	}
	downRep := downWrap.Data
	if downRep.MUI.Error == "" || downRep.Mihomo.Error == "" {
		t.Fatalf("expected error messages on unreachable upstream, got %+v", downRep)
	}
}

func TestUpdatesCacheShortNegativeTTLOnError(t *testing.T) {
	var hits atomic.Int32
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer gh.Close()

	mockClient := &updater.Client{
		HTTPClient:      gh.Client(),
		APIBaseURL:      gh.URL,
		DownloadBaseURL: gh.URL,
	}
	now := time.Unix(1_700_000_000, 0)
	srv, cookie := newUpdatesTestServer(t, "v0.1.0", "1.19.34", mockClient, func() time.Time { return now })

	call := func() {
		req := httptest.NewRequest(http.MethodGet, "/api/system/updates", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected degraded 200, got %d", rr.Code)
		}
	}

	call()
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits on first call, got %d", hits.Load())
	}
	now = now.Add(10 * time.Second)
	call()
	if hits.Load() != 2 {
		t.Fatalf("expected negative cache hit within 20s, got %d", hits.Load())
	}
	now = now.Add(15 * time.Second)
	call()
	if hits.Load() != 4 {
		t.Fatalf("expected cache expiry after 20s negative TTL, got %d hits", hits.Load())
	}
}

func TestSystemStatusIncludesMuiVersion(t *testing.T) {
	srv, cookie := newUpdatesTestServer(t, "v0.1.0", "1.19.35", nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/system/status", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/system/status failed: %d body=%s", rr.Code, rr.Body.String())
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			MuiVersion    string `json:"mui_version"`
			MihomoVersion string `json:"mihomo_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if env.Data.MuiVersion != "v0.1.0" || env.Data.MihomoVersion != "1.19.35" {
		t.Fatalf("unexpected versions in status: %+v", env.Data)
	}
}

func TestUpdatesCommandIncludesMihomoBinFlag(t *testing.T) {
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "MetaCubeX/mihomo") {
			_, _ = w.Write([]byte(`{"tag_name":"v1.19.36","html_url":"https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36"}`))
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"v0.1.0","html_url":"https://github.com/666OS/m-ui/releases/tag/v0.1.0"}`))
	}))
	defer gh.Close()

	for _, tc := range []struct {
		bin  string
		want string
	}{
		{"/var/lib/m-ui/bin/mihomo", "sudo m-ui --mihomo-bin /var/lib/m-ui/bin/mihomo core update --version v1.19.36"},
		{"/opt/mihomo/mihomo", "sudo m-ui --mihomo-bin /opt/mihomo/mihomo core update --version v1.19.36"},
		{"/opt/my mihomo/bin", "sudo m-ui --mihomo-bin '/opt/my mihomo/bin' core update --version v1.19.36"},
	} {
		dir := t.TempDir()
		paths := config.DefaultPaths(dir, dir, tc.bin)
		st, err := store.Open(context.Background(), paths.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		app := service.NewApp(st, paths, nil, stubVersionController{version: "1.19.35"}).WithVersion("v0.1.0")
		client := &updater.Client{HTTPClient: gh.Client(), APIBaseURL: gh.URL, DownloadBaseURL: gh.URL}
		rep := app.CheckUpdates(context.Background(), client, time.Unix(1_700_000_000, 0), true)
		_ = st.Close()
		if rep.Mihomo.Command != tc.want {
			t.Fatalf("bin=%q: got command %q, want %q", tc.bin, rep.Mihomo.Command, tc.want)
		}
	}
}

func TestUpdateCoreAuthReadOnlyAndConflict(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, filepath.Join(dir, "nonexistent", "mihomo"))
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, stubVersionController{version: "1.19.34"}).WithVersion("v0.1.0")
	if _, _, err := app.EnsureAdminInitialized(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, store.SettingMustChangePassword, "false")
	srv := NewServer(app, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/system/core/update", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rr.Code)
	}

	_, adminTok, err := app.CreateAPIToken(ctx, "core-updater-tok", service.TokenRoleAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	rr = doBearerReq(srv, http.MethodPost, "/api/system/core/update", adminTok, "{}")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for admin Bearer token on /api/system/core/update, got %d body=%s", rr.Code, rr.Body.String())
	}

	sess, err := app.Sessions().Create("admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}

	req = httptest.NewRequest(http.MethodPost, "/api/system/core/update", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-writable mihomo path, got %d body=%s", rr.Code, rr.Body.String())
	}

	srv.coreUpdateMu.Lock()
	req = httptest.NewRequest(http.MethodPost, "/api/system/core/update", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	srv.coreUpdateMu.Unlock()
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict while core update lock held, got %d body=%s", rr.Code, rr.Body.String())
	}
}
