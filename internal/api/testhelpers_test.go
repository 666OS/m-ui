package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

func requireMihomo(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("mihomo")
	if err == nil {
		return bin
	}
	if os.Getenv("MUI_REQUIRE_MIHOMO") == "1" {
		t.Fatalf("mihomo binary required (MUI_REQUIRE_MIHOMO=1): %v", err)
	}
	t.Skipf("mihomo binary not installed locally: %v", err)
	return ""
}

type fakeValidator struct{}

func (fakeValidator) TestConfig(context.Context, string, string, string) error { return nil }

type fakeController struct {
	version     string
	failNext    atomic.Bool
	reloads     atomic.Int32
	reloadCalls atomic.Int32
	mu          sync.Mutex
	picks       []string
	deleted     []string
}

func (c *fakeController) SelectProxy(_ context.Context, group, target string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.picks = append(c.picks, group+"="+target)
	return nil
}

func (c *fakeController) ProxyNows(context.Context) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	nows := map[string]string{}
	for _, p := range c.picks {
		g, target, _ := strings.Cut(p, "=")
		nows[g] = target
	}
	return nows, nil
}

func (c *fakeController) Version(context.Context) (mihomo.VersionInfo, error) {
	v := c.version
	if v == "" {
		v = "v1.19.20"
	}
	return mihomo.VersionInfo{Meta: true, Version: v}, nil
}

func (c *fakeController) ReloadConfig(context.Context, string) error {
	c.reloads.Add(1)
	c.reloadCalls.Add(1)
	if c.failNext.CompareAndSwap(true, false) {
		return errs.New(errs.CodeConfigReloadFail, "simulated reload failure", "restored previous", nil)
	}
	return nil
}

func (c *fakeController) DeleteConnection(_ context.Context, id string) error {
	c.mu.Lock()
	c.deleted = append(c.deleted, id)
	c.mu.Unlock()
	return nil
}

func (c *fakeController) Deleted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]string, len(c.deleted))
	copy(cp, c.deleted)
	return cp
}

type apiResp struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
	Hint    string          `json:"hint"`
}

func openTestStorePaths(t *testing.T) (config.Paths, *store.Store) {
	t.Helper()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return paths, st
}

func newTestServer(t *testing.T) (*httptest.Server, *service.App, *fakeController, string) {
	t.Helper()
	paths, st := openTestStorePaths(t)
	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, fakeValidator{}, ctrl)
	app := service.NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })
	initPW, created, err := app.EnsureAdminInitialized(context.Background())
	if err != nil || !created {
		t.Fatalf("EnsureAdminInitialized: created=%v err=%v", created, err)
	}
	ts := httptest.NewServer(NewServer(app, nil))
	t.Cleanup(ts.Close)
	return ts, app, ctrl, initPW
}

func newSecurityTestServer(t *testing.T) (*Server, *service.App, *store.Store) {
	t.Helper()
	paths, st := openTestStorePaths(t)
	ctrl := &fakeController{version: "1.19.35"}
	pipe := mihomo.NewPipeline(paths, fakeValidator{}, ctrl)
	app := service.NewApp(st, paths, pipe, ctrl)
	return NewServer(app, nil), app, st
}

func newOSSSecurityTestServer(t *testing.T) (*Server, *service.App, *http.Cookie, string) {
	t.Helper()
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)
	if _, _, err := app.EnsureAdminInitialized(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, store.SettingMustChangePassword, "false")
	sess, err := app.Sessions().Create("admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, plainTok, err := app.CreateAPIToken(ctx, "sec-admin", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, app, &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}, plainTok
}

func newUpdatesTestServer(t *testing.T, muiVer, mihomoVer string, mockClient *updater.Client, nowFn func() time.Time) (*Server, *http.Cookie) {
	t.Helper()
	paths, st := openTestStorePaths(t)
	app := service.NewApp(st, paths, nil, &fakeController{version: mihomoVer}).WithVersion(muiVer)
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

func doJSON(t *testing.T, ts *httptest.Server, method, path string, body any, cookie *http.Cookie) (*http.Response, apiResp) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	var out apiResp
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	return resp, out
}

func loginAndChangePassword(t *testing.T, ts *httptest.Server, initPW string) *http.Cookie {
	t.Helper()
	resp, out := doJSON(t, ts, http.MethodPost, "/api/auth/login", map[string]string{"password": initPW}, nil)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("login failed: status=%d resp=%+v", resp.StatusCode, out)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "m_ui_session" {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly {
		t.Fatalf("expected HttpOnly m_ui_session cookie, got %+v", resp.Cookies())
	}

	blockedResp, blocked := doJSON(t, ts, http.MethodGet, "/api/inbounds", nil, cookie)
	if blockedResp.StatusCode != http.StatusForbidden || blocked.Error != errs.CodePasswordChangeReq {
		t.Fatalf("expected 403 password_change_required, got status=%d resp=%+v", blockedResp.StatusCode, blocked)
	}

	chResp, chOut := doJSON(t, ts, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": initPW,
		"new_password":     "NewStrongPass!123",
	}, cookie)
	if chResp.StatusCode != http.StatusOK || !chOut.OK {
		t.Fatalf("change-password failed: status=%d resp=%+v", chResp.StatusCode, chOut)
	}
	return cookie
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
