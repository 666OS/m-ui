package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestDecoupledWebAndSubPaths(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, nil)
	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pp, err := app.EnsurePanelPaths(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pp.WebPath == pp.SubPath || strings.HasPrefix(pp.WebPath, pp.SubPath) || strings.HasPrefix(pp.SubPath, pp.WebPath) {
		t.Fatalf("generated paths must not overlap: %+v", pp)
	}

	u, err := app.CreateUser(ctx, "alice", "", true)
	if err != nil {
		t.Fatal(err)
	}

	staticFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><head><title>m-ui</title></head><body>ok</body></html>")},
	}
	srv := NewServer(app, staticFS).WithPanelPaths(pp.WebPath, pp.SubPath, "https://sub.example.com")

	rrRoot := httptest.NewRecorder()
	srv.ServeHTTP(rrRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if rrRoot.Code != http.StatusNotFound || strings.Contains(strings.ToLower(rrRoot.Body.String()), "m-ui") {
		t.Fatalf("expected bare 404 at /, got %d %q", rrRoot.Code, rrRoot.Body.String())
	}

	rrSPA := httptest.NewRecorder()
	srv.ServeHTTP(rrSPA, httptest.NewRequest(http.MethodGet, pp.WebPath, nil))
	if rrSPA.Code != http.StatusOK || !strings.Contains(rrSPA.Body.String(), `<meta name="m-ui-base" content="`+pp.WebPath+`" />`) {
		t.Fatalf("expected index.html with base meta at %s, got %d %q", pp.WebPath, rrSPA.Code, rrSPA.Body.String())
	}

	loginReq := httptest.NewRequest(http.MethodPost, pp.WebPath+"api/auth/login", strings.NewReader(`{"password":"`+initPW+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	rrLogin := httptest.NewRecorder()
	srv.ServeHTTP(rrLogin, loginReq)
	if rrLogin.Code != http.StatusOK {
		t.Fatalf("login under web_path failed: %d %s", rrLogin.Code, rrLogin.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rrLogin.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Path != pp.WebPath {
		t.Fatalf("expected session cookie Path=%q, got %+v", pp.WebPath, sessCookie)
	}

	rrSub := httptest.NewRecorder()
	srv.ServeHTTP(rrSub, httptest.NewRequest(http.MethodGet, pp.SubPath+u.SubToken+"?target=raw", nil))
	subBody, _ := io.ReadAll(rrSub.Body)
	if rrSub.Code != http.StatusOK {
		t.Fatalf("expected 200 at sub_path, got %d %s", rrSub.Code, string(subBody))
	}
	if strings.Contains(string(subBody), pp.WebPath) {
		t.Fatalf("subscription response leaked web_path %q", pp.WebPath)
	}

	rrNested := httptest.NewRecorder()
	srv.ServeHTTP(rrNested, httptest.NewRequest(http.MethodGet, pp.WebPath+"sub/"+u.SubToken, nil))
	if rrNested.Code != http.StatusNotFound {
		t.Fatalf("expected 404 at <web_path>sub/{token}, got %d", rrNested.Code)
	}

	localSrv := NewLocalServer(app)
	rrLocal := httptest.NewRecorder()
	localSrv.ServeHTTP(rrLocal, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
	if rrLocal.Code != http.StatusOK {
		t.Fatalf("expected localAdmin server 200 at /api/auth/me, got %d %s", rrLocal.Code, rrLocal.Body.String())
	}

	_ = st.SetSetting(ctx, store.SettingMustChangePassword, "false")
	sess, err := app.Sessions().Create("admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}

	secSrv := NewServer(app, nil).WithSecurityConfig(true, nil)
	reqSec := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/users/1/links", nil)
	reqSec.Host = "panel.example.com"
	reqSec.AddCookie(cookie)
	rrSec := httptest.NewRecorder()
	secSrv.ServeHTTP(rrSec, reqSec)
	if !strings.Contains(rrSec.Body.String(), `"sub_url":"https://panel.example.com/sub/`) {
		t.Fatalf("expected https sub_url with secureCookie=true, got %s", rrSec.Body.String())
	}

	proxySrv := NewServer(app, nil).WithSecurityConfig(false, []string{"10.0.0.0/8"})
	reqProxy := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/users/1/links", nil)
	reqProxy.Host = "panel.example.com"
	reqProxy.RemoteAddr = "10.0.0.5:4321"
	reqProxy.Header.Set("X-Forwarded-Proto", "https")
	reqProxy.AddCookie(cookie)
	rrProxy := httptest.NewRecorder()
	proxySrv.ServeHTTP(rrProxy, reqProxy)
	if !strings.Contains(rrProxy.Body.String(), `"sub_url":"https://panel.example.com/sub/`) {
		t.Fatalf("expected https sub_url behind trusted HTTPS proxy, got %s", rrProxy.Body.String())
	}
}

func TestPanelEntryWithoutTrailingSlashRedirects(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, nil)
	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pp, err := app.EnsurePanelPaths(ctx)
	if err != nil {
		t.Fatal(err)
	}

	staticFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><head><title>m-ui</title></head><body>ok</body></html>")},
	}
	srv := NewServer(app, staticFS).WithPanelPaths(pp.WebPath, pp.SubPath, "")
	noSlash := strings.TrimSuffix(pp.WebPath, "/")

	rrNoSlash := httptest.NewRecorder()
	srv.ServeHTTP(rrNoSlash, httptest.NewRequest(http.MethodGet, noSlash+"?from=redirect", nil))
	if rrNoSlash.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 at %s, got %d %q", noSlash, rrNoSlash.Code, rrNoSlash.Body.String())
	}
	if loc := rrNoSlash.Header().Get("Location"); loc != pp.WebPath+"?from=redirect" {
		t.Fatalf("expected redirect to %q, got %q", pp.WebPath+"?from=redirect", loc)
	}

	rrSlash := httptest.NewRecorder()
	srv.ServeHTTP(rrSlash, httptest.NewRequest(http.MethodGet, pp.WebPath, nil))
	if rrSlash.Code != http.StatusOK || !strings.Contains(rrSlash.Body.String(), `<meta name="m-ui-base" content="`+pp.WebPath+`" />`) {
		t.Fatalf("expected index.html with base meta at %s, got %d %q", pp.WebPath, rrSlash.Code, rrSlash.Body.String())
	}

	for _, p := range []string{"/", "/unknown", noSlash + "x"} {
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 at %s, got %d %q", p, rr.Code, rr.Body.String())
		}
	}

	loginReq := httptest.NewRequest(http.MethodPost, pp.WebPath+"api/auth/login", strings.NewReader(`{"password":"`+initPW+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	rrLogin := httptest.NewRecorder()
	srv.ServeHTTP(rrLogin, loginReq)
	if rrLogin.Code != http.StatusOK {
		t.Fatalf("login under web_path failed: %d %s", rrLogin.Code, rrLogin.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rrLogin.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Path != pp.WebPath {
		t.Fatalf("expected session cookie Path=%q, got %+v", pp.WebPath, sessCookie)
	}

	meReq := httptest.NewRequest(http.MethodGet, pp.WebPath+"api/auth/me", nil)
	meReq.AddCookie(sessCookie)
	rrMe := httptest.NewRecorder()
	srv.ServeHTTP(rrMe, meReq)
	if rrMe.Code != http.StatusOK {
		t.Fatalf("expected 200 at %sapi/auth/me, got %d %s", pp.WebPath, rrMe.Code, rrMe.Body.String())
	}
}
