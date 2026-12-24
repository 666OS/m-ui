package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func newSecurityTestServer(t *testing.T) (*Server, *service.App, *store.Store) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(tmp, "data"), filepath.Join(tmp, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pipe := mihomo.NewPipeline(paths, noopValidator{}, noopController{})
	app := service.NewApp(st, paths, pipe, noopController{})
	return NewServer(app, nil), app, st
}

type noopValidator struct{}

func (noopValidator) TestConfig(context.Context, string, string, string) error { return nil }

type noopController struct{}

func (noopController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "1.19.35"}, nil
}
func (noopController) ReloadConfig(context.Context, string) error     { return nil }
func (noopController) DeleteConnection(context.Context, string) error { return nil }

func doBearerReq(srv *Server, method, path, token, body string) *httptest.ResponseRecorder {
	var rBody *bytes.Reader
	if body != "" {
		rBody = bytes.NewReader([]byte(body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

func TestBearerTokenRBACExpiryRevokeAndAudit(t *testing.T) {
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)

	readTok, readPlain, err := app.CreateAPIToken(ctx, "reader", service.TokenRoleRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken read: %v", err)
	}
	if !strings.HasPrefix(readPlain, "mui_") || readTok.TokenHash == readPlain || readTok.TokenHash == "" {
		t.Fatalf("token must be hashed, got plain=%q hash=%q", readPlain, readTok.TokenHash)
	}

	listed, err := app.ListAPITokens(ctx)
	if err != nil {
		t.Fatalf("ListAPITokens: %v", err)
	}
	jb, _ := json.Marshal(listed)
	if strings.Contains(string(jb), readPlain) || strings.Contains(string(jb), readTok.TokenHash) {
		t.Fatalf("token list leaked secret or hash: %s", jb)
	}

	if rr := doBearerReq(srv, http.MethodGet, "/api/users", readPlain, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for read GET /api/users, got %d body=%s", rr.Code, rr.Body.String())
	}
	if rr := doBearerReq(srv, http.MethodPost, "/api/users", readPlain, `{"username":"u1"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read POST /api/users, got %d body=%s", rr.Code, rr.Body.String())
	}

	_, writePlain, err := app.CreateAPIToken(ctx, "writer", service.TokenRoleWrite, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken write: %v", err)
	}
	if rr := doBearerReq(srv, http.MethodPost, "/api/users", writePlain, `{"username":"alice"}`); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for write POST /api/users, got %d body=%s", rr.Code, rr.Body.String())
	}
	if rr := doBearerReq(srv, http.MethodPost, "/api/system/backup", writePlain, `{}`); rr.Code != http.StatusForbidden && rr.Code != http.StatusNotFound && rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected admin-only block for write token, got %d", rr.Code)
	}

	audits, err := app.ListAuditLogs(ctx, 10, "api")
	if err != nil || len(audits) == 0 {
		t.Fatalf("expected api audit entry, got len=%d err=%v", len(audits), err)
	}
	if audits[0].TokenName != "writer" || !strings.Contains(audits[0].Action, "POST /api/users") {
		t.Fatalf("unexpected audit entry: %+v", audits[0])
	}

	if _, err := app.RevokeAPIToken(ctx, "reader"); err != nil {
		t.Fatalf("RevokeAPIToken: %v", err)
	}
	if rr := doBearerReq(srv, http.MethodGet, "/api/users", readPlain, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", rr.Code)
	}

	past := time.Now().Add(-time.Hour).Unix()
	if _, err := st.CreateAPIToken(ctx, store.APIToken{
		Name:        "expired",
		TokenHash:   "deadbeefhash",
		TokenPrefix: "mui_deadbeef",
		Role:        service.TokenRoleRead,
		ExpiresAt:   &past,
	}); err != nil {
		t.Fatalf("insert expired token: %v", err)
	}
	if _, err := app.AuthenticateBearerToken(ctx, "mui_wrong", time.Now()); err == nil {
		t.Fatal("expected error for unknown token")
	}

	dirty := "created mui_0123456789abcdef with uuid 11111111-2222-3333-4444-555555555555 password=supersecret"
	clean := service.RedactSummary(dirty)
	for _, secret := range []string{"mui_0123456789abcdef", "11111111-2222-3333-4444-555555555555", "supersecret"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("RedactSummary leaked %q in %q", secret, clean)
		}
	}
}

func TestBearerAdminEndpointsBlockedAndReadsRedacted(t *testing.T) {
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)

	_, readPlain, err := app.CreateAPIToken(ctx, "ro-sec", service.TokenRoleRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	u, err := st.CreateUser(ctx, "secuser", "note", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := st.CreateOutbound(ctx, store.Outbound{
		Name:       "sec-ob",
		Type:       "socks5",
		Server:     "203.0.113.5",
		Port:       1080,
		Enabled:    true,
		ConfigJSON: `{"password":"OB_PLAIN_PASSWORD"}`,
	}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	for _, path := range []string{
		"/api/system/backup",
		"/api/system/backups",
		"/api/system/backups/m-ui-20260101T000000Z.db/download",
		"/api/system/config/rendered",
		"/api/users/1/links",
	} {
		rr := doBearerReq(srv, http.MethodGet, path, readPlain, "")
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Bearer GET %s, got %d body=%s", path, rr.Code, rr.Body.String())
		}
	}

	rr := doBearerReq(srv, http.MethodGet, "/api/users", readPlain, "")
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), u.SubToken) || !strings.Contains(rr.Body.String(), "[REDACTED]") {
		t.Fatalf("Bearer GET /api/users must redact sub_token: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doBearerReq(srv, http.MethodGet, "/api/outbounds", readPlain, "")
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "OB_PLAIN_PASSWORD") || !strings.Contains(rr.Body.String(), "[REDACTED]") {
		t.Fatalf("Bearer GET /api/outbounds must redact password: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestBearerBlockedOnLogsStreamAndRuleProviderWrites(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, nil)
	if _, _, err := app.EnsureAdminInitialized(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, store.SettingMustChangePassword, "false")
	_, plainToken, err := app.CreateAPIToken(ctx, "admin-tok", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(app, nil)

	checks := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/system/logs/stream", ""},
		{http.MethodPost, "/api/rule-providers", `{}`},
		{http.MethodPut, "/api/rule-providers/1", `{}`},
		{http.MethodPatch, "/api/rule-providers/1/enabled", `{"enabled":false}`},
		{http.MethodDelete, "/api/rule-providers/1", ""},
		{http.MethodPost, "/api/rule-providers/1/refresh", ""},
	}
	for _, tc := range checks {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+plainToken)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s %s with Bearer token: expected 403, got %d (%s)", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}
}

func TestWebPanelTokensEndpointAuthAndLifecycle(t *testing.T) {
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)

	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, store.SettingMustChangePassword, "false"); err != nil {
		t.Fatal(err)
	}
	_, adminBearer, err := app.CreateAPIToken(ctx, "admin-bearer", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}

	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/tokens", nil)
	rrNoAuth := httptest.NewRecorder()
	srv.ServeHTTP(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated GET /api/tokens, got %d (%s)", rrNoAuth.Code, rrNoAuth.Body.String())
	}

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/tokens", ""},
		{http.MethodPost, "/api/tokens", `{"name":"x","role":"read"}`},
		{http.MethodDelete, "/api/tokens/1", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+adminBearer)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Bearer %s %s, got %d (%s)", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"password":"`+initPW+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK || len(loginRR.Result().Cookies()) == 0 {
		t.Fatalf("login failed: code=%d body=%s", loginRR.Code, loginRR.Body.String())
	}
	cookie := loginRR.Result().Cookies()[0]

	createReq := httptest.NewRequest(http.MethodPost, "/api/tokens", strings.NewReader(`{"name":"bot-read","role":"read"}`))
	createReq.AddCookie(cookie)
	createReq.Header.Set("Content-Type", "application/json")
	createRR := httptest.NewRecorder()
	srv.ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("expected 201 for cookie POST /api/tokens, got %d (%s)", createRR.Code, createRR.Body.String())
	}
	var createEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			PlainToken string `json:"plain_token"`
			Token      struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			} `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &createEnv); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !createEnv.OK || !strings.HasPrefix(createEnv.Data.PlainToken, "mui_") || createEnv.Data.Token.ID == 0 {
		t.Fatalf("unexpected create response: %s", createRR.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/tokens", nil)
	listReq.AddCookie(cookie)
	listRR := httptest.NewRecorder()
	srv.ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK || strings.Contains(listRR.Body.String(), createEnv.Data.PlainToken) {
		t.Fatalf("expected 200 without plaintext leak on GET /api/tokens, got %d (%s)", listRR.Code, listRR.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/tokens/bot-read", nil)
	delReq.AddCookie(cookie)
	delRR := httptest.NewRecorder()
	srv.ServeHTTP(delRR, delReq)
	if delRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /api/tokens/bot-read, got %d (%s)", delRR.Code, delRR.Body.String())
	}
}

func TestSystemRestartAuthAndExecution(t *testing.T) {
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)

	var restarts int
	app.WithRestart(func(_ context.Context) error {
		restarts++
		return nil
	})

	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, store.SettingMustChangePassword, "false"); err != nil {
		t.Fatal(err)
	}
	_, adminBearer, err := app.CreateAPIToken(ctx, "admin-bearer", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}

	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	rrNoAuth := httptest.NewRecorder()
	srv.ServeHTTP(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated POST /api/system/restart, got %d (%s)", rrNoAuth.Code, rrNoAuth.Body.String())
	}

	reqBearer := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	reqBearer.Header.Set("Authorization", "Bearer "+adminBearer)
	rrBearer := httptest.NewRecorder()
	srv.ServeHTTP(rrBearer, reqBearer)
	if rrBearer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Bearer POST /api/system/restart, got %d (%s)", rrBearer.Code, rrBearer.Body.String())
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+initPW+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK || len(loginRR.Result().Cookies()) == 0 {
		t.Fatalf("login failed: code=%d body=%s", loginRR.Code, loginRR.Body.String())
	}
	cookie := loginRR.Result().Cookies()[0]

	reqCookie := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	reqCookie.AddCookie(cookie)
	rrCookie := httptest.NewRecorder()
	srv.ServeHTTP(rrCookie, reqCookie)
	if rrCookie.Code != http.StatusOK {
		t.Fatalf("expected 200 for cookie POST /api/system/restart, got %d (%s)", rrCookie.Code, rrCookie.Body.String())
	}
	if restarts != 1 {
		t.Fatalf("expected restart callback to run once, got %d", restarts)
	}
}

func newOSSSecurityTestServer(t *testing.T) (*Server, *service.App, *http.Cookie, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, nil)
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
	srv := NewServer(app, nil)
	return srv, app, &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}, plainTok
}

func TestSecurityHeadersAndHSTS(t *testing.T) {
	srv, _, _, _ := newOSSSecurityTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:26660/api/auth/me", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	for k, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": securityCSP,
	} {
		if got := rr.Header().Get(k); got != want {
			t.Fatalf("header %s = %q, want %q", k, got, want)
		}
	}
	if rr.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS must not be set on plain HTTP")
	}

	tlsReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/auth/me", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRR := httptest.NewRecorder()
	srv.ServeHTTP(tlsRR, tlsReq)
	if got := tlsRR.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=31536000") {
		t.Fatalf("expected HSTS on HTTPS, got %q", got)
	}
}

func TestBearerBlockedOnLogsAndResetToken(t *testing.T) {
	srv, _, _, tok := newOSSSecurityTestServer(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/system/logs"},
		{http.MethodGet, "/api/system/logs/stream"},
		{http.MethodPost, "/api/users/1/reset-token"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s %s with Bearer: expected 403, got %d (%s)", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}
}

func TestCSRFSameOriginContentTypeAndSecureCookie(t *testing.T) {
	srv, _, cookie, _ := newOSSSecurityTestServer(t)
	srv.WithSecurityConfig(true, []string{"10.0.0.0/8"})

	req := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/users", strings.NewReader(`{"username":"a"}`))
	req.Host = "panel.example.com"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin cookie write, got %d", rr.Code)
	}

	badCT := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/users", strings.NewReader(`{"username":"a"}`))
	badCT.Host = "panel.example.com"
	badCT.Header.Set("Origin", "https://panel.example.com")
	badCT.Header.Set("Content-Type", "text/plain")
	badCT.AddCookie(cookie)
	rrCT := httptest.NewRecorder()
	srv.ServeHTTP(rrCT, badCT)
	if rrCT.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-JSON Content-Type, got %d (%s)", rrCT.Code, rrCT.Body.String())
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26660/api/auth/logout", nil)
	logoutRR := httptest.NewRecorder()
	srv.ServeHTTP(logoutRR, logoutReq)
	cookies := logoutRR.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("expected Secure flag on session cookie, got %+v", cookies)
	}
}

func TestLoginLimiterTTLAndCapacityAndTrustedProxyIP(t *testing.T) {
	l := newLoginLimiter()
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < loginLimiterMaxEntries+50; i++ {
		l.recordFailure(fmt.Sprintf("198.51.100.%d", i%250)+fmt.Sprintf(":%d", i), base.Add(time.Duration(i)*time.Millisecond))
	}
	if len(l.attempts) > loginLimiterMaxEntries {
		t.Fatalf("loginLimiter exceeded max entries: %d > %d", len(l.attempts), loginLimiterMaxEntries)
	}
	l2 := newLoginLimiter()
	for i := 0; i < 6; i++ {
		l2.recordFailure("203.0.113.9", base)
	}
	if l2.allow("203.0.113.9", base.Add(5*time.Second)) {
		t.Fatal("expected blocked immediately after 6 failures")
	}
	if !l2.allow("203.0.113.9", base.Add(loginLimiterIdleTTL+time.Second)) {
		t.Fatal("expected allowed after idle TTL expiry")
	}

	srv := NewServer(nil, nil).WithSecurityConfig(false, []string{"10.0.0.0/8"})
	untrusted := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	untrusted.RemoteAddr = "203.0.113.5:1234"
	untrusted.Header.Set("X-Forwarded-For", "192.0.2.4")
	if got := srv.clientIP(untrusted); got != "203.0.113.5" {
		t.Fatalf("untrusted remote must ignore XFF, got %q", got)
	}
	trusted := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	trusted.RemoteAddr = "10.0.0.2:1234"
	trusted.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 10.0.0.3")
	if got := srv.clientIP(trusted); got != "198.51.100.7" {
		t.Fatalf("expected rightmost non-trusted XFF IP 198.51.100.7, got %q", got)
	}
}

func TestLoginLimiterIPv6Slash64GlobalBackoffAndEviction(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)

	// IPv6 /64 aggregation: distinct host bits share one bucket.
	l := newLoginLimiter()
	for i := 1; i <= 5; i++ {
		l.recordFailure(fmt.Sprintf("2001:db8:abcd:0001::%x", i), base)
	}
	if l.allow("2001:db8:abcd:0001::ffff", base.Add(time.Second)) {
		t.Fatal("expected IPv6 /64 prefix to share rate-limit bucket")
	}
	if !l.allow("2001:db8:abcd:0002::1", base.Add(time.Second)) {
		t.Fatal("expected distinct IPv6 /64 prefix to stay allowed")
	}

	// Global failure backoff throttles distributed brute force.
	lg := newLoginLimiter()
	for i := 0; i < loginGlobalFailureThreshold; i++ {
		lg.recordFailure(fmt.Sprintf("198.51.100.%d", i%250), base)
	}
	if lg.allow("203.0.113.200", base.Add(time.Second)) {
		t.Fatal("expected global backoff to throttle new IP after threshold")
	}
	if !lg.allow("203.0.113.200", base.Add(10*time.Second)) {
		t.Fatal("expected global backoff to lift after cooldown")
	}
	// After cooldown expires, low-rate single failure every 60s must not renew global lock.
	for i := 1; i <= 3; i++ {
		tNow := base.Add(time.Duration(i) * time.Minute)
		lg.recordFailure(fmt.Sprintf("198.51.101.%d", i), tNow)
		if !lg.allow("203.0.113.201", tNow.Add(time.Second)) {
			t.Fatalf("low-rate single failure %d must not re-trigger global lock", i)
		}
	}
	// Bare bracketed IPv6 and bracketed IPv6 with port share the same /64 prefix.
	if got := normalizeRateLimitKey("[2001:db8::1]"); got != "2001:db8::/64" {
		t.Fatalf("expected 2001:db8::/64 for bare bracketed IPv6, got %q", got)
	}
	if got := normalizeRateLimitKey("[2001:db8::1]:8443"); got != "2001:db8::/64" {
		t.Fatalf("expected 2001:db8::/64 for bracketed IPv6 with port, got %q", got)
	}
	lg.reset("203.0.113.200")
	if lg.global.failures != 0 {
		t.Fatalf("expected global counter reset on success, got %d", lg.global.failures)
	}

	// Full table eviction prefers unblocked entries over actively blocked ones.
	le := newFailureLimiter(5, false)
	blockedIP := "198.51.100.1"
	for i := 0; i < 5; i++ {
		le.recordFailure(blockedIP, base)
	}
	for i := 1; i < loginLimiterMaxEntries; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)
		le.recordFailure(ip, base.Add(time.Millisecond))
	}
	le.recordFailure("203.0.113.250", base.Add(2*time.Millisecond))
	if le.allow(blockedIP, base.Add(5*time.Second)) {
		t.Fatal("expected actively blocked entry not to be evicted by unblocked rotation")
	}
}

func TestBearerAuthFailureRateLimitAndSubRateLimit(t *testing.T) {
	ctx := context.Background()
	srv, app, _ := newSecurityTestServer(t)
	now := time.Unix(1_700_000_000, 0)
	srv.nowFn = func() time.Time { return now }

	_, readPlain, err := app.CreateAPIToken(ctx, "reader-rl", service.TokenRoleRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	// Valid token requests are not limited even at high frequency.
	for i := 0; i < bearerFailThreshold+10; i++ {
		if rr := doBearerReq(srv, http.MethodGet, "/api/users", readPlain, ""); rr.Code != http.StatusOK {
			t.Fatalf("valid token request %d failed: %d", i, rr.Code)
		}
	}
	// Repeated invalid tokens hit 429 after threshold.
	for i := 0; i < bearerFailThreshold; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req.RemoteAddr = "198.51.100.77:1234"
		req.Header.Set("Authorization", "Bearer mui_invalid")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on attempt %d, got %d", i, rr.Code)
		}
	}
	reqBlocked := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	reqBlocked.RemoteAddr = "198.51.100.77:1234"
	reqBlocked.Header.Set("Authorization", "Bearer mui_invalid")
	rrBlocked := httptest.NewRecorder()
	srv.ServeHTTP(rrBlocked, reqBlocked)
	if rrBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after bearer failures, got %d", rrBlocked.Code)
	}

	// Subscription rate limit triggers 429 after subRateMax requests from same IP.
	srv.subRateLimiter = newIPWindowLimiter(time.Minute, 3, 100)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/nonexistent", nil)
		req.RemoteAddr = "203.0.113.55:1234"
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code == http.StatusTooManyRequests {
			t.Fatalf("unexpected 429 on request %d", i)
		}
	}
	reqSub := httptest.NewRequest(http.MethodGet, "/sub/nonexistent", nil)
	reqSub.RemoteAddr = "203.0.113.55:1234"
	rrSub := httptest.NewRecorder()
	srv.ServeHTTP(rrSub, reqSub)
	if rrSub.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th sub request, got %d", rrSub.Code)
	}
}
