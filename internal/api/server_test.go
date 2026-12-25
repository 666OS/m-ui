package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

type stubValidator struct{}

func (stubValidator) TestConfig(context.Context, string, string, string) error { return nil }

const testVLESSRealityConfigJSON = `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"example.com:443","server_names":["example.com"]}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`

type stubController struct {
	failNext atomic.Bool
	reloads  atomic.Int32
	mu       sync.Mutex
	picks    []string
}

func (c *stubController) SelectProxy(_ context.Context, group, target string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.picks = append(c.picks, group+"="+target)
	return nil
}

func (c *stubController) ProxyNows(context.Context) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	nows := map[string]string{}
	for _, p := range c.picks {
		g, t, _ := strings.Cut(p, "=")
		nows[g] = t
	}
	return nows, nil
}

func (c *stubController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.20"}, nil
}

func (c *stubController) ReloadConfig(context.Context, string) error {
	c.reloads.Add(1)
	if c.failNext.CompareAndSwap(true, false) {
		return errs.New(errs.CodeConfigReloadFail, "simulated reload failure", "restored previous", nil)
	}
	return nil
}

func (c *stubController) DeleteConnection(context.Context, string) error { return nil }

type apiResp struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
	Hint    string          `json:"hint"`
}

func newTestServer(t *testing.T) (*httptest.Server, *service.App, *stubController, string) {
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

	ctrl := &stubController{}
	pipeline := mihomo.NewPipeline(paths, stubValidator{}, ctrl)
	app := service.NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })
	initPW, created, err := app.EnsureAdminInitialized(context.Background())
	if err != nil || !created {
		t.Fatalf("EnsureAdminInitialized: created=%v err=%v", created, err)
	}

	ts := httptest.NewServer(NewServer(app, nil))
	t.Cleanup(ts.Close)
	return ts, app, ctrl, initPW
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

func TestAuthGuardFourProtocolSubscriptionAndToggle(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	_, _ = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]string{"public_host": "vps.example.com"}, cookie)

	cResp, cOut := doJSON(t, ts, http.MethodPost, "/api/certificates/self-signed", map[string]any{
		"name": "tls-main", "common_name": "vps.example.com", "valid_days": 365,
	}, cookie)
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create cert failed: %+v", cOut)
	}
	var certRec store.Certificate
	_ = json.Unmarshal(cOut.Data, &certRec)

	inIDs := make([]int64, 0, 4)
	specs := []map[string]any{
		{"name": "vless-1", "protocol": protocol.TypeVLESS, "port": 443, "config_json": testVLESSRealityConfigJSON},
		{"name": "hy2-1", "protocol": protocol.TypeHysteria2, "port": 8443, "cert_id": certRec.ID},
		{"name": "tuic-1", "protocol": protocol.TypeTUIC, "port": 10004, "cert_id": certRec.ID},
		{"name": "ss-1", "protocol": protocol.TypeSS2022, "port": 10001},
	}
	for _, sp := range specs {
		r, o := doJSON(t, ts, http.MethodPost, "/api/inbounds", sp, cookie)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create inbound %v failed: status=%d resp=%+v", sp["name"], r.StatusCode, o)
		}
		var in store.Inbound
		_ = json.Unmarshal(o.Data, &in)
		inIDs = append(inIDs, in.ID)
	}

	delResp, delOut := doJSON(t, ts, http.MethodDelete, "/api/certificates/"+itoa(certRec.ID), nil, cookie)
	if delResp.StatusCode != http.StatusConflict || delOut.Error != errs.CodeConflict {
		t.Fatalf("expected 409 conflict deleting active cert, got %d %+v", delResp.StatusCode, delOut)
	}

	uResp, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{"username": "alice", "note": "test"}, cookie)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %+v", uOut)
	}
	var user store.User
	_ = json.Unmarshal(uOut.Data, &user)

	bResp, bOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(user.ID)+"/inbounds", map[string]any{"inbound_ids": inIDs}, cookie)
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("bind inbounds failed: %+v", bOut)
	}

	rawRes, err := http.Get(ts.URL + "/sub/" + user.SubToken + "?target=raw")
	if err != nil || rawRes.StatusCode != http.StatusOK {
		t.Fatalf("raw sub failed: status=%v err=%v", rawRes.StatusCode, err)
	}
	rawBuf := new(bytes.Buffer)
	_, _ = rawBuf.ReadFrom(rawRes.Body)
	_ = rawRes.Body.Close()
	raw := rawBuf.String()

	for _, want := range []string{"vless://", "hysteria2://", "pinSHA256=", "tuic://", "ss://", "vps.example.com"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("expected raw subscription to contain %q, got:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "MATCH,") || strings.Contains(raw, "proxy-groups:") {
		t.Fatalf("subscription must not contain routing rules:\n%s", raw)
	}

	b64Res, err := http.Get(ts.URL + "/sub/" + user.SubToken)
	if err != nil || b64Res.StatusCode != http.StatusOK {
		t.Fatalf("b64 sub failed: status=%v err=%v", b64Res.StatusCode, err)
	}
	b64Buf := new(bytes.Buffer)
	_, _ = b64Buf.ReadFrom(b64Res.Body)
	_ = b64Res.Body.Close()
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Buf.String()))
	if err != nil || string(decoded) != raw {
		t.Fatalf("base64 subscription mismatch: err=%v got=%q want=%q", err, string(decoded), raw)
	}

	clashRes, clashOut := doJSON(t, ts, http.MethodGet, "/sub/"+user.SubToken+"?target=clash", nil, nil)
	if clashRes.StatusCode != http.StatusBadRequest || clashOut.Error != errs.CodeUnsupportedSubTgt {
		t.Fatalf("expected 400 unsupported_subscription_target, got %d %+v", clashRes.StatusCode, clashOut)
	}

	_, _ = doJSON(t, ts, http.MethodPatch, "/api/inbounds/"+itoa(inIDs[0])+"/enabled", map[string]bool{"enabled": false}, cookie)
	afterInRes, _ := http.Get(ts.URL + "/sub/" + user.SubToken + "?target=raw")
	afterInBuf := new(bytes.Buffer)
	_, _ = afterInBuf.ReadFrom(afterInRes.Body)
	_ = afterInRes.Body.Close()
	if strings.Contains(afterInBuf.String(), "vless://") {
		t.Fatalf("disabled inbound must be excluded from subscription, got:\n%s", afterInBuf.String())
	}

	_, _ = doJSON(t, ts, http.MethodPatch, "/api/users/"+itoa(user.ID)+"/enabled", map[string]bool{"enabled": false}, cookie)
	afterUserRes, _ := http.Get(ts.URL + "/sub/" + user.SubToken + "?target=raw")
	afterUserBuf := new(bytes.Buffer)
	_, _ = afterUserBuf.ReadFrom(afterUserRes.Body)
	_ = afterUserRes.Body.Close()
	if strings.TrimSpace(afterUserBuf.String()) != "" {
		t.Fatalf("disabled user subscription must be empty, got:\n%s", afterUserBuf.String())
	}
}

func TestConcurrentWritesAndReloadRollback(t *testing.T) {
	ts, app, ctrl, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, o := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
				"name": "node-" + itoa(int64(idx)), "protocol": protocol.TypeVLESS, "port": 20000 + idx, "config_json": testVLESSRealityConfigJSON,
			}, cookie)
			if r.StatusCode != http.StatusCreated {
				errCh <- errs.New(o.Error, o.Message, o.Hint, nil)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent inbound create failed: %v", err)
	}

	inbounds, err := app.ListInbounds(context.Background())
	if err != nil || len(inbounds) != 6 {
		t.Fatalf("expected 6 persisted inbounds, got len=%d err=%v", len(inbounds), err)
	}

	uResp, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{
		"username": "rollback-user", "enabled": true,
	}, cookie)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %d %+v", uResp.StatusCode, uOut)
	}
	var rbUser store.User
	_ = json.Unmarshal(uOut.Data, &rbUser)
	bResp, bOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(rbUser.ID)+"/inbounds", map[string]any{
		"inbound_ids": []int64{inbounds[0].ID},
	}, cookie)
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("bind rollback-user to node-0 failed: %d %+v", bResp.StatusCode, bOut)
	}

	ctrl.failNext.Store(true)
	r, o := doJSON(t, ts, http.MethodPut, "/api/inbounds/"+itoa(inbounds[0].ID), map[string]any{
		"name": inbounds[0].Name, "protocol": inbounds[0].Protocol, "port": 20100, "enabled": true,
	}, cookie)
	if r.StatusCode != http.StatusBadGateway || o.Error != errs.CodeConfigReloadFail {
		t.Fatalf("expected 502 config_reload_failed, got %d %+v", r.StatusCode, o)
	}
	inboundsAfter, err := app.ListInbounds(context.Background())
	if err != nil || len(inboundsAfter) != 6 || inboundsAfter[0].Port != inbounds[0].Port {
		t.Fatalf("expected rollback to keep 6 inbounds and original port %d, got len=%d port=%d err=%v", inbounds[0].Port, len(inboundsAfter), inboundsAfter[0].Port, err)
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestReviewFixesRestartRollbackSessionsAndSecurity(t *testing.T) {
	ctx := context.Background()
	ts, app, ctrl, initPW := newTestServer(t)

	r1, _ := doJSON(t, ts, http.MethodPost, "/api/auth/login", map[string]string{"password": initPW}, nil)
	r2, _ := doJSON(t, ts, http.MethodPost, "/api/auth/login", map[string]string{"password": initPW}, nil)
	var c1, c2 *http.Cookie
	for _, c := range r1.Cookies() {
		if c.Name == "m_ui_session" {
			c1 = c
		}
	}
	for _, c := range r2.Cookies() {
		if c.Name == "m_ui_session" {
			c2 = c
		}
	}
	if c1 == nil || c2 == nil {
		t.Fatal("expected two session cookies")
	}
	if ch, _ := doJSON(t, ts, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": initPW, "new_password": "NewStrongPass!123",
	}, c1); ch.StatusCode != http.StatusOK {
		t.Fatalf("change password failed: %d", ch.StatusCode)
	}
	if me1, _ := doJSON(t, ts, http.MethodGet, "/api/auth/me", nil, c1); me1.StatusCode != http.StatusOK {
		t.Fatalf("expected current session kept alive, got %d", me1.StatusCode)
	}
	if me2, _ := doJSON(t, ts, http.MethodGet, "/api/auth/me", nil, c2); me2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected other session revoked (401), got %d", me2.StatusCode)
	}

	inResp, inOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "vless-keep", "protocol": protocol.TypeVLESS, "port": 443, "config_json": testVLESSRealityConfigJSON,
	}, c1)
	if inResp.StatusCode != http.StatusCreated {
		t.Fatalf("create inbound failed: %+v", inOut)
	}
	var inObj struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(inOut.Data, &inObj)

	uResp, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{"username": "alice"}, c1)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %+v", uOut)
	}
	var uObj struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(uOut.Data, &uObj)

	if bResp, bOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(uObj.ID)+"/inbounds", map[string]any{"inbound_ids": []int64{inObj.ID}}, c1); bResp.StatusCode != http.StatusOK {
		t.Fatalf("bind failed: %+v", bOut)
	}

	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil || len(spec.Listeners) != 1 {
		t.Fatalf("expected BuildInitialConfigSpec to preserve 1 enabled listener, got len=%d err=%v", len(spec.Listeners), err)
	}

	ctrl.failNext.Store(true)
	if dr, _ := doJSON(t, ts, http.MethodDelete, "/api/users/"+itoa(uObj.ID), nil, c1); dr.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on simulated DeleteUser reload failure, got %d", dr.StatusCode)
	}
	restoredU, restoredB, err := app.GetUser(ctx, uObj.ID)
	if err != nil || restoredU.SubToken != uObj.SubToken || len(restoredB) != 1 {
		t.Fatalf("DeleteUser rollback failed: err=%v user=%+v bindings=%+v", err, restoredU, restoredB)
	}

	ctrl.failNext.Store(true)
	if dr, _ := doJSON(t, ts, http.MethodDelete, "/api/inbounds/"+itoa(inObj.ID), nil, c1); dr.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on simulated DeleteInbound reload failure, got %d", dr.StatusCode)
	}
	restoredIn, err := app.GetInbound(ctx, inObj.ID)
	if err != nil || restoredIn.ID != inObj.ID {
		t.Fatalf("DeleteInbound rollback failed: err=%v in=%+v", err, restoredIn)
	}
	if _, bAfter, err := app.GetUser(ctx, uObj.ID); err != nil || len(bAfter) != 1 {
		t.Fatalf("expected binding preserved after DeleteInbound rollback, got %+v err=%v", bAfter, err)
	}

	ctrl.failNext.Store(true)
	if br, _ := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(uObj.ID)+"/inbounds", map[string]any{"inbound_ids": []int64{}}, c1); br.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on simulated ReplaceUserInbounds reload failure, got %d", br.StatusCode)
	}
	if _, bAfter, err := app.GetUser(ctx, uObj.ID); err != nil || len(bAfter) != 1 {
		t.Fatalf("expected binding restored after ReplaceUserInbounds rollback, got %+v err=%v", bAfter, err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(2)
		en := i%2 == 0
		go func() {
			defer wg.Done()
			_, _ = app.SetInboundEnabled(ctx, inObj.ID, en)
		}()
		go func() {
			defer wg.Done()
			_, _ = app.SetUserEnabled(ctx, uObj.ID, en)
		}()
	}
	wg.Wait()

	big := `{"note":"` + strings.Repeat("a", 1<<20+64) + `"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/users", bytes.NewBufferString(big))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(c1)
	bigResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("oversized request error: %v", err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >1MB JSON body, got %d", bigResp.StatusCode)
	}

	rec := httptest.NewRecorder()
	writeErr(rec, errors.New("secret-db-path-leaked"))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret-db-path-leaked") {
		t.Fatalf("expected sanitized internal error, got code=%d body=%s", rec.Code, rec.Body.String())
	}

	for i := 0; i < 5; i++ {
		_, _ = doJSON(t, ts, http.MethodPost, "/api/auth/login", map[string]string{"password": "wrong-password"}, nil)
	}
	limitedResp, limitedOut := doJSON(t, ts, http.MethodPost, "/api/auth/login", map[string]string{"password": "wrong-password"}, nil)
	if limitedResp.StatusCode != http.StatusTooManyRequests || limitedOut.Error != errs.CodeRateLimited {
		t.Fatalf("expected 429 rate_limited, got %d %+v", limitedResp.StatusCode, limitedOut)
	}
}

func TestSuggestInboundPortAndSetEnabledConflict(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	unauthResp, _ := doJSON(t, ts, http.MethodGet, "/api/inbounds/suggest-port?protocol=vless", nil, nil)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", unauthResp.StatusCode)
	}

	r, o := doJSON(t, ts, http.MethodGet, "/api/inbounds/suggest-port?protocol=vless&listen=127.0.0.1&exclude_port=443", nil, cookie)
	if r.StatusCode != http.StatusOK || !o.OK {
		t.Fatalf("expected 200 suggest-port, got %d %+v", r.StatusCode, o)
	}
	var suggested struct {
		Port int `json:"port"`
	}
	if err := json.Unmarshal(o.Data, &suggested); err != nil || suggested.Port < 10000 || suggested.Port > 60000 {
		t.Fatalf("unexpected suggest-port payload: %s err=%v", string(o.Data), err)
	}

	r2, o2 := doJSON(t, ts, http.MethodGet, "/api/inbounds/suggest-port?protocol=vless&listen=127.0.0.1&exclude_port="+itoa(int64(suggested.Port)), nil, cookie)
	if r2.StatusCode != http.StatusOK || !o2.OK {
		t.Fatalf("expected 200 suggest-port second call, got %d %+v", r2.StatusCode, o2)
	}
	var suggested2 struct {
		Port int `json:"port"`
	}
	if err := json.Unmarshal(o2.Data, &suggested2); err != nil || suggested2.Port == suggested.Port || suggested2.Port < 10000 || suggested2.Port > 60000 {
		t.Fatalf("expected different port in [10000,60000], first=%d second=%d err=%v", suggested.Port, suggested2.Port, err)
	}

	badPortResp, _ := doJSON(t, ts, http.MethodGet, "/api/inbounds/suggest-port?protocol=vless&exclude_port=99999", nil, cookie)
	if badPortResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid exclude_port, got %d", badPortResp.StatusCode)
	}

	throttled := false
	for i := 0; i < suggestPortRateMax+5; i++ {
		tr, to := doJSON(t, ts, http.MethodGet, "/api/inbounds/suggest-port?protocol=vless&listen=127.0.0.1", nil, cookie)
		if tr.StatusCode == http.StatusTooManyRequests && to.Error == errs.CodeRateLimited {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatal("expected rapid suggest-port requests to hit HTTP 429 rate_limited")
	}

	c1Resp, c1Out := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "p1", "protocol": protocol.TypeVLESS, "listen": "0.0.0.0", "port": 24433, "enabled": false, "config_json": testVLESSRealityConfigJSON,
	}, cookie)
	if c1Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create disabled p1 failed: %d %+v", c1Resp.StatusCode, c1Out)
	}
	var p1 store.Inbound
	_ = json.Unmarshal(c1Out.Data, &p1)

	c2Resp, c2Out := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "p2", "protocol": protocol.TypeVLESS, "listen": "0.0.0.0", "port": 24433, "enabled": true, "config_json": testVLESSRealityConfigJSON,
	}, cookie)
	if c2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create enabled p2 failed: %d %+v", c2Resp.StatusCode, c2Out)
	}

	enResp, enOut := doJSON(t, ts, http.MethodPatch, "/api/inbounds/"+itoa(p1.ID)+"/enabled", map[string]bool{"enabled": true}, cookie)
	if enResp.StatusCode != http.StatusConflict || enOut.Error != errs.CodePortInUse {
		t.Fatalf("expected 409 port_in_use enabling conflicting p1, got %d %+v", enResp.StatusCode, enOut)
	}
}

func TestPublicHostIPv6SettingsAndLinksAPI(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	badResp, badOut := doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]string{
		"public_host_ipv6": "203.0.113.10",
	}, cookie)
	if badResp.StatusCode != http.StatusBadRequest || badOut.Error != errs.CodeValidationError {
		t.Fatalf("expected 400 validation_error for IPv4 in public_host_ipv6, got %d %+v", badResp.StatusCode, badOut)
	}

	okResp, okOut := doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]string{
		"public_host":      "203.0.113.10",
		"public_host_ipv6": "[2001:db8::10]",
	}, cookie)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT settings failed: %d %+v", okResp.StatusCode, okOut)
	}
	var saved service.Settings
	if err := json.Unmarshal(okOut.Data, &saved); err != nil || saved.PublicHostIPv6 != "2001:db8::10" {
		t.Fatalf("expected canonical 2001:db8::10, got %+v err=%v", saved, err)
	}

	inResp, inOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "ss-dual", "protocol": protocol.TypeSS2022, "listen": "::", "port": 28389, "enabled": true,
	}, cookie)
	if inResp.StatusCode != http.StatusCreated {
		t.Fatalf("create inbound: %d %+v", inResp.StatusCode, inOut)
	}
	var in store.Inbound
	_ = json.Unmarshal(inOut.Data, &in)

	uResp, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{"username": "v6user"}, cookie)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user: %d %+v", uResp.StatusCode, uOut)
	}
	var u store.User
	_ = json.Unmarshal(uOut.Data, &u)

	_, _ = doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID)+"/inbounds", map[string]any{"inbound_ids": []int64{in.ID}}, cookie)

	lResp, lOut := doJSON(t, ts, http.MethodGet, "/api/users/"+itoa(u.ID)+"/links?family=ipv6", nil, cookie)
	if lResp.StatusCode != http.StatusOK {
		t.Fatalf("GET links?family=ipv6 failed: %d %+v", lResp.StatusCode, lOut)
	}
	var linksPayload struct {
		SubURL string               `json:"sub_url"`
		Links  []service.LinkDetail `json:"links"`
	}
	if err := json.Unmarshal(lOut.Data, &linksPayload); err != nil {
		t.Fatalf("unmarshal links: %v", err)
	}
	if !strings.HasSuffix(linksPayload.SubURL, "?family=ipv6") || len(linksPayload.Links) != 1 || !strings.Contains(linksPayload.Links[0].ShareLink, "@[2001:db8::10]:28389#") {
		t.Fatalf("unexpected ipv6 links payload: %+v", linksPayload)
	}

	subResp, err := http.Get(ts.URL + "/sub/" + u.SubToken + "?ip=v6&target=raw")
	if err != nil {
		t.Fatalf("GET sub?ip=v6: %v", err)
	}
	defer subResp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(subResp.Body)
	if subResp.StatusCode != http.StatusOK || !strings.Contains(buf.String(), "@[2001:db8::10]:28389#") {
		t.Fatalf("unexpected sub?ip=v6 response: %d %q", subResp.StatusCode, buf.String())
	}
}
