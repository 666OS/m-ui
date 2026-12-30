package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/realityprobe"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

const testVLESSRealityConfigJSON = `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"example.com:443","server_names":["example.com"]}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`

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

func TestRealityTargetCheckEndpointBoundaries(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	srv := ts.Config.Handler.(*Server)
	cookie := loginAndChangePassword(t, ts, initPW)

	unauthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/inbounds/reality-targets/check", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth request failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthResp.StatusCode)
	}

	doAuthed := func(method, path, body string) *http.Response {
		t.Helper()
		var r *bytes.Reader
		if body != "" {
			r = bytes.NewReader([]byte(body))
		} else {
			r = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, r)
		req.AddCookie(cookie)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	if resp := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check?dest=evil.example:443", ""); resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected 400 on query param, got %d", resp.StatusCode)
	}
	if resp := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", `{"dest":"evil.example:443"}`); resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected 400 on custom target body, got %d", resp.StatusCode)
	}

	for _, cfg := range []string{
		`{"schema_version":2,"security":{"mode":"reality"},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`,
		`{"schema_version":2,"security":{"mode":"reality","reality":{}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`,
	} {
		payload, _ := json.Marshal(map[string]any{
			"name":        "vless-missing-dest",
			"protocol":    "vless",
			"listen":      "0.0.0.0",
			"port":        443,
			"enabled":     true,
			"config_json": cfg,
		})
		resp := doAuthed(http.MethodPost, "/api/inbounds", string(payload))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing reality dest (%s), got %d", cfg, resp.StatusCode)
		}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	offlineCat, err := realityprobe.ParseCatalog([]byte(`{"version":1,"reviewed_at":"2026-12-25","source":"test","targets":[{"host":"a.test","port":443,"category":"test","reviewed_at":"2026-12-25","enabled":true}]}`))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	srv.realityScanner = realityprobe.NewScannerForTest(offlineCat, func(ctx context.Context) error {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return errors.New("offline")
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	done := make(chan *http.Response, 1)
	go func() {
		done <- doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", `{}`)
	}()
	<-started

	resp429 := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", "")
	_ = resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(resp429.Header.Get("Retry-After")) == "" {
		close(release)
		<-done
		t.Fatalf("expected 429 with Retry-After, got status=%d retry=%q", resp429.StatusCode, resp429.Header.Get("Retry-After"))
	}

	close(release)
	respDone := <-done
	defer respDone.Body.Close()
	if respDone.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on honest null fallback, got %d", respDone.StatusCode)
	}
	var env struct {
		OK   bool                    `json:"ok"`
		Data realityprobe.ScanReport `json:"data"`
	}
	if err := json.NewDecoder(respDone.Body).Decode(&env); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !env.OK || env.Data.Selected != nil || env.Data.EligibleCount != 0 {
		t.Fatalf("expected honest null fallback with no microsoft default, got %+v", env)
	}
}
