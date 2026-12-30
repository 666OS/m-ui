package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestLimitsAPIResetTrafficAndSubscriptionUserInfo(t *testing.T) {
	ctx := context.Background()
	ts, app, _, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	_, _ = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]string{"public_host": "vps.example.com"}, cookie)

	inResp, inOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "vless-1", "protocol": protocol.TypeVLESS, "port": 443, "config_json": testVLESSRealityConfigJSON,
	}, cookie)
	if inResp.StatusCode != http.StatusCreated {
		t.Fatalf("create inbound failed: %+v", inOut)
	}
	var inb store.Inbound
	_ = json.Unmarshal(inOut.Data, &inb)

	future := time.Now().Add(24 * time.Hour).Unix()
	uResp, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{
		"username":    "alice",
		"quota_bytes": 1000,
		"expires_at":  future,
	}, cookie)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user with limits failed: status=%d %+v", uResp.StatusCode, uOut)
	}
	var user store.User
	_ = json.Unmarshal(uOut.Data, &user)

	if bResp, bOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(user.ID)+"/inbounds", map[string]any{
		"inbound_ids": []int64{inb.ID},
	}, cookie); bResp.StatusCode != http.StatusOK {
		t.Fatalf("bind failed: %+v", bOut)
	}

	app.Collector().SetIndex(map[string]map[string]int64{
		"vless-1": {"alice": user.ID},
	})
	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 200, Download: 300},
		},
	})
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic: %v", err)
	}

	subRes, err := http.Get(ts.URL + "/sub/" + user.SubToken + "?target=raw")
	if err != nil {
		t.Fatalf("GET /sub: %v", err)
	}
	subBody, _ := io.ReadAll(subRes.Body)
	_ = subRes.Body.Close()
	if subRes.StatusCode != http.StatusOK || !strings.Contains(string(subBody), "vless://") {
		t.Fatalf("expected active subscription, got status=%d body=%q", subRes.StatusCode, string(subBody))
	}
	gotHeader := subRes.Header.Get("Subscription-Userinfo")
	if !strings.Contains(gotHeader, "upload=200; download=300; total=1000;") {
		t.Fatalf("unexpected Subscription-Userinfo header: %q", gotHeader)
	}

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "alice"}, Upload: 600, Download: 500},
		},
	})
	if err := app.FlushTraffic(ctx); err != nil {
		t.Fatalf("FlushTraffic 2: %v", err)
	}
	blockedSubRes, err := http.Get(ts.URL + "/sub/" + user.SubToken + "?target=raw")
	if err != nil {
		t.Fatalf("GET /sub blocked: %v", err)
	}
	blockedBody, _ := io.ReadAll(blockedSubRes.Body)
	_ = blockedSubRes.Body.Close()
	if strings.TrimSpace(string(blockedBody)) != "" || blockedSubRes.Header.Get("Subscription-Userinfo") != "" {
		t.Fatalf("expected empty subscription & omitted Subscription-Userinfo when over quota, got body=%q header=%q", string(blockedBody), blockedSubRes.Header.Get("Subscription-Userinfo"))
	}

	if _, err := app.EnforceLimits(ctx); err != nil {
		t.Fatalf("EnforceLimits: %v", err)
	}
	enResp, enOut := doJSON(t, ts, http.MethodPatch, "/api/users/"+itoa(user.ID)+"/enabled", map[string]bool{"enabled": true}, cookie)
	if enResp.StatusCode != http.StatusConflict || enOut.Error != errs.CodeQuotaExceeded {
		t.Fatalf("expected 409 quota_exceeded, got %d %+v", enResp.StatusCode, enOut)
	}
	if strings.Contains(enOut.Hint, "quota_bytes") || strings.Contains(enOut.Hint, "expires_at") {
		t.Fatalf("409 hint must not expose internal field names: %q", enOut.Hint)
	}

	rstResp, rstOut := doJSON(t, ts, http.MethodPost, "/api/users/"+itoa(user.ID)+"/reset-traffic", nil, cookie)
	if rstResp.StatusCode != http.StatusOK || !rstOut.OK {
		t.Fatalf("reset-traffic failed: %d %+v", rstResp.StatusCode, rstOut)
	}
	if en2, en2Out := doJSON(t, ts, http.MethodPatch, "/api/users/"+itoa(user.ID)+"/enabled", map[string]bool{"enabled": true}, cookie); en2.StatusCode != http.StatusOK {
		t.Fatalf("expected re-enable after reset-traffic to succeed, got %d %+v", en2.StatusCode, en2Out)
	}

	past := time.Now().Add(-time.Hour).Unix()
	upResp, upOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(user.ID), map[string]any{
		"username": "alice", "note": "expired", "enabled": false, "expires_at": past,
	}, cookie)
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("update expired user failed: %d %+v", upResp.StatusCode, upOut)
	}
	expEnResp, expEnOut := doJSON(t, ts, http.MethodPatch, "/api/users/"+itoa(user.ID)+"/enabled", map[string]bool{"enabled": true}, cookie)
	if expEnResp.StatusCode != http.StatusConflict || expEnOut.Error != errs.CodeUserExpired {
		t.Fatalf("expected 409 user_expired, got %d %+v", expEnResp.StatusCode, expEnOut)
	}
}

func TestPortSpecAnyTLSTrojanUpdateKickAndCertCleanup(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, fakeValidator{}, ctrl)
	var checkedPorts []int
	app := service.NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(_ string, port int, _ string) error {
		checkedPorts = append(checkedPorts, port)
		return nil
	})
	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatalf("EnsureAdminInitialized: %v", err)
	}

	ts := httptest.NewServer(NewServer(app, nil))
	defer ts.Close()
	cookie := loginAndChangePassword(t, ts, initPW)
	_, _ = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]string{"public_host": "vps.example.com"}, cookie)

	cResp, cOut := doJSON(t, ts, http.MethodPost, "/api/certificates/self-signed", map[string]any{
		"name": "tls-main", "common_name": "vps.example.com", "valid_days": 365,
	}, cookie)
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create cert: %+v", cOut)
	}
	var certRec store.Certificate
	_ = json.Unmarshal(cOut.Data, &certRec)

	for _, proto := range []string{protocol.TypeVLESS, protocol.TypeTrojan, protocol.TypeTUIC, protocol.TypeAnyTLS, protocol.TypeSS2022} {
		payload := map[string]any{
			"name": proto + "-range", "protocol": proto, "port": 2443, "port_spec": "2443,2444", "enabled": false,
		}
		if proto == protocol.TypeTrojan || proto == protocol.TypeTUIC || proto == protocol.TypeAnyTLS {
			payload["cert_id"] = certRec.ID
		}
		r, o := doJSON(t, ts, http.MethodPost, "/api/inbounds", payload, cookie)
		if r.StatusCode != http.StatusBadRequest || o.Error != errs.CodeValidationError {
			t.Fatalf("expected 400 validation_error for %s with port_spec and enabled=false, got %d %+v", proto, r.StatusCode, o)
		}
	}

	hyResp, hyOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "hy2-mport", "protocol": protocol.TypeHysteria2, "port": 443, "port_spec": "443", "cert_id": certRec.ID,
	}, cookie)
	if hyResp.StatusCode != http.StatusCreated {
		t.Fatalf("create hy2 failed: %+v", hyOut)
	}
	var hy store.Inbound
	_ = json.Unmarshal(hyOut.Data, &hy)

	anyResp, anyOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "anytls-1", "protocol": protocol.TypeAnyTLS, "port": 8443, "cert_id": certRec.ID,
	}, cookie)
	if anyResp.StatusCode != http.StatusCreated {
		t.Fatalf("create anytls failed: %+v", anyOut)
	}
	var anyInb store.Inbound
	_ = json.Unmarshal(anyOut.Data, &anyInb)

	trResp, trOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "trojan-1", "protocol": protocol.TypeTrojan, "port": 9443, "cert_id": certRec.ID,
	}, cookie)
	if trResp.StatusCode != http.StatusCreated {
		t.Fatalf("create trojan failed: %+v", trOut)
	}
	var trInb store.Inbound
	_ = json.Unmarshal(trOut.Data, &trInb)

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "conn-hy2", Metadata: mihomo.ConnectionMetadata{InboundName: "hy2-mport", InboundUser: "alice"}},
		},
	})
	checkedPorts = nil
	upHyResp, upHyOut := doJSON(t, ts, http.MethodPut, "/api/inbounds/"+itoa(hy.ID), map[string]any{
		"name": "hy2-mport", "protocol": protocol.TypeHysteria2, "listen": "0.0.0.0",
		"port": 443, "port_spec": "443,20000-20010", "enabled": true, "cert_id": certRec.ID,
	}, cookie)
	if upHyResp.StatusCode != http.StatusOK {
		t.Fatalf("update hy2 port_spec failed: %+v", upHyOut)
	}
	if !slices.Contains(checkedPorts, 20000) {
		t.Fatalf("expected UpdateInbound portChecker called on expanded range port 20000, got %v", checkedPorts)
	}
	if !slices.Contains(ctrl.Deleted(), "conn-hy2") {
		t.Fatalf("expected UpdateInbound port_spec change to kick conn-hy2, got %v", ctrl.Deleted())
	}

	_, uOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{"username": "alice"}, cookie)
	var u store.User
	_ = json.Unmarshal(uOut.Data, &u)
	_, _ = doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID)+"/inbounds", map[string]any{
		"inbound_ids": []int64{hy.ID, anyInb.ID, trInb.ID},
	}, cookie)
	subRes, err := http.Get(ts.URL + "/sub/" + u.SubToken + "?target=raw")
	if err != nil {
		t.Fatalf("GET /sub: %v", err)
	}
	subBytes, _ := io.ReadAll(subRes.Body)
	_ = subRes.Body.Close()
	subStr := string(subBytes)
	for _, want := range []string{"hysteria2://", "mport=443,20000-20010", "anytls://", "trojan://"} {
		if !strings.Contains(subStr, want) {
			t.Fatalf("expected subscription to contain %q, got:\n%s", want, subStr)
		}
	}

	ucResp, ucOut := doJSON(t, ts, http.MethodPost, "/api/certificates/self-signed", map[string]any{
		"name": "ephemeral", "common_name": "eph.example.com", "valid_days": 30,
	}, cookie)
	if ucResp.StatusCode != http.StatusCreated {
		t.Fatalf("create unused cert: %+v", ucOut)
	}
	var uCert store.Certificate
	_ = json.Unmarshal(ucOut.Data, &uCert)
	uCertPath, uKeyPath := cert.CertFilePaths(paths.CertsDir, uCert.ID, uCert.FingerprintSHA256)
	if _, err := os.Stat(uKeyPath); err != nil {
		t.Fatalf("expected unused key file %s to exist: %v", uKeyPath, err)
	}
	delResp, _ := doJSON(t, ts, http.MethodDelete, "/api/certificates/"+itoa(uCert.ID), nil, cookie)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete unused cert failed: %d", delResp.StatusCode)
	}
	if _, err := os.Stat(uCertPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted cert file %s removed", uCertPath)
	}
	if _, err := os.Stat(uKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted key file %s removed", uKeyPath)
	}
}

func TestUpdateUserAPIWithAtomicInboundIDs(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	cookie := loginAndChangePassword(t, ts, initPW)

	r1, o1 := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "ss-a", "protocol": protocol.TypeSS2022, "port": 23001, "enabled": true,
	}, cookie)
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("create ss-a failed: %d %+v", r1.StatusCode, o1)
	}
	var inA store.Inbound
	_ = json.Unmarshal(o1.Data, &inA)

	r2, o2 := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "ss-b", "protocol": protocol.TypeSS2022, "port": 23002, "enabled": true,
	}, cookie)
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("create ss-b failed: %d %+v", r2.StatusCode, o2)
	}
	var inB store.Inbound
	_ = json.Unmarshal(o2.Data, &inB)

	ur, uo := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{
		"username": "alice", "note": "init", "enabled": true,
	}, cookie)
	if ur.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %d %+v", ur.StatusCode, uo)
	}
	var u store.User
	_ = json.Unmarshal(uo.Data, &u)

	// Legacy PUT /api/users/{id}/inbounds still works
	if br, bo := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID)+"/inbounds", map[string]any{
		"inbound_ids": []int64{inA.ID},
	}, cookie); br.StatusCode != http.StatusOK {
		t.Fatalf("legacy replace inbounds failed: %d %+v", br.StatusCode, bo)
	}

	// PUT /api/users/{id} omitting inbound_ids preserves existing bindings
	if pr, po := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID), map[string]any{
		"username": "alice", "note": "keep-bind", "enabled": true,
	}, cookie); pr.StatusCode != http.StatusOK {
		t.Fatalf("update without inbound_ids failed: %d %+v", pr.StatusCode, po)
	}
	gr, goOut := doJSON(t, ts, http.MethodGet, "/api/users/"+itoa(u.ID), nil, cookie)
	if gr.StatusCode != http.StatusOK {
		t.Fatalf("get user failed: %d %+v", gr.StatusCode, goOut)
	}
	var detail struct {
		User     store.User              `json:"user"`
		Bindings []store.InboundUserRecord `json:"bindings"`
	}
	_ = json.Unmarshal(goOut.Data, &detail)
	if detail.User.Note != "keep-bind" || len(detail.Bindings) != 1 || detail.Bindings[0].InboundID != inA.ID {
		t.Fatalf("expected binding inA preserved, got %+v", detail)
	}

	// Invalid inbound_ids (nonexistent) rolls back note & reset_day atomically
	if fr, _ := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID), map[string]any{
		"username": "alice", "note": "bad-note", "enabled": true, "reset_day": 12, "inbound_ids": []int64{999999},
	}, cookie); fr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent inbound_id, got %d", fr.StatusCode)
	}
	_, goAfterFail := doJSON(t, ts, http.MethodGet, "/api/users/"+itoa(u.ID), nil, cookie)
	detail = struct {
		User     store.User              `json:"user"`
		Bindings []store.InboundUserRecord `json:"bindings"`
	}{}
	_ = json.Unmarshal(goAfterFail.Data, &detail)
	if detail.User.Note != "keep-bind" || detail.User.ResetDay != 0 || len(detail.Bindings) != 1 || detail.Bindings[0].InboundID != inA.ID {
		t.Fatalf("expected full rollback on invalid inbound_ids, got %+v", detail)
	}

	// Atomic update with note + reset_day + inbound_ids
	if ar, ao := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(u.ID), map[string]any{
		"username": "alice", "note": "atomic-ok", "enabled": true, "reset_day": 10, "inbound_ids": []int64{inB.ID},
	}, cookie); ar.StatusCode != http.StatusOK {
		t.Fatalf("atomic update failed: %d %+v", ar.StatusCode, ao)
	}
	_, goFinal := doJSON(t, ts, http.MethodGet, "/api/users/"+itoa(u.ID), nil, cookie)
	detail = struct {
		User     store.User              `json:"user"`
		Bindings []store.InboundUserRecord `json:"bindings"`
	}{}
	_ = json.Unmarshal(goFinal.Data, &detail)
	if detail.User.Note != "atomic-ok" || detail.User.ResetDay != 10 || len(detail.Bindings) != 1 || detail.Bindings[0].InboundID != inB.ID {
		t.Fatalf("expected atomic update applied, got %+v", detail)
	}
}
