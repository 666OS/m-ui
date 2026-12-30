package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestOutboundsAPIAndReferenceProtection(t *testing.T) {
	ts, app, stubCtrl, initPW := newTestServer(t)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/outbounds")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	resp, _ = doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{
		"name": "global",
		"type": "direct",
	}, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on reserved name, got %d", resp.StatusCode)
	}

	resp, createEnv := doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{
		"name":        "out-1",
		"type":        "direct",
		"enabled":     true,
		"note":        "primary",
		"config_json": `{"udp":true,"interface_name":"eth0","routing_mark":100}`,
	}, cookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d (%+v)", resp.StatusCode, createEnv)
	}
	var created store.Outbound
	_ = json.Unmarshal(createEnv.Data, &created)
	if created.Name != "out-1" || created.Note != "primary" || !created.Enabled {
		t.Fatalf("unexpected created outbound: %+v", created)
	}

	resp, _ = doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{
		"name": "out-1",
		"type": "reject",
	}, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 duplicate name, got %d", resp.StatusCode)
	}

	stubCtrl.failNext.Store(true)
	resp, _ = doJSON(t, ts, http.MethodPut, "/api/outbounds/"+strconv.FormatInt(created.ID, 10), map[string]any{
		"name":        "out-1",
		"type":        "direct",
		"enabled":     true,
		"note":        "bad-reload",
		"config_json": `{"udp":true,"interface_name":"eth9","routing_mark":100}`,
	}, cookie)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on reload fail, got %d", resp.StatusCode)
	}

	got, err := app.GetOutbound(context.Background(), created.ID)
	if err != nil || got.Note != "primary" || !strings.Contains(got.ConfigJSON, `"eth0"`) {
		t.Fatalf("expected rolled back to primary/eth0, got %+v err=%v", got, err)
	}

	resp, _ = doJSON(t, ts, http.MethodPatch, "/api/outbounds/"+strconv.FormatInt(created.ID, 10)+"/enabled", map[string]any{"enabled": false}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 disable, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodPatch, "/api/outbounds/"+strconv.FormatInt(created.ID, 10)+"/enabled", map[string]any{"enabled": false}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 idempotent disable, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodPatch, "/api/outbounds/"+strconv.FormatInt(created.ID, 10)+"/enabled", map[string]any{"enabled": true}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 re-enable, got %d", resp.StatusCode)
	}

	if _, err := app.ReplaceRules(context.Background(), service.RuleSet{Rules: []protocol.RuleSpec{
		{Enabled: true, Type: protocol.RuleDomain, Payload: "in-ss-ref", Outbound: "out-1"},
	}}); err != nil {
		t.Fatalf("ReplaceRules ref: %v", err)
	}
	resp, delEnv := doJSON(t, ts, http.MethodDelete, "/api/outbounds/"+strconv.FormatInt(created.ID, 10), nil, cookie)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(delEnv.Message, "in-ss-ref") {
		t.Fatalf("expected 409 mentioning in-ss-ref, got %d %+v", resp.StatusCode, delEnv)
	}

	resp, schemaEnv := doJSON(t, ts, http.MethodGet, "/api/protocols/schemas", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/protocols/schemas failed: %d", resp.StatusCode)
	}
	var schemas []map[string]any
	_ = json.Unmarshal(schemaEnv.Data, &schemas)
	if len(schemas) != len(protocol.All()) {
		t.Fatalf("expected %d schemas, got %d", len(protocol.All()), len(schemas))
	}
}

func TestDynamicJSONNoStoreAndInvalidOutboundNameAndDisabledRuleUsage(t *testing.T) {
	ts, app, _, initPW := newTestServer(t)
	defer ts.Close()

	// Error response (401) must also disable caching.
	unauthResp, err := http.Get(ts.URL + "/api/outbounds")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = unauthResp.Body.Close()
	if cc := unauthResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on 401, got %q", cc)
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	for _, path := range []string{"/api/outbounds", "/api/proxy-groups", "/api/rules", "/api/outbounds/schemas"} {
		resp, _ := doJSON(t, ts, http.MethodGet, path, nil, cookie)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: %d", path, resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET %s expected Cache-Control: no-store, got %q", path, cc)
		}
	}

	for _, bad := range []string{".", "..", "a/b", `a\b`} {
		resp, env := doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{
			"name": bad,
			"type": "direct",
		}, cookie)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid name %q, got %d (%+v)", bad, resp.StatusCode, env)
		}
	}

	ob, err := app.CreateOutbound(context.Background(), store.Outbound{
		Name: "out-1", Type: protocol.OutboundDirect, Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	if _, err := app.ReplaceRules(context.Background(), service.RuleSet{
		Rules: []protocol.RuleSpec{
			{Enabled: false, Type: protocol.RuleDomainSuffix, Payload: "disabled.example", Outbound: ob.Name},
			{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "active.example", Outbound: ob.Name},
		},
		MatchOutbound: "DIRECT",
	}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	resp, listEnv := doJSON(t, ts, http.MethodGet, "/api/outbounds", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/outbounds failed: %d", resp.StatusCode)
	}
	var items []store.Outbound
	if err := json.Unmarshal(listEnv.Data, &items); err != nil {
		t.Fatalf("unmarshal outbounds: %v", err)
	}
	if len(items) != 1 || len(items[0].UsedBy) != 2 {
		t.Fatalf("expected 1 outbound with 2 rule usages, got %+v", items)
	}
	if items[0].UsedBy[0].Enabled || !items[0].UsedBy[1].Enabled {
		t.Fatalf("expected disabled/enabled flags preserved in used_by, got %+v", items[0].UsedBy)
	}
}

func TestParseOutboundURIAPI_AuthNoStoreNoAuditNoLeak(t *testing.T) {
	ts, app, _, initPW := newTestServer(t)
	defer ts.Close()

	// Unauthenticated request blocked with no-store.
	resp, _ := doJSON(t, ts, http.MethodPost, "/api/outbounds/parse-uri", map[string]any{"uri": "http://198.51.100.1:8080"}, nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 401 + no-store for unauth, got %d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	// Bearer token blocked to avoid silently redacting parsed credentials.
	_, plainTok, err := app.CreateAPIToken(context.Background(), "tok-parse", service.TokenRoleWrite, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	bearerReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/outbounds/parse-uri", strings.NewReader(`{"uri":"http://alice:pw@198.51.100.1:8080"}`))
	bearerReq.Header.Set("Content-Type", "application/json")
	bearerReq.Header.Set("Authorization", "Bearer "+plainTok)
	bearerResp, err := http.DefaultClient.Do(bearerReq)
	if err != nil {
		t.Fatalf("bearer request: %v", err)
	}
	_ = bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bearer token on parse-uri, got %d", bearerResp.StatusCode)
	}

	// Happy path via UI session cookie.
	resp, env := doJSON(t, ts, http.MethodPost, "/api/outbounds/parse-uri", map[string]any{
		"uri": "trojan://secret-pw@example.com:443?security=tls&sni=edge.example.com&allowInsecure=1#out-1",
	}, cookie)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 200 + no-store, got %d (%+v)", resp.StatusCode, env)
	}
	var parsed protocol.ParsedOutboundURI
	if err := json.Unmarshal(env.Data, &parsed); err != nil {
		t.Fatalf("unmarshal ParsedOutboundURI: %v", err)
	}
	if parsed.Type != protocol.OutboundTrojan || parsed.Name != "out-1" || parsed.Config.Password != "secret-pw" || len(parsed.Warnings) != 1 {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}

	// Subscription URL rejected without echoing secret token.
	secret := "SUBSECRET_9988"
	resp, badEnv := doJSON(t, ts, http.MethodPost, "/api/outbounds/parse-uri", map[string]any{
		"uri": "https://example.com/sub/" + secret,
	}, cookie)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 400 + no-store for sub URL, got %d (%+v)", resp.StatusCode, badEnv)
	}
	if strings.Contains(badEnv.Message+badEnv.Hint, secret) {
		t.Fatalf("error leaked subscription secret: %+v", badEnv)
	}

	// No DB mutation and no audit log entry for parse-uri.
	obs, err := app.ListOutbounds(context.Background())
	if err != nil || len(obs) != 0 {
		t.Fatalf("parse-uri must not persist outbounds, got %+v err=%v", obs, err)
	}
	logs, err := app.ListAuditLogs(context.Background(), 50, "")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, entry := range logs {
		if strings.Contains(entry.Action, "parse-uri") || strings.Contains(entry.Summary, "secret-pw") || strings.Contains(entry.Summary, secret) {
			t.Fatalf("parse-uri must skip audit logging: %+v", entry)
		}
	}

	// Strict JSON body checks: >64KB, unknown field, and trailing token rejected.
	bigBody := `{"uri":"` + strings.Repeat("a", 65*1024) + `"}`
	for _, tc := range []struct {
		name string
		body string
	}{
		{"over-64kb", bigBody},
		{"unknown-field", `{"uri":"http://198.51.100.1:8080","extra":true}`},
		{"trailing-token", `{"uri":"http://198.51.100.1:8080"}{}`},
	} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/outbounds/parse-uri", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", tc.name, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s expected 400, got %d", tc.name, r.StatusCode)
		}
	}
}

func TestOutboundSchemasAPI(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/outbounds/schemas")
	if err != nil {
		t.Fatalf("unauth GET /api/outbounds/schemas: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	resp, env := doJSON(t, ts, http.MethodGet, "/api/outbounds/schemas", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/outbounds/schemas failed: %d (%+v)", resp.StatusCode, env)
	}

	var got protocol.OutboundSchema
	if err := json.Unmarshal(env.Data, &got); err != nil {
		t.Fatalf("unmarshal OutboundSchema: %v", err)
	}
	want := protocol.OutboundSchemas()
	if len(got.Types) != 15 || len(got.Types) != len(want.Types) {
		t.Fatalf("expected 15 outbound types, got %d (want %d)", len(got.Types), len(want.Types))
	}
	if len(got.Fingerprints) != len(want.Fingerprints) || len(got.Fingerprints) == 0 {
		t.Fatalf("fingerprints mismatch: got %v want %v", got.Fingerprints, want.Fingerprints)
	}
	if len(got.SSCiphers) != len(want.SSCiphers) || len(got.SSCiphers) == 0 {
		t.Fatalf("ss_ciphers mismatch: got %v want %v", got.SSCiphers, want.SSCiphers)
	}

	var raw struct {
		Types []map[string]any `json:"types"`
	}
	if err := json.Unmarshal(env.Data, &raw); err != nil {
		t.Fatalf("unmarshal raw types: %v", err)
	}
	requiredKeys := []string{
		"type", "label", "has_server", "default_port",
		"security_modes", "default_security", "transports", "default_transport",
		"supports_auth", "supports_uuid", "supports_alter_id", "supports_password",
		"supports_udp", "default_udp", "supports_flow", "supports_cipher",
		"supports_client_fingerprint", "supports_alpn",
	}
	for _, entry := range raw.Types {
		for _, k := range requiredKeys {
			if _, ok := entry[k]; !ok {
				t.Fatalf("outbound schema entry %v missing required key %q", entry["type"], k)
			}
		}
	}
}

func TestOutboundObfsPasswordRedactionAndParseURI(t *testing.T) {
	ts, app, _, initPW := newTestServer(t)
	defer ts.Close()
	cookie := loginAndChangePassword(t, ts, initPW)

	obfsSecret := "OBFS_SECRET_TOKEN_42"
	// Parse URI returns salamander fields via session cookie and leaves no audit entry.
	resp, env := doJSON(t, ts, http.MethodPost, "/api/outbounds/parse-uri", map[string]any{
		"uri": "hy2://node-pw@example.com:443?obfs=salamander&obfs-password=" + obfsSecret + "#out-hy",
	}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("parse-uri hy2 salamander failed: %d (%+v)", resp.StatusCode, env)
	}
	var parsed protocol.ParsedOutboundURI
	if err := json.Unmarshal(env.Data, &parsed); err != nil {
		t.Fatalf("unmarshal parsed: %v", err)
	}
	if parsed.Config.Options["obfs"] != "salamander" || parsed.Config.Options["obfs_password"] != obfsSecret {
		t.Fatalf("unexpected parsed options: %+v", parsed.Config.Options)
	}

	// Control-char obfs-password rejected without echoing secret.
	resp, badEnv := doJSON(t, ts, http.MethodPost, "/api/outbounds/parse-uri", map[string]any{
		"uri": "hy2://node-pw@example.com:443?obfs=salamander&obfs-password=bad%0d%0a" + obfsSecret,
	}, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for ctrl obfs-password, got %d", resp.StatusCode)
	}
	if strings.Contains(badEnv.Message+badEnv.Hint, obfsSecret) {
		t.Fatalf("error leaked obfs-password: %+v", badEnv)
	}

	// No audit log entries should contain obfsSecret.
	logs, err := app.ListAuditLogs(context.Background(), 50, "")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, l := range logs {
		if strings.Contains(l.Action+" "+l.Target+" "+l.Summary, obfsSecret) {
			t.Fatalf("audit log leaked obfs-password: %+v", l)
		}
	}

	// Persisted outbound obfs_password is redacted for Bearer token reads.
	cfgJSON := `{"password":"node-pw","security":{"mode":"tls"},"options":{"obfs":"salamander","obfs_password":"` + obfsSecret + `"}}`
	resp, createEnv := doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{
		"name": "out-hy", "type": "hysteria2", "server": "example.com", "port": 443,
		"config_json": cfgJSON, "enabled": true,
	}, cookie)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("create hy2 outbound failed: %d (%+v)", resp.StatusCode, createEnv)
	}
	_, readTok, err := app.CreateAPIToken(context.Background(), "tok-read-obfs", service.TokenRoleRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/outbounds", nil)
	req.Header.Set("Authorization", "Bearer "+readTok)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("bearer GET /api/outbounds: %v", err)
	}
	defer func() { _ = rr.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(rr.Body)
	if rr.StatusCode != http.StatusOK || strings.Contains(buf.String(), obfsSecret) {
		t.Fatalf("bearer GET /api/outbounds leaked obfs_password or failed: %d %s", rr.StatusCode, buf.String())
	}
}

func TestProxyGroupsAPIContract(t *testing.T) {
	ts, _, ctrl, initPW := newTestServer(t)

	resp, err := http.Get(ts.URL + "/api/proxy-groups")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth expected 401, got %d", resp.StatusCode)
	}
	cookie := loginAndChangePassword(t, ts, initPW)

	resp, env := doJSON(t, ts, http.MethodPost, "/api/outbounds", map[string]any{"name": "out-a", "type": "direct"}, cookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create outbound: %d %+v", resp.StatusCode, env)
	}

	resp, env = doJSON(t, ts, http.MethodPost, "/api/proxy-groups", map[string]any{
		"name": "sel", "type": "select", "proxies": []string{"out-a", "DIRECT"}, "default_selected": "out-a",
	}, cookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create group: %d %+v", resp.StatusCode, env)
	}
	var created service.ProxyGroupView
	_ = json.Unmarshal(env.Data, &created)

	for label, body := range map[string]map[string]any{
		"rr+hash": {"name": "lb", "type": "load-balance", "proxies": []string{"out-a"}, "strategy": "round-robin", "hash_key": "in-user"},
		"unknown": {"name": "x", "type": "select", "proxies": []string{"ghost"}},
		"relay":   {"name": "x", "type": "relay", "proxies": []string{"out-a"}},
	} {
		resp, env := doJSON(t, ts, http.MethodPost, "/api/proxy-groups", body, cookie)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d %+v", label, resp.StatusCode, env)
		}
	}
	resp, _ = doJSON(t, ts, http.MethodPost, "/api/proxy-groups", map[string]any{"name": "SEL", "type": "select", "proxies": []string{"out-a"}}, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("case-insensitive duplicate: expected 409, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodPost, "/api/proxy-groups", map[string]any{"name": "sel2", "type": "select", "proxies": []string{"sel2"}}, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("self reference: expected 409, got %d", resp.StatusCode)
	}

	resp, _ = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{
		"rules": []map[string]any{{"type": "DOMAIN", "payload": "a.test", "outbound": "sel"}}, "match_outbound": "sel",
	}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rules -> group: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodDelete, "/api/proxy-groups/"+strconv.FormatInt(created.ID, 10), nil, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete referenced group: expected 409, got %d", resp.StatusCode)
	}
	resp, env = doJSON(t, ts, http.MethodGet, "/api/outbounds", nil, cookie)
	var obs []struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(env.Data, &obs)
	resp, _ = doJSON(t, ts, http.MethodDelete, "/api/outbounds/"+strconv.FormatInt(obs[0].ID, 10), nil, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete outbound referenced by group: expected 409, got %d", resp.StatusCode)
	}

	reloads := ctrl.reloads.Load()
	resp, env = doJSON(t, ts, http.MethodPut, "/api/proxy-groups/"+strconv.FormatInt(created.ID, 10)+"/select", map[string]string{"name": "DIRECT"}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("select: %d %+v", resp.StatusCode, env)
	}
	if ctrl.reloads.Load() != reloads {
		t.Fatal("select must not reload")
	}
	resp, _ = doJSON(t, ts, http.MethodPut, "/api/proxy-groups/"+strconv.FormatInt(created.ID, 10)+"/select", map[string]string{"name": "ghost"}, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("select non-member: expected 400, got %d", resp.StatusCode)
	}
	resp, env = doJSON(t, ts, http.MethodGet, "/api/proxy-groups", nil, cookie)
	var list []service.ProxyGroupView
	_ = json.Unmarshal(env.Data, &list)
	if resp.StatusCode != http.StatusOK || len(list) != 1 || list[0].Now != "DIRECT" {
		t.Fatalf("list now: %d %+v", resp.StatusCode, list)
	}
}

func TestRulesAPIContract(t *testing.T) {
	ts, app, ctrl, initPW := newTestServer(t)

	resp, err := http.Get(ts.URL + "/api/rules")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	getRules := func() service.RuleSet {
		t.Helper()
		resp, env := doJSON(t, ts, http.MethodGet, "/api/rules", nil, cookie)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/rules: %d %+v", resp.StatusCode, env)
		}
		var rs service.RuleSet
		if err := json.Unmarshal(env.Data, &rs); err != nil {
			t.Fatalf("decode rules: %v", err)
		}
		return rs
	}

	_, env := doJSON(t, ts, http.MethodGet, "/api/rules", nil, cookie)
	if !strings.Contains(string(env.Data), `"rules":[]`) || !strings.Contains(string(env.Data), `"match_outbound":"DIRECT"`) {
		t.Fatalf("unexpected default payload: %s", env.Data)
	}

	resp, env = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{
		"rules": []map[string]any{{"type": "DOMAIN-SUFFIX", "payload": "example.com", "outbound": "REJECT"}},
	}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT valid: %d %+v", resp.StatusCode, env)
	}
	if rs := getRules(); len(rs.Rules) != 1 || !rs.Rules[0].Enabled || rs.MatchOutbound != "DIRECT" {
		t.Fatalf("unexpected state: %+v", rs)
	}
	for label, body := range map[string]map[string]any{
		"match row":    {"rules": []map[string]any{{"type": "MATCH", "outbound": "DIRECT"}}},
		"bad cidr":     {"rules": []map[string]any{{"type": "IP-CIDR", "payload": "10.0.0.0/99", "outbound": "DIRECT"}}},
		"bad port":     {"rules": []map[string]any{{"type": "DST-PORT", "payload": "70000", "outbound": "DIRECT"}}},
		"bad network":  {"rules": []map[string]any{{"type": "NETWORK", "payload": "icmp", "outbound": "DIRECT"}}},
		"comma":        {"rules": []map[string]any{{"type": "DOMAIN", "payload": "a.com,b.com", "outbound": "DIRECT"}}},
		"control":      {"rules": []map[string]any{{"type": "DOMAIN", "payload": "a.com\u0001", "outbound": "DIRECT"}}},
		"bad outbound": {"rules": []map[string]any{{"type": "DOMAIN", "payload": "a.example.com", "outbound": "ghost"}}},
		"bad match":    {"rules": []map[string]any{}, "match_outbound": "ghost"},
	} {
		resp, env := doJSON(t, ts, http.MethodPut, "/api/rules", body, cookie)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d %+v", label, resp.StatusCode, env)
		}
	}
	if rs := getRules(); len(rs.Rules) != 1 {
		t.Fatalf("rejected saves must not change state: %+v", rs)
	}

	resp, _ = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{"rules": []map[string]any{}, "match_outbound": "REJECT"}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT match: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{"rules": []map[string]any{}}, cookie)
	if resp.StatusCode != http.StatusOK || getRules().MatchOutbound != "REJECT" {
		t.Fatalf("omitted match_outbound must keep REJECT, got %+v", getRules())
	}

	ctrl.failNext.Store(true)
	resp, _ = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{
		"rules": []map[string]any{{"type": "DOMAIN", "payload": "x.com", "outbound": "DIRECT"}}, "match_outbound": "DIRECT",
	}, cookie)
	if resp.StatusCode < 500 {
		t.Fatalf("expected reload failure status >=500, got %d", resp.StatusCode)
	}
	if rs := getRules(); len(rs.Rules) != 0 || rs.MatchOutbound != "REJECT" {
		t.Fatalf("expected rollback, got %+v", rs)
	}

	if _, err := app.CreateOutbound(t.Context(), store.Outbound{Name: "out-1", Type: protocol.OutboundDirect, Enabled: true}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	in, err := app.CreateInbound(t.Context(), store.Inbound{Name: "in-1", Protocol: protocol.TypeSS2022, Port: 21301, Enabled: true})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	u, err := app.CreateUser(t.Context(), "alice", "", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	obs, _ := app.ListOutbounds(t.Context())
	resp, env = doJSON(t, ts, http.MethodPut, "/api/rules", map[string]any{
		"rules": []map[string]any{
			{"type": "IN-NAME", "payload": "in-1", "outbound": "out-1"},
			{"type": "IN-USER", "payload": "alice", "outbound": "DIRECT"},
		},
	}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT refs: %d %+v", resp.StatusCode, env)
	}
	for label, call := range map[string]struct {
		method, path string
		body         any
	}{
		"delete outbound":  {http.MethodDelete, "/api/outbounds/" + strconv.FormatInt(obs[0].ID, 10), nil},
		"disable outbound": {http.MethodPatch, "/api/outbounds/" + strconv.FormatInt(obs[0].ID, 10) + "/enabled", map[string]any{"enabled": false}},
		"delete inbound":   {http.MethodDelete, "/api/inbounds/" + strconv.FormatInt(in.ID, 10), nil},
		"disable inbound":  {http.MethodPatch, "/api/inbounds/" + strconv.FormatInt(in.ID, 10) + "/enabled", map[string]any{"enabled": false}},
		"delete user":      {http.MethodDelete, "/api/users/" + strconv.FormatInt(u.ID, 10), nil},
	} {
		resp, env := doJSON(t, ts, call.method, call.path, call.body, cookie)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("%s: expected 409, got %d %+v", label, resp.StatusCode, env)
		}
	}
	resp, env = doJSON(t, ts, http.MethodPut, "/api/inbounds/"+strconv.FormatInt(in.ID, 10), map[string]any{
		"name": "IN-1", "protocol": protocol.TypeSS2022, "port": 21301, "enabled": true,
	}, cookie)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("inbound case rename: expected 409, got %d %+v", resp.StatusCode, env)
	}

	for _, m := range []string{http.MethodGet, http.MethodPost} {
		resp, _ := doJSON(t, ts, m, "/api/sub-rules", map[string]any{}, cookie)
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/sub-rules should be gone, got %d", m, resp.StatusCode)
		}
	}
	resp, env = doJSON(t, ts, http.MethodGet, "/api/inbounds", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/inbounds: %d %+v", resp.StatusCode, env)
	}
	if strings.Contains(string(env.Data), "routing") {
		t.Fatalf("inbound payload must not contain routing fields: %s", env.Data)
	}
	var listedInbounds []store.Inbound
	if err := json.Unmarshal(env.Data, &listedInbounds); err != nil {
		t.Fatalf("decode inbounds: %v", err)
	}
	if len(listedInbounds) != 1 || len(listedInbounds[0].UsedBy) != 1 || listedInbounds[0].UsedBy[0].Kind != "rule" {
		t.Fatalf("expected GET /api/inbounds to include used_by rule ref, got %+v", listedInbounds)
	}
	_, env = doJSON(t, ts, http.MethodGet, "/api/system/status", nil, cookie)
	if strings.Contains(string(env.Data), "sub_rules") || !strings.Contains(string(env.Data), `"rules_count":2`) {
		t.Fatalf("status must expose rules_count only: %s", env.Data)
	}
}
