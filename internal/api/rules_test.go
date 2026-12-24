package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestRulesAPIContract(t *testing.T) {
	ts, app, ctrl, initPW := newTestServer(t)
	defer ts.Close()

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
