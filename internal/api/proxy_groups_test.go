package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/666OS/m-ui/internal/service"
)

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
