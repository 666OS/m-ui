package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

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
