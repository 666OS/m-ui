package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/mcp"
)

func TestMCPOverAdminSocket(t *testing.T) {
	dataDir, sockDir, _ := startTestAdminServer(t)

	code, env, _ := runCLI(t, dataDir, sockDir, "token", "add", "--name", "mcp-r", "--role", "read")
	if code != exitOK {
		t.Fatalf("token add read failed: %#v", env)
	}
	readTok := env["data"].(map[string]any)["plain_token"].(string)

	code, env, _ = runCLI(t, dataDir, sockDir, "token", "add", "--name", "mcp-w", "--role", "write")
	if code != exitOK {
		t.Fatalf("token add write failed: %#v", env)
	}
	writeTok := env["data"].(map[string]any)["plain_token"].(string)

	opts := &cliOpts{dataDir: dataDir, socketDir: sockDir, mihomoBin: "mihomo", listen: "127.0.0.1:26660"}
	srv := newMCPServerFromOpts(opts)

	resp, _ := srv.HandleRequest(context.Background(), mcp.Principal{Role: "admin", TokenName: "test"}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	rb, _ := json.Marshal(resp)
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rb, &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 12 {
		t.Fatalf("expected exactly 12 MCP tools, got %d: %s", len(listResp.Result.Tools), rb)
	}
	seen := map[string]bool{}
	for _, tr := range listResp.Result.Tools {
		seen[tr.Name] = true
	}
	for _, forbidden := range []string{"delete_all", "uninstall", "reset_admin", "undo", "revoke_token", "create_token", "core", "core_install", "core_update", "update"} {
		if seen[forbidden] {
			t.Fatalf("forbidden tool %q must never be exposed by MCP", forbidden)
		}
	}

	h := srv.HTTPHandler()
	call := func(tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26661/", strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := call("", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rr.Code)
	}

	rr := call(readTok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_user","arguments":{"username":"nope"}}}`)
	var rpcResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &rpcResp)
	if rpcResp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected read token to be rejected for create_user, got %#v", rpcResp)
	}

	rr = call(writeTok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_user","arguments":{"username":"alice","note":"from-mcp"}}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("create_user via MCP failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &rpcResp)
	if rpcResp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("unexpected MCP create_user error: %#v", rpcResp)
	}
	if !strings.Contains(rr.Body.String(), "[REDACTED]") {
		t.Fatalf("expected sub_token redacted in MCP create_user response: %s", rr.Body.String())
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "audit", "--source", "mcp", "--limit", "10")
	if code != exitOK {
		t.Fatalf("audit --source mcp failed: %#v", env)
	}
	audits := env["data"].([]any)
	if len(audits) == 0 {
		t.Fatal("expected at least one source=mcp audit entry")
	}
	a0 := audits[0].(map[string]any)
	if a0["source"] != "mcp" || a0["token_name"] != "mcp-w" || a0["action"] != "mcp.create_user" {
		t.Fatalf("unexpected mcp audit entry: %#v", a0)
	}

	rr = call(readTok, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_subscription","arguments":{"user":"alice"}}}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "[REDACTED]") {
		t.Fatalf("get_subscription must redact token: %s", rr.Body.String())
	}
	rr = call(readTok, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diagnose","arguments":{"user":"alice"}}}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "no_inbound_binding") {
		t.Fatalf("diagnose should flag no_inbound_binding: %s", rr.Body.String())
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "audit", "--source", "cli", "--limit", "20")
	if code != exitOK {
		t.Fatalf("audit --source cli failed: %#v", env)
	}
	for _, raw := range env["data"].([]any) {
		m := raw.(map[string]any)
		if m["action"] == "POST /api/users" {
			t.Fatalf("unexpected duplicate cli audit for MCP create_user: %#v", m)
		}
	}

	rr = call(writeTok, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"plan_apply","arguments":{"yaml":"schema_version: 1\nusers: []\ninbounds: []\noutbounds: []\nproxy_groups: []\nrules:\n  items: []\n  match_outbound: DIRECT\nsystem_config:\n  log_level: warning\n  ipv6: false\n  dns:\n    enable: false\n  sniffer:\n    enable: false\n","dry_run":false,"yes":true}}}`)
	_ = json.Unmarshal(rr.Body.Bytes(), &rpcResp)
	if rpcResp["result"].(map[string]any)["isError"] != true || !strings.Contains(rr.Body.String(), "forbidden") {
		t.Fatalf("expected HTTP MCP plan_apply dry_run=false to be forbidden, got %s", rr.Body.String())
	}

	var stdout, stderr bytes.Buffer
	code = executeRoot([]string{"mcp", "--http", "0.0.0.0:26661", "--json"}, &stdout, &stderr)
	if code != exitUsageErr {
		t.Fatalf("expected exit 2 for non-loopback --http, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
}
