package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/mcp"
)

func TestCRUDLifecycleRedactionAndGuards(t *testing.T) {
	dataDir, sockDir, paths := startTestAdminServer(t)

	code, env, _ := runCLI(t, dataDir, sockDir, "user", "add", "--username", "ghost", "--dry-run")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("user add --dry-run failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "list")
	if code != exitOK || len(env["data"].([]any)) != 0 {
		t.Fatalf("expected 0 users after dry-run, got code=%d env=%#v", code, env)
	}

	code, env, rawRedacted := runCLI(t, dataDir, sockDir, "user", "add", "--username", "alice", "--note", "laptop")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("user add failed: code=%d env=%#v", code, env)
	}
	if !strings.Contains(rawRedacted, redactedPlaceholder) {
		t.Fatalf("expected sub_token to be redacted by default, got: %s", rawRedacted)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "user", "get", "alice", "--reveal")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("user get --reveal failed: code=%d env=%#v", code, env)
	}
	userObj := env["data"].(map[string]any)["user"].(map[string]any)
	plainToken, _ := userObj["sub_token"].(string)
	if plainToken == "" || plainToken == redactedPlaceholder {
		t.Fatalf("expected plaintext sub_token with --reveal, got %q", plainToken)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "user", "update", "alice", "--note", "updated")
	if code != exitOK || env["data"].(map[string]any)["note"] != "updated" {
		t.Fatalf("user update failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "reset-traffic", "alice")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("user reset-traffic failed: code=%d env=%#v", code, env)
	}

	freePort := func(t *testing.T) int {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("allocate free port: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	portA := freePort(t)
	portB := freePort(t)
	for portB == portA {
		portB = freePort(t)
	}
	inCfg := `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"udp":true}}`
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "add", "--name", "socks-in", "--protocol", "socks5", "--listen", "127.0.0.1", "--port", strconv.Itoa(portA), "--config", inCfg)
	if code != exitOK || env["ok"] != true {
		t.Fatalf("inbound add failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "disable", "socks-in")
	if code != exitOK || env["data"].(map[string]any)["enabled"] != false {
		t.Fatalf("inbound disable failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "enable", "socks-in")
	if code != exitOK || env["data"].(map[string]any)["enabled"] != true {
		t.Fatalf("inbound enable failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "update", "socks-in", "--port", strconv.Itoa(portB))
	if code != exitOK || int(env["data"].(map[string]any)["port"].(float64)) != portB {
		t.Fatalf("inbound update failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "update", "alice", "--inbounds", "all")
	if code != exitOK {
		t.Fatalf("user bind inbounds failed: code=%d env=%#v", code, env)
	}

	obSecret := "TOP_SECRET_SOCKS_PASS"
	obCfg := `{"password":"` + obSecret + `","username":"u1"}`
	code, env, rawOb := runCLI(t, dataDir, sockDir, "outbound", "add", "--name", "socks-out", "--type", "socks5", "--server", "203.0.113.10", "--port", "1080", "--config", obCfg)
	if code != exitOK || env["ok"] != true {
		t.Fatalf("outbound add failed: code=%d env=%#v", code, env)
	}
	if strings.Contains(rawOb, obSecret) {
		t.Fatalf("outbound add leaked password in default output: %s", rawOb)
	}
	code, env, rawObReveal := runCLI(t, dataDir, sockDir, "outbound", "get", "socks-out", "--reveal")
	if code != exitOK || !strings.Contains(rawObReveal, obSecret) {
		t.Fatalf("expected outbound password with --reveal, got code=%d raw=%s", code, rawObReveal)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "outbound", "disable", "socks-out")
	if code != exitOK || env["data"].(map[string]any)["enabled"] != false {
		t.Fatalf("outbound disable failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "outbound", "enable", "socks-out")
	if code != exitOK || env["data"].(map[string]any)["enabled"] != true {
		t.Fatalf("outbound enable failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "outbound", "update", "socks-out", "--note", "relay")
	if code != exitOK || env["data"].(map[string]any)["note"] != "relay" {
		t.Fatalf("outbound update failed: code=%d env=%#v", code, env)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "rule", "add", "--type", "DOMAIN-SUFFIX", "--payload", "example.com", "--outbound", "DIRECT")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("rule add failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "rule", "update", "1", "--payload", "example.org")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("rule update failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "rule", "list")
	if code != exitOK {
		t.Fatalf("rule list failed: code=%d env=%#v", code, env)
	}
	rules := env["data"].(map[string]any)["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["payload"] != "example.org" {
		t.Fatalf("unexpected rules: %#v", rules)
	}

	bigRules := make([]map[string]any, 21)
	for i := range bigRules {
		bigRules[i] = map[string]any{"enabled": true, "type": "DOMAIN-SUFFIX", "payload": "a.example", "outbound": "DIRECT"}
	}
	batchFile := filepath.Join(t.TempDir(), "rules.json")
	b, _ := json.Marshal(map[string]any{"rules": bigRules, "match_outbound": "DIRECT"})
	if err := os.WriteFile(batchFile, b, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "rule", "add", "--file", batchFile)
	if code != exitUsageErr || env["error"] != "usage_error" {
		t.Fatalf("expected exit 2 for >20 rule batch without --yes, got code=%d env=%#v", code, env)
	}

	code, env, rawSub := runCLI(t, dataDir, sockDir, "sub", "get", "alice")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("sub get failed: code=%d env=%#v", code, env)
	}
	if strings.Contains(rawSub, plainToken) {
		t.Fatalf("sub get leaked token without --reveal: %s", rawSub)
	}
	code, env, rawSubReveal := runCLI(t, dataDir, sockDir, "sub", "get", "alice", "--reveal")
	if code != exitOK || !strings.Contains(rawSubReveal, plainToken) {
		t.Fatalf("expected sub get --reveal to include token, got code=%d raw=%s", code, rawSubReveal)
	}

	logContent := strings.Join([]string{
		`time="2026-12-21T00:00:00Z" level=info msg="server started"`,
		`time="2026-12-21T00:00:01Z" level=error msg="dial timeout upstream"`,
		`time="2026-12-21T00:00:02Z" level=error msg="connection refused"`,
	}, "\n") + "\n"
	if err := os.WriteFile(paths.MihomoLogPath, []byte(logContent), 0o600); err != nil {
		t.Fatalf("WriteFile log: %v", err)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "logs", "--lines", "50", "--level", "error", "--search", "timeout")
	if code != exitOK {
		t.Fatalf("logs failed: code=%d env=%#v", code, env)
	}
	logLines := env["data"].(map[string]any)["lines"].([]any)
	if len(logLines) != 1 || !strings.Contains(logLines[0].(string), "timeout") {
		t.Fatalf("unexpected filtered logs: %#v", logLines)
	}

	for _, cmdArgs := range [][]string{
		{"rule", "del", "1"},
		{"outbound", "del", "socks-out"},
		{"inbound", "del", "socks-in"},
		{"user", "del", "alice"},
	} {
		code, env, _ = runCLI(t, dataDir, sockDir, cmdArgs...)
		if code != exitUsageErr || env["error"] != "usage_error" {
			t.Fatalf("expected exit 2 for %v without --yes, got code=%d env=%#v", cmdArgs, code, env)
		}
	}

	for _, cmdArgs := range [][]string{
		{"rule", "del", "1", "--yes"},
		{"outbound", "del", "socks-out", "--yes"},
		{"inbound", "del", "socks-in", "--yes"},
		{"user", "del", "alice", "--yes"},
	} {
		code, env, _ = runCLI(t, dataDir, sockDir, cmdArgs...)
		if code != exitOK || env["ok"] != true {
			t.Fatalf("%v failed: code=%d env=%#v", cmdArgs, code, env)
		}
	}
}

func TestPlanExportApplyDryRunAndUndo(t *testing.T) {
	dataDir, sockDir, paths := startTestAdminServer(t)

	code, env, _ := runCLI(t, dataDir, sockDir, "user", "add", "--username", "alice", "--note", "orig")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("seed user failed: code=%d env=%#v", code, env)
	}
	inCfg := `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"udp":true}}`
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "add", "--name", "socks-in", "--protocol", "socks5", "--listen", "127.0.0.1", "--port", "10818", "--config", inCfg)
	if code != exitOK || env["ok"] != true {
		t.Fatalf("seed inbound failed: code=%d env=%#v", code, env)
	}

	redactedFile := filepath.Join(t.TempDir(), "redacted.yaml")
	code, env, _ = runCLI(t, dataDir, sockDir, "export", "--out", redactedFile)
	if code != exitOK || env["data"].(map[string]any)["redacted"] != true {
		t.Fatalf("export failed: code=%d env=%#v", code, env)
	}
	redactedBytes, _ := os.ReadFile(redactedFile)
	if !strings.Contains(string(redactedBytes), redactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in export:\n%s", redactedBytes)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "apply", "-f", redactedFile, "--dry-run")
	if code != exitBusinessErr || env["ok"] != false {
		t.Fatalf("expected redacted apply rejection (exit 1), got code=%d env=%#v", code, env)
	}
	if hint, _ := env["hint"].(string); !strings.Contains(hint, "export --reveal") {
		t.Fatalf("expected hint mentioning export --reveal, got %q", hint)
	}

	plainFile := filepath.Join(t.TempDir(), "plain.yaml")
	code, env, _ = runCLI(t, dataDir, sockDir, "export", "--reveal", "--out", plainFile)
	if code != exitOK || env["data"].(map[string]any)["redacted"] != false {
		t.Fatalf("export --reveal failed: code=%d env=%#v", code, env)
	}
	plainBytes, _ := os.ReadFile(plainFile)
	if strings.Contains(string(plainBytes), redactedPlaceholder) {
		t.Fatalf("export --reveal must not contain placeholders:\n%s", plainBytes)
	}

	edited := strings.Replace(string(plainBytes), "note: orig", "note: edited", 1)
	editedFile := filepath.Join(t.TempDir(), "edited.yaml")
	if err := os.WriteFile(editedFile, []byte(edited), 0o600); err != nil {
		t.Fatalf("WriteFile edited: %v", err)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "apply", "-f", editedFile, "--dry-run")
	if code != exitOK {
		t.Fatalf("apply --dry-run failed: code=%d env=%#v", code, env)
	}
	resData := env["data"].(map[string]any)
	if resData["dry_run"] != true || resData["applied"] != false || resData["preflight_ok"] != true {
		t.Fatalf("unexpected dry-run result: %#v", resData)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "get", "alice")
	if code != exitOK || env["data"].(map[string]any)["user"].(map[string]any)["note"] != "orig" {
		t.Fatalf("dry-run mutated DB: %#v", env)
	}
	if entries, err := os.ReadDir(paths.BackupsDir); err == nil && len(entries) != 0 {
		t.Fatalf("dry-run created snapshot(s): %v", entries)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "apply", "-f", editedFile)
	if code != exitOK {
		t.Fatalf("apply failed: code=%d env=%#v", code, env)
	}
	resData = env["data"].(map[string]any)
	if resData["applied"] != true || resData["snapshot_name"] == "" {
		t.Fatalf("unexpected apply result: %#v", resData)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "get", "alice")
	if code != exitOK || env["data"].(map[string]any)["user"].(map[string]any)["note"] != "edited" {
		t.Fatalf("expected updated note after apply, got %#v", env)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "undo")
	if code != exitUsageErr || env["error"] != "usage_error" {
		t.Fatalf("expected exit 2 for undo without --yes, got code=%d env=%#v", code, env)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "undo", "--yes")
	if code != exitOK || env["data"].(map[string]any)["reloaded"] != true {
		t.Fatalf("undo --yes failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "get", "alice")
	if code != exitOK || env["data"].(map[string]any)["user"].(map[string]any)["note"] != "orig" {
		t.Fatalf("expected original note after undo, got %#v", env)
	}

	deleteFile := filepath.Join(t.TempDir(), "delete.yaml")
	deleteYAML := strings.Split(string(plainBytes), "inbounds:")
	if len(deleteYAML) != 2 {
		t.Fatalf("unexpected yaml format:\n%s", plainBytes)
	}
	delContent := "schema_version: 1\nusers: []\ninbounds:" + deleteYAML[1]
	if err := os.WriteFile(deleteFile, []byte(delContent), 0o600); err != nil {
		t.Fatalf("WriteFile delete: %v", err)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "apply", "-f", deleteFile)
	if code != exitUsageErr || env["error"] != "usage_error" {
		t.Fatalf("expected exit 2 for apply with deletes and no --yes, got code=%d env=%#v", code, env)
	}
}

func TestTokenAuditAndDiagnoseCLI(t *testing.T) {
	dataDir, sockDir, _ := startTestAdminServer(t)

	code, env, _ := runCLI(t, dataDir, sockDir, "token", "add", "--name", "bot-1", "--role", "read", "--expires", "24h")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("token add failed: code=%d env=%#v", code, env)
	}
	plainTok, _ := env["data"].(map[string]any)["plain_token"].(string)
	if !strings.HasPrefix(plainTok, "mui_") {
		t.Fatalf("expected mui_ prefix in plain_token, got %q", plainTok)
	}

	code, env, rawList := runCLI(t, dataDir, sockDir, "token", "list")
	if code != exitOK || strings.Contains(rawList, plainTok) {
		t.Fatalf("token list leaked plaintext or failed: code=%d raw=%s", code, rawList)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "token", "revoke", "bot-1")
	if code != exitUsageErr || env["error"] != "usage_error" {
		t.Fatalf("expected exit 2 for token revoke without --yes, got code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "token", "revoke", "bot-1", "--yes")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("token revoke --yes failed: code=%d env=%#v", code, env)
	}

	code, env, rawAudit := runCLI(t, dataDir, sockDir, "audit", "--limit", "10", "--source", "cli")
	if code != exitOK || env["ok"] != true {
		t.Fatalf("audit failed: code=%d env=%#v", code, env)
	}
	if strings.Contains(rawAudit, plainTok) {
		t.Fatalf("audit log leaked plaintext token: %s", rawAudit)
	}
	entries := env["data"].([]any)
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 audit entries (token add + revoke), got %#v", entries)
	}

	code, env, _ = runCLI(t, dataDir, sockDir, "diagnose", "--user", "missing")
	if code != exitOK {
		t.Fatalf("diagnose missing failed: code=%d env=%#v", code, env)
	}
	if !hasIssueCode(env, "user_not_found") {
		t.Fatalf("expected user_not_found issue, got %#v", env)
	}

	past := time.Now().Add(-2 * time.Hour).Unix()
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "add", "--username", "bob", "--enabled=false", "--expires-at", fmt.Sprintf("%d", past))
	if code != exitOK {
		t.Fatalf("user add bob failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "diagnose", "--user", "bob")
	if code != exitOK {
		t.Fatalf("diagnose bob failed: code=%d env=%#v", code, env)
	}
	for _, want := range []string{"user_disabled", "user_expired", "no_inbound_binding"} {
		if !hasIssueCode(env, want) {
			t.Fatalf("expected issue %q in diagnose bob, got %#v", want, env)
		}
	}

	inCfg := `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"udp":true}}`
	code, env, _ = runCLI(t, dataDir, sockDir, "inbound", "add", "--name", "socks-off", "--protocol", "socks5", "--listen", "127.0.0.1", "--port", "10828", "--enabled=false", "--config", inCfg)
	if code != exitOK {
		t.Fatalf("inbound add socks-off failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "user", "update", "bob", "--inbounds", "socks-off", "--clear-expires", "--enabled=true")
	if code != exitOK {
		t.Fatalf("user update bob failed: code=%d env=%#v", code, env)
	}
	code, env, _ = runCLI(t, dataDir, sockDir, "diagnose", "--user", "bob")
	if code != exitOK {
		t.Fatalf("diagnose bob (disabled inbound) failed: code=%d env=%#v", code, env)
	}
	if !hasIssueCode(env, "all_bound_inbounds_disabled") {
		t.Fatalf("expected all_bound_inbounds_disabled, got %#v", env)
	}
}

func hasIssueCode(env map[string]any, code string) bool {
	data, _ := env["data"].(map[string]any)
	issues, _ := data["issues"].([]any)
	for _, raw := range issues {
		m, _ := raw.(map[string]any)
		if m["code"] == code {
			return true
		}
	}
	return false
}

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
