package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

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
