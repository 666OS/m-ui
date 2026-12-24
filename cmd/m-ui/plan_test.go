package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

	noUsers := strings.Replace(string(plainBytes), "- username: alice", "", 1)
	deleteFile := filepath.Join(t.TempDir(), "delete.yaml")
	_ = noUsers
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
