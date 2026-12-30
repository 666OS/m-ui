package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func decodeEnvelope(t *testing.T, raw string) map[string]any {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON output: %v\nraw: %s", err, raw)
	}
	return env
}

func TestRootOverview(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := executeRoot([]string{"--json"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env["ok"] != true {
		t.Fatalf("expected ok=true, got %#v", env)
	}
	data, _ := env["data"].(map[string]any)
	if data["name"] != "m-ui" {
		t.Fatalf("expected name=m-ui, got %#v", data["name"])
	}
	cmds, _ := data["commands"].([]any)
	if len(cmds) < 5 {
		t.Fatalf("expected command list, got %#v", data["commands"])
	}

	stdout.Reset()
	stderr.Reset()
	code = executeRoot([]string{}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected text overview exit 0, got %d", code)
	}
	out := stdout.String()
	for _, want := range []string{"context", "schema", "doctor", "status"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in root overview output:\n%s", want, out)
		}
	}
}

func TestContextNoSecretLeakage(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	sockDir := filepath.Join(tmp, "run")
	paths := config.DefaultPaths(dataDir, sockDir, "nonexistent-mihomo-bin")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	secretPW := "SUPER_SECRET_ADMIN_HASH_XYZ"
	secretSubToken := "SECRET_SUB_TOKEN_987654321"
	secretUUID := "11111111-2222-3333-4444-555555555555"
	secretPrivateKey := "PRIVKEY_DO_NOT_LEAK_ABCDEF"

	if err := st.SetSetting(ctx, store.SettingAdminPasswordHash, secretPW); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	user, err := st.CreateUser(ctx, "alice", "test user", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	secretSubToken = user.SubToken
	if _, err := st.CreateInbound(ctx, store.Inbound{
		Name:       "vless-main",
		Protocol:   protocol.TypeVLESS,
		Listen:     "0.0.0.0",
		Port:       8443,
		Enabled:    true,
		ConfigJSON: `{"private_key":"` + secretPrivateKey + `","uuid":"` + secretUUID + `"}`,
	}); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if _, err := st.CreateOutbound(ctx, store.Outbound{
		Name:       "out-socks",
		Type:       protocol.OutboundSocks5,
		Server:     "203.0.113.10",
		Port:       1080,
		Enabled:    true,
		ConfigJSON: `{"password":"` + secretPW + `","uuid":"` + secretUUID + `"}`,
	}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	if _, err := st.CreateProxyGroup(ctx, store.ProxyGroup{
		Name:        "grp-select",
		Type:        protocol.GroupSelect,
		ProxiesJSON: `["DIRECT"]`,
		OptionsJSON: `{}`,
	}); err != nil {
		t.Fatalf("CreateProxyGroup: %v", err)
	}
	if err := st.ReplaceRules(ctx, []store.Rule{
		{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "example.com", Outbound: protocol.TargetDirect},
	}, protocol.TargetDirect); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := executeRoot([]string{
		"context",
		"--data-dir", dataDir,
		"--socket-dir", sockDir,
		"--mihomo-bin", paths.MihomoBin,
		"--json",
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
	}

	raw := stdout.String()
	for _, secret := range []string{secretPW, secretSubToken, secretUUID, secretPrivateKey} {
		if strings.Contains(raw, secret) {
			t.Fatalf("context output leaked secret %q:\n%s", secret, raw)
		}
	}

	env := decodeEnvelope(t, raw)
	if env["ok"] != true {
		t.Fatalf("expected ok=true, got %#v", env)
	}
	data := env["data"].(map[string]any)
	protos := data["protocols"].(map[string]any)
	if int(protos["inbounds"].(float64)) != 13 {
		t.Fatalf("expected 13 inbound protocols, got %v", protos["inbounds"])
	}
	if int(protos["outbounds"].(float64)) != 15 {
		t.Fatalf("expected 15 outbound protocols, got %v", protos["outbounds"])
	}
	counts := data["counts"].(map[string]any)
	if int(counts["users"].(float64)) != 1 ||
		int(counts["inbounds"].(float64)) != 1 ||
		int(counts["outbounds"].(float64)) != 1 ||
		int(counts["proxy_groups"].(float64)) != 1 ||
		int(counts["rules"].(float64)) != 1 {
		t.Fatalf("unexpected counts: %#v", counts)
	}
	ports := data["listening_ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("expected 1 listening port, got %#v", ports)
	}
	p0 := ports[0].(map[string]any)
	if p0["name"] != "vless-main" || int(p0["port"].(float64)) != 8443 {
		t.Fatalf("unexpected listening port: %#v", p0)
	}
	if _, ok := data["health"].(map[string]any); !ok {
		t.Fatalf("expected health report in context, got %#v", data["health"])
	}
}

func TestSchemaCommandsAndExitCode2(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := executeRoot([]string{"schema", "list", "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("schema list exit=%d stderr=%s", code, stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env["ok"] != true {
		t.Fatalf("expected ok=true, got %#v", env)
	}

	stdout.Reset()
	stderr.Reset()
	if code := executeRoot([]string{"schema", "all", "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("schema all exit=%d stderr=%s", code, stderr.String())
	}
	env = decodeEnvelope(t, stdout.String())
	schemas := env["data"].(map[string]any)["schemas"].([]any)
	if len(schemas) != len(schemaOrder) {
		t.Fatalf("expected %d schemas, got %d", len(schemaOrder), len(schemas))
	}

	for _, obj := range schemaOrder {
		stdout.Reset()
		stderr.Reset()
		if code := executeRoot([]string{"schema", obj, "--json"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("schema %s exit=%d stderr=%s stdout=%s", obj, code, stderr.String(), stdout.String())
		}
		env = decodeEnvelope(t, stdout.String())
		if env["ok"] != true {
			t.Fatalf("schema %s expected ok=true, got %#v", obj, env)
		}
		data := env["data"].(map[string]any)
		if data["object"] != obj {
			t.Fatalf("expected object=%q, got %#v", obj, data["object"])
		}
		if data["example"] == nil {
			t.Fatalf("expected example for schema %s", obj)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code := executeRoot([]string{"schema", "nonexistent", "--json"}, &stdout, &stderr)
	if code != exitUsageErr {
		t.Fatalf("expected exit 2 for unknown schema, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	env = decodeEnvelope(t, stdout.String())
	if env["ok"] != false || env["error"] != "usage_error" {
		t.Fatalf("unexpected error envelope: %#v", env)
	}
	if hint, _ := env["hint"].(string); !strings.Contains(hint, "inbound") {
		t.Fatalf("expected actionable hint listing valid objects, got %q", hint)
	}
}

func TestUsageAndBusinessErrorExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := executeRoot([]string{"does-not-exist", "--json"}, &stdout, &stderr)
	if code != exitUsageErr {
		t.Fatalf("expected exit 2 for unknown command, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env["ok"] != false || env["error"] != "usage_error" {
		t.Fatalf("unexpected envelope: %#v", env)
	}

	stdout.Reset()
	stderr.Reset()
	code = executeRoot([]string{"context", "--no-such-flag", "--json"}, &stdout, &stderr)
	if code != exitUsageErr {
		t.Fatalf("expected exit 2 for unknown flag, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	env = decodeEnvelope(t, stdout.String())
	if env["ok"] != false || env["error"] != "usage_error" {
		t.Fatalf("unexpected envelope: %#v", env)
	}

	stdout.Reset()
	stderr.Reset()
	code = executeRoot([]string{"status", "--socket-dir", t.TempDir(), "--json"}, &stdout, &stderr)
	if code != exitBusinessErr {
		t.Fatalf("expected exit 1 for business error, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	env = decodeEnvelope(t, stdout.String())
	if env["ok"] != false {
		t.Fatalf("expected ok=false, got %#v", env)
	}
	if errCode, _ := env["error"].(string); errCode == "" || errCode == "usage_error" {
		t.Fatalf("expected domain error code, got %q", errCode)
	}
}

func TestBuildContextMissingDBDoesNotCreateFile(t *testing.T) {
	tmp := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(tmp, "missing-data"), filepath.Join(tmp, "missing-run"), "nonexistent-mihomo")
	snap := buildContext(context.Background(), paths, nil, nil, time.Now())
	if snap.Active {
		t.Fatal("expected inactive when socket is absent")
	}
	if snap.Protocols.Inbounds != 13 || snap.Protocols.Outbounds != 15 {
		t.Fatalf("unexpected protocol scale: %+v", snap.Protocols)
	}
	if snap.Health.OK {
		t.Fatal("expected health.OK=false when db/config/socket are missing")
	}
}
