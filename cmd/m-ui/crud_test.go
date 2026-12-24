package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/api"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

type stubValidator struct{}

func (stubValidator) TestConfig(context.Context, string, string, string) error { return nil }

type stubController struct{}

func (stubController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "1.19.35"}, nil
}
func (stubController) ReloadConfig(context.Context, string) error     { return nil }
func (stubController) DeleteConnection(context.Context, string) error { return nil }
func (stubController) SelectProxy(context.Context, string, string) error { return nil }
func (stubController) ProxyNows(context.Context) (map[string]string, error) {
	return map[string]string{}, nil
}

func startTestAdminServer(t *testing.T) (dataDir, sockDir string, paths config.Paths) {
	t.Helper()
	tmp := t.TempDir()
	dataDir = filepath.Join(tmp, "data")
	sockDir = filepath.Join(tmp, "run")
	paths = config.DefaultPaths(dataDir, sockDir, "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	pipe := mihomo.NewPipeline(paths, stubValidator{}, stubController{})
	app := service.NewApp(st, paths, pipe, stubController{})

	ln, err := net.Listen("unix", paths.AdminSocketPath)
	if err != nil {
		_ = st.Close()
		t.Fatalf("net.Listen unix: %v", err)
	}
	if err := os.Chmod(paths.AdminSocketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = st.Close()
		t.Fatalf("chmod socket: %v", err)
	}
	srv := &http.Server{Handler: api.NewLocalServer(app)}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(paths.AdminSocketPath)
		_ = st.Close()
	})
	return dataDir, sockDir, paths
}

func runCLI(t *testing.T, dataDir, sockDir string, args ...string) (int, map[string]any, string) {
	t.Helper()
	full := append([]string{"--data-dir", dataDir, "--socket-dir", sockDir, "--json"}, args...)
	var stdout, stderr bytes.Buffer
	code := executeRoot(full, &stdout, &stderr)
	env := decodeEnvelope(t, stdout.String())
	return code, env, stdout.String()
}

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
