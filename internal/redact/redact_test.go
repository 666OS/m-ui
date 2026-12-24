package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactSSOTCoverage(t *testing.T) {
	input := map[string]any{
		"name":                "alice",
		"sub_token":           "SUBTOK_123",
		"plain_token":         "mui_abcdef0123456789",
		"sub_url":             "http://127.0.0.1:8080/sub/ENCODED%2FTOKEN?target=clash",
		"links":               []any{"vless://secret-link-1", "hy2://secret-link-2"},
		"obfs_password":       "OBFS_1",
		"obfs-password":       "OBFS_2",
		"server_psk":          "SPSK_1",
		"user_psk":            "UPSK_1",
		"credential_json":     `{"uuid":"11111111-2222-3333-4444-555555555555"}`,
		"admin_password_hash": "$2a$10$hash",
		"config_json":         `{"password":"EMBED_PW","obfs-password":"EMBED_OBFS"}`,
		"note":                "share https://example.com/sub/RAW_PATH_TOKEN",
	}

	got := Value(input)
	raw, _ := json.Marshal(got)
	s := string(raw)

	for _, secret := range []string{
		"SUBTOK_123",
		"mui_abcdef0123456789",
		"ENCODED%2FTOKEN",
		"secret-link-1",
		"secret-link-2",
		"OBFS_1",
		"OBFS_2",
		"SPSK_1",
		"UPSK_1",
		"11111111-2222-3333-4444-555555555555",
		"$2a$10$hash",
		"EMBED_PW",
		"EMBED_OBFS",
		"RAW_PATH_TOKEN",
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("redact.Value leaked %q in %s", secret, s)
		}
	}
	if !strings.Contains(s, "/sub/[REDACTED]") {
		t.Fatalf("expected /sub/[REDACTED] in %s", s)
	}
}

func TestJSONBytesMatchesValue(t *testing.T) {
	input := map[string]any{
		"name":                "alice",
		"sub_token":           "SUBTOK_123",
		"plain_token":         "mui_abcdef0123456789",
		"sub_url":             "http://127.0.0.1:8080/sub/ENCODED%2FTOKEN?target=clash",
		"links":               []any{"vless://secret-link-1", "hy2://secret-link-2"},
		"obfs_password":       "OBFS_1",
		"obfs-password":       "OBFS_2",
		"server_psk":          "SPSK_1",
		"user_psk":            "UPSK_1",
		"credential_json":     `{"uuid":"11111111-2222-3333-4444-555555555555"}`,
		"admin_password_hash": "$2a$10$hash",
		"config_json":         `{"password":"EMBED_PW","obfs-password":"EMBED_OBFS","nested":{"secret":"INNER_SECRET"},"empty":""}`,
		"note":                "share https://example.com/sub/RAW_PATH_TOKEN",
		"empty_pw":            "",
		"null_token":          nil,
		"items":               []any{map[string]any{"password": "P1", "ok": true, "n": 42}},
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	got := JSONBytes(raw)
	s := string(got)
	for _, secret := range []string{
		"SUBTOK_123",
		"mui_abcdef0123456789",
		"ENCODED%2FTOKEN",
		"secret-link-1",
		"secret-link-2",
		"OBFS_1",
		"OBFS_2",
		"SPSK_1",
		"UPSK_1",
		"11111111-2222-3333-4444-555555555555",
		"$2a$10$hash",
		"EMBED_PW",
		"EMBED_OBFS",
		"INNER_SECRET",
		"RAW_PATH_TOKEN",
		"P1",
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("JSONBytes leaked %q in %s", secret, s)
		}
	}
	var gotObj, wantObj map[string]any
	if err := json.Unmarshal(got, &gotObj); err != nil {
		t.Fatalf("invalid output JSON: %v (%s)", err, s)
	}
	wantRaw, _ := json.Marshal(Value(input))
	_ = json.Unmarshal(wantRaw, &wantObj)
	var gotCfg, wantCfg any
	_ = json.Unmarshal([]byte(gotObj["config_json"].(string)), &gotCfg)
	_ = json.Unmarshal([]byte(wantObj["config_json"].(string)), &wantCfg)
	delete(gotObj, "config_json")
	delete(wantObj, "config_json")
	wantNorm, _ := json.Marshal(wantObj)
	gotNorm, _ := json.Marshal(gotObj)
	if string(gotNorm) != string(wantNorm) {
		t.Fatalf("JSONBytes mismatch:\ngot:  %s\nwant: %s", gotNorm, wantNorm)
	}
	wantCfgNorm, _ := json.Marshal(wantCfg)
	gotCfgNorm, _ := json.Marshal(gotCfg)
	if string(gotCfgNorm) != string(wantCfgNorm) {
		t.Fatalf("JSONBytes config_json mismatch:\ngot:  %s\nwant: %s", gotCfgNorm, wantCfgNorm)
	}
}

func TestJSONBytesUnicodeEscapedSub(t *testing.T) {
	raw := []byte(`{"note":"https://example.com\u002fsub\u002fESCAPED_SUB_TOK","upper":"https://example.com\u002Fsub\u002FUPPER_TOK"}`)
	got := string(JSONBytes(raw))
	for _, secret := range []string{"ESCAPED_SUB_TOK", "UPPER_TOK"} {
		if strings.Contains(got, secret) {
			t.Fatalf("JSONBytes leaked unicode-escaped token %q in %s", secret, got)
		}
	}
	if !strings.Contains(got, "/sub/[REDACTED]") {
		t.Fatalf("expected /sub/[REDACTED] in %s", got)
	}
}

func TestSummaryRedactsSubPathAndTokens(t *testing.T) {
	dirty := "GET /sub/abc123token mui_deadbeef0123 password=pw123 uuid=11111111-2222-3333-4444-555555555555"
	clean := Summary(dirty)
	for _, secret := range []string{"abc123token", "mui_deadbeef0123", "pw123", "11111111-2222-3333-4444-555555555555"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("redact.Summary leaked %q in %q", secret, clean)
		}
	}
}
