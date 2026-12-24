package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testTools() []Tool {
	return []Tool{
		{
			Name:        "get_secret_demo",
			Description: "read demo",
			InputSchema: map[string]any{"type": "object"},
			Write:       false,
			Handler: func(_ context.Context, _ Principal, _ map[string]any) (any, error) {
				return map[string]any{"name": "alice", "sub_token": "PLAINTEXT_TOKEN", "config_json": `{"password":"SECRET_PW"}`}, nil
			},
		},
		{
			Name:        "fail_demo",
			Description: "error demo",
			InputSchema: map[string]any{"type": "object"},
			Write:       true,
			Handler: func(_ context.Context, _ Principal, _ map[string]any) (any, error) {
				return nil, errors.New("not found: secret-value-should-not-leak")
			},
		},
		{
			Name:        "create_demo",
			Description: "write demo",
			InputSchema: map[string]any{"type": "object"},
			Write:       true,
			Handler: func(_ context.Context, _ Principal, args map[string]any) (any, error) {
				return map[string]any{"created": args["username"]}, nil
			},
		},
	}
}

func TestStdioInitializePingAndRedaction(t *testing.T) {
	var audited []string
	srv := NewServer("m-ui", "test", testTools(), nil, func(_ context.Context, tok, action, target, summary string) {
		audited = append(audited, tok+"|"+action+"|"+target)
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret_demo","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_demo","arguments":{"username":"bob"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses (notification ignored), got %d:\n%s", len(lines), out.String())
	}
	if strings.Contains(out.String(), "PLAINTEXT_TOKEN") || strings.Contains(out.String(), "SECRET_PW") {
		t.Fatalf("MCP response leaked secrets:\n%s", out.String())
	}
	if len(audited) != 1 || audited[0] != "stdio|mcp.create_demo|bob" {
		t.Fatalf("unexpected audit records: %v", audited)
	}
}

func TestHTTPBearerAuthAndRBAC(t *testing.T) {
	var audited []string
	authFn := func(_ context.Context, tok string) (Principal, error) {
		switch tok {
		case "tok-read":
			return Principal{Role: "read", TokenName: "reader"}, nil
		case "tok-write":
			return Principal{Role: "write", TokenName: "writer"}, nil
		default:
			return Principal{}, errors.New("invalid token")
		}
	}
	srv := NewServer("m-ui", "test", testTools(), authFn, func(_ context.Context, tok, action, target, summary string) {
		audited = append(audited, tok+"|"+action+"|"+target+"|"+summary)
	})
	h := srv.HTTPHandler()

	do := func(tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26661/", strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	badHostReq := httptest.NewRequest(http.MethodPost, "http://evil.example/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badHostReq.Header.Set("Authorization", "Bearer tok-read")
	rrBadHost := httptest.NewRecorder()
	h.ServeHTTP(rrBadHost, badHostReq)
	if rrBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", rrBadHost.Code)
	}
	badOriginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26661/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badOriginReq.Header.Set("Authorization", "Bearer tok-read")
	badOriginReq.Header.Set("Origin", "https://evil.example")
	rrBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(rrBadOrigin, badOriginReq)
	if rrBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin Origin, got %d", rrBadOrigin.Code)
	}

	huge := `{"jsonrpc":"2.0","id":1,"method":"ping","params":"` + strings.Repeat("a", (4<<20)+10) + `"}`
	if rrHuge := do("tok-read", huge); rrHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >4MB body, got %d", rrHuge.Code)
	}

	if rr := do("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rr.Code)
	}
	if rr := do("bad", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid token, got %d", rr.Code)
	}

	rr := do("tok-read", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_secret_demo","arguments":{}}}`)
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "PLAINTEXT_TOKEN") {
		t.Fatalf("read tool failed or leaked: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = do("tok-read", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_demo","arguments":{"username":"eve"}}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 JSON-RPC wrapper, got %d", rr.Code)
	}
	var resp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected read token write call to return isError=true, got %#v", resp)
	}
	if len(audited) != 1 || !strings.Contains(audited[0], "result=denied") {
		t.Fatalf("expected denied write call to audit with result=denied, got %v", audited)
	}

	rr = do("tok-write", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_demo","arguments":{"username":"carol"}}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("write tool failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if len(audited) != 2 || !strings.HasPrefix(audited[1], "writer|mcp.create_demo|carol|") {
		t.Fatalf("expected write audit, got %v", audited)
	}

	rr = do("tok-write", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fail_demo","arguments":{"name":"alice"}}}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("fail tool HTTP status unexpected: %d", rr.Code)
	}
	if len(audited) != 3 || !strings.Contains(audited[2], "result=error") || !strings.Contains(audited[2], "category=not_found") || strings.Contains(audited[2], "secret-value-should-not-leak") {
		t.Fatalf("unexpected error audit record: %v", audited)
	}

	// Repeated invalid bearer tokens trigger 429 on MCP HTTP.
	for i := 0; i < authFailThreshold; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26661/", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("Authorization", "Bearer bad-tok")
		rrBad := httptest.NewRecorder()
		h.ServeHTTP(rrBad, req)
		if rrBad.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on attempt %d, got %d", i, rrBad.Code)
		}
	}
	reqRL := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:26661/", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"ping"}`))
	reqRL.RemoteAddr = "127.0.0.1:50000"
	reqRL.Header.Set("Authorization", "Bearer bad-tok")
	rrRL := httptest.NewRecorder()
	h.ServeHTTP(rrRL, reqRL)
	if rrRL.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated MCP bearer failures, got %d", rrRL.Code)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	if !IsLoopbackAddr("127.0.0.1:26661") || !IsLoopbackAddr("localhost:26661") || !IsLoopbackAddr("[::1]:26661") {
		t.Fatal("expected loopback addresses to pass")
	}
	if IsLoopbackAddr("0.0.0.0:26661") || IsLoopbackAddr("192.168.1.10:26661") {
		t.Fatal("expected non-loopback addresses to fail")
	}
}

func TestNormalizeAuthKeyAndAuditTargetSanitization(t *testing.T) {
	if got := normalizeAuthKey("[2001:db8::1]"); got != "2001:db8::/64" {
		t.Fatalf("expected 2001:db8::/64 for bare bracketed IPv6, got %q", got)
	}
	if got := normalizeAuthKey("[2001:db8::1]:8443"); got != "2001:db8::/64" {
		t.Fatalf("expected 2001:db8::/64 for bracketed IPv6 with port, got %q", got)
	}

	got := extractAuditTarget(map[string]any{"username": "alice\r\n\t\x00bob"})
	if got != "alicebob" {
		t.Fatalf("expected control chars stripped, got %q", got)
	}
	longUTF8 := strings.Repeat("用", maxAuditTargetRunes+20)
	truncated := extractAuditTarget(map[string]any{"username": longUTF8})
	if len([]rune(truncated)) != maxAuditTargetRunes {
		t.Fatalf("expected %d runes after truncation, got %d", maxAuditTargetRunes, len([]rune(truncated)))
	}
	if empty := extractAuditTarget(map[string]any{"username": "\r\n\x00"}); empty != "state" {
		t.Fatalf("expected fallback 'state' when empty after stripping, got %q", empty)
	}
}
