package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/666OS/m-ui/internal/realityprobe"
)

func TestRealityTargetCheckEndpointBoundaries(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)
	srv := ts.Config.Handler.(*Server)
	cookie := loginAndChangePassword(t, ts, initPW)

	unauthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/inbounds/reality-targets/check", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth request failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthResp.StatusCode)
	}

	doAuthed := func(method, path, body string) *http.Response {
		t.Helper()
		var r *bytes.Reader
		if body != "" {
			r = bytes.NewReader([]byte(body))
		} else {
			r = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, r)
		req.AddCookie(cookie)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	if resp := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check?dest=evil.example:443", ""); resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected 400 on query param, got %d", resp.StatusCode)
	}
	if resp := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", `{"dest":"evil.example:443"}`); resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected 400 on custom target body, got %d", resp.StatusCode)
	}

	for _, cfg := range []string{
		`{"schema_version":2,"security":{"mode":"reality"},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`,
		`{"schema_version":2,"security":{"mode":"reality","reality":{}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`,
	} {
		payload, _ := json.Marshal(map[string]any{
			"name":        "vless-missing-dest",
			"protocol":    "vless",
			"listen":      "0.0.0.0",
			"port":        443,
			"enabled":     true,
			"config_json": cfg,
		})
		resp := doAuthed(http.MethodPost, "/api/inbounds", string(payload))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing reality dest (%s), got %d", cfg, resp.StatusCode)
		}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	offlineCat, err := realityprobe.ParseCatalog([]byte(`{"version":1,"reviewed_at":"2026-12-25","source":"test","targets":[{"host":"a.test","port":443,"category":"test","reviewed_at":"2026-12-25","enabled":true}]}`))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	srv.realityScanner = realityprobe.NewScannerForTest(offlineCat, func(ctx context.Context) error {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return errors.New("offline")
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	done := make(chan *http.Response, 1)
	go func() {
		done <- doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", `{}`)
	}()
	<-started

	resp429 := doAuthed(http.MethodPost, "/api/inbounds/reality-targets/check", "")
	_ = resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(resp429.Header.Get("Retry-After")) == "" {
		close(release)
		<-done
		t.Fatalf("expected 429 with Retry-After, got status=%d retry=%q", resp429.StatusCode, resp429.Header.Get("Retry-After"))
	}

	close(release)
	respDone := <-done
	defer respDone.Body.Close()
	if respDone.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on honest null fallback, got %d", respDone.StatusCode)
	}
	var env struct {
		OK   bool                    `json:"ok"`
		Data realityprobe.ScanReport `json:"data"`
	}
	if err := json.NewDecoder(respDone.Body).Decode(&env); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !env.OK || env.Data.Selected != nil || env.Data.EligibleCount != 0 {
		t.Fatalf("expected honest null fallback with no microsoft default, got %+v", env)
	}
}
