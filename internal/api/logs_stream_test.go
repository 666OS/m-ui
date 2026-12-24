package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func startMockMihomoLogSocket(t *testing.T) (string, *atomic.Bool, *atomic.Bool) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "mihomo.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	connected := &atomic.Bool{}
	disconnected := &atomic.Bool{}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/logs" {
				http.NotFound(w, r)
				return
			}
			connected.Store(true)
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintln(w, `{"time":"11:40:37","level":"info","message":"Start initial configuration in progress","fields":[]}`)
			_, _ = fmt.Fprintln(w, `{"time":"2026-12-22T11:30:00Z","type":"warning","payload":"test live warning","fields":{"host":"example.com"}}`)
			_, _ = fmt.Fprintln(w, `{"type":"error","payload":"missing fields line"}`)
			fl.Flush()

			<-r.Context().Done()
			disconnected.Store(true)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sockPath, connected, disconnected
}

func TestLogsStreamAuthValidationSSEAndCancel(t *testing.T) {
	sockPath, connected, disconnected := startMockMihomoLogSocket(t)
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "mihomo")
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, nil, mihomo.NewClient(sockPath))
	if _, _, err := app.EnsureAdminInitialized(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(context.Background(), store.SettingMustChangePassword, "false")
	sess, err := app.Sessions().Create("admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: sess.Token}

	ts := httptest.NewServer(NewServer(app, nil))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/system/logs/stream")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/system/logs/stream?level=trace", nil)
	req.AddCookie(cookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid level, got %d", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/system/logs/stream?level=warning", nil)
	req.AddCookie(cookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 SSE, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	if xab := resp.Header.Get("X-Accel-Buffering"); xab != "no" {
		t.Fatalf("unexpected X-Accel-Buffering: %q", xab)
	}
	if xcto := resp.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", xcto)
	}

	sc := bufio.NewScanner(resp.Body)
	var entries []mihomo.LogEntry
	var eventName string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			eventName = strings.TrimPrefix(line, "event: ")
		} else if strings.HasPrefix(line, "data: ") && eventName == "log" {
			dataLine := strings.TrimPrefix(line, "data: ")
			var entry mihomo.LogEntry
			if err := json.Unmarshal([]byte(dataLine), &entry); err != nil {
				t.Fatalf("unmarshal log entry: %v (%s)", err, dataLine)
			}
			entries = append(entries, entry)
			eventName = ""
			if len(entries) == 3 {
				break
			}
		}
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 SSE log events, got %d: %+v", len(entries), entries)
	}
	if entries[0].Time != "11:40:37" || entries[0].Level != "info" || entries[0].Message != "Start initial configuration in progress" || len(entries[0].Fields) != 0 {
		t.Fatalf("unexpected Mihomo 1.19.35 array-fields entry: %+v", entries[0])
	}
	if entries[1].Level != "warning" || entries[1].Message != "test live warning" || entries[1].Fields["host"] != "example.com" {
		t.Fatalf("unexpected object-fields entry: %+v", entries[1])
	}
	if entries[2].Level != "error" || entries[2].Message != "missing fields line" || len(entries[2].Fields) != 0 {
		t.Fatalf("unexpected missing-fields entry: %+v", entries[2])
	}
	if !connected.Load() {
		t.Fatal("expected mock Mihomo /logs socket to be connected")
	}

	cancel()
	_ = resp.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if disconnected.Load() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("mock Mihomo /logs handler did not observe disconnect after client cancel")
}
