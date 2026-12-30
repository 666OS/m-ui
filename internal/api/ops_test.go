package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestOpsEndpointsAuthSettingsLogsAndBackups(t *testing.T) {
	ts, app, ctrl, initPW := newTestServer(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/system/logs"},
		{http.MethodGet, "/api/system/backup"},
		{http.MethodGet, "/api/system/backups"},
		{http.MethodPost, "/api/system/backups"},
		{http.MethodGet, "/api/system/backups/m-ui-20261221T000000Z.db/download"},
		{http.MethodDelete, "/api/system/backups/m-ui-20261221T000000Z.db"},
	} {
		resp, out := doJSON(t, ts, tc.method, tc.path, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized || out.OK {
			t.Fatalf("%s %s expected 401, got status=%d resp=%+v", tc.method, tc.path, resp.StatusCode, out)
		}
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	resp, out := doJSON(t, ts, http.MethodGet, "/api/system/settings", nil, cookie)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("GET settings failed: %d %+v", resp.StatusCode, out)
	}
	var gotSettings service.Settings
	if err := json.Unmarshal(out.Data, &gotSettings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if gotSettings.LogLevel != "warning" || gotSettings.IPv6 {
		t.Fatalf("unexpected default settings: %+v", gotSettings)
	}

	resp, _ = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]any{"log_level": "invalid"}, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid log_level, got %d", resp.StatusCode)
	}

	resp, out = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]any{"log_level": "error", "ipv6": true}, cookie)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("PUT settings failed: %d %+v", resp.StatusCode, out)
	}
	ctrl.failNext.Store(true)
	resp, _ = doJSON(t, ts, http.MethodPut, "/api/system/settings", map[string]any{"log_level": "debug"}, cookie)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on reload failure, got %d", resp.StatusCode)
	}
	resp, out = doJSON(t, ts, http.MethodGet, "/api/system/settings", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET settings after rollback failed: %d", resp.StatusCode)
	}
	_ = json.Unmarshal(out.Data, &gotSettings)
	if gotSettings.LogLevel != "error" || !gotSettings.IPv6 {
		t.Fatalf("expected rollback to error/true, got %+v", gotSettings)
	}

	resp, out = doJSON(t, ts, http.MethodGet, "/api/system/logs?lines=100", nil, cookie)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("GET logs (missing file) failed: %d %+v", resp.StatusCode, out)
	}
	resp, _ = doJSON(t, ts, http.MethodGet, "/api/system/logs?lines=999", nil, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for lines=999, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, http.MethodGet, "/api/system/logs?lines=abc", nil, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for lines=abc, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/system/backup", nil)
	req.AddCookie(cookie)
	dlResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/system/backup: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("backup download status=%d body=%s", dlResp.StatusCode, string(dlBytes))
	}
	if !strings.Contains(dlResp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("missing attachment header: %q", dlResp.Header.Get("Content-Disposition"))
	}
	tmpBackup := filepath.Join(t.TempDir(), "downloaded.db")
	if err := os.WriteFile(tmpBackup, dlBytes, 0o600); err != nil {
		t.Fatalf("write downloaded backup: %v", err)
	}
	if _, err := store.ValidateBackupFile(context.Background(), tmpBackup); err != nil {
		t.Fatalf("downloaded backup failed ValidateBackupFile: %v", err)
	}

	resp, out = doJSON(t, ts, http.MethodPost, "/api/system/backups", nil, cookie)
	if resp.StatusCode != http.StatusCreated || !out.OK {
		t.Fatalf("POST /api/system/backups failed: %d %+v", resp.StatusCode, out)
	}
	var snap service.BackupSnapshot
	if err := json.Unmarshal(out.Data, &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snap.Name == "" || snap.Size <= 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	resp, out = doJSON(t, ts, http.MethodGet, "/api/system/backups", nil, cookie)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("GET /api/system/backups failed: %d %+v", resp.StatusCode, out)
	}
	var list []service.BackupSnapshot
	_ = json.Unmarshal(out.Data, &list)
	if len(list) != 1 || list[0].Name != snap.Name {
		t.Fatalf("expected 1 snapshot %q, got %+v", snap.Name, list)
	}

	for _, badName := range []string{
		"..%2Fsecret.db",
		"..%5Csecret.db",
		"evil.sh",
		"arbitrary.db",
	} {
		r1, _ := doJSON(t, ts, http.MethodGet, "/api/system/backups/"+badName+"/download", nil, cookie)
		if r1.StatusCode != http.StatusBadRequest {
			t.Fatalf("download %q expected 400, got %d", badName, r1.StatusCode)
		}
		r2, _ := doJSON(t, ts, http.MethodDelete, "/api/system/backups/"+badName, nil, cookie)
		if r2.StatusCode != http.StatusBadRequest {
			t.Fatalf("delete %q expected 400, got %d", badName, r2.StatusCode)
		}
	}

	resp, out = doJSON(t, ts, http.MethodDelete, "/api/system/backups/"+snap.Name, nil, cookie)
	if resp.StatusCode != http.StatusOK || !out.OK {
		t.Fatalf("DELETE snapshot failed: %d %+v", resp.StatusCode, out)
	}

	if _, err := app.GetSettings(context.Background()); err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
}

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
	paths, st := openTestStorePaths(t)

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
	t.Cleanup(ts.Close)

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
