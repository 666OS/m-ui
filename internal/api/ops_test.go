package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
