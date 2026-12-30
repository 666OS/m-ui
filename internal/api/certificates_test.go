package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestCertificateUsageRotateRollbackAndDeleteGuard(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, fakeValidator{}, ctrl)
	app := service.NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })
	initPW, _, err := app.EnsureAdminInitialized(ctx)
	if err != nil {
		t.Fatalf("EnsureAdminInitialized: %v", err)
	}

	ts := httptest.NewServer(NewServer(app, nil))
	defer ts.Close()
	cookie := loginAndChangePassword(t, ts, initPW)

	cResp, cOut := doJSON(t, ts, http.MethodPost, "/api/certificates/self-signed", map[string]any{
		"name": "hy2-cert", "common_name": "old.example.com", "valid_days": 365,
	}, cookie)
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create cert failed: %+v", cOut)
	}
	var c1 store.Certificate
	_ = json.Unmarshal(cOut.Data, &c1)

	_, uOut := doJSON(t, ts, http.MethodPost, "/api/certificates/self-signed", map[string]any{
		"name": "unused-cert", "common_name": "unused.example.com", "valid_days": 365,
	}, cookie)
	var cUnused store.Certificate
	_ = json.Unmarshal(uOut.Data, &cUnused)

	inResp, inOut := doJSON(t, ts, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "hy2-node", "protocol": protocol.TypeHysteria2, "port": 8443, "cert_id": c1.ID,
	}, cookie)
	if inResp.StatusCode != http.StatusCreated {
		t.Fatalf("create hy2 inbound failed: %+v", inOut)
	}
	var hy2Inb store.Inbound
	_ = json.Unmarshal(inOut.Data, &hy2Inb)
	uResp, uCreateOut := doJSON(t, ts, http.MethodPost, "/api/users", map[string]any{
		"username": "alice", "enabled": true,
	}, cookie)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %+v", uCreateOut)
	}
	var alice store.User
	_ = json.Unmarshal(uCreateOut.Data, &alice)
	bResp, bOut := doJSON(t, ts, http.MethodPut, "/api/users/"+itoa(alice.ID)+"/inbounds", map[string]any{
		"inbound_ids": []int64{hy2Inb.ID},
	}, cookie)
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("bind alice to hy2-node failed: %d %+v", bResp.StatusCode, bOut)
	}

	listResp, listOut := doJSON(t, ts, http.MethodGet, "/api/certificates", nil, cookie)
	if listResp.StatusCode != http.StatusOK || strings.Contains(string(listOut.Data), "key_pem") {
		t.Fatalf("unexpected list certs response: status=%d body=%s", listResp.StatusCode, string(listOut.Data))
	}
	var listed []store.Certificate
	_ = json.Unmarshal(listOut.Data, &listed)
	if len(listed) != 2 {
		t.Fatalf("expected 2 certs, got %d", len(listed))
	}
	if len(listed[0].UsedBy) != 1 || listed[0].UsedBy[0].Name != "hy2-node" {
		t.Fatalf("expected hy2-cert used_by=[hy2-node], got %+v", listed[0].UsedBy)
	}
	if listed[1].UsedBy == nil || len(listed[1].UsedBy) != 0 {
		t.Fatalf("expected unused-cert used_by=[], got %+v", listed[1].UsedBy)
	}

	delResp, delOut := doJSON(t, ts, http.MethodDelete, "/api/certificates/"+itoa(c1.ID), nil, cookie)
	if delResp.StatusCode != http.StatusConflict || delOut.Error != errs.CodeConflict || !strings.Contains(delOut.Message, "hy2-node") {
		t.Fatalf("expected 409 conflict naming hy2-node, got %d %+v", delResp.StatusCode, delOut)
	}

	oldCertPath, oldKeyPath := cert.CertFilePaths(paths.CertsDir, c1.ID, c1.FingerprintSHA256)
	if _, err := os.Stat(oldCertPath); err != nil {
		t.Fatalf("expected old content-addressed cert file %s to exist: %v", oldCertPath, err)
	}

	rotResp, rotOut := doJSON(t, ts, http.MethodPost, "/api/certificates/"+itoa(c1.ID)+"/rotate", map[string]any{
		"mode": "self_signed", "common_name": "new.example.com", "valid_days": 90,
	}, cookie)
	if rotResp.StatusCode != http.StatusOK || !rotOut.OK {
		t.Fatalf("rotate self_signed failed: status=%d resp=%+v", rotResp.StatusCode, rotOut)
	}
	var rotated service.RotateCertResult
	_ = json.Unmarshal(rotOut.Data, &rotated)
	if !rotated.Rotated || rotated.AffectedInboundsCount != 1 || rotated.FingerprintSHA256 == c1.FingerprintSHA256 {
		t.Fatalf("unexpected rotate result: %+v", rotated)
	}
	newCertPath, newKeyPath := cert.CertFilePaths(paths.CertsDir, c1.ID, rotated.FingerprintSHA256)
	if _, err := os.Stat(newCertPath); err != nil {
		t.Fatalf("expected new cert file %s: %v", newCertPath, err)
	}
	if fi, err := os.Stat(newKeyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected new key file perm 0600, err=%v fi=%v", err, fi)
	}
	if _, err := os.Stat(oldCertPath); !os.IsNotExist(err) {
		t.Fatalf("expected superseded cert file %s removed", oldCertPath)
	}
	if _, err := os.Stat(oldKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected superseded key file %s removed", oldKeyPath)
	}

	imp, err := cert.GenerateSelfSigned("imp", "imp.example.com", 365, time.Now())
	if err != nil {
		t.Fatalf("generate import cert: %v", err)
	}
	ctrl.failNext.Store(true)
	failResp, failOut := doJSON(t, ts, http.MethodPost, "/api/certificates/"+itoa(c1.ID)+"/rotate", map[string]any{
		"mode": "import", "cert_pem": imp.CertPEM, "key_pem": imp.KeyPEM,
	}, cookie)
	if failResp.StatusCode != http.StatusBadGateway || failOut.Error != errs.CodeConfigReloadFail {
		t.Fatalf("expected 502 config_reload_failed on rotate rollback, got %d %+v", failResp.StatusCode, failOut)
	}
	afterFail, err := st.GetCertificate(ctx, c1.ID)
	if err != nil || afterFail.FingerprintSHA256 != rotated.FingerprintSHA256 {
		t.Fatalf("expected DB cert rolled back to %s, got %+v err=%v", rotated.FingerprintSHA256, afterFail, err)
	}
	if _, err := os.Stat(newCertPath); err != nil {
		t.Fatalf("expected active cert file preserved after failed rotate: %v", err)
	}
	candCertPath, _ := cert.CertFilePaths(paths.CertsDir, c1.ID, imp.FingerprintSHA256)
	if _, err := os.Stat(candCertPath); !os.IsNotExist(err) {
		t.Fatalf("expected failed candidate cert file %s cleaned up", candCertPath)
	}

	t.Run("live_mihomo", func(t *testing.T) {
		bin := requireMihomo(t)
		v := mihomo.NewExecValidator(bin)
		if err := v.TestConfig(ctx, paths.ConfigPath, paths.MihomoDir, paths.SafePaths()); err != nil {
			t.Fatalf("real mihomo -t failed after cert rotate: %v", err)
		}
	})

	delUnusedResp, _ := doJSON(t, ts, http.MethodDelete, "/api/certificates/"+itoa(cUnused.ID), nil, cookie)
	if delUnusedResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting unused cert, got %d", delUnusedResp.StatusCode)
	}
}
