package service

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type fakeDoctorValidator struct{ err error }

func (f fakeDoctorValidator) TestConfig(context.Context, string, string, string) error { return f.err }

type fakeDoctorController struct{ err error }

func (f fakeDoctorController) Version(context.Context) (mihomo.VersionInfo, error) {
	if f.err != nil {
		return mihomo.VersionInfo{}, f.err
	}
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.20"}, nil
}
func (f fakeDoctorController) ReloadConfig(context.Context, string) error { return nil }
func (f fakeDoctorController) DeleteConnection(context.Context, string) error {
	return nil
}

type opsStubController struct {
	failReload bool
}

func (c *opsStubController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.20"}, nil
}

func (c *opsStubController) ReloadConfig(context.Context, string) error {
	if c.failReload {
		c.failReload = false
		return os.ErrInvalid
	}
	return nil
}

func (c *opsStubController) DeleteConnection(context.Context, string) error { return nil }

func TestSettingsPersistAndRollback(t *testing.T) {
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
	defer st.Close()

	ctrl := &opsStubController{}
	pipeline := mihomo.NewPipeline(paths, fakeDoctorValidator{}, ctrl)
	app := NewApp(st, paths, pipeline, ctrl)

	s, err := app.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if s.LogLevel != "warning" || s.IPv6 {
		t.Fatalf("unexpected defaults: %+v", s)
	}

	dbg := "debug"
	ipv6True := true
	updated, err := app.UpdateSettings(ctx, UpdateSettingsInput{LogLevel: &dbg, IPv6: &ipv6True})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if updated.LogLevel != "debug" || !updated.IPv6 {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
	cfgBytes, err := os.ReadFile(paths.ConfigPath)
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	if !strings.Contains(string(cfgBytes), "log-level: debug") || !strings.Contains(string(cfgBytes), "ipv6: true") {
		t.Fatalf("expected config.yaml to contain updated settings, got:\n%s", cfgBytes)
	}

	host := "panel.example.com"
	afterHost, err := app.UpdateSettings(ctx, UpdateSettingsInput{PublicHost: &host})
	if err != nil {
		t.Fatalf("partial UpdateSettings: %v", err)
	}
	if afterHost.PublicHost != host || afterHost.LogLevel != "debug" || !afterHost.IPv6 {
		t.Fatalf("partial update clobbered runtime settings: %+v", afterHost)
	}

	ctrl.failReload = true
	warn := "warning"
	ipv6False := false
	if _, err := app.UpdateSettings(ctx, UpdateSettingsInput{LogLevel: &warn, IPv6: &ipv6False}); err == nil {
		t.Fatal("expected reload failure")
	}
	afterRB, err := app.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after rollback: %v", err)
	}
	if afterRB.LogLevel != "debug" || !afterRB.IPv6 {
		t.Fatalf("expected rollback to debug/true, got %+v", afterRB)
	}

	bad := "trace"
	if _, err := app.UpdateSettings(ctx, UpdateSettingsInput{LogLevel: &bad}); err == nil {
		t.Fatal("expected invalid log_level to fail")
	}
}

func TestReadLogTail(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.log")
	lines, exists, err := ReadLogTail(missing, 100)
	if err != nil || exists || len(lines) != 0 {
		t.Fatalf("expected empty missing log, got lines=%v exists=%v err=%v", lines, exists, err)
	}

	if _, _, err := ReadLogTail(missing, 501); err == nil {
		t.Fatal("expected lines=501 to fail validation")
	}
	if _, _, err := ReadLogTail(missing, -1); err == nil {
		t.Fatal("expected lines=-1 to fail validation")
	}

	logPath := filepath.Join(dir, "mihomo.log")
	var b strings.Builder
	for i := 1; i <= 50; i++ {
		b.WriteString("line-")
		b.WriteString(string(rune('0' + (i / 10))))
		b.WriteString(string(rune('0' + (i % 10))))
		b.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	tail, exists, err := ReadLogTail(logPath, 5)
	if err != nil || !exists || len(tail) != 5 {
		t.Fatalf("unexpected tail: len=%d exists=%v err=%v", len(tail), exists, err)
	}
	if tail[0] != "line-46" || tail[4] != "line-50" {
		t.Fatalf("unexpected tail content: %v", tail)
	}
}

func TestBackupAndRestoreLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m-ui.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := st.SetSetting(ctx, store.SettingPublicHost, "before-restore.example.com"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	backupPath := filepath.Join(dir, "backup.db")
	if err := BackupDatabaseToPath(ctx, dbPath, backupPath); err != nil {
		t.Fatalf("BackupDatabaseToPath: %v", err)
	}
	if err := st.SetSetting(ctx, store.SettingPublicHost, "after-backup.example.com"); err != nil {
		t.Fatalf("SetSetting mutate: %v", err)
	}
	_ = st.Close()

	badFile := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(badFile, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write badFile: %v", err)
	}
	if _, _, err := RestoreDatabaseFromPath(ctx, dbPath, badFile); err == nil {
		t.Fatal("expected restore of non-SQLite file to fail")
	}

	linkPath := filepath.Join(dir, "backup-link.db")
	if err := os.Symlink(backupPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, _, err := RestoreDatabaseFromPath(ctx, dbPath, linkPath); err == nil {
		t.Fatal("expected restore from symlink to fail")
	}
	if _, _, err := RestoreDatabaseFromPath(ctx, dbPath, dir); err == nil {
		t.Fatal("expected restore from directory to fail")
	}

	foreignDB := filepath.Join(dir, "foreign.db")
	fdb, err := sql.Open("sqlite", "file:"+foreignDB)
	if err != nil {
		t.Fatalf("open foreignDB: %v", err)
	}
	_, _ = fdb.ExecContext(ctx, "CREATE TABLE other (id INTEGER PRIMARY KEY)")
	_ = fdb.Close()
	if _, _, err := RestoreDatabaseFromPath(ctx, dbPath, foreignDB); err == nil {
		t.Fatal("expected restore of foreign SQLite DB to fail")
	}

	check, err := store.OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	val, _, _ := check.GetSetting(ctx, store.SettingPublicHost)
	_ = check.Close()
	if val != "after-backup.example.com" {
		t.Fatalf("failed restore modified live DB: got %q", val)
	}

	_ = os.WriteFile(dbPath+"-wal", []byte("stale"), 0o600)
	_ = os.WriteFile(dbPath+"-shm", []byte("stale"), 0o600)

	bakPath, versions, err := RestoreDatabaseFromPath(ctx, dbPath, backupPath)
	if err != nil {
		t.Fatalf("RestoreDatabaseFromPath: %v", err)
	}
	if bakPath == "" || !strings.Contains(filepath.Base(bakPath), ".pre-restore-") {
		t.Fatalf("expected .pre-restore-*.bak path, got %q", bakPath)
	}
	if len(versions) == 0 {
		t.Fatal("expected migration versions from restored DB")
	}
	if _, err := os.Stat(dbPath + "-wal"); !os.IsNotExist(err) {
		t.Fatal("expected stale -wal to be removed")
	}
	if _, err := os.Stat(dbPath + "-shm"); !os.IsNotExist(err) {
		t.Fatal("expected stale -shm to be removed")
	}

	restored, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen restored DB: %v", err)
	}
	defer restored.Close()
	restoredVal, _, _ := restored.GetSetting(ctx, store.SettingPublicHost)
	if restoredVal != "before-restore.example.com" {
		t.Fatalf("expected restored value before-restore.example.com, got %q", restoredVal)
	}
}

func TestFailClosedReferencesAndSetOutboundEnabledNoOp(t *testing.T) {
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
	defer st.Close()
	app := NewApp(st, paths, nil, nil)

	ob, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-1", Type: "direct", Enabled: true})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	_, err = st.DB().ExecContext(ctx, "UPDATE outbounds SET updated_at = 1000 WHERE id = ?", ob.ID)
	if err != nil {
		t.Fatalf("pin updated_at: %v", err)
	}
	noop, err := app.SetOutboundEnabled(ctx, ob.ID, true)
	if err != nil {
		t.Fatalf("SetOutboundEnabled no-op: %v", err)
	}
	if noop.UpdatedAt != 1000 {
		t.Fatalf("expected no-op to preserve updated_at=1000, got %d", noop.UpdatedAt)
	}

}

func TestDoctorHealthyAndFailures(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "muid-")
	if err != nil {
		t.Fatalf("mkdirtemp sock: %v", err)
	}
	defer os.RemoveAll(sockDir)
	_ = os.Chmod(sockDir, 0o700)

	paths := config.DefaultPaths(filepath.Join(base, "data"), sockDir, "echo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	_, err = st.CreateCertificate(ctx, store.Certificate{
		Name:              "expiring-cert",
		Source:            "self_signed",
		CertPEM:           "pem",
		KeyPEM:            "key",
		FingerprintSHA256: "abc",
		CommonName:        "example.com",
		ExpiresAt:         time.Now().Add(5 * 24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	_ = st.Close()

	safeCfg := "mode: rule\nlog-level: info\nipv6: true\nallow-lan: false\nexternal-controller-unix: " + paths.SocketPath + "\nrules:\n  - MATCH,DIRECT\n"
	if err := os.WriteFile(paths.ConfigPath, []byte(safeCfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ln, err := net.Listen("unix", paths.SocketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	_ = os.Chmod(paths.SocketPath, 0o600)

	report := RunDoctor(ctx, paths, fakeDoctorValidator{}, fakeDoctorController{}, time.Now())
	if !report.OK || report.Failed != 0 {
		t.Fatalf("expected healthy doctor report (warnings allowed), got %+v", report)
	}
	if report.Warnings == 0 {
		t.Fatalf("expected at least 1 warning (expiring cert / echo binary), got %+v", report)
	}

	unsafeCfg := "allow-lan: true\nexternal-controller: 0.0.0.0:9090\n"
	if err := os.WriteFile(paths.ConfigPath, []byte(unsafeCfg), 0o600); err != nil {
		t.Fatalf("write unsafe config: %v", err)
	}
	badReport := RunDoctor(ctx, paths, fakeDoctorValidator{}, fakeDoctorController{}, time.Now())
	if badReport.OK || badReport.Failed == 0 {
		t.Fatalf("expected security boundary check to fail, got %+v", badReport)
	}
}

func TestChangePasswordRemovesInitialPasswordFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	app := NewApp(st, paths, nil, nil)
	initPW, created, err := app.EnsureAdminInitialized(ctx)
	if err != nil || !created {
		t.Fatalf("EnsureAdminInitialized: created=%v err=%v", created, err)
	}
	pwFile := filepath.Join(paths.DataDir, InitialAdminPasswordFile)
	if err := os.WriteFile(pwFile, []byte(initPW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := app.ChangePassword(ctx, "keep", initPW, "NewStrongPass!123"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, err := os.Stat(pwFile); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted after ChangePassword", pwFile)
	}
	if err := app.ChangePassword(ctx, "keep", "NewStrongPass!123", "AnotherStrongPass!456"); err != nil {
		t.Fatalf("second ChangePassword failed with absent file: %v", err)
	}
}

func TestPublicHostIPv6SettingsAndUserLinks(t *testing.T) {
	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)

	for _, bad := range []string{"203.0.113.10", "::ffff:203.0.113.10", "https://[::1]", "not-an-ip", "[2001:db8::10", "fe80::1%eth0"} {
		v := bad
		_, err := app.UpdateSettings(ctx, UpdateSettingsInput{PublicHostIPv6: &v})
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
			t.Fatalf("expected CodeValidationError for public_host_ipv6=%q, got %v", bad, err)
		}
	}

	in, err := app.CreateInbound(ctx, store.Inbound{
		Name: "ss-v6", Protocol: protocol.TypeSS2022, Listen: "::", Port: 28388, Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	u, err := app.CreateUser(ctx, "dualstack", "", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{in.ID}); err != nil {
		t.Fatalf("ReplaceUserInbounds: %v", err)
	}

	h4 := "203.0.113.10"
	h6Empty := ""
	if _, err := app.UpdateSettings(ctx, UpdateSettingsInput{PublicHost: &h4, PublicHostIPv6: &h6Empty}); err != nil {
		t.Fatalf("UpdateSettings v4: %v", err)
	}
	if _, err := app.UserLinksForFamily(ctx, u.ID, "fallback.local", "ipv6"); err == nil {
		t.Fatal("expected error requesting ipv6 links while public_host_ipv6 is unset")
	}

	h6Bracketed := "[2001:db8::10]"
	updated, err := app.UpdateSettings(ctx, UpdateSettingsInput{PublicHostIPv6: &h6Bracketed})
	if err != nil {
		t.Fatalf("UpdateSettings v6: %v", err)
	}
	if updated.PublicHostIPv6 != "2001:db8::10" {
		t.Fatalf("expected canonical 2001:db8::10, got %q", updated.PublicHostIPv6)
	}
	st, err := app.SystemStatus(ctx)
	if err != nil {
		t.Fatalf("SystemStatus: %v", err)
	}
	if st.PublicHostIPv6 != "2001:db8::10" {
		t.Fatalf("expected SystemStatus.PublicHostIPv6=2001:db8::10, got %q", st.PublicHostIPv6)
	}

	linksDefault, err := app.UserLinks(ctx, u.ID, "fallback.local")
	if err != nil || len(linksDefault) != 1 || !strings.Contains(linksDefault[0].ShareLink, "@203.0.113.10:28388#") {
		t.Fatalf("default links unexpected: err=%v links=%+v", err, linksDefault)
	}
	linksV6, err := app.UserLinksForFamily(ctx, u.ID, "fallback.local", "ipv6")
	if err != nil || len(linksV6) != 1 || !strings.Contains(linksV6[0].ShareLink, "@[2001:db8::10]:28388#") {
		t.Fatalf("ipv6 links unexpected: err=%v links=%+v", err, linksV6)
	}
	rawSubV6, err := app.RenderSubscriptionForFamily(ctx, u.SubToken, "raw", "fallback.local", "ipv6")
	if err != nil || !strings.Contains(rawSubV6, "@[2001:db8::10]:28388#") {
		t.Fatalf("ipv6 subscription unexpected: err=%v body=%q", err, rawSubV6)
	}

	h4BracketedV6 := "[2001:db8::20]"
	updated2, err := app.UpdateSettings(ctx, UpdateSettingsInput{PublicHost: &h4BracketedV6})
	if err != nil || updated2.PublicHost != "2001:db8::20" {
		t.Fatalf("expected bracketed public_host IPv6 normalized to 2001:db8::20, got %q err=%v", updated2.PublicHost, err)
	}
}
