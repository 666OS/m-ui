package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenPragmasAndIdempotentMigration(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "m-ui.db")

	s, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	var journalMode string
	if err := s.DB().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var fk int
	if err := s.DB().QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	var busyTimeout int
	if err := s.DB().QueryRowContext(ctx, "PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d", busyTimeout)
	}

	inbounds, users, err := s.Counts(ctx)
	if err != nil {
		t.Fatalf("Counts failed: %v", err)
	}
	if inbounds != 0 || users != 0 {
		t.Fatalf("expected zero-preset DB (0 inbounds, 0 users), got %d/%d", inbounds, users)
	}

	for _, table := range []string{"settings", "certificates", "inbounds", "users", "inbound_users", "outbounds", "rules"} {
		var name string
		err := s.DB().QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %s to exist: %v", table, err)
		}
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	s2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	defer s2.Close()

	var migrationsCount int
	if err := s2.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migrationsCount); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if migrationsCount != 1 {
		t.Fatalf("expected 1 applied migration, got %d", migrationsCount)
	}
}

func TestConstraintsAndReservedColumns(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "constraints.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	_, err = s.DB().ExecContext(ctx, `
		INSERT INTO users (username, sub_token, created_at, updated_at)
		VALUES ('alice/bob', 'tok-bad', 1, 1)
	`)
	if err == nil {
		t.Fatal("expected username containing '/' to fail CHECK constraint")
	}

	res, err := s.DB().ExecContext(ctx, `
		INSERT INTO users (username, sub_token, created_at, updated_at)
		VALUES ('alice', 'tok-alice', 1, 1)
	`)
	if err != nil {
		t.Fatalf("insert valid user: %v", err)
	}
	userID, _ := res.LastInsertId()

	var quota, expires any
	var up, down int64
	if err := s.DB().QueryRowContext(ctx, `
		SELECT quota_bytes, expires_at, traffic_up, traffic_down FROM users WHERE id = ?
	`, userID).Scan(&quota, &expires, &up, &down); err != nil {
		t.Fatalf("query reserved columns: %v", err)
	}
	if quota != nil || expires != nil || up != 0 || down != 0 {
		t.Fatalf("unexpected reserved defaults: quota=%v expires=%v up=%d down=%d", quota, expires, up, down)
	}

	_, err = s.DB().ExecContext(ctx, `
		INSERT INTO inbound_users (inbound_id, user_id, inbound_key, created_at)
		VALUES (9999, ?, 'alice', 1)
	`, userID)
	if err == nil {
		t.Fatal("expected foreign key violation on invalid inbound_id")
	}

	inRes, err := s.DB().ExecContext(ctx, `
		INSERT INTO inbounds (name, protocol, port, created_at, updated_at)
		VALUES ('vless-1', 'vless', 443, 1, 1)
	`)
	if err != nil {
		t.Fatalf("insert inbound: %v", err)
	}
	inboundID, _ := inRes.LastInsertId()

	if _, err := s.DB().ExecContext(ctx, `
		INSERT INTO inbound_users (inbound_id, user_id, inbound_key, created_at)
		VALUES (?, ?, 'alice', 1)
	`, inboundID, userID); err != nil {
		t.Fatalf("insert inbound_users: %v", err)
	}

	res2, err := s.DB().ExecContext(ctx, `
		INSERT INTO users (username, sub_token, created_at, updated_at)
		VALUES ('bob', 'tok-bob', 1, 1)
	`)
	if err != nil {
		t.Fatalf("insert bob: %v", err)
	}
	userID2, _ := res2.LastInsertId()
	if _, err := s.DB().ExecContext(ctx, `
		INSERT INTO inbound_users (inbound_id, user_id, inbound_key, created_at)
		VALUES (?, ?, 'alice', 1)
	`, inboundID, userID2); err == nil {
		t.Fatal("expected duplicate inbound_key constraint violation")
	}
}

func TestPruneAuditLogs(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	for i := 0; i < 12; i++ {
		if err := s.CreateAuditLog(ctx, AuditLog{
			Source: "api",
			Action: "test",
			Target: "t",
		}); err != nil {
			t.Fatalf("CreateAuditLog %d: %v", i, err)
		}
	}

	deleted, err := s.PruneAuditLogs(ctx, 20)
	if err != nil || deleted != 0 {
		t.Fatalf("expected 0 deleted when below cap, got deleted=%d err=%v", deleted, err)
	}

	deleted, err = s.PruneAuditLogs(ctx, 5)
	if err != nil || deleted != 7 {
		t.Fatalf("expected 7 deleted when pruning 12->5, got deleted=%d err=%v", deleted, err)
	}
	rows, err := s.ListAuditLogs(ctx, 50, "")
	if err != nil || len(rows) != 5 {
		t.Fatalf("expected 5 remaining audit logs, got len=%d err=%v", len(rows), err)
	}
	if rows[0].ID != 12 || rows[4].ID != 8 {
		t.Fatalf("expected newest IDs 12..8 retained, got %d..%d", rows[0].ID, rows[4].ID)
	}
}
