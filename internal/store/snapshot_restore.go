package store

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

func (s *Store) RestoreFromSnapshot(ctx context.Context, snapshotPath string) error {
	info, err := os.Lstat(snapshotPath)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to stat snapshot database", "verify snapshot file exists and is readable", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errs.New(errs.CodeValidationError, "refusing to restore from symlink or non-regular file", "provide a regular SQLite backup file", nil)
	}
	if _, err := ValidateBackupFile(ctx, snapshotPath); err != nil {
		return err
	}
	escaped := strings.ReplaceAll(snapshotPath, "'", "''")
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to acquire sqlite connection for restore", "retry undo", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, fmt.Sprintf("ATTACH DATABASE '%s' AS snap;", escaped)); err != nil {
		return errs.New(errs.CodeStoreError, "failed to attach snapshot database", "verify snapshot file exists and is readable", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "DETACH DATABASE snap;")
	}()

	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to pause foreign key checks for restore", "retry undo", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON;")
	}()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to start restore transaction", "retry undo", err)
	}
	tables := []string{
		"inbound_users",
		"rules",
		"rule_providers",
		"proxy_groups",
		"outbounds",
		"inbounds",
		"users",
		"certificates",
		"traffic_daily",
		"settings",
	}
	for _, tbl := range tables {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("DELETE FROM main.%s;", tbl)); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, fmt.Sprintf("failed to clear table %s during restore", tbl), "check snapshot schema compatibility", err)
		}
	}
	for i := len(tables) - 1; i >= 0; i-- {
		tbl := tables[i]
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO main.%s SELECT * FROM snap.%s;", tbl, tbl)); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, fmt.Sprintf("failed to restore table %s from snapshot", tbl), "check snapshot schema compatibility", err)
		}
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to commit snapshot restore", "retry undo", err)
	}
	s.bumpConfig()
	s.bumpTraffic()
	return nil
}
