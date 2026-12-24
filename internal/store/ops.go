package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

var sqliteHeader = []byte("SQLite format 3\x00")

var requiredCoreTables = []string{
	"schema_migrations",
	"settings",
	"certificates",
	"inbounds",
	"users",
	"inbound_users",
}

func (s *Store) IntegrityCheck(ctx context.Context) error {
	var res string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&res); err != nil {
		return errs.New(errs.CodeStoreError, "failed to run sqlite integrity_check", "inspect database file and disk health", err)
	}
	if !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return errs.New(errs.CodeStoreError, fmt.Sprintf("sqlite integrity_check failed: %s", res), "restore from a healthy backup using m-ui restore", nil)
	}
	return nil
}

func (s *Store) SchemaVersions(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version ASC")
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to query schema_migrations", "check database schema integrity", err)
	}
	defer rows.Close()

	versions := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan schema migration version", "check database schema integrity", err)
		}
		versions = append(versions, v)
	}
	return versions, rows.Err()
}

func (s *Store) VacuumInto(ctx context.Context, dstPath string) error {
	clean := filepath.Clean(dstPath)
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", clean); err != nil {
		return errs.New(errs.CodeStoreError, "failed to create consistent sqlite backup", "check disk space and backup directory permissions", err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to secure backup file permissions", "check ownership of backup directory", err)
	}
	return nil
}

func CheckSQLiteHeader(filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return errs.New(errs.CodeValidationError, "cannot open backup file", "verify the file path exists and is readable", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return errs.New(errs.CodeValidationError, "cannot stat backup file", "verify the file path is valid", err)
	}
	if !info.Mode().IsRegular() {
		return errs.New(errs.CodeValidationError, "backup path must be a regular file", "provide a path to an m-ui .db backup file", nil)
	}
	hdr := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(f, hdr); err != nil {
		return errs.New(errs.CodeValidationError, "backup file is not a valid SQLite database", "provide an intact .db backup created by m-ui", err)
	}
	if !bytes.Equal(hdr, sqliteHeader) {
		return errs.New(errs.CodeValidationError, "backup file header is not SQLite format 3", "provide an intact .db backup created by m-ui", nil)
	}
	return nil
}

func ValidateBackupFile(ctx context.Context, filePath string) ([]string, error) {
	if err := CheckSQLiteHeader(filePath); err != nil {
		return nil, err
	}

	abs, err := filepath.Abs(filePath)
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "invalid backup file path", "provide a valid file path", err)
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", abs)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "failed to open backup sqlite database", "ensure the file is a valid SQLite backup", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); err != nil {
		return nil, errs.New(errs.CodeValidationError, "backup sqlite integrity_check failed", "the backup file appears corrupted; choose a different backup", err)
	}
	if !strings.EqualFold(strings.TrimSpace(integrity), "ok") {
		return nil, errs.New(errs.CodeValidationError, fmt.Sprintf("backup integrity_check failed: %s", integrity), "the backup file appears corrupted; choose a different backup", nil)
	}

	rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "failed to inspect backup database schema", "ensure the file is an m-ui backup database", err)
	}
	tables := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, errs.New(errs.CodeValidationError, "failed to scan backup table list", "ensure the file is an m-ui backup database", err)
		}
		tables[name] = true
	}
	_ = rows.Close()

	var missing []string
	for _, t := range requiredCoreTables {
		if !tables[t] {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		return nil, errs.New(
			errs.CodeValidationError,
			"backup database is missing required m-ui tables: "+strings.Join(missing, ", "),
			"provide a backup created by m-ui",
			nil,
		)
	}

	mRows, err := db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version ASC")
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "failed to read schema_migrations from backup", "ensure the file is a valid m-ui backup", err)
	}
	defer mRows.Close()

	versions := []string{}
	for mRows.Next() {
		var v string
		if err := mRows.Scan(&v); err != nil {
			return nil, errs.New(errs.CodeValidationError, "failed to scan schema migration version", "ensure the file is a valid m-ui backup", err)
		}
		versions = append(versions, v)
	}
	return versions, mRows.Err()
}

func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to open sqlite database read-only", "check file permissions", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, errs.New(errs.CodeStoreError, "failed to ping sqlite database", "check file permissions and integrity", err)
	}
	return &Store{db: db}, nil
}
