package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	_ "modernc.org/sqlite"

	"github.com/666OS/m-ui/internal/errs"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Store struct {
	db         *sql.DB
	ro         *sql.DB
	configSeq  atomic.Uint64
	tokenSeq   atomic.Uint64
	trafficSeq atomic.Uint64
}

func (s *Store) ConfigSeq() uint64  { return s.configSeq.Load() }
func (s *Store) TokenSeq() uint64   { return s.tokenSeq.Load() }
func (s *Store) TrafficSeq() uint64 { return s.trafficSeq.Load() }

func (s *Store) bumpConfig()  { s.configSeq.Add(1) }
func (s *Store) bumpToken()   { s.tokenSeq.Add(1) }
func (s *Store) bumpTraffic() { s.trafficSeq.Add(1) }

func (s *Store) readDB() *sql.DB {
	if s.ro != nil {
		return s.ro
	}
	return s.db
}

func Open(ctx context.Context, path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-8000)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to open sqlite database", "check data directory permissions and disk space", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, errs.New(errs.CodeStoreError, "failed to ping sqlite database", "verify sqlite file is readable and writable", err)
	}

	s := &Store{db: db}
	if err := s.enforcePragmas(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_audit_logs_source_id ON audit_logs (source, id DESC);`)

	if path != "" && path != ":memory:" && !strings.HasPrefix(path, "file::memory:") {
		roDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-4000)", path)
		if ro, err := sql.Open("sqlite", roDSN); err == nil {
			ro.SetMaxOpenConns(4)
			ro.SetMaxIdleConns(4)
			if err := ro.PingContext(ctx); err == nil {
				s.ro = ro
			} else {
				_ = ro.Close()
			}
		}
	}
	return s, nil
}

func (s *Store) Close() error {
	var roErr error
	if s.ro != nil {
		roErr = s.ro.Close()
	}
	err := s.db.Close()
	if err != nil {
		return err
	}
	return roErr
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) enforcePragmas(ctx context.Context) error {
	var journalMode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL;").Scan(&journalMode); err != nil {
		return errs.New(errs.CodeStoreError, "failed to enable WAL mode", "ensure filesystem supports SQLite WAL locking", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return errs.New(errs.CodeStoreError, fmt.Sprintf("unexpected sqlite journal_mode %q", journalMode), "use a local POSIX filesystem for the SQLite database", nil)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA synchronous = NORMAL;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to set synchronous=NORMAL", "check sqlite driver configuration", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA temp_store = MEMORY;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to set temp_store=MEMORY", "check sqlite driver configuration", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA cache_size = -8000;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to set cache_size", "check sqlite driver configuration", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA busy_timeout = 5000;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to set busy_timeout", "check sqlite driver configuration", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = ON;"); err != nil {
		return errs.New(errs.CodeStoreError, "failed to enable foreign_keys", "check sqlite driver configuration", err)
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    TEXT PRIMARY KEY,
			applied_at INTEGER NOT NULL DEFAULT (unixepoch())
		);
	`); err != nil {
		return errs.New(errs.CodeStoreError, "failed to initialize schema_migrations table", "check database integrity", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to read embedded migrations", "rebuild binary with embedded SQL files", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var exists int
		err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", name).Scan(&exists)
		if err != nil {
			return errs.New(errs.CodeStoreError, "failed to query applied migrations", "check database integrity", err)
		}
		if exists > 0 {
			continue
		}

		sqlBytes, err := fs.ReadFile(migrationsFS, filepath.Join("migrations", name))
		if err != nil {
			return errs.New(errs.CodeStoreError, "failed to read migration "+name, "rebuild binary with embedded SQL files", err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return errs.New(errs.CodeStoreError, "failed to begin migration transaction", "check database write permissions", err)
		}
		if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to apply migration "+name, "inspect SQL migration syntax and existing schema", err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES (?)", name); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to record migration "+name, "check database write permissions", err)
		}
		if err := tx.Commit(); err != nil {
			return errs.New(errs.CodeStoreError, "failed to commit migration "+name, "check disk space and database integrity", err)
		}
	}
	return nil
}

func (s *Store) Counts(ctx context.Context) (inbounds int, users int, err error) {
	if err = s.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM inbounds").Scan(&inbounds); err != nil {
		return 0, 0, errs.New(errs.CodeStoreError, "failed to count inbounds", "check database integrity", err)
	}
	if err = s.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&users); err != nil {
		return 0, 0, errs.New(errs.CodeStoreError, "failed to count users", "check database integrity", err)
	}
	return inbounds, users, nil
}
