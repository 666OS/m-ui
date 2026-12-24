package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

type APIToken struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	TokenHash   string `json:"-"`
	TokenPrefix string `json:"token_prefix"`
	Role        string `json:"role"`
	ExpiresAt   *int64 `json:"expires_at,omitempty"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	LastUsedAt  *int64 `json:"last_used_at,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

type AuditLog struct {
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	TokenName string `json:"token_name,omitempty"`
	Action    string `json:"action"`
	Target    string `json:"target,omitempty"`
	Summary   string `json:"summary,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

const apiTokenCols = `id, name, token_hash, token_prefix, role, expires_at, revoked_at, last_used_at, created_at`

func scanAPIToken(r rowScanner) (APIToken, error) {
	var t APIToken
	var exp, rev, used sql.NullInt64
	if err := r.Scan(&t.ID, &t.Name, &t.TokenHash, &t.TokenPrefix, &t.Role, &exp, &rev, &used, &t.CreatedAt); err != nil {
		return APIToken{}, err
	}
	if exp.Valid {
		v := exp.Int64
		t.ExpiresAt = &v
	}
	if rev.Valid {
		v := rev.Int64
		t.RevokedAt = &v
	}
	if used.Valid {
		v := used.Int64
		t.LastUsedAt = &v
	}
	return t, nil
}

func (s *Store) CreateAPIToken(ctx context.Context, t APIToken) (APIToken, error) {
	now := time.Now().Unix()
	var exp any
	if t.ExpiresAt != nil {
		exp = *t.ExpiresAt
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO api_tokens (name, token_hash, token_prefix, role, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, t.Name, t.TokenHash, t.TokenPrefix, t.Role, exp, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return APIToken{}, errs.New(errs.CodeConflict, "an API token with that name already exists", "choose a unique token name", err)
		}
		return APIToken{}, errs.New(errs.CodeStoreError, "failed to create API token", "check database integrity", err)
	}
	id, _ := res.LastInsertId()
	t.ID = id
	t.CreatedAt = now
	s.bumpToken()
	return t, nil
}

func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens ORDER BY id ASC`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list API tokens", "check database integrity", err)
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan API token", "check database schema", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetAPITokenByHash(ctx context.Context, hash string) (APIToken, error) {
	t, err := scanAPIToken(s.readDB().QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens WHERE token_hash = ?`, hash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return APIToken{}, errs.New(errs.CodeUnauthorized, "invalid API token", "verify the Bearer token value", err)
		}
		return APIToken{}, errs.New(errs.CodeStoreError, "failed to query API token", "check database integrity", err)
	}
	return t, nil
}

func (s *Store) RevokeAPIToken(ctx context.Context, id int64) (APIToken, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now, id)
	if err != nil {
		return APIToken{}, errs.New(errs.CodeStoreError, "failed to revoke API token", "check database integrity", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return APIToken{}, errs.New(errs.CodeNotFound, "API token not found", "run 'm-ui token list --json' to see available tokens", nil)
	}
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens WHERE id = ?`, id))
	if err != nil {
		return APIToken{}, errs.New(errs.CodeStoreError, "failed to reload API token", "retry command", err)
	}
	s.bumpToken()
	return t, nil
}

func (s *Store) TouchAPITokenLastUsed(ctx context.Context, id int64, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now, id)
	return err
}

func (s *Store) TouchAPITokenLastUsedBatch(ctx context.Context, used map[int64]int64) error {
	if len(used) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin token usage transaction", "check database lock state", err)
	}
	stmt, err := tx.PrepareContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare token usage update", "check database schema", err)
	}
	defer stmt.Close()
	for id, ts := range used {
		if _, err := stmt.ExecContext(ctx, ts, id); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to update token last_used_at", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit token usage update", "check database integrity", err)
	}
	return nil
}

const MaxAuditLogRows = 10000

func (s *Store) PruneAuditLogs(ctx context.Context, keep int) (int64, error) {
	if keep <= 0 {
		keep = MaxAuditLogRows
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM audit_logs
		WHERE id <= (
			SELECT id FROM audit_logs
			ORDER BY id DESC
			LIMIT 1 OFFSET ?
		)
	`, keep)
	if err != nil {
		return 0, errs.New(errs.CodeStoreError, "failed to prune audit logs", "check database integrity", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) CreateAuditLog(ctx context.Context, entry AuditLog) error {
	now := entry.CreatedAt
	if now == 0 {
		now = time.Now().Unix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (source, token_name, action, target, summary, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, entry.Source, entry.TokenName, entry.Action, entry.Target, entry.Summary, now)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, limit int, source string) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	var (
		rows *sql.Rows
		err  error
	)
	source = strings.TrimSpace(strings.ToLower(source))
	if source != "" {
		rows, err = s.readDB().QueryContext(ctx, `
			SELECT id, source, token_name, action, target, summary, created_at
			FROM audit_logs
			WHERE source = ?
			ORDER BY id DESC
			LIMIT ?
		`, source, limit)
	} else {
		rows, err = s.readDB().QueryContext(ctx, `
			SELECT id, source, token_name, action, target, summary, created_at
			FROM audit_logs
			ORDER BY id DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to query audit logs", "check database integrity", err)
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.Source, &a.TokenName, &a.Action, &a.Target, &a.Summary, &a.CreatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan audit log row", "check database schema", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListRecentAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 5
	}
	if limit > 50 {
		limit = 50
	}
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT id, source, action, target, created_at
		FROM audit_logs
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to query recent audit logs", "check database integrity", err)
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.Source, &a.Action, &a.Target, &a.CreatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan audit log row", "check database schema", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
