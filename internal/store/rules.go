package store

import (
	"context"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

const DefaultMatchOutbound = "DIRECT"

type Rule struct {
	Enabled   bool   `json:"enabled"`
	Type      string `json:"type"`
	Payload   string `json:"payload"`
	Outbound  string `json:"outbound"`
	NoResolve bool   `json:"no_resolve,omitempty"`
}

func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT enabled, type, payload, outbound, no_resolve
		FROM rules
		ORDER BY position ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list rules", "check database integrity", err)
	}
	defer rows.Close()

	out := []Rule{}
	for rows.Next() {
		var r Rule
		var enabled, noResolve int
		if err := rows.Scan(&enabled, &r.Type, &r.Payload, &r.Outbound, &noResolve); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan rule row", "check database schema", err)
		}
		r.Enabled = enabled == 1
		r.NoResolve = noResolve == 1
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to read rules", "check database integrity", err)
	}
	return out, nil
}

func (s *Store) CountRules(ctx context.Context) (int, error) {
	var count int
	if err := s.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM rules").Scan(&count); err != nil {
		return 0, errs.New(errs.CodeStoreError, "failed to count rules", "check database integrity", err)
	}
	return count, nil
}

func (s *Store) GetMatchOutbound(ctx context.Context) (string, error) {
	v, ok, err := s.GetSetting(ctx, SettingMatchOutbound)
	if err != nil {
		return "", err
	}
	if !ok || v == "" {
		return DefaultMatchOutbound, nil
	}
	return v, nil
}

func (s *Store) ReplaceRules(ctx context.Context, rules []Rule, matchOutbound string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin rules transaction", "check database write permissions", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM rules`); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to clear rules", "check database integrity", err)
	}
	if len(rules) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rules (position, enabled, type, payload, outbound, no_resolve)
			VALUES (?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to prepare rule insert", "check database schema", err)
		}
		for i, r := range rules {
			if _, err := stmt.ExecContext(ctx, i+1, boolInt(r.Enabled), r.Type, r.Payload, r.Outbound, boolInt(r.NoResolve)); err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				return errs.New(errs.CodeStoreError, "failed to save rule", "check database integrity", err)
			}
		}
		_ = stmt.Close()
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, SettingMatchOutbound, matchOutbound, time.Now().Unix()); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to save MATCH outbound", "check database write permissions", err)
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit rules", "check disk space and database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
