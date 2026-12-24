package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

type RuleProvider struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	Behavior        string          `json:"behavior"`
	Format          string          `json:"format"`
	URL             string          `json:"url"`
	Path            string          `json:"path"`
	IntervalSeconds int             `json:"interval_seconds"`
	Proxy           string          `json:"proxy"`
	SizeLimit       int64           `json:"size_limit"`
	Payload         string          `json:"payload"`
	Enabled         bool            `json:"enabled"`
	UsedBy          []OutboundUsage `json:"used_by,omitempty"`
	CreatedAt       int64           `json:"created_at"`
	UpdatedAt       int64           `json:"updated_at"`
}

func scanRuleProvider(scan func(dest ...any) error) (RuleProvider, error) {
	var p RuleProvider
	var enabled int
	if err := scan(
		&p.ID, &p.Name, &p.Type, &p.Behavior, &p.Format,
		&p.URL, &p.Path, &p.IntervalSeconds, &p.Proxy, &p.SizeLimit, &p.Payload,
		&enabled, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return RuleProvider{}, err
	}
	p.Enabled = enabled == 1
	return p, nil
}

func (s *Store) ListRuleProviders(ctx context.Context, enabledOnly bool) ([]RuleProvider, error) {
	query := `
		SELECT id, name, type, behavior, format, url, path, interval_seconds, proxy, size_limit, payload, enabled, created_at, updated_at
		FROM rule_providers`
	if enabledOnly {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY id ASC`

	rows, err := s.readDB().QueryContext(ctx, query)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list rule providers", "check database integrity", err)
	}
	defer rows.Close()

	out := []RuleProvider{}
	for rows.Next() {
		p, err := scanRuleProvider(rows.Scan)
		if err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan rule provider row", "check database schema", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to read rule providers", "check database integrity", err)
	}
	return out, nil
}

func (s *Store) GetRuleProvider(ctx context.Context, id int64) (RuleProvider, error) {
	row := s.readDB().QueryRowContext(ctx, `
		SELECT id, name, type, behavior, format, url, path, interval_seconds, proxy, size_limit, payload, enabled, created_at, updated_at
		FROM rule_providers WHERE id = ?`, id)
	p, err := scanRuleProvider(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return RuleProvider{}, errs.New(errs.CodeNotFound, "rule provider not found", "verify the provider id exists", err)
	}
	if err != nil {
		return RuleProvider{}, errs.New(errs.CodeStoreError, "failed to load rule provider", "check database integrity", err)
	}
	return p, nil
}

func (s *Store) CreateRuleProvider(ctx context.Context, p RuleProvider) (RuleProvider, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO rule_providers
			(name, type, behavior, format, url, path, interval_seconds, proxy, size_limit, payload, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.Type, p.Behavior, p.Format, p.URL, p.Path,
		p.IntervalSeconds, p.Proxy, p.SizeLimit, p.Payload, boolInt(p.Enabled), now, now,
	)
	if err != nil {
		return RuleProvider{}, errs.New(errs.CodeConflict, "failed to create rule provider", "ensure provider name is unique and fields are valid", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return RuleProvider{}, errs.New(errs.CodeStoreError, "failed to read rule provider id", "check database integrity", err)
	}
	s.bumpConfig()
	return s.GetRuleProvider(ctx, id)
}

func (s *Store) UpdateRuleProvider(ctx context.Context, p RuleProvider) (RuleProvider, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE rule_providers
		SET name = ?, type = ?, behavior = ?, format = ?, url = ?, path = ?,
		    interval_seconds = ?, proxy = ?, size_limit = ?, payload = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		p.Name, p.Type, p.Behavior, p.Format, p.URL, p.Path,
		p.IntervalSeconds, p.Proxy, p.SizeLimit, p.Payload, boolInt(p.Enabled), now, p.ID,
	)
	if err != nil {
		return RuleProvider{}, errs.New(errs.CodeConflict, "failed to update rule provider", "ensure provider name is unique and fields are valid", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return RuleProvider{}, errs.New(errs.CodeNotFound, "rule provider not found", "verify the provider id exists", nil)
	}
	s.bumpConfig()
	return s.GetRuleProvider(ctx, p.ID)
}

func (s *Store) SetRuleProviderEnabled(ctx context.Context, id int64, enabled bool) (RuleProvider, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE rule_providers SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolInt(enabled), time.Now().Unix(), id,
	)
	if err != nil {
		return RuleProvider{}, errs.New(errs.CodeStoreError, "failed to update rule provider state", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return RuleProvider{}, errs.New(errs.CodeNotFound, "rule provider not found", "verify the provider id exists", nil)
	}
	s.bumpConfig()
	return s.GetRuleProvider(ctx, id)
}

func (s *Store) DeleteRuleProvider(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rule_providers WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete rule provider", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.New(errs.CodeNotFound, "rule provider not found", "verify the provider id exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) RestoreRuleProvider(ctx context.Context, p RuleProvider) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO rule_providers
			(id, name, type, behavior, format, url, path, interval_seconds, proxy, size_limit, payload, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Type, p.Behavior, p.Format, p.URL, p.Path,
		p.IntervalSeconds, p.Proxy, p.SizeLimit, p.Payload, boolInt(p.Enabled), p.CreatedAt, p.UpdatedAt,
	)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to restore rule provider", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}
