package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

type ProxyGroup struct {
	ID          int64
	Name        string
	Type        string
	ProxiesJSON string
	OptionsJSON string
	CreatedAt   int64
	UpdatedAt   int64
}

const proxyGroupCols = `id, name, type, proxies_json, options_json, created_at, updated_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanProxyGroup(r rowScanner) (ProxyGroup, error) {
	var g ProxyGroup
	err := r.Scan(&g.ID, &g.Name, &g.Type, &g.ProxiesJSON, &g.OptionsJSON, &g.CreatedAt, &g.UpdatedAt)
	return g, err
}

func proxyGroupNameConflict(cause error) error {
	return errs.New(errs.CodeConflict, "a proxy group with that name already exists", "choose a unique name", cause)
}

func (s *Store) CreateProxyGroup(ctx context.Context, g ProxyGroup) (ProxyGroup, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO proxy_groups (name, type, proxies_json, options_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, g.Name, g.Type, g.ProxiesJSON, g.OptionsJSON, now, now)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return ProxyGroup{}, proxyGroupNameConflict(err)
		}
		return ProxyGroup{}, errs.New(errs.CodeStoreError, "failed to create proxy group", "check database integrity", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ProxyGroup{}, errs.New(errs.CodeStoreError, "failed to read proxy group id", "check sqlite driver", err)
	}
	g.ID, g.CreatedAt, g.UpdatedAt = id, now, now
	s.bumpConfig()
	return g, nil
}

func (s *Store) GetProxyGroup(ctx context.Context, id int64) (ProxyGroup, error) {
	g, err := scanProxyGroup(s.readDB().QueryRowContext(ctx, `SELECT `+proxyGroupCols+` FROM proxy_groups WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ProxyGroup{}, errs.New(errs.CodeNotFound, "proxy group not found", "verify the proxy group exists", err)
	}
	if err != nil {
		return ProxyGroup{}, errs.New(errs.CodeStoreError, "failed to load proxy group", "check database integrity", err)
	}
	return g, nil
}

func (s *Store) ListProxyGroups(ctx context.Context) ([]ProxyGroup, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT `+proxyGroupCols+` FROM proxy_groups ORDER BY name ASC, id ASC`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list proxy groups", "check database integrity", err)
	}
	defer rows.Close()
	out := []ProxyGroup{}
	for rows.Next() {
		g, err := scanProxyGroup(rows)
		if err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan proxy group row", "check database schema", err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) UpdateProxyGroup(ctx context.Context, g ProxyGroup) (ProxyGroup, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE proxy_groups SET name = ?, type = ?, proxies_json = ?, options_json = ?, updated_at = ? WHERE id = ?
	`, g.Name, g.Type, g.ProxiesJSON, g.OptionsJSON, now, g.ID)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return ProxyGroup{}, proxyGroupNameConflict(err)
		}
		return ProxyGroup{}, errs.New(errs.CodeStoreError, "failed to update proxy group", "check database integrity", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ProxyGroup{}, errs.New(errs.CodeNotFound, "proxy group not found", "verify the proxy group exists", nil)
	}
	g.UpdatedAt = now
	s.bumpConfig()
	return g, nil
}

func (s *Store) DeleteProxyGroup(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM proxy_groups WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete proxy group", "check database integrity", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.CodeNotFound, "proxy group not found", "verify the proxy group exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) RestoreProxyGroupSnapshot(ctx context.Context, g ProxyGroup) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE proxy_groups SET name = ?, type = ?, proxies_json = ?, options_json = ?, updated_at = ? WHERE id = ?
	`, g.Name, g.Type, g.ProxiesJSON, g.OptionsJSON, g.UpdatedAt, g.ID)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to rollback proxy group", "check database integrity", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errs.New(errs.CodeNotFound, "proxy group not found", "verify the proxy group exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) RestoreProxyGroup(ctx context.Context, g ProxyGroup) error {
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO proxy_groups (id, name, type, proxies_json, options_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, g.ID, g.Name, g.Type, g.ProxiesJSON, g.OptionsJSON, g.CreatedAt, g.UpdatedAt); err != nil {
		return errs.New(errs.CodeStoreError, "failed to restore proxy group", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) CountProxyGroups(ctx context.Context) (int, error) {
	var n int
	if err := s.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM proxy_groups").Scan(&n); err != nil {
		return 0, errs.New(errs.CodeStoreError, "failed to count proxy groups", "check database integrity", err)
	}
	return n, nil
}
