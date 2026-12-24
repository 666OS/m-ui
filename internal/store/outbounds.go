package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/666OS/m-ui/internal/errs"
)

func isSQLiteUniqueConstraint(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code()
		return code == sqlite3.SQLITE_CONSTRAINT_UNIQUE || code == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
	}
	return false
}

func (s *Store) outboundNameExistsCI(ctx context.Context, name string, excludeID int64) (bool, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM outbounds WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1`,
		name, excludeID,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, errs.New(errs.CodeStoreError, "failed to check outbound name uniqueness", "check database integrity", err)
	}
	return true, nil
}

type OutboundUsage struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Protocol string `json:"protocol,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type Outbound struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Server     string          `json:"server"`
	Port       int             `json:"port"`
	ConfigJSON string          `json:"config_json"`
	Enabled    bool            `json:"enabled"`
	Note       string          `json:"note"`
	CreatedAt  int64           `json:"created_at"`
	UpdatedAt  int64           `json:"updated_at"`
	UsedBy     []OutboundUsage `json:"used_by"`
}

func (s *Store) CreateOutbound(ctx context.Context, ob Outbound) (Outbound, error) {
	now := time.Now().Unix()
	enabledInt := 0
	if ob.Enabled {
		enabledInt = 1
	}
	if ob.ConfigJSON == "" {
		ob.ConfigJSON = "{}"
	}
	exists, err := s.outboundNameExistsCI(ctx, ob.Name, 0)
	if err != nil {
		return Outbound{}, err
	}
	if exists {
		return Outbound{}, errs.New(errs.CodeConflict, "an outbound with that name already exists", "choose a unique outbound name", nil)
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO outbounds (name, type, server, port, config_json, enabled, note, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ob.Name, ob.Type, ob.Server, ob.Port, ob.ConfigJSON, enabledInt, ob.Note, now, now)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return Outbound{}, errs.New(errs.CodeConflict, "an outbound with that name already exists", "choose a unique outbound name", err)
		}
		return Outbound{}, errs.New(errs.CodeStoreError, "failed to create outbound", "check database integrity", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Outbound{}, errs.New(errs.CodeStoreError, "failed to read outbound id", "check sqlite driver", err)
	}
	ob.ID = id
	ob.CreatedAt = now
	ob.UpdatedAt = now
	if ob.UsedBy == nil {
		ob.UsedBy = []OutboundUsage{}
	}
	s.bumpConfig()
	return ob, nil
}

func (s *Store) GetOutbound(ctx context.Context, id int64) (Outbound, error) {
	var ob Outbound
	var enabledInt int
	err := s.readDB().QueryRowContext(ctx, `
		SELECT id, name, type, server, port, config_json, enabled, note, created_at, updated_at
		FROM outbounds WHERE id = ?
	`, id).Scan(&ob.ID, &ob.Name, &ob.Type, &ob.Server, &ob.Port, &ob.ConfigJSON, &enabledInt, &ob.Note, &ob.CreatedAt, &ob.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Outbound{}, errs.New(errs.CodeNotFound, "outbound not found", "verify the outbound exists", err)
	}
	if err != nil {
		return Outbound{}, errs.New(errs.CodeStoreError, "failed to load outbound", "check database integrity", err)
	}
	ob.Enabled = enabledInt == 1
	ob.UsedBy = []OutboundUsage{}
	return ob, nil
}

func (s *Store) ListOutbounds(ctx context.Context, onlyEnabled bool) ([]Outbound, error) {
	query := `SELECT id, name, type, server, port, config_json, enabled, note, created_at, updated_at FROM outbounds`
	if onlyEnabled {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY name ASC, id ASC`

	rows, err := s.readDB().QueryContext(ctx, query)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list outbounds", "check database integrity", err)
	}
	defer rows.Close()

	out := []Outbound{}
	for rows.Next() {
		var ob Outbound
		var enabledInt int
		if err := rows.Scan(&ob.ID, &ob.Name, &ob.Type, &ob.Server, &ob.Port, &ob.ConfigJSON, &enabledInt, &ob.Note, &ob.CreatedAt, &ob.UpdatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan outbound row", "check database schema", err)
		}
		ob.Enabled = enabledInt == 1
		ob.UsedBy = []OutboundUsage{}
		out = append(out, ob)
	}
	return out, rows.Err()
}

func (s *Store) UpdateOutbound(ctx context.Context, ob Outbound) (Outbound, error) {
	now := time.Now().Unix()
	enabledInt := 0
	if ob.Enabled {
		enabledInt = 1
	}
	if ob.ConfigJSON == "" {
		ob.ConfigJSON = "{}"
	}
	exists, err := s.outboundNameExistsCI(ctx, ob.Name, ob.ID)
	if err != nil {
		return Outbound{}, err
	}
	if exists {
		return Outbound{}, errs.New(errs.CodeConflict, "an outbound with that name already exists", "choose a unique outbound name", nil)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE outbounds
		SET name = ?, type = ?, server = ?, port = ?, config_json = ?, enabled = ?, note = ?, updated_at = ?
		WHERE id = ?
	`, ob.Name, ob.Type, ob.Server, ob.Port, ob.ConfigJSON, enabledInt, ob.Note, now, ob.ID)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return Outbound{}, errs.New(errs.CodeConflict, "an outbound with that name already exists", "choose a unique outbound name", err)
		}
		return Outbound{}, errs.New(errs.CodeStoreError, "failed to update outbound", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Outbound{}, errs.New(errs.CodeNotFound, "outbound not found", "verify the outbound exists", nil)
	}
	ob.UpdatedAt = now
	if ob.UsedBy == nil {
		ob.UsedBy = []OutboundUsage{}
	}
	s.bumpConfig()
	return ob, nil
}

func (s *Store) DeleteOutbound(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM outbounds WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete outbound", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.New(errs.CodeNotFound, "outbound not found", "verify the outbound exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) RestoreOutbound(ctx context.Context, ob Outbound) error {
	enabledInt := 0
	if ob.Enabled {
		enabledInt = 1
	}
	if ob.ConfigJSON == "" {
		ob.ConfigJSON = "{}"
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO outbounds (id, name, type, server, port, config_json, enabled, note, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ob.ID, ob.Name, ob.Type, ob.Server, ob.Port, ob.ConfigJSON, enabledInt, ob.Note, ob.CreatedAt, ob.UpdatedAt); err != nil {
		return errs.New(errs.CodeStoreError, "failed to restore outbound record", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) CountOutbounds(ctx context.Context) (int, error) {
	var count int
	if err := s.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM outbounds").Scan(&count); err != nil {
		return 0, errs.New(errs.CodeStoreError, "failed to count outbounds", "check database integrity", err)
	}
	return count, nil
}
