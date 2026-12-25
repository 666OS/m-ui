package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SettingAdminPasswordHash  = "admin_password_hash"
	SettingMustChangePassword = "must_change_password"
	SettingPublicHost         = "public_host"
	SettingPublicHostIPv6     = "public_host_ipv6"
	SettingWebPath            = "web_path"
	SettingSubPath            = "sub_path"
	SettingPublicURL          = "public_url"
	SettingLogLevel           = "log_level"
	SettingIPv6               = "ipv6"
	SettingMatchOutbound      = "match_outbound"
	SettingDNSJSON            = "dns_json"
	SettingSnifferJSON        = "sniffer_json"
	SettingRuntimeJSON        = "runtime_json"
)

type User struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Enabled     bool   `json:"enabled"`
	Note        string `json:"note"`
	SubToken    string `json:"sub_token"`
	BoundCount  int    `json:"bound_count"`
	QuotaBytes     *int64 `json:"quota_bytes,omitempty"`
	ExpiresAt      *int64 `json:"expires_at,omitempty"`
	ResetDay       int    `json:"reset_day"`
	LastResetAt    int64  `json:"last_reset_at"`
	DisabledReason string `json:"disabled_reason,omitempty"`
	TrafficUp      int64  `json:"traffic_up"`
	TrafficDown int64  `json:"traffic_down"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

func ValidateUsername(name string) error {
	if name == "" || len(name) > 64 {
		return errs.New(errs.CodeValidationError, "username must be 1..64 characters", "provide a non-empty username without '/'", nil)
	}
	if strings.Contains(name, "/") {
		return errs.New(errs.CodeValidationError, "username cannot contain '/'", "remove '/' because Mihomo IN-USER rules use it as a delimiter", nil)
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errs.New(errs.CodeValidationError, "username cannot contain whitespace or control characters", "use letters, digits, '-', '_', or '.'", nil)
		}
	}
	return nil
}

func NewSubToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.readDB().QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, errs.New(errs.CodeStoreError, "failed to read setting "+key, "check database integrity", err)
	}
	return val, true, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, value, now)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to save setting "+key, "check database write permissions", err)
	}
	s.bumpConfig()
	return nil
}

type SettingMutation struct {
	Key    string
	Value  string
	Delete bool
}

func (s *Store) SetSettings(ctx context.Context, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	muts := make([]SettingMutation, 0, len(values))
	for k, v := range values {
		muts = append(muts, SettingMutation{Key: k, Value: v})
	}
	return s.ApplySettings(ctx, muts)
}

func (s *Store) ApplySettings(ctx context.Context, muts []SettingMutation) error {
	if len(muts) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin settings transaction", "check database write permissions", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().Unix()
	for _, m := range muts {
		if m.Delete {
			if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, m.Key); err != nil {
				return errs.New(errs.CodeStoreError, "failed to delete setting "+m.Key, "check database write permissions", err)
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, m.Key, m.Value, now); err != nil {
			return errs.New(errs.CodeStoreError, "failed to save setting "+m.Key, "check database write permissions", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit settings transaction", "check database write permissions", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key); err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete setting "+key, "check database write permissions", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM inbounds WHERE cert_id = ? ORDER BY id ASC`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to check certificate references", "check database integrity", err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return errs.New(errs.CodeStoreError, "failed to scan certificate reference", "check database integrity", err)
		}
		names = append(names, n)
	}
	_ = rows.Close()
	if len(names) > 0 {
		return errs.New(
			errs.CodeConflict,
			"certificate is in use by inbound(s): "+strings.Join(names, ", "),
			"detach or delete the referencing inbounds before deleting this certificate",
			nil,
		)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeConflict, "failed to delete certificate", "ensure no inbound references this certificate", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.New(errs.CodeNotFound, "certificate not found", "verify certificate id exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) CreateUser(ctx context.Context, username, note string, enabled bool) (User, error) {
	return s.CreateUserWithLimits(ctx, username, note, enabled, nil, nil)
}

func (s *Store) CreateUserWithLimits(ctx context.Context, username, note string, enabled bool, quotaBytes, expiresAt *int64) (User, error) {
	if err := ValidateUsername(username); err != nil {
		return User{}, err
	}
	tok, err := NewSubToken()
	if err != nil {
		return User{}, err
	}
	now := time.Now().Unix()
	en := 0
	if enabled {
		en = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (username, enabled, note, sub_token, quota_bytes, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, username, en, note, tok, quotaBytes, expiresAt, now, now)
	if err != nil {
		return User{}, errs.New(errs.CodeConflict, "failed to create user", "ensure username is unique", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to read user id", "check sqlite driver", err)
	}
	s.bumpConfig()
	return User{
		ID:         id,
		Username:   username,
		Enabled:    enabled,
		Note:       note,
		SubToken:   tok,
		QuotaBytes: quotaBytes,
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var en int
	var quota, expires sql.NullInt64
	if err := row.Scan(&u.ID, &u.Username, &en, &u.Note, &u.SubToken, &quota, &expires, &u.ResetDay, &u.LastResetAt, &u.DisabledReason, &u.TrafficUp, &u.TrafficDown, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return User{}, err
	}
	u.Enabled = en == 1
	if quota.Valid {
		v := quota.Int64
		u.QuotaBytes = &v
	}
	if expires.Valid {
		v := expires.Int64
		u.ExpiresAt = &v
	}
	return u, nil
}

func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.readDB().QueryRowContext(ctx, `
		SELECT id, username, enabled, note, sub_token, quota_bytes, expires_at, reset_day, last_reset_at, disabled_reason, traffic_up, traffic_down, created_at, updated_at
		FROM users WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, errs.New(errs.CodeNotFound, "user not found", "verify user id exists", err)
	}
	if err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to load user", "check database integrity", err)
	}
	return u, nil
}

func (s *Store) GetUserBySubToken(ctx context.Context, token string) (User, error) {
	u, err := scanUser(s.readDB().QueryRowContext(ctx, `
		SELECT id, username, enabled, note, sub_token, quota_bytes, expires_at, reset_day, last_reset_at, disabled_reason, traffic_up, traffic_down, created_at, updated_at
		FROM users WHERE sub_token = ?
	`, token))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, errs.New(errs.CodeNotFound, "subscription not found", "verify the subscription token or reset it from the panel", err)
	}
	if err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to load user by subscription token", "check database integrity", err)
	}
	return u, nil
}

func (s *Store) ListUserBoundCounts(ctx context.Context) (map[int64]int, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT user_id, COUNT(*) FROM inbound_users GROUP BY user_id`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to count user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := map[int64]int{}
	for rows.Next() {
		var uid int64
		var cnt int
		if err := rows.Scan(&uid, &cnt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan user binding count", "check database integrity", err)
		}
		out[uid] = cnt
	}
	return out, rows.Err()
}

func (s *Store) ListBoundInboundIDs(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT DISTINCT inbound_id FROM inbound_users`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list bound inbounds", "check database integrity", err)
	}
	defer rows.Close()

	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan bound inbound id", "check database integrity", err)
		}
		out[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to iterate bound inbounds", "check database integrity", err)
	}
	return out, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT id, username, enabled, note, sub_token, quota_bytes, expires_at, reset_day, last_reset_at, disabled_reason, traffic_up, traffic_down, created_at, updated_at
		FROM users ORDER BY id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list users", "check database integrity", err)
	}
	defer rows.Close()

	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan user row", "check database schema", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, u User) (User, error) {
	return s.UpdateUserWithBindingsTx(ctx, u, false, nil)
}

func (s *Store) UpdateUserWithBindingsTx(ctx context.Context, u User, replaceBindings bool, bindings []InboundUserRecord) (User, error) {
	if err := ValidateUsername(u.Username); err != nil {
		return User{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to begin user update tx", "check database lock state", err)
	}
	var prevUsername string
	err = tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, u.ID).Scan(&prevUsername)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return User{}, errs.New(errs.CodeNotFound, "user not found", "verify user id exists", err)
	}
	if err != nil {
		_ = tx.Rollback()
		return User{}, errs.New(errs.CodeStoreError, "failed to load existing user", "check database integrity", err)
	}

	now := time.Now().Unix()
	en := 0
	if u.Enabled {
		en = 1
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET username = ?, enabled = ?, note = ?, quota_bytes = ?, expires_at = ?, reset_day = ?, last_reset_at = ?, disabled_reason = ?, updated_at = ?
		WHERE id = ?
	`, u.Username, en, u.Note, u.QuotaBytes, u.ExpiresAt, u.ResetDay, u.LastResetAt, u.DisabledReason, now, u.ID); err != nil {
		_ = tx.Rollback()
		return User{}, errs.New(errs.CodeConflict, "failed to update user", "ensure username is unique", err)
	}
	if replaceBindings {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE user_id = ?`, u.ID); err != nil {
			_ = tx.Rollback()
			return User{}, errs.New(errs.CodeStoreError, "failed to clear old user bindings", "check database integrity", err)
		}
		for _, b := range bindings {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO inbound_users (inbound_id, user_id, inbound_key, credential_json, created_at)
				VALUES (?, ?, ?, ?, ?)
			`, b.InboundID, u.ID, b.InboundKey, b.CredentialJSON, now); err != nil {
				_ = tx.Rollback()
				return User{}, errs.New(errs.CodeConflict, "failed to save user binding", "ensure inbound_id and inbound_key are valid and unique", err)
			}
		}
	} else if prevUsername != u.Username {
		if _, err := tx.ExecContext(ctx, `
			UPDATE inbound_users
			SET inbound_key = ?
			WHERE user_id = ?
			  AND inbound_id IN (SELECT id FROM inbounds WHERE protocol != 'tuic')
		`, u.Username, u.ID); err != nil {
			_ = tx.Rollback()
			return User{}, errs.New(errs.CodeConflict, "failed to update inbound_key on username change", "ensure inbound keys remain unique", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to commit user update", "check database integrity", err)
	}
	u.UpdatedAt = now
	s.bumpConfig()
	return u, nil
}

func (s *Store) ResetUserSubToken(ctx context.Context, id int64) (string, error) {
	tok, err := NewSubToken()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE users SET sub_token = ?, updated_at = ? WHERE id = ?`, tok, now, id)
	if err != nil {
		return "", errs.New(errs.CodeStoreError, "failed to reset subscription token", "check database write permissions", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return "", errs.New(errs.CodeNotFound, "user not found", "verify user id exists", nil)
	}
	s.bumpConfig()
	return tok, nil
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete user", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.New(errs.CodeNotFound, "user not found", "verify user id exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) UpsertInboundUser(ctx context.Context, inboundID, userID int64, inboundKey, credJSON string) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO inbound_users (inbound_id, user_id, inbound_key, credential_json, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(inbound_id, user_id) DO UPDATE
		SET inbound_key = excluded.inbound_key, credential_json = excluded.credential_json
	`, inboundID, userID, inboundKey, credJSON, now)
	if err != nil {
		return errs.New(errs.CodeConflict, "failed to bind user to inbound", "ensure inbound_id, user_id, and inbound_key are valid and unique", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) DeleteInboundUser(ctx context.Context, inboundID, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM inbound_users WHERE inbound_id = ? AND user_id = ?`, inboundID, userID)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to unbind user from inbound", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) ReplaceUserInboundBindingsTx(ctx context.Context, userID int64, bindings []InboundUserRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin binding tx", "check database integrity", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE user_id = ?`, userID); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to clear old user bindings", "check database integrity", err)
	}
	now := time.Now().Unix()
	for _, b := range bindings {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO inbound_users (inbound_id, user_id, inbound_key, credential_json, created_at)
			VALUES (?, ?, ?, ?, ?)
		`, b.InboundID, userID, b.InboundKey, b.CredentialJSON, now); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeConflict, "failed to save user binding", "ensure inbound_id and inbound_key are valid and unique", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit user bindings", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) RestoreUser(ctx context.Context, u User, bindings []InboundUserRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin user restore tx", "check database integrity", err)
	}
	en := 0
	if u.Enabled {
		en = 1
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, username, enabled, note, sub_token, quota_bytes, expires_at, reset_day, last_reset_at, disabled_reason, traffic_up, traffic_down, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, u.ID, u.Username, en, u.Note, u.SubToken, u.QuotaBytes, u.ExpiresAt, u.ResetDay, u.LastResetAt, u.DisabledReason, u.TrafficUp, u.TrafficDown, u.CreatedAt, u.UpdatedAt); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to restore user record", "check database integrity", err)
	}
	now := time.Now().Unix()
	for _, b := range bindings {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO inbound_users (inbound_id, user_id, inbound_key, credential_json, created_at)
			VALUES (?, ?, ?, ?, ?)
		`, b.InboundID, u.ID, b.InboundKey, b.CredentialJSON, now); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to restore user binding", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit user restore", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) ListUserInboundBindings(ctx context.Context, userID int64) ([]InboundUserRecord, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, iu.user_id, u.username, iu.inbound_key, iu.credential_json
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		WHERE iu.user_id = ?
		ORDER BY iu.inbound_id ASC
	`, userID)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := []InboundUserRecord{}
	for rows.Next() {
		var r InboundUserRecord
		if err := rows.Scan(&r.InboundID, &r.UserID, &r.Username, &r.InboundKey, &r.CredentialJSON); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan user binding", "check database schema", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type TrafficDelta struct {
	Up   int64
	Down int64
}

func (s *Store) AddUserTrafficBatch(ctx context.Context, deltas map[int64]TrafficDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin traffic flush transaction", "check database lock state", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		UPDATE users
		SET traffic_up = traffic_up + ?, traffic_down = traffic_down + ?, updated_at = ?
		WHERE id = ?
	`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare traffic update", "check database schema", err)
	}
	defer stmt.Close()

	now := time.Now().Unix()
	for userID, d := range deltas {
		if d.Up <= 0 && d.Down <= 0 {
			continue
		}
		if _, err := stmt.ExecContext(ctx, d.Up, d.Down, now, userID); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to update user traffic", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit traffic flush", "check database integrity", err)
	}
	s.bumpTraffic()
	return nil
}

func (s *Store) FlushTrafficBatch(
	ctx context.Context,
	userDeltas map[int64]TrafficDelta,
	inboundDeltas map[string]TrafficDelta,
	dailyDate string,
	dailyDelta TrafficDelta,
) error {
	if len(userDeltas) == 0 && len(inboundDeltas) == 0 && dailyDelta.Up <= 0 && dailyDelta.Down <= 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin traffic flush transaction", "check database lock state", err)
	}
	now := time.Now().Unix()

	if len(userDeltas) > 0 {
		uStmt, err := tx.PrepareContext(ctx, `
			UPDATE users
			SET traffic_up = traffic_up + ?, traffic_down = traffic_down + ?, updated_at = ?
			WHERE id = ?
		`)
		if err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to prepare user traffic update", "check database schema", err)
		}
		for userID, d := range userDeltas {
			if d.Up <= 0 && d.Down <= 0 {
				continue
			}
			if _, err := uStmt.ExecContext(ctx, d.Up, d.Down, now, userID); err != nil {
				_ = uStmt.Close()
				_ = tx.Rollback()
				return errs.New(errs.CodeStoreError, "failed to update user traffic", "check database integrity", err)
			}
		}
		_ = uStmt.Close()
	}

	if len(inboundDeltas) > 0 {
		iStmt, err := tx.PrepareContext(ctx, `
			UPDATE inbounds
			SET traffic_up = traffic_up + ?, traffic_down = traffic_down + ?, updated_at = ?
			WHERE name = ?
		`)
		if err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to prepare inbound traffic update", "check database schema", err)
		}
		for name, d := range inboundDeltas {
			if name == "" || (d.Up <= 0 && d.Down <= 0) {
				continue
			}
			if _, err := iStmt.ExecContext(ctx, d.Up, d.Down, now, name); err != nil {
				_ = iStmt.Close()
				_ = tx.Rollback()
				return errs.New(errs.CodeStoreError, "failed to update inbound traffic", "check database integrity", err)
			}
		}
		_ = iStmt.Close()
	}

	if dailyDate != "" && (dailyDelta.Up > 0 || dailyDelta.Down > 0) {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO traffic_daily (date, up, down)
			VALUES (?, ?, ?)
			ON CONFLICT(date) DO UPDATE SET up = up + excluded.up, down = down + excluded.down
		`, dailyDate, dailyDelta.Up, dailyDelta.Down); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to upsert daily traffic", "check database integrity", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit traffic flush", "check database integrity", err)
	}
	s.bumpTraffic()
	return nil
}

func (s *Store) GetTrafficDaily(ctx context.Context, date string) (TrafficDelta, error) {
	var d TrafficDelta
	err := s.readDB().QueryRowContext(ctx, `SELECT up, down FROM traffic_daily WHERE date = ?`, date).Scan(&d.Up, &d.Down)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return TrafficDelta{}, errs.New(errs.CodeStoreError, "failed to query daily traffic", "check database integrity", err)
	}
	return d, nil
}

func (s *Store) GetTrafficDailyRange(ctx context.Context, startDate, endDate string) (map[string]TrafficDelta, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT date, up, down
		FROM traffic_daily
		WHERE date >= ? AND date <= ?
		ORDER BY date ASC
	`, startDate, endDate)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to query daily traffic range", "check database integrity", err)
	}
	defer rows.Close()

	out := map[string]TrafficDelta{}
	for rows.Next() {
		var date string
		var d TrafficDelta
		if err := rows.Scan(&date, &d.Up, &d.Down); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan daily traffic row", "check database schema", err)
		}
		out[date] = d
	}
	if err := rows.Err(); err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to read daily traffic rows", "check database integrity", err)
	}
	return out, nil
}

func monthRangeBounds(yearMonth string) (string, string, bool) {
	t, err := time.Parse("2006-01", yearMonth)
	if err != nil {
		return "", "", false
	}
	return t.Format("2006-01-02"), t.AddDate(0, 1, 0).Format("2006-01-02"), true
}

func (s *Store) GetTrafficMonthly(ctx context.Context, yearMonth string) (TrafficDelta, error) {
	var d TrafficDelta
	start, end, ok := monthRangeBounds(yearMonth)
	if !ok {
		return TrafficDelta{}, errs.New(errs.CodeValidationError, "invalid year-month format", "use YYYY-MM", nil)
	}
	err := s.readDB().QueryRowContext(ctx, `
		SELECT COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
		FROM traffic_daily
		WHERE date >= ? AND date < ?
	`, start, end).Scan(&d.Up, &d.Down)
	if err != nil {
		return TrafficDelta{}, errs.New(errs.CodeStoreError, "failed to query monthly traffic", "check database integrity", err)
	}
	return d, nil
}

func (s *Store) ResetUserTraffic(ctx context.Context, userID int64) (User, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET traffic_up = 0, traffic_down = 0, updated_at = ?
		WHERE id = ?
	`, now, userID)
	if err != nil {
		return User{}, errs.New(errs.CodeStoreError, "failed to reset user traffic", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return User{}, errs.New(errs.CodeNotFound, "user not found", "verify user id exists", nil)
	}
	s.bumpTraffic()
	return s.GetUser(ctx, userID)
}

func (s *Store) BuildAttributionIndex(ctx context.Context) (map[string]map[string]int64, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT i.name, iu.inbound_key, iu.user_id
		FROM inbound_users iu
		JOIN inbounds i ON i.id = iu.inbound_id
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to build traffic attribution index", "check database integrity", err)
	}
	defer rows.Close()

	idx := map[string]map[string]int64{}
	for rows.Next() {
		var inboundName, inboundKey string
		var userID int64
		if err := rows.Scan(&inboundName, &inboundKey, &userID); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan attribution entry", "check database schema", err)
		}
		inner := idx[inboundName]
		if inner == nil {
			inner = map[string]int64{}
			idx[inboundName] = inner
		}
		inner[inboundKey] = userID
	}
	return idx, rows.Err()
}

func (s *Store) BuildSoleUserIndex(ctx context.Context) (map[string]int64, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT i.name, MIN(iu.user_id)
		FROM inbound_users iu
		JOIN inbounds i ON i.id = iu.inbound_id
		WHERE i.protocol = 'snell'
		GROUP BY i.id, i.name
		HAVING COUNT(DISTINCT iu.user_id) = 1
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to build sole-user attribution index", "check database integrity", err)
	}
	defer rows.Close()

	idx := map[string]int64{}
	for rows.Next() {
		var inboundName string
		var userID int64
		if err := rows.Scan(&inboundName, &userID); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan sole-user attribution entry", "check database schema", err)
		}
		idx[inboundName] = userID
	}
	return idx, rows.Err()
}

func (s *Store) ListInboundUserIDs(ctx context.Context, inboundID int64) ([]int64, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT DISTINCT user_id FROM inbound_users WHERE inbound_id = ?
	`, inboundID)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list inbound users", "check database integrity", err)
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound user id", "check database schema", err)
		}
		ids = append(ids, uid)
	}
	return ids, rows.Err()
}

func (s *Store) ListSnellOwners(ctx context.Context) (map[int64]InboundOwner, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, u.id, u.username
		FROM inbound_users iu
		JOIN inbounds i ON i.id = iu.inbound_id
		JOIN users u ON u.id = iu.user_id
		WHERE i.protocol = 'snell'
		GROUP BY iu.inbound_id
		HAVING COUNT(DISTINCT iu.user_id) = 1
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list snell inbound owners", "check database integrity", err)
	}
	defer rows.Close()

	owners := map[int64]InboundOwner{}
	for rows.Next() {
		var inboundID, userID int64
		var username string
		if err := rows.Scan(&inboundID, &userID, &username); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan snell inbound owner", "check database schema", err)
		}
		owners[inboundID] = InboundOwner{UserID: userID, Username: username}
	}
	return owners, rows.Err()
}

func (s *Store) DisableUsersWithReasonBatch(ctx context.Context, reasons map[int64]string) error {
	if len(reasons) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin batch user disable transaction", "check database lock state", err)
	}
	stmt, err := tx.PrepareContext(ctx, `UPDATE users SET enabled = 0, disabled_reason = ?, updated_at = ? WHERE id = ?`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare batch user disable statement", "check database schema", err)
	}
	defer stmt.Close()
	now := time.Now().Unix()
	for id, reason := range reasons {
		if _, err := stmt.ExecContext(ctx, reason, now, id); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to disable user in batch", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit batch user disable", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

type MonthlyResetItem struct {
	UserID  int64
	Restore bool
}

func (s *Store) ApplyMonthlyResetBatch(ctx context.Context, items []MonthlyResetItem, nowUnix int64) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin monthly reset transaction", "check database lock state", err)
	}
	resetOnly, err := tx.PrepareContext(ctx, `
		UPDATE users SET traffic_up = 0, traffic_down = 0, last_reset_at = ?, updated_at = ?
		WHERE id = ?
	`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare monthly reset statement", "check database schema", err)
	}
	defer resetOnly.Close()

	resetRestore, err := tx.PrepareContext(ctx, `
		UPDATE users SET traffic_up = 0, traffic_down = 0, last_reset_at = ?, enabled = 1, disabled_reason = '', updated_at = ?
		WHERE id = ?
	`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare monthly reset restore statement", "check database schema", err)
	}
	defer resetRestore.Close()

	for _, it := range items {
		if it.Restore {
			if _, err := resetRestore.ExecContext(ctx, nowUnix, nowUnix, it.UserID); err != nil {
				_ = tx.Rollback()
				return errs.New(errs.CodeStoreError, "failed to reset and restore user traffic", "check database integrity", err)
			}
		} else {
			if _, err := resetOnly.ExecContext(ctx, nowUnix, nowUnix, it.UserID); err != nil {
				_ = tx.Rollback()
				return errs.New(errs.CodeStoreError, "failed to reset user traffic", "check database integrity", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit monthly reset batch", "check database integrity", err)
	}
	s.bumpConfig()
	s.bumpTraffic()
	return nil
}

func (s *Store) EnableUsersBatch(ctx context.Context, ids []int64) error {
	return s.setUsersEnabledBatch(ctx, ids, true)
}

func (s *Store) RestoreUsersStateBatch(ctx context.Context, users []User) error {
	if len(users) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin user state restore transaction", "check database lock state", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		UPDATE users
		SET traffic_up = ?, traffic_down = ?, last_reset_at = ?, enabled = ?, disabled_reason = ?, updated_at = ?
		WHERE id = ?
	`)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare user state restore statement", "check database schema", err)
	}
	defer stmt.Close()
	for _, u := range users {
		en := 0
		if u.Enabled {
			en = 1
		}
		if _, err := stmt.ExecContext(ctx, u.TrafficUp, u.TrafficDown, u.LastResetAt, en, u.DisabledReason, u.UpdatedAt, u.ID); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to restore user state", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit user state restore", "check database integrity", err)
	}
	s.bumpConfig()
	s.bumpTraffic()
	return nil
}

func (s *Store) setUsersEnabledBatch(ctx context.Context, ids []int64, enabled bool) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin batch user update transaction", "check database lock state", err)
	}
	query := `UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?`
	if enabled {
		query = `UPDATE users SET enabled = ?, disabled_reason = '', updated_at = ? WHERE id = ?`
	}
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to prepare batch user update statement", "check database schema", err)
	}
	defer stmt.Close()
	en := 0
	if enabled {
		en = 1
	}
	now := time.Now().Unix()
	for _, id := range ids {
		if _, err := stmt.ExecContext(ctx, en, now, id); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to update user enabled state", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit batch user update", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}
