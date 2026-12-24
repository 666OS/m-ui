package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

type CertUsage struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Enabled  bool   `json:"enabled"`
}

type Certificate struct {
	ID                int64       `json:"id"`
	Name              string      `json:"name"`
	Source            string      `json:"source"`
	CertPEM           string      `json:"cert_pem"`
	KeyPEM            string      `json:"-"`
	FingerprintSHA256 string      `json:"fingerprint_sha256"`
	CommonName        string      `json:"common_name"`
	ExpiresAt         int64       `json:"expires_at"`
	CreatedAt         int64       `json:"created_at"`
	UsedBy            []CertUsage `json:"used_by"`
}

type InboundOwner struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
}

type Inbound struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Protocol       string          `json:"protocol"`
	Listen         string          `json:"listen"`
	Port           int             `json:"port"`
	PortSpec       string          `json:"port_spec,omitempty"`
	Enabled        bool            `json:"enabled"`
	CertID         *int64          `json:"cert_id,omitempty"`
	ConfigJSON     string          `json:"config_json"`
	CreatedAt      int64           `json:"created_at"`
	UpdatedAt      int64           `json:"updated_at"`
	TrafficUp      int64           `json:"traffic_up"`
	TrafficDown    int64           `json:"traffic_down"`
	UsedBy          []OutboundUsage `json:"used_by"`
	BoundUsersCount int             `json:"bound_users_count"`
	ExclusiveOwner  *InboundOwner   `json:"exclusive_owner,omitempty"`
}

type InboundUserRecord struct {
	InboundID      int64
	UserID         int64
	Username       string
	InboundKey     string
	CredentialJSON string
}

func (s *Store) CreateCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO certificates (name, source, cert_pem, key_pem, fingerprint_sha256, common_name, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, c.Name, c.Source, c.CertPEM, c.KeyPEM, c.FingerprintSHA256, c.CommonName, c.ExpiresAt, now)
	if err != nil {
		return Certificate{}, errs.New(errs.CodeConflict, "failed to create certificate", "ensure certificate name is unique", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Certificate{}, errs.New(errs.CodeStoreError, "failed to read certificate id", "check sqlite driver", err)
	}
	c.ID = id
	c.CreatedAt = now
	s.bumpConfig()
	return c, nil
}

func (s *Store) GetCertificate(ctx context.Context, id int64) (Certificate, error) {
	var c Certificate
	err := s.readDB().QueryRowContext(ctx, `
		SELECT id, name, source, cert_pem, key_pem, fingerprint_sha256, common_name, expires_at, created_at
		FROM certificates WHERE id = ?
	`, id).Scan(&c.ID, &c.Name, &c.Source, &c.CertPEM, &c.KeyPEM, &c.FingerprintSHA256, &c.CommonName, &c.ExpiresAt, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, errs.New(errs.CodeNotFound, "certificate not found", "verify cert_id exists", err)
	}
	if err != nil {
		return Certificate{}, errs.New(errs.CodeStoreError, "failed to load certificate", "check database integrity", err)
	}
	return c, nil
}

func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT id, name, source, cert_pem, key_pem, fingerprint_sha256, common_name, expires_at, created_at
		FROM certificates ORDER BY id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list certificates", "check database integrity", err)
	}
	defer rows.Close()

	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		if err := rows.Scan(&c.ID, &c.Name, &c.Source, &c.CertPEM, &c.KeyPEM, &c.FingerprintSHA256, &c.CommonName, &c.ExpiresAt, &c.CreatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan certificate row", "check database schema", err)
		}
		c.UsedBy = []CertUsage{}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListCertificateMeta(ctx context.Context) ([]Certificate, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT id, name, source, fingerprint_sha256, common_name, expires_at, created_at
		FROM certificates ORDER BY id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list certificates", "check database integrity", err)
	}
	defer rows.Close()

	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		if err := rows.Scan(&c.ID, &c.Name, &c.Source, &c.FingerprintSHA256, &c.CommonName, &c.ExpiresAt, &c.CreatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan certificate row", "check database schema", err)
		}
		c.UsedBy = []CertUsage{}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListCertificateUsages(ctx context.Context) (map[int64][]CertUsage, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT id, name, protocol, enabled, cert_id
		FROM inbounds
		WHERE cert_id IS NOT NULL
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to query certificate usages", "check database integrity", err)
	}
	defer rows.Close()

	out := map[int64][]CertUsage{}
	for rows.Next() {
		var u CertUsage
		var en int
		var certID int64
		if err := rows.Scan(&u.ID, &u.Name, &u.Protocol, &en, &certID); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan certificate usage row", "check database schema", err)
		}
		u.Enabled = en == 1
		out[certID] = append(out[certID], u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE certificates
		SET source = ?, cert_pem = ?, key_pem = ?, fingerprint_sha256 = ?, common_name = ?, expires_at = ?
		WHERE id = ?
	`, c.Source, c.CertPEM, c.KeyPEM, c.FingerprintSHA256, c.CommonName, c.ExpiresAt, c.ID)
	if err != nil {
		return Certificate{}, errs.New(errs.CodeStoreError, "failed to update certificate", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Certificate{}, errs.New(errs.CodeNotFound, "certificate not found", "verify certificate id exists", nil)
	}
	s.bumpConfig()
	return c, nil
}

func (s *Store) CreateInbound(ctx context.Context, in Inbound) (Inbound, error) {
	now := time.Now().Unix()
	enabledInt := 0
	if in.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO inbounds (name, protocol, listen, port, port_spec, enabled, cert_id, config_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, in.Name, in.Protocol, in.Listen, in.Port, in.PortSpec, enabledInt, in.CertID, in.ConfigJSON, now, now)
	if err != nil {
		return Inbound{}, errs.New(errs.CodeConflict, "failed to create inbound", "ensure inbound name is unique and cert_id exists", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Inbound{}, errs.New(errs.CodeStoreError, "failed to read inbound id", "check sqlite driver", err)
	}
	in.ID = id
	in.CreatedAt = now
	in.UpdatedAt = now
	if in.UsedBy == nil {
		in.UsedBy = []OutboundUsage{}
	}
	s.bumpConfig()
	return in, nil
}

func (s *Store) GetInbound(ctx context.Context, id int64) (Inbound, error) {
	var in Inbound
	var enabledInt int
	var certID sql.NullInt64
	err := s.readDB().QueryRowContext(ctx, `
		SELECT id, name, protocol, listen, port, port_spec, enabled, cert_id, config_json, traffic_up, traffic_down, created_at, updated_at
		FROM inbounds WHERE id = ?
	`, id).Scan(&in.ID, &in.Name, &in.Protocol, &in.Listen, &in.Port, &in.PortSpec, &enabledInt, &certID, &in.ConfigJSON, &in.TrafficUp, &in.TrafficDown, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Inbound{}, errs.New(errs.CodeNotFound, "inbound not found", "verify inbound id exists", err)
	}
	if err != nil {
		return Inbound{}, errs.New(errs.CodeStoreError, "failed to load inbound", "check database integrity", err)
	}
	in.Enabled = enabledInt == 1
	if certID.Valid {
		v := certID.Int64
		in.CertID = &v
	}
	in.UsedBy = []OutboundUsage{}
	return in, nil
}

func (s *Store) ListInbounds(ctx context.Context, onlyEnabled bool) ([]Inbound, error) {
	query := `SELECT id, name, protocol, listen, port, port_spec, enabled, cert_id, config_json, traffic_up, traffic_down, created_at, updated_at FROM inbounds`
	if onlyEnabled {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY id ASC`

	rows, err := s.readDB().QueryContext(ctx, query)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list inbounds", "check database integrity", err)
	}
	defer rows.Close()

	out := []Inbound{}
	for rows.Next() {
		var in Inbound
		var enabledInt int
		var certID sql.NullInt64
		if err := rows.Scan(&in.ID, &in.Name, &in.Protocol, &in.Listen, &in.Port, &in.PortSpec, &enabledInt, &certID, &in.ConfigJSON, &in.TrafficUp, &in.TrafficDown, &in.CreatedAt, &in.UpdatedAt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound row", "check database schema", err)
		}
		in.Enabled = enabledInt == 1
		if certID.Valid {
			v := certID.Int64
			in.CertID = &v
		}
		in.UsedBy = []OutboundUsage{}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) UpdateInbound(ctx context.Context, in Inbound) (Inbound, error) {
	now := time.Now().Unix()
	enabledInt := 0
	if in.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE inbounds
		SET name = ?, protocol = ?, listen = ?, port = ?, port_spec = ?, enabled = ?, cert_id = ?, config_json = ?, updated_at = ?
		WHERE id = ?
	`, in.Name, in.Protocol, in.Listen, in.Port, in.PortSpec, enabledInt, in.CertID, in.ConfigJSON, now, in.ID)
	if err != nil {
		return Inbound{}, errs.New(errs.CodeConflict, "failed to update inbound", "ensure name is unique and cert_id exists", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Inbound{}, errs.New(errs.CodeNotFound, "inbound not found", "verify inbound id exists", nil)
	}
	in.UpdatedAt = now
	if in.UsedBy == nil {
		in.UsedBy = []OutboundUsage{}
	}
	s.bumpConfig()
	return in, nil
}

func (s *Store) DeleteInbound(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM inbounds WHERE id = ?`, id)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to delete inbound", "check database integrity", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.New(errs.CodeNotFound, "inbound not found", "verify inbound id exists", nil)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) ListAllInboundUsers(ctx context.Context, inboundID int64) ([]InboundUserRecord, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, iu.user_id, u.username, iu.inbound_key, iu.credential_json
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		WHERE iu.inbound_id = ?
		ORDER BY iu.user_id ASC
	`, inboundID)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list inbound user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := []InboundUserRecord{}
	for rows.Next() {
		var r InboundUserRecord
		if err := rows.Scan(&r.InboundID, &r.UserID, &r.Username, &r.InboundKey, &r.CredentialJSON); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound user binding", "check database schema", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RestoreInbound(ctx context.Context, in Inbound, bindings []InboundUserRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to begin inbound restore tx", "check database integrity", err)
	}
	en := 0
	if in.Enabled {
		en = 1
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO inbounds (id, name, protocol, listen, port, port_spec, enabled, cert_id, config_json, traffic_up, traffic_down, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, in.ID, in.Name, in.Protocol, in.Listen, in.Port, in.PortSpec, en, in.CertID, in.ConfigJSON, in.TrafficUp, in.TrafficDown, in.CreatedAt, in.UpdatedAt); err != nil {
		_ = tx.Rollback()
		return errs.New(errs.CodeStoreError, "failed to restore inbound record", "check database integrity", err)
	}
	now := time.Now().Unix()
	for _, b := range bindings {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO inbound_users (inbound_id, user_id, inbound_key, credential_json, created_at)
			VALUES (?, ?, ?, ?, ?)
		`, in.ID, b.UserID, b.InboundKey, b.CredentialJSON, now); err != nil {
			_ = tx.Rollback()
			return errs.New(errs.CodeStoreError, "failed to restore inbound user binding", "check database integrity", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return errs.New(errs.CodeStoreError, "failed to commit inbound restore", "check database integrity", err)
	}
	s.bumpConfig()
	return nil
}

func (s *Store) ListEnabledInboundUsers(ctx context.Context, inboundID int64) ([]InboundUserRecord, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, iu.user_id, u.username, iu.inbound_key, iu.credential_json
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		WHERE iu.inbound_id = ? AND u.enabled = 1
		ORDER BY iu.user_id ASC
	`, inboundID)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list inbound user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := []InboundUserRecord{}
	for rows.Next() {
		var r InboundUserRecord
		if err := rows.Scan(&r.InboundID, &r.UserID, &r.Username, &r.InboundKey, &r.CredentialJSON); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound user binding", "check database schema", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListAllEnabledInboundUsers(ctx context.Context) (map[int64][]InboundUserRecord, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, iu.user_id, u.username, iu.inbound_key, iu.credential_json
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		WHERE u.enabled = 1
		ORDER BY iu.inbound_id ASC, iu.user_id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list enabled inbound user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := map[int64][]InboundUserRecord{}
	for rows.Next() {
		var r InboundUserRecord
		if err := rows.Scan(&r.InboundID, &r.UserID, &r.Username, &r.InboundKey, &r.CredentialJSON); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound user binding", "check database schema", err)
		}
		out[r.InboundID] = append(out[r.InboundID], r)
	}
	return out, rows.Err()
}

func (s *Store) ListAllInboundUserBindings(ctx context.Context) ([]InboundUserRecord, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, iu.user_id, u.username, iu.inbound_key, iu.credential_json
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		ORDER BY iu.user_id ASC, iu.inbound_id ASC
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to list all inbound user bindings", "check database integrity", err)
	}
	defer rows.Close()

	out := []InboundUserRecord{}
	for rows.Next() {
		var r InboundUserRecord
		if err := rows.Scan(&r.InboundID, &r.UserID, &r.Username, &r.InboundKey, &r.CredentialJSON); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan inbound user binding", "check database schema", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListEnabledInboundUserCounts(ctx context.Context) (map[int64]int, error) {
	rows, err := s.readDB().QueryContext(ctx, `
		SELECT iu.inbound_id, COUNT(*)
		FROM inbound_users iu
		JOIN users u ON u.id = iu.user_id
		WHERE u.enabled = 1
		GROUP BY iu.inbound_id
	`)
	if err != nil {
		return nil, errs.New(errs.CodeStoreError, "failed to count enabled inbound users", "check database integrity", err)
	}
	defer rows.Close()

	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var cnt int
		if err := rows.Scan(&id, &cnt); err != nil {
			return nil, errs.New(errs.CodeStoreError, "failed to scan enabled inbound user count", "check database schema", err)
		}
		out[id] = cnt
	}
	return out, rows.Err()
}
