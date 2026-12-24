package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/redact"
	"github.com/666OS/m-ui/internal/store"
)

const (
	TokenRoleRead  = "read"
	TokenRoleWrite = "write"
	TokenRoleAdmin = "admin"
)

func hashAPIToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func generateAPIToken() (plain, prefix, hash string, err error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", err
	}
	plain = "mui_" + hex.EncodeToString(b)
	prefix = plain[:12]
	hash = hashAPIToken(plain)
	return plain, prefix, hash, nil
}

func isValidTokenRole(role string) bool {
	return role == TokenRoleRead || role == TokenRoleWrite || role == TokenRoleAdmin
}

func isValidAuditSource(src string) bool {
	return src == "ui" || src == "cli" || src == "api" || src == "mcp"
}

func RedactSummary(s string) string {
	return redact.Summary(s)
}

func (a *App) CreateAPIToken(ctx context.Context, name, role string, expiresAt *int64) (store.APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return store.APIToken{}, "", errs.New(errs.CodeValidationError, "token name must be 1..64 characters", "pass --name <unique-name>", nil)
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if !isValidTokenRole(role) {
		return store.APIToken{}, "", errs.New(errs.CodeValidationError, fmt.Sprintf("invalid role %q", role), "use one of: read, write, admin", nil)
	}
	if expiresAt != nil && *expiresAt <= time.Now().Unix() {
		return store.APIToken{}, "", errs.New(errs.CodeValidationError, "expires_at must be in the future", "pass a future RFC3339 timestamp or duration like 30d / 24h", nil)
	}
	plain, prefix, hash, err := generateAPIToken()
	if err != nil {
		return store.APIToken{}, "", errs.New(errs.CodeStoreError, "failed to generate API token", "retry command", err)
	}
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	tok, err := a.store.CreateAPIToken(ctx, store.APIToken{
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: prefix,
		Role:        role,
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		return store.APIToken{}, "", err
	}
	return tok, plain, nil
}

func (a *App) ListAPITokens(ctx context.Context) ([]store.APIToken, error) {
	list, err := a.store.ListAPITokens(ctx)
	if err != nil {
		return nil, err
	}
	a.tokenDirtyMu.Lock()
	for i := range list {
		if ts, ok := a.tokenLastUsed[list[i].ID]; ok && (list[i].LastUsedAt == nil || ts > *list[i].LastUsedAt) {
			v := ts
			list[i].LastUsedAt = &v
		}
	}
	a.tokenDirtyMu.Unlock()
	return list, nil
}

func (a *App) RevokeAPIToken(ctx context.Context, ref string) (store.APIToken, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return store.APIToken{}, errs.New(errs.CodeValidationError, "token id or name is required", "run 'm-ui token list --json'", nil)
	}
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()

	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		return a.store.RevokeAPIToken(ctx, id)
	}
	tokens, err := a.store.ListAPITokens(ctx)
	if err != nil {
		return store.APIToken{}, err
	}
	for _, t := range tokens {
		if t.Name == ref {
			return a.store.RevokeAPIToken(ctx, t.ID)
		}
	}
	return store.APIToken{}, errs.New(errs.CodeNotFound, fmt.Sprintf("API token %q not found", ref), "run 'm-ui token list --json'", nil)
}

func (a *App) AuthenticateBearerToken(ctx context.Context, plain string, now time.Time) (store.APIToken, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return store.APIToken{}, errs.New(errs.CodeUnauthorized, "missing API token", "send Authorization: Bearer <token>", nil)
	}
	snap, err := a.loadTokenSnapshot(ctx)
	if err != nil {
		return store.APIToken{}, err
	}
	tok, ok := snap.byHash[hashAPIToken(plain)]
	if !ok {
		return store.APIToken{}, errs.New(errs.CodeUnauthorized, "invalid API token", "verify the Bearer token value", nil)
	}
	if tok.RevokedAt != nil {
		return store.APIToken{}, errs.New(errs.CodeUnauthorized, "API token has been revoked", "create a new token with 'm-ui token add'", nil)
	}
	nowUnix := now.Unix()
	if tok.ExpiresAt != nil && *tok.ExpiresAt <= nowUnix {
		return store.APIToken{}, errs.New(errs.CodeUnauthorized, "API token has expired", "create a new token with 'm-ui token add'", nil)
	}
	a.recordTokenUsed(tok.ID, nowUnix)
	return tok, nil
}

func (a *App) recordTokenUsed(id, nowUnix int64) {
	a.tokenDirtyMu.Lock()
	if a.tokenLastUsed == nil {
		a.tokenLastUsed = make(map[int64]int64)
	}
	if prev := a.tokenLastUsed[id]; nowUnix > prev {
		a.tokenLastUsed[id] = nowUnix
	}
	a.tokenDirtyMu.Unlock()
}

func (a *App) FlushTokenUsage(ctx context.Context) error {
	a.tokenDirtyMu.Lock()
	if len(a.tokenLastUsed) == 0 {
		a.tokenDirtyMu.Unlock()
		return nil
	}
	batch := a.tokenLastUsed
	a.tokenLastUsed = make(map[int64]int64)
	a.tokenDirtyMu.Unlock()

	if err := a.store.TouchAPITokenLastUsedBatch(ctx, batch); err != nil {
		a.tokenDirtyMu.Lock()
		for id, ts := range batch {
			if ts > a.tokenLastUsed[id] {
				a.tokenLastUsed[id] = ts
			}
		}
		a.tokenDirtyMu.Unlock()
		return err
	}
	return nil
}

func (a *App) RecordAudit(ctx context.Context, source, tokenName, action, target, summary string) {
	source = strings.ToLower(strings.TrimSpace(source))
	if !isValidAuditSource(source) {
		source = "api"
	}
	_ = a.store.CreateAuditLog(ctx, store.AuditLog{
		Source:    source,
		TokenName: strings.TrimSpace(tokenName),
		Action:    strings.TrimSpace(action),
		Target:    strings.TrimSpace(target),
		Summary:   RedactSummary(summary),
	})
}

func (a *App) ListAuditLogs(ctx context.Context, limit int, source string) ([]store.AuditLog, error) {
	source = strings.TrimSpace(strings.ToLower(source))
	if source != "" && !isValidAuditSource(source) {
		return nil, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid audit source %q", source), "use one of: ui, cli, api, mcp", nil)
	}
	return a.store.ListAuditLogs(ctx, limit, source)
}
