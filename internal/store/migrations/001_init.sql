CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT NOT NULL UNIQUE,
    source             TEXT NOT NULL CHECK (source IN ('self_signed', 'imported')),
    cert_pem           TEXT NOT NULL,
    key_pem            TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    common_name        TEXT NOT NULL,
    expires_at         INTEGER NOT NULL,
    created_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbounds (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE,
    protocol     TEXT NOT NULL CHECK (length(protocol) > 0),
    listen       TEXT NOT NULL DEFAULT '::',
    port         INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    port_spec    TEXT NOT NULL DEFAULT '',
    enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    cert_id      INTEGER REFERENCES certificates(id) ON DELETE RESTRICT,
    config_json  TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    traffic_up   INTEGER NOT NULL DEFAULT 0,
    traffic_down INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbounds (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    type        TEXT NOT NULL CHECK (length(type) > 0),
    server      TEXT NOT NULL DEFAULT '',
    port        INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    note        TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE CHECK (length(username) > 0 AND instr(username, '/') = 0),
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    note            TEXT NOT NULL DEFAULT '',
    sub_token       TEXT NOT NULL UNIQUE,
    quota_bytes     INTEGER DEFAULT NULL,
    expires_at      INTEGER DEFAULT NULL,
    traffic_up      INTEGER NOT NULL DEFAULT 0,
    traffic_down    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    reset_day       INTEGER NOT NULL DEFAULT 0,
    last_reset_at   INTEGER NOT NULL DEFAULT 0,
    disabled_reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS inbound_users (
    inbound_id      INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_json TEXT NOT NULL DEFAULT '{}',
    inbound_key     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (inbound_id, user_id),
    UNIQUE (inbound_id, inbound_key)
);

CREATE TABLE IF NOT EXISTS proxy_groups (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(name) > 0),
    type         TEXT NOT NULL CHECK (type IN ('select', 'url-test', 'fallback', 'load-balance')),
    proxies_json TEXT NOT NULL,
    options_json TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_providers (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL UNIQUE,
    type             TEXT NOT NULL CHECK (type IN ('http', 'file', 'inline')),
    behavior         TEXT NOT NULL CHECK (behavior IN ('domain', 'ipcidr', 'classical')),
    format           TEXT NOT NULL CHECK (format IN ('yaml', 'text', 'mrs')),
    url              TEXT NOT NULL DEFAULT '',
    path             TEXT NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 86400,
    proxy            TEXT NOT NULL DEFAULT '',
    size_limit       INTEGER NOT NULL DEFAULT 16777216,
    payload          TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at       INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at       INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS rules (
    position   INTEGER PRIMARY KEY,
    enabled    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    type       TEXT NOT NULL CHECK (type IN ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'DST-PORT', 'NETWORK', 'IN-NAME', 'IN-USER', 'RULE-SET')),
    payload    TEXT NOT NULL CHECK (length(payload) > 0),
    outbound   TEXT NOT NULL CHECK (length(outbound) > 0),
    no_resolve INTEGER NOT NULL DEFAULT 0 CHECK (no_resolve IN (0, 1))
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE,
    token_hash   TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    expires_at   INTEGER NULL,
    revoked_at   INTEGER NULL,
    last_used_at INTEGER NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    source     TEXT NOT NULL CHECK (source IN ('ui', 'cli', 'api', 'mcp')),
    token_name TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    summary    TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS traffic_daily (
    date TEXT PRIMARY KEY,
    up   INTEGER NOT NULL DEFAULT 0,
    down INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_inbounds_enabled ON inbounds(enabled);
CREATE INDEX IF NOT EXISTS idx_outbounds_enabled ON outbounds(enabled);
CREATE INDEX IF NOT EXISTS idx_users_enabled ON users(enabled);
CREATE INDEX IF NOT EXISTS idx_inbound_users_user_id ON inbound_users(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_source_id ON audit_logs (source, id DESC);
