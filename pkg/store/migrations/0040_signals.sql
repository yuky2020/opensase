-- Identity provider security events (ADR-0066).
-- The issuer and subject of a user's last sign-in at an OpenID provider.
CREATE TABLE user_idp (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id  TEXT NOT NULL,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX user_idp_subject ON user_idp(tenant_id, issuer, subject);

-- The event stream of a tenant, with the state of its polling.
CREATE TABLE tenant_signals (
    tenant_id       TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    issuer          TEXT NOT NULL,
    stream_id       TEXT NOT NULL,
    token_url       TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    client_secret   TEXT NOT NULL,
    match_email     INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    revision        TEXT NOT NULL,
    last_poll_at    INTEGER NOT NULL DEFAULT 0,
    last_success_at INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    refused         INTEGER NOT NULL DEFAULT 0,
    last_refused_at INTEGER NOT NULL DEFAULT 0,
    last_refused    TEXT NOT NULL DEFAULT ''
);

-- Received events. A row also marks its token ID (jti) as seen.
CREATE TABLE signal_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    issuer      TEXT NOT NULL,
    jti         TEXT NOT NULL,
    type        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    result      TEXT NOT NULL,
    event_at    INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    UNIQUE (tenant_id, issuer, jti)
);
CREATE INDEX signal_events_received ON signal_events(received_at);

CREATE TABLE signal_event_users (
    event_id INTEGER NOT NULL REFERENCES signal_events(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (event_id, user_id)
);
CREATE INDEX signal_event_users_user ON signal_event_users(user_id);
