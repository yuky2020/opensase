-- Log export destinations, cursors and delivery status (ADR-0042).
CREATE TABLE export_destinations (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL,
    streams        TEXT NOT NULL,
    enabled        INTEGER NOT NULL,
    address        TEXT NOT NULL DEFAULT '',
    ca_pem         TEXT NOT NULL DEFAULT '',
    url            TEXT NOT NULL DEFAULT '',
    auth_header    TEXT NOT NULL DEFAULT '',
    signing_secret TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
CREATE INDEX export_destinations_tenant ON export_destinations(tenant_id);

CREATE TABLE export_cursors (
    dest_id TEXT NOT NULL REFERENCES export_destinations(id) ON DELETE CASCADE,
    stream  TEXT NOT NULL,
    last_id INTEGER NOT NULL,
    sent    INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (dest_id, stream)
);

CREATE TABLE export_status (
    dest_id       TEXT PRIMARY KEY REFERENCES export_destinations(id) ON DELETE CASCADE,
    last_success  INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    last_error_at INTEGER NOT NULL DEFAULT 0
);
