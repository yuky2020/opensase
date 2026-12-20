-- Isolation nodes (ADR-0059): deployment-owned, enrolled with a single-use key, certificate
-- issued by the root CA. edges is a JSON array of edge IDs. edge_reports.isolation holds the
-- last EdgeIsolationReport list (JSON) each Edge sent.
CREATE TABLE isolation_nodes (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    edges            TEXT NOT NULL DEFAULT '[]',
    cert_serial      TEXT NOT NULL DEFAULT '',
    prev_cert_serial TEXT NOT NULL DEFAULT '',
    revoked          BIGINT NOT NULL DEFAULT 0,
    created_at       BIGINT NOT NULL
);
CREATE TABLE isolation_provisioning_keys (
    key_hash   BYTEA PRIMARY KEY,
    node_id    TEXT NOT NULL REFERENCES isolation_nodes(id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL,
    used       BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL
);
ALTER TABLE edge_reports ADD COLUMN isolation TEXT NOT NULL DEFAULT '';
