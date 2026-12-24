-- Policy history (ADR-0071). content is the gzip-compressed policy, sealed with the
-- installation key; it is empty once erased (erasing a user removes the versions naming them).
CREATE TABLE policy_versions (
    tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version       INTEGER NOT NULL,
    at            INTEGER NOT NULL,
    actor         TEXT NOT NULL,
    note          TEXT NOT NULL,
    origin        TEXT NOT NULL,
    restored_from INTEGER NOT NULL,
    sha256        BLOB NOT NULL,
    erased        INTEGER NOT NULL DEFAULT 0,
    content       BLOB NOT NULL,
    PRIMARY KEY (tenant_id, version)
);
CREATE INDEX policy_versions_at ON policy_versions(at);
