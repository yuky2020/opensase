-- Policy history (ADR-0071). content is the gzip-compressed policy, sealed with the
-- installation key; it is empty once erased (erasing a user removes the versions naming them).
CREATE TABLE policy_versions (
    tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version       BIGINT NOT NULL,
    at            BIGINT NOT NULL,
    actor         TEXT NOT NULL,
    note          TEXT NOT NULL,
    origin        TEXT NOT NULL,
    restored_from BIGINT NOT NULL,
    sha256        BYTEA NOT NULL,
    erased        BIGINT NOT NULL DEFAULT 0,
    content       BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, version)
);
CREATE INDEX policy_versions_at ON policy_versions(at);
