-- A policy change that is undone unless an administrator confirms it (ADR-0072). reverted is
-- the version that undid it, until the snapshots of the devices are rebuilt; 0 before.
-- policy_versions.erased can now be 2: kept only for the undo, and removed with this row.
CREATE TABLE policy_pending (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    version   BIGINT NOT NULL,
    revert_to BIGINT NOT NULL,
    deadline  BIGINT NOT NULL,
    reverted  BIGINT NOT NULL DEFAULT 0
);
