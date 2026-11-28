CREATE TABLE mesh_candidates (
    device_id  TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id  TEXT NOT NULL,
    wg_pub     TEXT NOT NULL,
    mesh_port  INTEGER NOT NULL,
    candidates TEXT NOT NULL, -- JSON []api.MeshCandidate
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX mesh_candidates_tenant ON mesh_candidates(tenant_id, expires_at);
ALTER TABLE edge_sessions ADD COLUMN endpoint TEXT NOT NULL DEFAULT '';
