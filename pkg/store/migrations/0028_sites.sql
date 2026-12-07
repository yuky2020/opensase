-- Branch office sites and active/standby connector pairs (ADR-0041).
CREATE TABLE sites (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    subnets    TEXT NOT NULL,
    mode       TEXT NOT NULL,
    active     TEXT NOT NULL DEFAULT '',
    epoch      INTEGER NOT NULL DEFAULT 0,
    active_at  INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, name)
);
CREATE INDEX sites_tenant ON sites(tenant_id);

CREATE TABLE site_connectors (
    site_id   TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (site_id, device_id)
);
