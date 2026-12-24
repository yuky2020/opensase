-- Open update request of a device (ADR-0065); a new one replaces it.
CREATE TABLE client_update_requests (
    device_id    TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id    TEXT NOT NULL,
    id           TEXT NOT NULL UNIQUE,
    version      TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX client_update_requests_tenant ON client_update_requests(tenant_id);
-- Last api.ClientUpdateStatus a device reported.
CREATE TABLE client_update_status (
    device_id   TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id   TEXT NOT NULL,
    report      TEXT NOT NULL,
    reported_at INTEGER NOT NULL
);
CREATE INDEX client_update_status_tenant ON client_update_status(tenant_id);
