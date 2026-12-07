-- Dedicated egress addresses per tenant per Edge (ADR-0045).
CREATE TABLE edge_egress (
    edge_id   TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    addresses TEXT NOT NULL,
    PRIMARY KEY (edge_id, tenant_id)
);
CREATE INDEX edge_egress_tenant ON edge_egress(tenant_id);

CREATE TABLE edge_egress_missing (
    edge_id     TEXT PRIMARY KEY,
    missing     TEXT NOT NULL,
    reported_at INTEGER NOT NULL
);
