-- SAML 2.0 identity provider configuration and pending AuthnRequests (ADR-0047).
CREATE TABLE tenant_saml (
    tenant_id        TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    idp_metadata     TEXT NOT NULL,
    idp_metadata_url TEXT NOT NULL DEFAULT '',
    group_attribute  TEXT NOT NULL,
    group_roles      TEXT NOT NULL,
    sp_key           BYTEA NOT NULL,
    sp_cert          BYTEA NOT NULL,
    updated_at       BIGINT NOT NULL
);

CREATE TABLE saml_requests (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    purpose    TEXT NOT NULL,
    relay      TEXT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX saml_requests_expires ON saml_requests(expires_at);
