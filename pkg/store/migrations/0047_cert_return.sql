-- Return of a device, Connector or isolation node with an expired certificate (ADR-0074).
-- Days after the expiry in which a device or Connector of the tenant returns by itself.
ALTER TABLE tenants ADD COLUMN return_window_days INTEGER NOT NULL DEFAULT 30;

-- State of one identity, only while there is something to remember.
CREATE TABLE cert_returns (
    kind          TEXT NOT NULL,                -- device | connector | isolation-node
    id            TEXT NOT NULL,
    tenant_id     TEXT NOT NULL DEFAULT '',     -- '' for isolation nodes
    asked_at      INTEGER NOT NULL DEFAULT 0,   -- last return refused for want of a sign-in or readmission
    readmit_until INTEGER NOT NULL DEFAULT 0,   -- an administrator lets it return once until then
    retry_serial  TEXT NOT NULL DEFAULT '',     -- the certificate whose return was allowed, which may
    retry_until   INTEGER NOT NULL DEFAULT 0,   -- ask again until then if the response was lost
    PRIMARY KEY (kind, id)
);
CREATE INDEX cert_returns_tenant ON cert_returns(kind, tenant_id);

-- What a sign-in in the browser is for: '' is a step-up (ADR-0048), 'return' lets the device return.
ALTER TABLE reauth_requests ADD COLUMN purpose TEXT NOT NULL DEFAULT '';

-- One-time codes that the browser brings back to the client after a sign-in. Only hashes.
CREATE TABLE reauth_codes (
    code_hash  TEXT PRIMARY KEY,
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL,
    auth_at    INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX reauth_codes_device ON reauth_codes(device_id);
