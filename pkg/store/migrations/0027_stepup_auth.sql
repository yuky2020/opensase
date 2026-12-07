-- Step-up authentication: sign-in timestamps and pending re-auth requests (ADR-0048).
ALTER TABLE devices ADD COLUMN auth_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE provisioning_keys ADD COLUMN auth_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE reauth_requests (
    id         TEXT PRIMARY KEY,
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    return_to  TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX reauth_requests_expires ON reauth_requests(expires_at);
